//! Forward-secure seals and the seal state file codec (plan sections 4.2, 4.3).
//!
//! No file I/O here: callers pwrite/fsync the state file (one slot per 4 KiB block).

use crate::chain::ChainState;
use std::fmt;
use std::io;
use std::sync::atomic::{compiler_fence, Ordering};

/// Context deriving `K_0` from the seed.
pub const SEAL_KEY_CONTEXT: &str = "eyelid-logfmt v1 seal key";
/// Context deriving `K_(e+1)` from `K_e`.
pub const SEAL_RATCHET_CONTEXT: &str = "eyelid-logfmt v1 seal ratchet";
/// Context deriving the seed fingerprint.
pub const SEAL_FINGERPRINT_CONTEXT: &str = "eyelid-logfmt v1 seal fingerprint";
/// Context of the slot check value.
pub const SEAL_STATE_CONTEXT: &str = "eyelid-logfmt v1 seal state";

/// Size of one slot of the seal state file.
pub const SLOT_LEN: usize = 128;
/// Distance between the slots of the seal state file: each slot lives in its own 4 KiB
/// block, so rewriting one never touches the other's sector.
pub const SLOT_STRIDE: usize = 4096;
/// Size of the whole seal state file.
pub const FILE_LEN: usize = 2 * SLOT_STRIDE;
const SLOT_MAGIC: &[u8; 4] = b"EYSK";
const SLOT_VERSION: u8 = 1;
const CHECKED_LEN: usize = 104;

/// Overwrite `buf` with zeros in a way the optimizer may not elide.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Zeroes the memory of a keyed hasher (its state holds the key words), then forgets it.
fn wipe_hasher(mut h: blake3::Hasher) {
    let p = &mut h as *mut blake3::Hasher as *mut u8;
    for i in 0..std::mem::size_of::<blake3::Hasher>() {
        // SAFETY: `i` is within the hasher's own storage, which we own exclusively.
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
    compiler_fence(Ordering::SeqCst);
    // The hasher has no drop glue; forgetting it never reads the zeroed (plain data) state.
    std::mem::forget(h);
}

/// The 32-byte master secret; kept off-host.
pub struct Seed([u8; 32]);

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed(..)")
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl Seed {
    /// Parse exactly 64 hex characters (surrounding whitespace trimmed).
    pub fn from_hex(s: &str) -> Option<Seed> {
        let b = s.trim().as_bytes();
        if b.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, pair) in b.chunks_exact(2).enumerate() {
            match (hex_val(pair[0]), hex_val(pair[1])) {
                (Some(hi), Some(lo)) => out[i] = hi << 4 | lo,
                _ => {
                    wipe(&mut out);
                    return None;
                }
            }
        }
        let seed = Seed(out);
        wipe(&mut out);
        Some(seed)
    }

    /// Lowercase hex form (64 characters).
    pub fn to_hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            s.push(DIGITS[(b >> 4) as usize] as char);
            s.push(DIGITS[(b & 15) as usize] as char);
        }
        s
    }

    /// Fresh random seed from `getrandom(2)`.
    pub fn generate() -> io::Result<Seed> {
        let mut out = [0u8; 32];
        let mut filled = 0usize;
        while filled < out.len() {
            // SAFETY: the pointer/length pair lies within `out`.
            let r = unsafe {
                libc::getrandom(
                    out[filled..].as_mut_ptr() as *mut libc::c_void,
                    out.len() - filled,
                    0,
                )
            };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                wipe(&mut out);
                return Err(e);
            }
            filled += r as usize;
        }
        let seed = Seed(out);
        wipe(&mut out);
        Ok(seed)
    }

    /// `derive_key(fingerprint context, seed)[..16]`.
    pub fn fingerprint(&self) -> [u8; 16] {
        let mut full = blake3::derive_key(SEAL_FINGERPRINT_CONTEXT, &self.0);
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&full[..16]);
        wipe(&mut full);
        fp
    }

    /// True when `fp` is this seed's fingerprint (a mismatch means the seed is
    /// the wrong one, so seals are `Unchecked`, never `Invalid`).
    pub fn fingerprint_matches(&self, fp: &[u8; 16]) -> bool {
        self.fingerprint() == *fp
    }

    fn k0(&self) -> SealKey {
        SealKey {
            epoch: 0,
            key: blake3::derive_key(SEAL_KEY_CONTEXT, &self.0),
        }
    }
}

/// Seal key `K_e` of one epoch; zeroed on drop.
pub struct SealKey {
    epoch: u64,
    key: [u8; 32],
}

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealKey(epoch {}, ..)", self.epoch)
    }
}

impl Drop for SealKey {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

impl SealKey {
    /// `K_0` of `seed`.
    pub fn from_seed(seed: &Seed) -> SealKey {
        seed.k0()
    }

    /// Epoch this key belongs to.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Ratchet forward to `epoch`, overwriting each superseded key. No-op when
    /// `epoch` is not above the current one.
    pub fn ratchet_to(&mut self, epoch: u64) {
        while self.epoch < epoch {
            let mut next = blake3::derive_key(SEAL_RATCHET_CONTEXT, &self.key);
            wipe(&mut self.key);
            self.key = next;
            wipe(&mut next);
            self.epoch += 1;
        }
    }

    /// An independent copy (zeroed on drop like the original).
    fn duplicate(&self) -> SealKey {
        SealKey {
            epoch: self.epoch,
            key: self.key,
        }
    }

    /// `keyed_hash(K_e, prev ‖ header ‖ payload_without_mac)`.
    pub fn mac(&self, prev: &ChainState, header: &[u8], payload_without_mac: &[u8]) -> [u8; 32] {
        *self.mac_hash(prev, header, payload_without_mac).as_bytes()
    }

    fn mac_hash(&self, prev: &ChainState, header: &[u8], payload: &[u8]) -> blake3::Hash {
        let mut h = blake3::Hasher::new_keyed(&self.key);
        h.update(&prev.0);
        h.update(header);
        h.update(payload);
        let out = h.finalize();
        wipe_hasher(h);
        out
    }

    /// Raw key bytes (for persisting into a [`SealState`]).
    pub(crate) fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }
}

/// `K_epoch` derived from `seed`.
pub fn epoch_key(seed: &Seed, epoch: u64) -> SealKey {
    let mut k = seed.k0();
    k.ratchet_to(epoch);
    k
}

/// Most ratchet steps one [`SeedKeys`] takes over its lifetime (about eight seconds of
/// hashing): past it every further derivation is refused, so a log full of forged high
/// epochs cannot make the verifier run for hours.
const MAX_TOTAL_STEPS: u64 = 1 << 26;

/// Verifier-side key cache: derives forward from the cached epoch. Asked for an earlier
/// one it restarts from the highest verified key as of the start of the current run (see
/// [`SeedKeys::mark_run_start`]), or from `K_0` when even that is too far ahead.
pub struct SeedKeys {
    seed: Seed,
    /// The derivation cursor; it moves on every attempt, valid MAC or not.
    cur: SealKey,
    /// The highest key whose MAC was ever verified.
    good: SealKey,
    checkpoint: SealKey,
    /// Ratchet steps still allowed.
    budget: u64,
    /// Ratchet steps taken so far (tests only).
    #[cfg(test)]
    pub(crate) derived: u64,
}

impl fmt::Debug for SeedKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SeedKeys(..)")
    }
}

impl SeedKeys {
    /// Cache for `seed` (copied), positioned at epoch 0.
    pub fn new(seed: &Seed) -> SeedKeys {
        let seed = Seed(seed.0);
        let cur = seed.k0();
        let checkpoint = seed.k0();
        let good = seed.k0();
        SeedKeys {
            seed,
            cur,
            good,
            checkpoint,
            budget: MAX_TOTAL_STEPS,
            #[cfg(test)]
            derived: 0,
        }
    }

    /// A new run begins: checkpoint the highest verified key. A later run asking for an epoch
    /// below the cursor resumes from this checkpoint instead of `K_0`, unless the epoch is
    /// lower than the checkpoint's. (Keys that failed verification never become checkpoints,
    /// so forged high epochs cannot push later genuine runs back to `K_0`.)
    pub fn mark_run_start(&mut self) {
        self.checkpoint = self.good.duplicate();
    }

    /// Fingerprint of the underlying seed.
    pub fn fingerprint(&self) -> [u8; 16] {
        self.seed.fingerprint()
    }

    /// Epoch the derivation for `epoch` starts from.
    fn start_epoch(&self, epoch: u64) -> u64 {
        if epoch >= self.cur.epoch {
            self.cur.epoch
        } else if epoch >= self.checkpoint.epoch {
            self.checkpoint.epoch
        } else {
            0
        }
    }

    /// Key for `epoch`.
    pub fn key(&mut self, epoch: u64) -> &SealKey {
        if epoch < self.cur.epoch {
            self.cur = if epoch >= self.checkpoint.epoch {
                self.checkpoint.duplicate()
            } else {
                self.seed.k0()
            };
        }
        #[cfg(test)]
        {
            self.derived += epoch.saturating_sub(self.cur.epoch);
        }
        self.cur.ratchet_to(epoch);
        &self.cur
    }

    /// Constant-time check of `mac` for a frame labelled `epoch`. `false` as well when the
    /// derivation would exceed the lifetime step budget (nothing is derived then).
    pub fn verify(
        &mut self,
        epoch: u64,
        prev: &ChainState,
        header: &[u8],
        payload_without_mac: &[u8],
        mac: &[u8; 32],
    ) -> bool {
        let steps = epoch - self.start_epoch(epoch);
        if steps > self.budget {
            return false;
        }
        self.budget -= steps;
        let expected = self.key(epoch).mac_hash(prev, header, payload_without_mac);
        let ok = expected == blake3::Hash::from_bytes(*mac);
        if ok && epoch >= self.good.epoch {
            self.good = self.cur.duplicate();
        }
        ok
    }
}

/// Epoch of time `t_ns`: 0 before `epoch_start_ns` or when `epoch_len_s == 0`.
pub fn epoch_at(epoch_start_ns: u64, epoch_len_s: u32, t_ns: u64) -> u64 {
    if epoch_len_s == 0 || t_ns < epoch_start_ns {
        return 0;
    }
    (t_ns - epoch_start_ns) / (epoch_len_s as u64 * 1_000_000_000)
}

/// Decoded contents of one seal state slot.
#[derive(Clone, PartialEq, Eq)]
pub struct SealState {
    /// Monotonic write counter; the higher valid slot is active.
    pub generation: u64,
    /// Epoch length in seconds.
    pub epoch_len_s: u32,
    /// Start of epoch 0 (unix ns).
    pub epoch_start_ns: u64,
    /// Current epoch of `key`.
    pub epoch: u64,
    /// Run counter.
    pub run: u64,
    /// Highest segment index ever started.
    pub last_segment: u64,
    /// Current epoch key `K_epoch`.
    pub key: [u8; 32],
    /// Seed fingerprint.
    pub fingerprint: [u8; 16],
}

impl fmt::Debug for SealState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealState")
            .field("generation", &self.generation)
            .field("epoch_len_s", &self.epoch_len_s)
            .field("epoch_start_ns", &self.epoch_start_ns)
            .field("epoch", &self.epoch)
            .field("run", &self.run)
            .field("last_segment", &self.last_segment)
            .finish_non_exhaustive()
    }
}

impl Drop for SealState {
    fn drop(&mut self) {
        wipe(&mut self.key);
    }
}

impl SealState {
    /// The key held by this state.
    pub fn key(&self) -> SealKey {
        SealKey {
            epoch: self.epoch,
            key: self.key,
        }
    }

    /// Stores `key` and its epoch, unless that would move the epoch backwards (then the
    /// state is left unchanged and `false` is returned).
    pub fn set_key(&mut self, key: &SealKey) -> bool {
        if key.epoch < self.epoch {
            return false;
        }
        self.epoch = key.epoch;
        self.key = key.key;
        true
    }
}

/// Seal state file could not yield an active slot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SealStateError {
    /// Neither slot passed magic, version and check validation.
    NoValidSlot,
}

impl fmt::Display for SealStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealStateError::NoValidSlot => f.write_str("seal state file has no valid slot"),
        }
    }
}

impl std::error::Error for SealStateError {}

fn check_value(slot: &[u8]) -> [u8; 16] {
    let mut full = blake3::derive_key(SEAL_STATE_CONTEXT, &slot[..CHECKED_LEN]);
    let mut c = [0u8; 16];
    c.copy_from_slice(&full[..16]);
    wipe(&mut full);
    c
}

fn rd_u64(b: &[u8], at: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(a)
}

/// Serialize `s` into a 128-byte slot (little-endian integers).
pub fn encode_slot(s: &SealState) -> [u8; SLOT_LEN] {
    let mut b = [0u8; SLOT_LEN];
    b[0..4].copy_from_slice(SLOT_MAGIC);
    b[4] = SLOT_VERSION;
    b[8..16].copy_from_slice(&s.generation.to_le_bytes());
    b[16..20].copy_from_slice(&s.epoch_len_s.to_le_bytes());
    b[24..32].copy_from_slice(&s.epoch_start_ns.to_le_bytes());
    b[32..40].copy_from_slice(&s.epoch.to_le_bytes());
    b[40..48].copy_from_slice(&s.run.to_le_bytes());
    b[48..56].copy_from_slice(&s.last_segment.to_le_bytes());
    b[56..88].copy_from_slice(&s.key);
    b[88..104].copy_from_slice(&s.fingerprint);
    let c = check_value(&b);
    b[104..120].copy_from_slice(&c);
    b
}

/// Parse a slot; `None` when magic, version or check value is wrong (an
/// all-zero slot is therefore invalid).
pub fn decode_slot(b: &[u8; SLOT_LEN]) -> Option<SealState> {
    // Locals holding key bytes are wiped before returning.
    if &b[0..4] != SLOT_MAGIC || b[4] != SLOT_VERSION {
        return None;
    }
    if check_value(b)[..] != b[104..120] {
        return None;
    }
    let mut epoch_len = [0u8; 4];
    epoch_len.copy_from_slice(&b[16..20]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&b[56..88]);
    let mut fingerprint = [0u8; 16];
    fingerprint.copy_from_slice(&b[88..104]);
    let st = SealState {
        generation: rd_u64(b, 8),
        epoch_len_s: u32::from_le_bytes(epoch_len),
        epoch_start_ns: rd_u64(b, 24),
        epoch: rd_u64(b, 32),
        run: rd_u64(b, 40),
        last_segment: rd_u64(b, 48),
        key,
        fingerprint,
    };
    wipe(&mut key);
    Some(st)
}

/// Pick the valid slot with the higher generation; returns its index. Slot `i` lives at
/// `i * SLOT_STRIDE`; `file` must be exactly [`FILE_LEN`] bytes.
pub fn select_active(file: &[u8]) -> Result<(usize, SealState), SealStateError> {
    if file.len() != FILE_LEN {
        return Err(SealStateError::NoValidSlot);
    }
    let mut best: Option<(usize, SealState)> = None;
    for i in 0..2 {
        let mut slot = [0u8; SLOT_LEN];
        slot.copy_from_slice(&file[i * SLOT_STRIDE..i * SLOT_STRIDE + SLOT_LEN]);
        let decoded = decode_slot(&slot);
        wipe(&mut slot);
        if let Some(st) = decoded {
            let better = match &best {
                Some((_, b)) => st.generation > b.generation,
                None => true,
            };
            if better {
                best = Some((i, st));
            }
        }
    }
    best.ok_or(SealStateError::NoValidSlot)
}

/// Fresh state file ([`FILE_LEN`] bytes; the caller wipes it after writing): slot 0 holds
/// generation 1 at epoch 0 with `K_0`; slot 1 is zeros.
pub fn initial_file(seed: &Seed, epoch_len_s: u32, now_ns: u64) -> Vec<u8> {
    let k0 = seed.k0();
    let st = SealState {
        generation: 1,
        epoch_len_s,
        epoch_start_ns: now_ns,
        epoch: 0,
        run: 0,
        last_segment: 0,
        key: *k0.key_bytes(),
        fingerprint: seed.fingerprint(),
    };
    let mut file = vec![0u8; FILE_LEN];
    let mut slot = encode_slot(&st);
    file[..SLOT_LEN].copy_from_slice(&slot);
    wipe(&mut slot);
    file
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> Seed {
        Seed([n; 32])
    }

    fn state(gen: u64) -> SealState {
        SealState {
            generation: gen,
            epoch_len_s: 900,
            epoch_start_ns: 123,
            epoch: 4,
            run: 5,
            last_segment: 6,
            key: [9; 32],
            fingerprint: [8; 16],
        }
    }

    fn file_of(a: &SealState, b: &SealState) -> Vec<u8> {
        let mut f = vec![0u8; FILE_LEN];
        f[..SLOT_LEN].copy_from_slice(&encode_slot(a));
        f[SLOT_STRIDE..SLOT_STRIDE + SLOT_LEN].copy_from_slice(&encode_slot(b));
        f
    }

    #[test]
    fn slots_live_in_separate_blocks_and_wrong_length_is_rejected() {
        let f = file_of(&state(1), &state(2));
        assert_eq!(f.len(), FILE_LEN);
        assert!(f[SLOT_LEN..SLOT_STRIDE].iter().all(|b| *b == 0));
        assert!(f[SLOT_STRIDE + SLOT_LEN..].iter().all(|b| *b == 0));
        assert_eq!(select_active(&f).unwrap().1.generation, 2);
        // The old packed layout (slot 1 right after slot 0) is not a state file.
        let mut packed = vec![0u8; 2 * SLOT_LEN];
        packed[..SLOT_LEN].copy_from_slice(&encode_slot(&state(1)));
        assert!(select_active(&packed).is_err());
        assert!(select_active(&f[..FILE_LEN - 1]).is_err());
    }

    #[test]
    fn checkpoint_avoids_restarting_from_k0() {
        let s = seed(7);
        let prev = ChainState([1; 16]);
        let mut v = SeedKeys::new(&s);
        let mac7 = epoch_key(&s, 7).mac(&prev, b"h", b"p");
        assert!(v.verify(7, &prev, b"h", b"p", &mac7));
        assert_eq!(v.derived, 7);
        v.mark_run_start();
        // A later run: epoch 7 again and 9 resume from the checkpoint.
        let mac9 = epoch_key(&s, 9).mac(&prev, b"h", b"p");
        let before = v.derived;
        assert!(v.verify(9, &prev, b"h", b"p", &mac9));
        assert_eq!(v.derived - before, 2);
        assert!(v.verify(7, &prev, b"h", b"p", &mac7));
        assert_eq!(
            v.derived - before,
            2,
            "epoch 7 restarts at the checkpoint, no derivation"
        );
        // Below the checkpoint it does restart from K_0, and stays correct.
        let mac3 = epoch_key(&s, 3).mac(&prev, b"h", b"p");
        assert!(v.verify(3, &prev, b"h", b"p", &mac3));
    }

    #[test]
    fn failed_attempts_derive_once_and_never_become_the_checkpoint() {
        let s = seed(7);
        let prev = ChainState([1; 16]);
        let mut v = SeedKeys::new(&s);
        let bad = [0u8; 32];
        assert!(!v.verify(5, &prev, b"h", b"p", &bad));
        assert_eq!(v.derived, 5);
        // The same forged epoch again costs nothing: the cursor stayed there.
        assert!(!v.verify(5, &prev, b"h", b"p", &bad));
        assert_eq!(v.derived, 5);
        // A new run: the checkpoint is the highest *verified* key (epoch 0), so a genuine
        // seal below the forged cursor restarts there and stays correct.
        v.mark_run_start();
        let mac2 = epoch_key(&s, 2).mac(&prev, b"h", b"p");
        assert!(v.verify(2, &prev, b"h", b"p", &mac2));
        assert_eq!(v.derived, 7);
    }

    #[test]
    fn derivation_budget_refuses_without_deriving() {
        let s = seed(7);
        let prev = ChainState([1; 16]);
        let mut v = SeedKeys::new(&s);
        v.budget = 10;
        let mac = epoch_key(&s, 11).mac(&prev, b"h", b"p");
        assert!(
            !v.verify(11, &prev, b"h", b"p", &mac),
            "11 steps > budget 10"
        );
        assert_eq!(v.derived, 0);
        let mac = epoch_key(&s, 10).mac(&prev, b"h", b"p");
        assert!(v.verify(10, &prev, b"h", b"p", &mac));
        assert_eq!(v.budget, 0);
    }

    #[test]
    fn seals_verify_across_ratchet_0_to_5() {
        let s = seed(1);
        let prev = ChainState([3; 16]);
        let mut signer = SealKey::from_seed(&s);
        let mut verifier = SeedKeys::new(&s);
        for e in 0..=5u64 {
            signer.ratchet_to(e);
            assert_eq!(signer.epoch(), e);
            let mac = signer.mac(&prev, b"header", b"payload");
            assert!(verifier.verify(e, &prev, b"header", b"payload", &mac));
            assert!(!verifier.verify(e, &prev, b"header", b"payloae", &mac));
            assert!(!verifier.verify(e, &ChainState::ZERO, b"header", b"payload", &mac));
        }
        // Going back down restarts from K_0.
        let mac0 = epoch_key(&s, 0).mac(&prev, b"h", b"p");
        assert!(verifier.verify(0, &prev, b"h", b"p", &mac0));
    }

    #[test]
    fn mac_with_next_epoch_key_labelled_e_is_invalid() {
        let s = seed(2);
        let prev = ChainState::ZERO;
        let mac = epoch_key(&s, 3).mac(&prev, b"h", b"p");
        let mut v = SeedKeys::new(&s);
        assert!(!v.verify(2, &prev, b"h", b"p", &mac));
        assert!(v.verify(3, &prev, b"h", b"p", &mac));
    }

    #[test]
    fn wrong_seed_detected_by_fingerprint() {
        let a = seed(1);
        let b = seed(2);
        assert!(a.fingerprint_matches(&a.fingerprint()));
        assert!(!a.fingerprint_matches(&b.fingerprint()));
        assert_eq!(SeedKeys::new(&a).fingerprint(), a.fingerprint());
    }

    #[test]
    fn seed_hex_round_trip_and_rejects() {
        let s = Seed::generate().unwrap();
        let hex = s.to_hex();
        assert_eq!(hex.len(), 64);
        let back = Seed::from_hex(&format!("  {hex}\n")).unwrap();
        assert_eq!(back.0, s.0);
        assert!(Seed::from_hex(&hex[..63]).is_none());
        assert!(Seed::from_hex(&format!("{hex}00")).is_none());
        assert!(Seed::from_hex(&format!("zz{}", &hex[2..])).is_none());
        assert!(!format!("{s:?}").contains(&hex));
    }

    #[test]
    fn ratchet_never_moves_backwards_and_wipes() {
        let s = seed(4);
        let mut k = epoch_key(&s, 3);
        let at3 = *k.key_bytes();
        k.ratchet_to(1);
        k.ratchet_to(3);
        assert_eq!(k.epoch(), 3);
        assert_eq!(*k.key_bytes(), at3);
        k.ratchet_to(4);
        assert_eq!(k.epoch(), 4);
        assert_ne!(*k.key_bytes(), at3);
        assert_eq!(*k.key_bytes(), *epoch_key(&s, 4).key_bytes());

        let mut buf = [0xAAu8; 32];
        wipe(&mut buf);
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn slot_round_trip() {
        let st = state(7);
        let slot = encode_slot(&st);
        assert_eq!(decode_slot(&slot).unwrap(), st);
    }

    #[test]
    fn corrupted_slot_picks_the_other() {
        let mut f = file_of(&state(5), &state(4));
        f[40] ^= 1; // inside slot 0 payload
        let (i, st) = select_active(&f).unwrap();
        assert_eq!((i, st.generation), (1, 4));
    }

    #[test]
    fn both_corrupt_is_error() {
        let mut f = file_of(&state(5), &state(4));
        f[40] ^= 1;
        f[SLOT_STRIDE + 40] ^= 1;
        assert_eq!(select_active(&f).unwrap_err(), SealStateError::NoValidSlot);
    }

    #[test]
    fn higher_generation_wins_either_position() {
        let (i, st) = select_active(&file_of(&state(2), &state(3))).unwrap();
        assert_eq!((i, st.generation), (1, 3));
        let (i, st) = select_active(&file_of(&state(9), &state(3))).unwrap();
        assert_eq!((i, st.generation), (0, 9));
    }

    #[test]
    fn all_zero_slot_is_ignored() {
        assert!(decode_slot(&[0u8; SLOT_LEN]).is_none());
        let mut f = vec![0u8; FILE_LEN];
        f[SLOT_STRIDE..SLOT_STRIDE + SLOT_LEN].copy_from_slice(&encode_slot(&state(1)));
        assert_eq!(select_active(&f).unwrap().0, 1);
        assert!(select_active(&[0u8; FILE_LEN]).is_err());
    }

    #[test]
    fn initial_file_holds_k0_in_slot_zero() {
        let s = seed(6);
        let f = initial_file(&s, 900, 42);
        assert_eq!(f.len(), FILE_LEN);
        assert!(f[SLOT_LEN..].iter().all(|b| *b == 0));
        let (i, st) = select_active(&f).unwrap();
        assert_eq!(i, 0);
        assert_eq!(
            (
                st.generation,
                st.epoch,
                st.run,
                st.last_segment,
                st.epoch_start_ns,
                st.epoch_len_s
            ),
            (1, 0, 0, 0, 42, 900)
        );
        assert_eq!(st.fingerprint, s.fingerprint());
        assert_eq!(st.key, *epoch_key(&s, 0).key_bytes());
        assert_eq!(st.key().epoch(), 0);
    }

    #[test]
    fn epoch_at_edges() {
        let ns = 1_000_000_000u64;
        assert_eq!(epoch_at(100 * ns, 10, 99 * ns), 0);
        assert_eq!(epoch_at(100 * ns, 10, 100 * ns), 0);
        assert_eq!(epoch_at(100 * ns, 10, 110 * ns - 1), 0);
        assert_eq!(epoch_at(100 * ns, 10, 110 * ns), 1);
        assert_eq!(epoch_at(100 * ns, 10, 135 * ns), 3);
        assert_eq!(epoch_at(0, 0, 999 * ns), 0);
        assert_eq!(
            epoch_at(0, u32::MAX, u64::MAX),
            u64::MAX / (u32::MAX as u64 * ns)
        );
    }
}
