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

/// Size of one slot of the seal state file (version 2; version 1 slots use the first 128 bytes).
pub const SLOT_LEN: usize = 160;
/// Distance between the slots of the seal state file: each slot lives in its own 4 KiB
/// block, so rewriting one never touches the other's sector.
pub const SLOT_STRIDE: usize = 4096;
/// Size of the whole seal state file.
pub const FILE_LEN: usize = 2 * SLOT_STRIDE;
const SLOT_MAGIC: &[u8; 4] = b"EYSK";
const SLOT_VERSION: u8 = 2;
/// Version 1: no baseline fingerprints, check value at 104..120 over 0..104.
const SLOT_VERSION_V1: u8 = 1;
const CHECKED_LEN_V1: usize = 104;
/// Version 2: check value at 144..160 over 0..144.
const CHECKED_LEN: usize = 144;
const FLAG_MANIFEST: u8 = 1;
const FLAG_HARDWARE: u8 = 2;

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
        for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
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

/// The fingerprint a `manifest <path>: ...` or `hardware baseline <path>: ...` notice printed,
/// bound to the configured path by a tag so a changed path is not compared against the old
/// file's fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BaselineFp {
    /// First 8 bytes of the BLAKE3 hash of the path.
    pub path_tag: [u8; 8],
    /// The 16-hex-digit fingerprint of the notice, as 8 bytes.
    pub fp: [u8; 8],
}

impl BaselineFp {
    /// From the path and the 16-hex-digit fingerprint as the notice prints them; `None` for
    /// any other fingerprint text.
    pub fn from_notice(path: &str, fingerprint_hex: &str) -> Option<Self> {
        let b = fingerprint_hex.as_bytes();
        if b.len() != 16 {
            return None;
        }
        let mut fp = [0u8; 8];
        for (i, pair) in b.as_chunks::<2>().0.iter().enumerate() {
            fp[i] = hex_val(pair[0])? << 4 | hex_val(pair[1])?;
        }
        Some(Self {
            path_tag: path_tag(path),
            fp,
        })
    }

    /// True when this fingerprint was recorded for `path`.
    pub fn is_for(&self, path: &str) -> bool {
        self.path_tag == path_tag(path)
    }

    /// The fingerprint as the notices print it (16 lowercase hex digits).
    pub fn hex(&self) -> String {
        self.fp.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn path_tag(path: &str) -> [u8; 8] {
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&blake3::hash(path.as_bytes()).as_bytes()[..8]);
    tag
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
    /// Fingerprint of the manifest the daemon last logged (version 2 slots; `None` in version 1).
    pub manifest_fp: Option<BaselineFp>,
    /// Fingerprint of the hardware baseline the daemon last logged (version 2 slots).
    pub hardware_fp: Option<BaselineFp>,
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

fn check_value(slot: &[u8], checked_len: usize) -> [u8; 16] {
    let mut full = blake3::derive_key(SEAL_STATE_CONTEXT, &slot[..checked_len]);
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

/// Serialize `s` into a version 2 slot (little-endian integers).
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
    if let Some(m) = &s.manifest_fp {
        b[104..112].copy_from_slice(&m.fp);
        b[112..120].copy_from_slice(&m.path_tag);
        b[136] |= FLAG_MANIFEST;
    }
    if let Some(h) = &s.hardware_fp {
        b[120..128].copy_from_slice(&h.fp);
        b[128..136].copy_from_slice(&h.path_tag);
        b[136] |= FLAG_HARDWARE;
    }
    let c = check_value(&b, CHECKED_LEN);
    b[144..160].copy_from_slice(&c);
    b
}

fn baseline_at(b: &[u8], at: usize) -> BaselineFp {
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&b[at..at + 8]);
    let mut path_tag = [0u8; 8];
    path_tag.copy_from_slice(&b[at + 8..at + 16]);
    BaselineFp { path_tag, fp }
}

/// Parse a slot of version 1 or 2; `None` when magic, version or check value is wrong (an
/// all-zero slot is therefore invalid). Version 1 slots carry no baseline fingerprints.
pub fn decode_slot(b: &[u8; SLOT_LEN]) -> Option<SealState> {
    // Locals holding key bytes are wiped before returning.
    if &b[0..4] != SLOT_MAGIC {
        return None;
    }
    let (manifest_fp, hardware_fp) = match b[4] {
        SLOT_VERSION_V1 => {
            if check_value(b, CHECKED_LEN_V1)[..] != b[104..120] {
                return None;
            }
            (None, None)
        }
        SLOT_VERSION => {
            if check_value(b, CHECKED_LEN)[..] != b[144..160] {
                return None;
            }
            (
                (b[136] & FLAG_MANIFEST != 0).then(|| baseline_at(b, 104)),
                (b[136] & FLAG_HARDWARE != 0).then(|| baseline_at(b, 120)),
            )
        }
        _ => return None,
    };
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
        manifest_fp,
        hardware_fp,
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
        manifest_fp: None,
        hardware_fp: None,
    };
    let mut file = vec![0u8; FILE_LEN];
    let mut slot = encode_slot(&st);
    file[..SLOT_LEN].copy_from_slice(&slot);
    wipe(&mut slot);
    file
}

#[cfg(test)]
mod tests;
