//! Persistent forward-secure seal state (`/var/lib/eyelid/seal.key`, plan section 4.3).
//!
//! The file holds two 128-byte slots. Every persist writes the inactive slot, syncs, zeroes the
//! old slot and syncs again, so a crash leaves exactly one valid slot and a superseded epoch key
//! is overwritten rather than left behind. The file is opened as root before the privilege drop
//! and the descriptor stays open for the life of the process.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use eyelid_logfmt::body::SealInfo;
use eyelid_logfmt::seal::{
    encode_slot, epoch_at, select_active, wipe, SealKey, SealState, FILE_LEN, SLOT_LEN, SLOT_STRIDE,
};

/// What `begin_run` hands back for a new run.
pub struct RunStart {
    pub key: SealKey,
    pub info: SealInfo,
    /// The new state is saved but overwriting the superseded slot failed. The run's number is
    /// committed, so the run must go on sealed; the failure only weakens forward security.
    pub cleanup_error: Option<io::Error>,
}

/// Open seal state file with its active slot decoded. Holds an exclusive `flock` for as long as
/// it lives, so a second daemon cannot ratchet or count runs on the same key.
pub struct SealStore {
    file: File,
    active: usize,
    state: SealState,
}

impl SealStore {
    /// Opens the seal state at `path`. A missing file is `Ok(None)`; a symlink, a file not owned
    /// by root, group/other-accessible permissions, or no valid slot is an error. A key another
    /// process holds open is `ErrorKind::WouldBlock`.
    pub fn open(path: &Path) -> io::Result<Option<SealStore>> {
        Self::open_with(path, !cfg!(test))
    }

    fn open_with(path: &Path, require_root: bool) -> io::Result<Option<SealStore>> {
        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "seal key is a symlink",
                ));
            }
            Err(e) => return Err(e),
        };

        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "seal key in use by another eyelidd",
                ));
            }
            return Err(err);
        }

        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seal key is not a regular file",
            ));
        }
        if require_root && meta.uid() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "seal key is not owned by root",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "seal key mode is {:04o}, must not be accessible to group or others",
                    meta.mode() & 0o7777
                ),
            ));
        }

        let mut buf = vec![0u8; FILE_LEN];
        let read = file.read_exact_at(&mut buf, 0);
        let selected = read.and_then(|()| {
            select_active(&buf)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
        });
        wipe(&mut buf);
        let (active, state) = selected?;
        Ok(Some(SealStore {
            file,
            active,
            state,
        }))
    }

    /// Seconds per seal epoch.
    pub fn epoch_len_s(&self) -> u32 {
        self.state.epoch_len_s
    }

    /// Epoch number that covers `now_ns`.
    pub fn epoch_at(&self, now_ns: u64) -> u64 {
        epoch_at(self.state.epoch_start_ns, self.state.epoch_len_s, now_ns)
    }

    /// Starts a run: increments the run counter, ratchets to the current epoch (never
    /// backwards), records `segment` as the newest segment and persists. Returns the key for
    /// the run and the `SealInfo` for its `Boot` frame (`prev_segment` is the old `last_segment`).
    pub fn begin_run(&mut self, now_ns: u64, segment: u64) -> io::Result<RunStart> {
        let mut key = self.state.key();
        key.ratchet_to(self.epoch_at(now_ns));
        let prev_segment = self.state.last_segment;

        let mut next = self.state.clone();
        next.run += 1;
        let cleanup_error = self.write_next(&mut next, &key, segment)?;

        let info = SealInfo {
            run: self.state.run,
            prev_segment,
            epoch_len_s: self.state.epoch_len_s,
            epoch_start_ns: self.state.epoch_start_ns,
            fingerprint: self.state.fingerprint,
        };
        Ok(RunStart {
            key,
            info,
            cleanup_error,
        })
    }

    /// Persists `key` (the current epoch key) and `last_segment`. A key below the stored epoch
    /// is ignored, so the stored epoch never moves backwards.
    pub fn persist(&mut self, key: &SealKey, last_segment: u64) -> io::Result<()> {
        let mut next = self.state.clone();
        match self.write_next(&mut next, key, last_segment)? {
            None => Ok(()),
            Some(err) => Err(err),
        }
    }

    /// Two-slot write of `next` (derived from the active state) and swap once the new slot is
    /// synced. `Err`: nothing changed. `Ok(Some(_))`: the new state is committed but clearing the
    /// old slot failed.
    fn write_next(
        &mut self,
        next: &mut SealState,
        key: &SealKey,
        last_segment: u64,
    ) -> io::Result<Option<io::Error>> {
        self.write_next_with(next, key, last_segment, |file, offset| {
            file.write_all_at(&[0u8; SLOT_LEN], offset)?;
            file.sync_data()
        })
    }

    fn write_next_with(
        &mut self,
        next: &mut SealState,
        key: &SealKey,
        last_segment: u64,
        clear_old: impl FnOnce(&File, u64) -> io::Result<()>,
    ) -> io::Result<Option<io::Error>> {
        next.generation = self.state.generation + 1;
        next.last_segment = self.state.last_segment.max(last_segment);
        next.set_key(key);

        let inactive = 1 - self.active;
        let mut slot = encode_slot(next);
        let first = self
            .file
            .write_all_at(&slot, (inactive * SLOT_STRIDE) as u64)
            .and_then(|()| self.file.sync_data());
        wipe(&mut slot);
        first?;
        let old = (self.active * SLOT_STRIDE) as u64;
        self.active = inactive;
        std::mem::swap(&mut self.state, next);
        Ok(clear_old(&self.file, old).err())
    }

    /// Swaps the descriptor for a read-only one on `path`, so every later persist fails.
    #[cfg(test)]
    pub fn make_read_only_for_test(&mut self, path: &Path) {
        self.file = File::open(path).expect("reopen seal state file read-only");
    }

    /// Creates a seal state file under `path` (mode 0600) and opens it, skipping the root check.
    #[cfg(test)]
    pub fn create_for_test(
        path: &Path,
        seed: &eyelid_logfmt::seal::Seed,
        epoch_len_s: u32,
        now_ns: u64,
    ) -> SealStore {
        use std::io::Write;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create seal state file");
        file.write_all(&eyelid_logfmt::seal::initial_file(
            seed,
            epoch_len_s,
            now_ns,
        ))
        .expect("write seal state file");
        drop(file);
        SealStore::open_with(path, false)
            .expect("open seal state file")
            .expect("seal state file exists")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_logfmt::chain::ChainState;
    use eyelid_logfmt::seal::{epoch_key, Seed};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    const SEED_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const START_NS: u64 = 1_000_000_000;
    const EPOCH_S: u32 = 900;

    fn seed() -> Seed {
        Seed::from_hex(SEED_HEX).unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "eyelid-seal-store-{}-{}-{}",
            tag,
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn epoch_ns(epoch: u64) -> u64 {
        START_NS + epoch * EPOCH_S as u64 * 1_000_000_000
    }

    #[test]
    fn missing_file_is_none() {
        let dir = temp_dir("missing");
        assert!(SealStore::open_with(&dir.join("seal.key"), false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn begin_run_counts_runs_and_reloads_new_epoch_with_zeroed_old_slot() {
        let dir = temp_dir("run");
        let path = dir.join("seal.key");
        let mut store = SealStore::create_for_test(&path, &seed(), EPOCH_S, START_NS);
        assert_eq!(store.epoch_len_s(), EPOCH_S);
        let old_active = store.active;

        let RunStart {
            key,
            info,
            cleanup_error,
        } = store.begin_run(epoch_ns(3) + 5, 7).unwrap();
        assert!(cleanup_error.is_none());
        assert_eq!(key.epoch(), 3);
        assert_eq!(info.run, 1);
        assert_eq!(info.prev_segment, 0);
        assert_eq!(info.epoch_len_s, EPOCH_S);
        assert_eq!(info.epoch_start_ns, START_NS);
        assert_eq!(info.fingerprint, seed().fingerprint());

        let RunStart {
            key: key2,
            info: info2,
            ..
        } = store.begin_run(epoch_ns(3) + 10, 9).unwrap();
        assert_eq!(key2.epoch(), 3);
        assert_eq!(info2.run, 2);
        assert_eq!(info2.prev_segment, 7);
        drop(store);

        let reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
        assert_eq!(reloaded.state.epoch, 3);
        assert_eq!(reloaded.state.run, 2);
        assert_eq!(reloaded.state.last_segment, 9);
        let msg = b"probe";
        assert_eq!(
            reloaded.state.key().mac(&ChainState::ZERO, b"h", msg),
            epoch_key(&seed(), 3).mac(&ChainState::ZERO, b"h", msg)
        );

        // The superseded slot was overwritten with zeros.
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.len(), FILE_LEN);
        let dead = 1 - reloaded.active;
        assert!(raw[dead * SLOT_STRIDE..dead * SLOT_STRIDE + SLOT_LEN]
            .iter()
            .all(|&b| b == 0));
        assert_eq!(
            reloaded.active, old_active,
            "two persists swap back to the first slot"
        );
    }

    #[test]
    fn open_rejects_group_readable_mode() {
        let dir = temp_dir("mode");
        let path = dir.join("seal.key");
        drop(SealStore::create_for_test(
            &path,
            &seed(),
            EPOCH_S,
            START_NS,
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let err = SealStore::open_with(&path, false)
            .err()
            .expect("mode 0640 must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn open_rejects_symlink() {
        let dir = temp_dir("link");
        let real = dir.join("real.key");
        drop(SealStore::create_for_test(
            &real,
            &seed(),
            EPOCH_S,
            START_NS,
        ));
        let link = dir.join("seal.key");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = SealStore::open_with(&link, false)
            .err()
            .expect("symlink must be rejected");
        assert!(err.to_string().contains("symlink"), "{err}");
    }

    #[test]
    fn persist_with_lower_epoch_keeps_higher_one() {
        let dir = temp_dir("lower");
        let path = dir.join("seal.key");
        let mut store = SealStore::create_for_test(&path, &seed(), EPOCH_S, START_NS);
        let high = store.begin_run(epoch_ns(5), 1).unwrap().key;
        assert_eq!(high.epoch(), 5);

        store.persist(&epoch_key(&seed(), 2), 2).unwrap();
        assert_eq!(store.state.epoch, 5);

        let reloaded_busy = SealStore::open_with(&path, false);
        assert!(reloaded_busy.is_err());
        let state_key = store.state.key;
        drop(store);
        let reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
        assert_eq!(reloaded.state.epoch, 5);
        assert_eq!(reloaded.state.last_segment, 2);
        assert_eq!(reloaded.state.key, state_key);
    }

    #[test]
    fn second_open_of_a_held_key_would_block() {
        let dir = temp_dir("lock");
        let path = dir.join("seal.key");
        let first = SealStore::create_for_test(&path, &seed(), EPOCH_S, START_NS);
        let err = SealStore::open_with(&path, false)
            .err()
            .expect("key is locked");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(err.to_string(), "seal key in use by another eyelidd");
        drop(first);
        assert!(
            SealStore::open_with(&path, false).unwrap().is_some(),
            "released on drop"
        );
    }

    #[test]
    fn failed_slot_clearing_still_commits_the_new_state() {
        let dir = temp_dir("clear");
        let path = dir.join("seal.key");
        let mut store = SealStore::create_for_test(&path, &seed(), EPOCH_S, START_NS);
        let key = store.state.key();
        let mut next = store.state.clone();
        next.run += 1;
        let err = store
            .write_next_with(&mut next, &key, 4, |_, _| {
                Err(io::Error::from_raw_os_error(libc::EIO))
            })
            .unwrap();
        assert!(err.is_some());
        assert_eq!(store.state.run, 1, "the new slot is the active state");
        assert_eq!(store.state.last_segment, 4);
        drop(store);
        let reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
        assert_eq!(reloaded.state.run, 1);
        // The next start counts on from the committed run: no gap.
        let mut reloaded = reloaded;
        assert_eq!(reloaded.begin_run(epoch_ns(0), 5).unwrap().info.run, 2);
    }
}
