use super::*;
use eyelid_logfmt::chain::ChainState;
use eyelid_logfmt::seal::{epoch_key, BaselineFp, Seed};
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

    let busy = SealStore::open_with(&path, false)
        .err()
        .expect("key is still held by the live store");
    assert_eq!(busy.kind(), io::ErrorKind::WouldBlock);
    drop(store);
    let reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
    assert_eq!(reloaded.state.epoch, 5);
    assert_eq!(reloaded.state.last_segment, 2);
    let probe = |k: &SealKey| k.mac(&ChainState::ZERO, b"h", b"p");
    assert_eq!(
        probe(&reloaded.state.key()),
        probe(&epoch_key(&seed(), 5)),
        "the epoch-5 key stays, not the epoch-2 one"
    );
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
    assert_eq!(
        err.expect("clearing error is reported").raw_os_error(),
        Some(libc::EIO)
    );
    assert_eq!(store.state.run, 1, "the new slot is the active state");
    assert_eq!(store.state.last_segment, 4);
    drop(store);
    let reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
    assert_eq!(reloaded.state.run, 1);
    // The next start counts on from the committed run: no gap.
    let mut reloaded = reloaded;
    assert_eq!(reloaded.begin_run(epoch_ns(0), 5).unwrap().info.run, 2);
}

#[test]
fn persist_writes_the_baseline_fingerprints_and_a_later_run_keeps_them() {
    let dir = temp_dir("baselines");
    let path = dir.join("seal.key");
    let mut store = SealStore::create_for_test(&path, &seed(), EPOCH_S, START_NS);
    assert_eq!(store.manifest_fp(), None);
    let manifest = BaselineFp::from_notice("/srv/m.b3", "0123456789abcdef").unwrap();
    let hardware = BaselineFp::from_notice("/srv/hw.toml", "fedcba9876543210").unwrap();
    store.set_manifest_fp(manifest);
    store.set_hardware_fp(hardware);
    let key = store.begin_run(epoch_ns(0), 1).unwrap().key;
    drop(store);

    let mut reloaded = SealStore::open_with(&path, false).unwrap().unwrap();
    assert_eq!(reloaded.manifest_fp(), Some(manifest));
    assert_eq!(reloaded.hardware_fp(), Some(hardware));
    assert_eq!(reloaded.last_segment(), 1);
    reloaded.persist(&key, 2).unwrap();
    drop(reloaded);
    let again = SealStore::open_with(&path, false).unwrap().unwrap();
    assert_eq!(again.manifest_fp(), Some(manifest));
    assert_eq!(again.hardware_fp(), Some(hardware));
}
