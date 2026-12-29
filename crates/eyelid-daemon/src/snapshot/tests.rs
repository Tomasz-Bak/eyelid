use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use eyelid_common::events::ProcessEvent;

use super::*;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Taps attached 100 s after boot; 100 ticks per second.
const CLOCK: ScanClock = ScanClock {
    boot_time_ns: Some(1_700_000_000_000_000_000),
    clk_tck: 100,
    now_ns: 1_800_000_000_000_000_000,
    fallback_ns: 1,
    taps_attached_at_boot_ns: 100_000_000_000,
};
const BEFORE_ATTACH: u64 = 500;
const AFTER_ATTACH: u64 = 20_000;

fn proc_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eyelid-snapshot-{name}-{}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn add_process(root: &Path, pid: u32, ppid: u32, comm: &str, start_ticks: u64) {
    let dir = root.join(pid.to_string());
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("stat"),
        format!("{pid} ({comm}) S {ppid} 1 1 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 {start_ticks}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("status"),
        "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n",
    )
    .unwrap();
}

fn exec(pid: u32) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: "x".into(),
        filename: "/srv/x".into(),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: 1,
    })
}

fn pids(records: &[TelemetryRecord]) -> Vec<u32> {
    records
        .iter()
        .map(|rec| match rec {
            TelemetryRecord::ProcessExec(ev) => {
                assert!(ev.snapshot);
                ev.pid
            }
            _ => panic!("snapshot holds only execs"),
        })
        .collect()
}

#[test]
fn adopted_taps_snapshot_old_and_fork_only_processes_but_not_those_in_the_backlog() {
    let root = proc_root("adopted");
    add_process(&root, 100, 1, "sshd", BEFORE_ATTACH);
    add_process(&root, 200, 1, "dhcpcd", AFTER_ATTACH); // forked, never exec'd
    add_process(&root, 300, 1, "firefox", AFTER_ATTACH); // exec in the backlog
    add_process(&root, 301, 300, "firefox", AFTER_ATTACH + 5); // its forked-only child
    let backlog = [exec(300), exec(777)];
    let execs = exec_pids(&backlog);

    let snap = scan(&root, &CLOCK, Some(&execs));

    assert_eq!(pids(&snap), [100, 200, 301]);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_process_that_predates_the_taps_is_snapshotted_even_with_an_exec_in_the_backlog() {
    let root = proc_root("predates");
    add_process(&root, 100, 1, "sshd", BEFORE_ATTACH);
    let execs = exec_pids(&[exec(100)]);

    assert_eq!(pids(&scan(&root, &CLOCK, Some(&execs))), [100]);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn fresh_taps_snapshot_only_processes_that_predate_them() {
    let root = proc_root("fresh");
    add_process(&root, 100, 1, "sshd", BEFORE_ATTACH);
    add_process(&root, 200, 1, "dhcpcd", AFTER_ATTACH);

    assert_eq!(pids(&scan(&root, &CLOCK, None)), [100]);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn exec_pids_ignores_other_records() {
    let exit = TelemetryRecord::ProcessExit(eyelid_common::events::ProcessExitEvent::new(5, 0, 1));
    assert_eq!(exec_pids(&[exit, exec(7)]), HashSet::from([7]));
}

fn exit(pid: u32) -> TelemetryRecord {
    TelemetryRecord::ProcessExit(eyelid_common::events::ProcessExitEvent::new(pid, 0, 1))
}

#[test]
fn a_pid_that_exited_in_the_backlog_is_announced_only_by_a_later_exec() {
    let backlog = [exec(10), exit(10), exec(11), exit(11), exec(11), exec(12)];
    assert_eq!(exec_pids(&backlog), HashSet::from([11, 12]));
}

#[test]
fn a_reused_pid_of_a_fork_only_process_is_snapshotted() {
    let root = proc_root("reused");
    add_process(&root, 400, 1, "dhcpcd", AFTER_ATTACH);
    let execs = exec_pids(&[exec(400), exit(400)]);

    assert_eq!(pids(&scan(&root, &CLOCK, Some(&execs))), [400]);
    std::fs::remove_dir_all(&root).unwrap();
}
