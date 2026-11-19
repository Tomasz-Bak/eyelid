//! Boot-time snapshot of the processes that are already running when the daemon starts.
//!
//! The eBPF taps only see execs that happen after they attach, so every consumer of the stream
//! would otherwise lack the process identity of long-lived processes (sshd, the shell, ...).
//! At start the daemon scans `/proc` once and turns each live process into a `process_exec`
//! record flagged `"snapshot":true`, which then goes through the same `TapProcessor` path as a
//! live exec (hash enrichment, whitelist suppression).
//!
//! Everything read from `/proc` is untrusted text: parsing never panics, and a process that
//! vanishes or has unparseable files mid-scan is skipped, not an error.

use std::path::Path;

use eyelid_common::events::{ProcessEvent, TelemetryRecord};

/// `PF_KTHREAD` in the `flags` field of `/proc/<pid>/stat`.
const PF_KTHREAD: u64 = 0x0020_0000;

/// Fields of `/proc/<pid>/stat` the snapshot needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcStat {
    pub(crate) comm: String,
    pub(crate) state: char,
    pub(crate) ppid: u32,
    pub(crate) flags: u64,
    /// Start time in clock ticks since boot (`CLOCK_BOOTTIME` based).
    pub(crate) starttime_ticks: u64,
}

/// Parses the content of `/proc/<pid>/stat`: `pid (comm) state ppid ... flags ... starttime ...`.
///
/// `comm` may itself contain spaces and parentheses, so it is delimited by the first `(` and
/// the *last* `)`; the numeric fields are counted from after that last `)`.
pub(crate) fn parse_stat(content: &str) -> Option<ProcStat> {
    let open = content.find('(')?;
    let close = content.rfind(')')?;
    if close < open {
        return None;
    }
    let comm = content[open + 1..close].to_string();
    let mut fields = content[close + 1..].split_ascii_whitespace();
    let state = fields.next()?.chars().next()?; // field 3
    let ppid = fields.next()?.parse().ok()?; // field 4
    let flags = fields.nth(4)?.parse().ok()?; // field 9 (skips pgrp, session, tty_nr, tpgid)
    let starttime_ticks = fields.nth(12)?.parse().ok()?; // field 22 (skips fields 10..=21)
    Some(ProcStat { comm, state, ppid, flags, starttime_ticks })
}

/// Parses the real uid and gid out of the content of `/proc/<pid>/status`.
pub(crate) fn parse_status_ids(content: &str) -> Option<(u32, u32)> {
    let id_of = |key: &str| -> Option<u32> {
        content
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .and_then(|v| v.parse().ok())
    };
    Some((id_of("Uid:")?, id_of("Gid:")?))
}

/// Clock inputs for turning a process start time into an epoch timestamp.
#[derive(Debug, Clone, Copy)]
pub struct ScanClock {
    /// Epoch nanoseconds of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`), if known.
    pub boot_time_ns: Option<u64>,
    /// Kernel clock ticks per second (`sysconf(_SC_CLK_TCK)`).
    pub clk_tck: u64,
    /// Current epoch nanoseconds; a start time after this is implausible.
    pub now_ns: u64,
    /// Timestamp to use when the start time cannot be computed (the boot line's timestamp).
    pub fallback_ns: u64,
}

impl ScanClock {
    /// Clock for the running system. `fallback_ns` is the boot line's timestamp.
    pub fn system(boot_time_ns: Option<u64>, fallback_ns: u64) -> Self {
        // SAFETY: sysconf has no preconditions.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Self {
            boot_time_ns,
            clk_tck: if ticks > 0 { ticks as u64 } else { 100 },
            now_ns: eyelid_common::util::now_epoch_ns(),
            fallback_ns,
        }
    }

    /// Epoch timestamp of a process that started `ticks` clock ticks after boot. Falls back to
    /// `fallback_ns` when the boot time is unknown or the result is 0 or in the future.
    pub(crate) fn start_time_ns(&self, ticks: u64) -> u64 {
        let tck = u128::from(self.clk_tck.max(1));
        let computed = self.boot_time_ns.and_then(|boot| {
            let since_boot = u128::from(ticks) * u128::from(eyelid_common::util::NANOS_PER_SEC) / tck;
            u64::try_from(since_boot).ok()?.checked_add(boot)
        });
        match computed {
            Some(ts) if ts != 0 && ts <= self.now_ns => ts,
            _ => self.fallback_ns,
        }
    }
}

/// Placeholder `filename` for a process whose exe link is unreadable: `[comm]`, with every `/`
/// replaced. `comm` is attacker-controlled (`prctl(PR_SET_NAME)`), and the tap processor
/// hashes and whitelists by an absolute `filename`, so the fallback must never look like a path.
fn unresolved_filename(comm: &str) -> String {
    format!("[{}]", comm.replace('/', "_"))
}

/// Builds the snapshot `process_exec` record for `pid` from the `/proc`-like tree at
/// `proc_root`, or `None` when it should be skipped (vanished, unparseable, kernel thread,
/// zombie).
///
/// The daemon has dropped privileges, so `/proc/<pid>/exe` of other users' processes is
/// usually unreadable: `filename` then becomes a bracketed, non-path placeholder built from
/// `comm` (see `unresolved_filename`), and the exe helper later fills in
/// `exe_hash`/`exe_path` while the record goes through the tap processor.
fn read_process(proc_root: &Path, pid: u32, clock: &ScanClock) -> Option<ProcessEvent> {
    let dir = proc_root.join(pid.to_string());
    let stat = parse_stat(&String::from_utf8_lossy(&std::fs::read(dir.join("stat")).ok()?))?;
    // Kernel threads are not exec'd programs. Zombies already exited; their exit event is
    // gone, so a snapshot exec would never be closed.
    if stat.flags & PF_KTHREAD != 0 || pid == 2 || stat.ppid == 2 || matches!(stat.state, 'Z' | 'X' | 'x') {
        return None;
    }
    let (uid, gid) = parse_status_ids(&String::from_utf8_lossy(&std::fs::read(dir.join("status")).ok()?))?;
    let filename = match std::fs::read_link(dir.join("exe")) {
        Ok(target) => target.to_string_lossy().into_owned(),
        Err(_) => unresolved_filename(&stat.comm),
    };
    Some(ProcessEvent {
        pid,
        ppid: stat.ppid,
        uid,
        gid,
        comm: stat.comm,
        filename,
        exe_hash: None,
        exe_path: None,
        snapshot: true,
        timestamp_ns: clock.start_time_ns(stat.starttime_ticks),
    })
}

/// Scans the `/proc`-like tree at `proc_root` and returns one `process_exec` snapshot record
/// per live user-space process, sorted by pid ascending.
pub fn scan(proc_root: &Path, clock: &ScanClock) -> Vec<TelemetryRecord> {
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid != 0)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids.into_iter()
        .filter_map(|pid| read_process(proc_root, pid, clock))
        .map(TelemetryRecord::ProcessExec)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::unique_temp_path;
    use std::path::PathBuf;

    /// A stat line with the given `comm`, state, ppid, flags and starttime; other fields zero.
    fn stat_line(pid: u32, comm: &str, state: char, ppid: u32, flags: u64, starttime: u64) -> String {
        // fields 3.. = state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
        //              utime stime cutime cstime priority nice threads itrealvalue starttime ...
        format!(
            "{pid} ({comm}) {state} {ppid} 1 1 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 {starttime} 4096 100 18446744073709551615"
        )
    }

    #[test]
    fn parse_stat_plain() {
        let s = parse_stat(&stat_line(42, "bash", 'S', 7, 4194304, 12345)).unwrap();
        assert_eq!(
            s,
            ProcStat { comm: "bash".into(), state: 'S', ppid: 7, flags: 4194304, starttime_ticks: 12345 }
        );
    }

    #[test]
    fn parse_stat_comm_with_spaces_and_parens() {
        let s = parse_stat(&stat_line(9, "evil) S 1 (x y", 'R', 3, 0, 99)).unwrap();
        assert_eq!(s.comm, "evil) S 1 (x y");
        assert_eq!(s.state, 'R');
        assert_eq!(s.ppid, 3);
        assert_eq!(s.starttime_ticks, 99);

        let s = parse_stat(&stat_line(9, "Web Content (1)", 'S', 3, 0, 5)).unwrap();
        assert_eq!(s.comm, "Web Content (1)");
        assert_eq!(s.starttime_ticks, 5);
    }

    #[test]
    fn parse_stat_rejects_garbage_without_panicking() {
        for bad in [
            "",
            "garbage",
            "1 (x",
            "1 x)",
            ") (",
            "1 (x)",
            "1 (x) S",
            "1 (x) S notanumber 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5",
            "1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0",
            "1 (x) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 notanumber",
            "\u{0}\u{0}(\u{0})",
        ] {
            assert_eq!(parse_stat(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn parse_status_ids_reads_real_ids() {
        let status = "Name:\tbash\nUmask:\t0022\nUid:\t1000\t1001\t1002\t1003\nGid:\t100\t101\t102\t103\n";
        assert_eq!(parse_status_ids(status), Some((1000, 100)));
        assert_eq!(parse_status_ids("Uid:\t1\n"), None);
        assert_eq!(parse_status_ids("Uid:\tx\nGid:\t1\n"), None);
        assert_eq!(parse_status_ids(""), None);
    }

    #[test]
    fn start_time_converts_ticks_and_falls_back() {
        let clock = ScanClock { boot_time_ns: Some(1_000_000_000_000), clk_tck: 100, now_ns: 2_000_000_000_000, fallback_ns: 77 };
        // 250 ticks at 100 Hz = 2.5 s after boot.
        assert_eq!(clock.start_time_ns(250), 1_002_500_000_000);
        // In the future → fallback.
        assert_eq!(clock.start_time_ns(100_000_000), 77);
        // Overflow → fallback, no panic.
        assert_eq!(clock.start_time_ns(u64::MAX), 77);
        // Unknown boot time → fallback.
        assert_eq!(ScanClock { boot_time_ns: None, ..clock }.start_time_ns(250), 77);
        // Computed zero → fallback.
        assert_eq!(ScanClock { boot_time_ns: Some(0), ..clock }.start_time_ns(0), 77);
        // A zero tick rate cannot divide by zero.
        assert_eq!(ScanClock { clk_tck: 0, ..clock }.start_time_ns(1), 1_001_000_000_000);
    }

    /// Fake `/proc` under a unique temp dir, removed on drop.
    struct FakeProc(PathBuf);

    impl FakeProc {
        fn new() -> Self {
            let root = unique_temp_path("fakeproc", "");
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn add(&self, pid: u32, stat: &str, status: &str, exe: Option<&str>) {
            let dir = self.0.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("stat"), stat).unwrap();
            std::fs::write(dir.join("status"), status).unwrap();
            if let Some(exe) = exe {
                std::os::unix::fs::symlink(exe, dir.join("exe")).unwrap();
            }
        }
    }

    impl Drop for FakeProc {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn status(uid: u32, gid: u32) -> String {
        format!("Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\n")
    }

    #[test]
    fn scan_emits_sorted_snapshot_execs_and_skips_the_rest() {
        let fake = FakeProc::new();
        let clock = ScanClock { boot_time_ns: Some(1_000_000_000_000), clk_tck: 100, now_ns: 5_000_000_000_000, fallback_ns: 42 };
        fake.add(300, &stat_line(300, "my (app)", 'S', 1, 0, 100), &status(1000, 100), Some("/usr/bin/app"));
        fake.add(10, &stat_line(10, "sshd", 'S', 1, 0, 50), &status(0, 0), None);
        fake.add(2, &stat_line(2, "kthreadd", 'S', 0, PF_KTHREAD, 0), &status(0, 0), None);
        fake.add(11, &stat_line(11, "kworker/0:1", 'I', 2, PF_KTHREAD, 0), &status(0, 0), None);
        fake.add(12, &stat_line(12, "defunct", 'Z', 1, 0, 0), &status(0, 0), None);
        fake.add(13, &stat_line(13, "bad", 'S', 1, 0, 0), "no ids here", None);
        fake.add(14, "garbage", &status(0, 0), None);
        std::fs::create_dir_all(fake.0.join("self")).unwrap();
        std::fs::write(fake.0.join("uptime"), "1 1").unwrap();

        let records = scan(&fake.0, &clock);
        let execs: Vec<&ProcessEvent> = records
            .iter()
            .map(|r| match r {
                TelemetryRecord::ProcessExec(e) => e,
                other => panic!("unexpected record {other:?}"),
            })
            .collect();
        assert_eq!(execs.iter().map(|e| e.pid).collect::<Vec<_>>(), vec![10, 300], "sorted, filtered");
        assert!(execs.iter().all(|e| e.snapshot && e.exe_hash.is_none() && e.exe_path.is_none()));

        assert_eq!(execs[0].comm, "sshd");
        assert_eq!(execs[0].filename, "[sshd]", "unreadable exe: bracketed comm placeholder");
        assert!(!execs[0].filename.starts_with('/'));
        assert_eq!((execs[0].uid, execs[0].gid, execs[0].ppid), (0, 0, 1));
        assert_eq!(execs[0].timestamp_ns, 1_000_500_000_000);

        assert_eq!(execs[1].comm, "my (app)");
        assert_eq!(execs[1].filename, "/usr/bin/app");
        assert_eq!((execs[1].uid, execs[1].gid), (1000, 100));
        assert_eq!(execs[1].timestamp_ns, 1_001_000_000_000);
    }

    #[test]
    fn scan_never_turns_a_spoofed_comm_into_a_path() {
        let fake = FakeProc::new();
        let clock = ScanClock { boot_time_ns: Some(1), clk_tck: 100, now_ns: 5_000_000_000_000, fallback_ns: 42 };
        // prctl(PR_SET_NAME) lets any process call itself "/bin/ls" while its exe is unreadable.
        fake.add(20, &stat_line(20, "/bin/ls", 'S', 1, 0, 10), &status(1000, 1000), None);
        fake.add(21, &stat_line(21, "../../etc/x", 'S', 1, 0, 10), &status(1000, 1000), None);
        let records = scan(&fake.0, &clock);
        assert_eq!(records.len(), 2);
        for rec in &records {
            let TelemetryRecord::ProcessExec(e) = rec else { panic!("unexpected record {rec:?}") };
            assert!(!e.filename.starts_with('/'), "{}", e.filename);
            assert!(!e.filename.contains('/'), "{}", e.filename);
        }
        let TelemetryRecord::ProcessExec(e) = &records[0] else { unreachable!() };
        assert_eq!(e.comm, "/bin/ls", "comm itself is reported unchanged");
        assert_eq!(e.filename, "[_bin_ls]");
    }

    #[test]
    fn scan_of_missing_root_is_empty() {
        let clock = ScanClock { boot_time_ns: None, clk_tck: 100, now_ns: 1, fallback_ns: 1 };
        assert!(scan(Path::new("/nonexistent/eyelid-proc"), &clock).is_empty());
    }

    #[test]
    fn scan_of_real_proc_includes_this_process() {
        let clock = ScanClock::system(eyelid_bpf::realtime_boot_offset_ns().ok(), eyelid_common::util::now_epoch_ns());
        let records = scan(Path::new("/proc"), &clock);
        let me = std::process::id();
        let found = records.iter().any(|r| matches!(r, TelemetryRecord::ProcessExec(e) if e.pid == me && e.snapshot));
        assert!(found, "the test process itself must appear in a /proc snapshot");
        let pids: Vec<u32> = records
            .iter()
            .filter_map(|r| match r {
                TelemetryRecord::ProcessExec(e) => Some(e.pid),
                _ => None,
            })
            .collect();
        assert!(pids.windows(2).all(|w| w[0] < w[1]), "pids ascending");
    }
}
