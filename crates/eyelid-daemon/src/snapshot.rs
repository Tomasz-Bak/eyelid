//! Boot-time snapshot of the running processes the ring buffer will not announce.
//!
//! The taps only see execs that happen after they attach, so every consumer of the stream
//! would otherwise lack the process identity of long-lived processes (sshd, the shell, ...).
//! At start the daemon scans `/proc` once and turns each live process started before the taps
//! attached into a `process_exec` record flagged `"snapshot":true`, which then goes through the
//! same `TapProcessor` path as a live exec (hash enrichment, whitelist suppression). When the
//! taps were attached earlier (by `eyelid-init` at boot, or before a daemon restart), the exec
//! of a later process is in the ring buffer backlog; only a later process without an exec
//! there (it forked and never exec'd) is snapshotted too.
//!
//! Everything read from `/proc` is untrusted text: parsing never panics, and a process that
//! vanishes or has unparseable files mid-scan is skipped, not an error.

use std::collections::HashSet;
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
    Some(ProcStat {
        comm,
        state,
        ppid,
        flags,
        starttime_ticks,
    })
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
    /// `CLOCK_BOOTTIME` nanoseconds at which the taps attached; later processes are skipped.
    pub taps_attached_at_boot_ns: u64,
}

impl ScanClock {
    /// Clock for the running system. `fallback_ns` is the boot line's timestamp.
    pub fn system(
        boot_time_ns: Option<u64>,
        fallback_ns: u64,
        taps_attached_at_boot_ns: u64,
    ) -> Self {
        // SAFETY: sysconf has no preconditions.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        Self {
            boot_time_ns,
            clk_tck: if ticks > 0 { ticks as u64 } else { 100 },
            now_ns: eyelid_common::util::now_epoch_ns(),
            fallback_ns,
            taps_attached_at_boot_ns,
        }
    }

    /// Whether a process that started `ticks` clock ticks after boot may predate the taps. The
    /// start time has tick resolution, so a process in the attach tick counts as earlier: a
    /// duplicate snapshot record beats a process with no exec record at all.
    pub(crate) fn predates_taps(&self, ticks: u64) -> bool {
        let tck = u128::from(self.clk_tck.max(1));
        let start_ns = u128::from(ticks) * u128::from(eyelid_common::util::NANOS_PER_SEC) / tck;
        let tick_ns = u128::from(eyelid_common::util::NANOS_PER_SEC) / tck;
        start_ns <= u128::from(self.taps_attached_at_boot_ns) + tick_ns
    }

    /// Epoch timestamp of a process that started `ticks` clock ticks after boot. Falls back to
    /// `fallback_ns` when the boot time is unknown or the result is 0 or in the future.
    pub(crate) fn start_time_ns(&self, ticks: u64) -> u64 {
        let tck = u128::from(self.clk_tck.max(1));
        let computed = self.boot_time_ns.and_then(|boot| {
            let since_boot =
                u128::from(ticks) * u128::from(eyelid_common::util::NANOS_PER_SEC) / tck;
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
/// zombie, or announced by an exec record in the backlog).
///
/// The daemon has dropped privileges, so `/proc/<pid>/exe` of other users' processes is
/// usually unreadable: `filename` then becomes a bracketed, non-path placeholder built from
/// `comm` (see `unresolved_filename`), and the exe helper later fills in
/// `exe_hash`/`exe_path` while the record goes through the tap processor.
fn read_process(
    proc_root: &Path,
    pid: u32,
    clock: &ScanClock,
    backlog_execs: Option<&HashSet<u32>>,
) -> Option<ProcessEvent> {
    let dir = proc_root.join(pid.to_string());
    let stat = parse_stat(&String::from_utf8_lossy(
        &std::fs::read(dir.join("stat")).ok()?,
    ))?;
    // Kernel threads are not exec'd programs. Zombies already exited; their exit event is
    // gone, so a snapshot exec would never be closed.
    if stat.flags & PF_KTHREAD != 0
        || pid == 2
        || stat.ppid == 2
        || matches!(stat.state, 'Z' | 'X' | 'x')
    {
        return None;
    }
    // A process started after the attach is announced by its exec in the backlog, unless it
    // never exec'd.
    let announced = !clock.predates_taps(stat.starttime_ticks)
        && backlog_execs.is_none_or(|execs| execs.contains(&pid));
    if announced {
        return None;
    }
    let (uid, gid) = parse_status_ids(&String::from_utf8_lossy(
        &std::fs::read(dir.join("status")).ok()?,
    ))?;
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
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: clock.start_time_ns(stat.starttime_ticks),
    })
}

/// Scans the `/proc`-like tree at `proc_root` and returns one `process_exec` snapshot record
/// per live user-space process that predates the taps, sorted by pid ascending.
///
/// `backlog_execs` is `Some` when the taps were adopted: the pids with an exec record in the
/// drained ring-buffer backlog. A process that started after the attach and is not among them
/// is included as well. `None` (freshly loaded taps) keeps only processes that predate the taps.
pub fn scan(
    proc_root: &Path,
    clock: &ScanClock,
    backlog_execs: Option<&HashSet<u32>>,
) -> Vec<TelemetryRecord> {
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
        .filter_map(|pid| read_process(proc_root, pid, clock, backlog_execs))
        .map(TelemetryRecord::ProcessExec)
        .collect()
}

/// Pids whose process is announced by the drained backlog: an exec not followed by that pid's
/// exit. A pid that exited in the backlog may since belong to a fork-only process.
pub fn exec_pids(backlog: &[TelemetryRecord]) -> HashSet<u32> {
    let mut pids = HashSet::new();
    for rec in backlog {
        match rec {
            TelemetryRecord::ProcessExec(ev) => {
                pids.insert(ev.pid);
            }
            TelemetryRecord::ProcessExit(ev) => {
                pids.remove(&ev.pid);
            }
            _ => {}
        }
    }
    pids
}

#[cfg(test)]
mod tests;
