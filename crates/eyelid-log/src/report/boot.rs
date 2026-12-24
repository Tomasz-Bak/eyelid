use super::builder::{Life, Session};
use super::{DaemonGap, BOOT_CONFIRM, BOOT_TIME_TOLERANCE_NS};

/// A system boot: consecutive daemon runs with the same boot id (daemon restarts within one boot).
#[derive(Debug)]
pub(super) struct SysBoot {
    pub(super) start_ns: u64,
    pub(super) boot_id: Option<String>,
    pub(super) daemon_starts: usize,
}

/// Boot boundaries and daemon-down periods derived from the daemon runs.
#[derive(Debug)]
pub(super) struct BootModel {
    /// Sorted by start.
    pub(super) sys: Vec<SysBoot>,
    /// Session index -> index into `sys`.
    pub(super) session_boot: Vec<usize>,
    pub(super) gaps: Vec<DaemonGap>,
}

pub(super) fn same_boot(a: &Session, b: &Session) -> bool {
    match (&a.boot_id, &b.boot_id) {
        (Some(x), Some(y)) => x == y,
        _ => matches!(
            (a.boot_time_ns, b.boot_time_ns),
            (Some(x), Some(y)) if x.abs_diff(y) <= BOOT_TIME_TOLERANCE_NS
        ),
    }
}

impl BootModel {
    /// Markers that carry neither a matching boot id nor a matching boot time cannot be tied to
    /// the previous run, so each starts its own system boot. A system boot starts at the boot
    /// time the daemon reported, else at the earliest of its first marker and its snapshot
    /// execs (those can predate the marker).
    pub(super) fn new(sessions: &[Session]) -> Self {
        struct Group {
            boot_id: Option<String>,
            fixed: Option<u64>,
            observed_min: u64,
            starts: usize,
        }
        let mut groups: Vec<Group> = Vec::new();
        let mut raw_boot: Vec<usize> = Vec::with_capacity(sessions.len());
        for (i, s) in sessions.iter().enumerate() {
            let observed = s.snapshot_min_ns.map_or(s.start_ns, |m| m.min(s.start_ns));
            if i > 0 && same_boot(&sessions[i - 1], s) {
                let g = groups.last_mut().expect("a previous session has a group");
                g.fixed = g.fixed.or(s.boot_time_ns);
                g.boot_id = g.boot_id.take().or_else(|| s.boot_id.clone());
                g.observed_min = g.observed_min.min(observed);
                g.starts += 1;
            } else {
                groups.push(Group {
                    boot_id: s.boot_id.clone(),
                    fixed: s.boot_time_ns,
                    observed_min: observed,
                    starts: 1,
                });
            }
            raw_boot.push(groups.len() - 1);
        }

        let mut order: Vec<usize> = (0..groups.len()).collect();
        order.sort_by_key(|&g| groups[g].fixed.unwrap_or(groups[g].observed_min));
        let mut rank = vec![0; groups.len()];
        for (new, &old) in order.iter().enumerate() {
            rank[old] = new;
        }
        let sys = order
            .iter()
            .map(|&g| {
                let g = &groups[g];
                SysBoot {
                    start_ns: g.fixed.unwrap_or(g.observed_min),
                    boot_id: g.boot_id.clone(),
                    daemon_starts: g.starts,
                }
            })
            .collect();

        let mut gaps = Vec::new();
        for (i, s) in sessions.iter().enumerate() {
            // Only the last run can still be open (running at the end of the log).
            let Some(end) = s.end_ns else { continue };
            match sessions.get(i + 1) {
                Some(next) if end < next.start_ns => gaps.push(DaemonGap {
                    from_ns: end,
                    to_ns: Some(next.start_ns),
                    unclean: !s.clean,
                }),
                Some(_) => {}
                None => gaps.push(DaemonGap {
                    from_ns: end,
                    to_ns: None,
                    unclean: !s.clean,
                }),
            }
        }

        Self {
            sys,
            session_boot: raw_boot.into_iter().map(|g| rank[g]).collect(),
            gaps,
        }
    }

    /// The system boot with the greatest start at or before `ts`.
    pub(super) fn boot_at(&self, ts: u64) -> Option<usize> {
        self.sys.iter().rposition(|b| b.start_ns <= ts)
    }
}

/// Inferred system-start timestamps (sorted), from the pid sequence of exec'd processes.
///
/// Pids grow monotonically within one boot, so a new lifetime whose pid is far below the
/// running maximum (`pid < max / 2` and `max - pid > 1000`) marks a reset. To avoid being fooled
/// by one old process re-exec'ing (a daemon re-exec, `systemd daemon-reexec`), the next
/// `BOOT_CONFIRM` lifetimes must also be that far below the old maximum. Only lifetimes with a
/// known exec are considered. Limits: a pid wrap (Linux `pid_max` is often 4194304, so only at
/// very long uptime) looks like a boot; a boot after a session whose pids never exceeded ~1000
/// above the new pids is missed; hosts that exec few processes may not be split reliably.
pub(super) fn detect_boots(lives: &[Life]) -> Vec<u64> {
    let execs: Vec<(u32, u64)> = lives
        .iter()
        .filter_map(|l| l.start_ns.map(|s| (l.pid, s)))
        .collect();
    let dropped = |pid: u32, max: u32| pid < max / 2 && max - pid > 1000;
    let mut boots = Vec::new();
    let mut max_pid = 0u32;
    for (i, &(pid, start)) in execs.iter().enumerate() {
        if max_pid > 0
            && dropped(pid, max_pid)
            && execs[i + 1..]
                .iter()
                .take(BOOT_CONFIRM)
                .all(|&(p, _)| dropped(p, max_pid))
        {
            boots.push(start);
            max_pid = pid;
        } else {
            max_pid = max_pid.max(pid);
        }
    }
    boots.sort_unstable();
    boots
}
