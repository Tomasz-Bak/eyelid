//! Process lineage: who a process is and who started it, for attributing an action to a
//! process that may already be gone (a resolvconf shell script that exits at once).
//!
//! [`Lineage`] is a bounded table the tap processor fills with every exec; [`resolve`] walks a
//! pid and its ancestors through that table first and through a [`ProcLookup`] (`/proc`, with
//! the exe helper resolving the executable) second.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::helper::HelperClient;

/// An exited process stays resolvable this long (epoch ns).
pub const EXITED_KEEP_NS: u64 = 30_000_000_000;

/// Most processes in the table; on overflow expired exits go first, then the oldest quarter.
pub const DEFAULT_CAPACITY: usize = 65_536;

/// Most ancestors [`resolve`] follows above the process itself.
pub const MAX_ANCESTORS: usize = 8;

/// Longest `comm` kept, in bytes.
const COMM_CAP: usize = 64;

/// What is known of one process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub comm: String,
    pub ppid: u32,
    /// Absolute path of the executable, when resolved.
    pub exe: Option<String>,
    /// When the process started (epoch ns), when the source knows.
    pub started_ns: Option<u64>,
}

#[derive(Debug)]
struct Entry {
    info: ProcInfo,
    started_ns: u64,
    exited_ns: Option<u64>,
}

impl Entry {
    fn expired(&self, now_ns: u64) -> bool {
        self.exited_ns
            .is_some_and(|at| now_ns >= at.saturating_add(EXITED_KEEP_NS))
    }
}

/// Recently exec'd processes by pid, shared between the tap processor (writer) and the
/// resolver tap (reader).
#[derive(Debug)]
pub struct Lineage {
    capacity: usize,
    table: Mutex<HashMap<u32, Entry>>,
}

impl Lineage {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            table: Mutex::new(HashMap::new()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Entry>> {
        // The table holds plain data; a panicking holder leaves nothing half-updated.
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records an exec of `pid` (replacing a reused pid's earlier entry).
    pub fn record_exec(&self, pid: u32, info: ProcInfo, now_ns: u64) {
        let mut table = self.lock();
        if table.len() >= self.capacity && !table.contains_key(&pid) {
            table.retain(|_, e| !e.expired(now_ns));
            // Still nearly full: make room for a while instead of sweeping on every exec.
            if table.len() > self.capacity / 8 * 7 {
                let mut starts: Vec<u64> = table.values().map(|e| e.started_ns).collect();
                let k = starts.len() / 4;
                let cutoff = *starts.select_nth_unstable(k).1;
                table.retain(|_, e| e.started_ns > cutoff);
            }
        }
        table.insert(
            pid,
            Entry {
                info,
                started_ns: now_ns,
                exited_ns: None,
            },
        );
    }

    /// Marks `pid` as exited; it stays resolvable for [`EXITED_KEEP_NS`].
    pub fn record_exit(&self, pid: u32, now_ns: u64) {
        if let Some(e) = self.lock().get_mut(&pid) {
            e.exited_ns.get_or_insert(now_ns);
        }
    }

    /// The process `pid` as last exec'd, unless it exited more than [`EXITED_KEEP_NS`] ago.
    pub fn get(&self, pid: u32, now_ns: u64) -> Option<ProcInfo> {
        self.get_exit(pid, now_ns).map(|(info, _)| info)
    }

    /// [`Self::get`] with the time of the exit, when the process has exited.
    pub fn get_exit(&self, pid: u32, now_ns: u64) -> Option<(ProcInfo, Option<u64>)> {
        let table = self.lock();
        let e = table.get(&pid)?;
        (!e.expired(now_ns)).then(|| (e.info.clone(), e.exited_ns))
    }

    /// Entries held, expired ones included.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One process of a lineage; `None` fields are unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub pid: u32,
    pub comm: Option<String>,
    pub exe: Option<String>,
}

/// Fallback source for a process the table does not hold.
pub trait ProcLookup {
    fn lookup(&self, pid: u32) -> Option<ProcInfo>;

    /// Whether this source can name executables at all; without it a lineage only has pids and
    /// names, and no rule can judge it by executable.
    fn exes_available(&self) -> bool {
        true
    }
}

/// `pid` and its ancestors, nearest first: at most [`MAX_ANCESTORS`] above it, never pid 1 or
/// 0 (unless `pid` itself is). A process neither source knows ends the walk as an unknown step.
///
/// The table comes first, except for an exited process whose pid now runs something that
/// started after the exit (a reused pid): `procs` then.
pub fn resolve(table: &Lineage, procs: &dyn ProcLookup, pid: u32, now_ns: u64) -> Vec<Step> {
    walk(table, procs, pid, now_ns, MAX_ANCESTORS + 1)
}

fn walk(
    table: &Lineage,
    procs: &dyn ProcLookup,
    pid: u32,
    now_ns: u64,
    max_steps: usize,
) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut cur = pid;
    while steps.len() < max_steps {
        let info = match table.get_exit(cur, now_ns) {
            Some((info, Some(exited))) => match procs.lookup(cur) {
                Some(live) if live.started_ns.is_some_and(|s| s > exited) => Some(live),
                _ => Some(info),
            },
            Some((info, None)) => Some(info),
            None => procs.lookup(cur),
        };
        let Some(info) = info else {
            steps.push(Step {
                pid: cur,
                comm: None,
                exe: None,
            });
            break;
        };
        steps.push(Step {
            pid: cur,
            comm: Some(info.comm),
            exe: info.exe,
        });
        if info.ppid <= 1 {
            break;
        }
        cur = info.ppid;
    }
    steps
}

/// Whether the lineage ends in a process nothing knew.
pub fn has_unknown(steps: &[Step]) -> bool {
    steps.last().is_some_and(|s| s.comm.is_none())
}

/// Retries the unknown end of `steps` against the table alone (the exec record of a short-lived
/// process can arrive after the event it explains) and continues the walk from there, within
/// the same overall limit.
pub fn complete(table: &Lineage, steps: &mut Vec<Step>, now_ns: u64) {
    if !has_unknown(steps) {
        return;
    }
    let pid = steps[steps.len() - 1].pid;
    let room = (MAX_ANCESTORS + 1).saturating_sub(steps.len() - 1);
    let tail = walk(table, &TableOnly, pid, now_ns, room);
    steps.pop();
    steps.extend(tail);
}

struct TableOnly;

impl ProcLookup for TableOnly {
    fn lookup(&self, _: u32) -> Option<ProcInfo> {
        None
    }
}

/// `/proc` as a [`ProcLookup`]: parent from `stat`, name from `comm`, executable through the
/// exe helper (the daemon itself cannot read other users' `/proc/<pid>/exe` after the
/// privilege drop) or, without one, the `exe` link.
pub struct ProcFs {
    root: PathBuf,
    helper: Option<HelperClient>,
}

impl ProcFs {
    pub fn new(helper: Option<HelperClient>) -> Self {
        Self::with_root(PathBuf::from("/proc"), helper)
    }

    pub fn with_root(root: PathBuf, helper: Option<HelperClient>) -> Self {
        Self { root, helper }
    }
}

/// The parent pid of `/proc/<pid>/stat` text: the second field after the `comm` in
/// parentheses (which may itself hold spaces and parentheses).
pub fn parse_stat_ppid(stat: &str) -> Option<u32> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

/// Start time of `/proc/<pid>/stat` text in epoch ns: field 22 in clock ticks since boot plus
/// the boot time (epoch s).
fn parse_stat_start(stat: &str, boot_s: u64, ticks_per_s: u64) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    boot_s
        .checked_mul(1_000_000_000)?
        .checked_add(ticks.checked_mul(1_000_000_000)? / ticks_per_s.max(1))
}

impl ProcFs {
    fn boot_time_s(&self) -> Option<u64> {
        std::fs::read_to_string(self.root.join("stat"))
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok())
    }
}

impl ProcLookup for ProcFs {
    fn lookup(&self, pid: u32) -> Option<ProcInfo> {
        let dir = self.root.join(pid.to_string());
        let stat = std::fs::read_to_string(dir.join("stat")).ok()?;
        let ppid = parse_stat_ppid(&stat)?;
        let raw = std::fs::read(dir.join("comm")).ok()?;
        let comm = String::from_utf8_lossy(&raw[..raw.len().min(COMM_CAP)])
            .trim()
            .to_owned();
        let exe = match &self.helper {
            Some(h) => h.exe_path(pid, &comm),
            None => std::fs::read_link(dir.join("exe"))
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok()),
        };
        // SAFETY: plain libc query.
        let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
        let started_ns = self
            .boot_time_s()
            .and_then(|boot| parse_stat_start(&stat, boot, ticks));
        Some(ProcInfo {
            comm,
            ppid,
            exe,
            started_ns,
        })
    }

    fn exes_available(&self) -> bool {
        self.helper.as_ref().is_some_and(HelperClient::is_connected)
    }
}

#[cfg(test)]
mod tests;
