//! Point-in-time process report: what was pid N at time T, who started it, what it started,
//! which sockets it held and what it did around T.
//!
//! One pass over the log. Every exec/exit of every pid goes into a compact lifetime index
//! (needed for ancestry, children and siblings); full records are kept only for the target pid.
//!
//! Daemon `boot`/`shutdown` markers give the system-boot boundaries (grouped by boot id) and the
//! periods the daemon was down. Logs without markers fall back to a pid-drop heuristic.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};

use eyelid_common::{ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord, proto};
use serde::Serialize;

use crate::coverage::{CoverageGap, CoverageTracker};
use crate::filter::record_pid;
use crate::reader::{BootMarker, HeartbeatMarker, ShutdownMarker};
use crate::time::format_utc;

/// Children and siblings listed individually; the totals are always exact.
const MAX_CHILDREN: usize = 20;
const MAX_SIBLINGS: usize = 20;
/// Ancestry depth: default and upper bound for `ReportBuilder::with_depth`.
pub const DEFAULT_DEPTH: usize = 5;
pub const MAX_DEPTH: usize = 64;
/// Lifetimes after a candidate boot reset that must also show the pid drop.
const BOOT_CONFIRM: usize = 3;
/// Exec-in-place images kept per lifetime; older middle steps are dropped (and counted).
const MAX_EXEC_STEPS: usize = 64;
/// Daemon-down periods listed individually; the total is always exact.
const MAX_GAPS: usize = 10;
/// Boot markers without a shared boot id are one system boot when their boot times are this close.
const BOOT_TIME_TOLERANCE_NS: u64 = 2_000_000_000;

/// One process lifetime: an exec chain ending at an exit, or implicitly at the next exec of
/// the same pid.
#[derive(Debug, Clone)]
struct Life {
    pid: u32,
    /// `None` for lifetimes known only from an exit or from other records (no exec seen).
    ppid: Option<u32>,
    comm: Option<String>,
    exe: Option<String>,
    exe_hash: Option<String>,
    /// `None`: started before the log began.
    start_ns: Option<u64>,
    /// `None`: still running (no exit seen).
    end_ns: Option<u64>,
    exit_code: Option<i32>,
    duration_ms: Option<u64>,
    /// The first exec is a daemon-start `/proc` scan record: the process predates that start.
    snapshot: bool,
    /// Index into `ReportBuilder::sessions` of the daemon start that scanned this process.
    session: Option<u32>,
    /// Index into `ReportBuilder::sessions` of the daemon run current when the lifetime was
    /// created (live or snapshot). Only used to tell whether a re-scan is in the same boot.
    created_session: Option<u32>,
}

impl Life {
    fn start(&self) -> u64 {
        self.start_ns.unwrap_or(0)
    }

    fn end(&self) -> u64 {
        self.end_ns.unwrap_or(u64::MAX)
    }

    fn covers(&self, ts: u64) -> bool {
        self.start() <= ts && ts <= self.end()
    }
}

fn exe_of(p: &ProcessEvent) -> String {
    p.exe_path.clone().unwrap_or_else(|| p.filename.clone())
}

/// One image of a process that exec'd in place.
#[derive(Debug, Clone, Serialize)]
pub struct ExecStep {
    pub timestamp_ns: u64,
    pub comm: String,
    pub exe: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>,
}

/// Successive images of a lifetime that exec'd in place with a different comm or exe; kept
/// only for those lifetimes (the first image is `steps[0]`).
#[derive(Debug, Default)]
struct ExecTrail {
    steps: Vec<ExecStep>,
    /// Middle steps dropped once `MAX_EXEC_STEPS` was reached.
    dropped: u64,
}

/// One daemon run, from a `boot` marker to its `shutdown` marker, the next `boot` marker
/// (unclean end) or the end of the log (still running).
#[derive(Debug)]
struct Session {
    start_ns: u64,
    end_ns: Option<u64>,
    /// Ended by a shutdown marker.
    clean: bool,
    boot_id: Option<String>,
    boot_time_ns: Option<u64>,
    /// Earliest start time among this run's snapshot execs.
    snapshot_min_ns: Option<u64>,
}

/// Streaming builder; feed every record in log order, then `finish`.
pub struct ReportBuilder {
    pid: u32,
    at_ns: u64,
    window_ns: u64,
    lives: Vec<Life>,
    by_pid: HashMap<u32, Vec<usize>>,
    by_ppid: HashMap<u32, Vec<usize>>,
    /// Pid -> index of its currently open lifetime.
    open: HashMap<u32, usize>,
    /// Lifetime index -> images, only for lifetimes that exec'd in place into another image.
    trails: HashMap<usize, ExecTrail>,
    /// Daemon runs in log order (one per boot marker).
    sessions: Vec<Session>,
    /// Every record whose pid is the target pid, in arrival order.
    events: Vec<TelemetryRecord>,
    /// Earliest record timestamp seen: the start of the log.
    first_ts: Option<u64>,
    /// Latest record timestamp seen; the estimated end of a daemon run without a shutdown marker.
    last_ts: u64,
    /// Heartbeat-based coverage analysis (see [`crate::coverage`]); finished into the gaps that
    /// contain T or overlap the target's lifetime.
    coverage: CoverageTracker,
    depth: usize,
}

impl ReportBuilder {
    pub fn new(pid: u32, at_ns: u64, window_ns: u64) -> Self {
        Self {
            pid,
            at_ns,
            window_ns,
            lives: Vec::new(),
            by_pid: HashMap::new(),
            by_ppid: HashMap::new(),
            open: HashMap::new(),
            trails: HashMap::new(),
            sessions: Vec::new(),
            events: Vec::new(),
            first_ts: None,
            last_ts: 0,
            coverage: CoverageTracker::new(),
            depth: DEFAULT_DEPTH,
        }
    }

    /// Limits the ancestry chain to `depth` entries (clamped to `1..=MAX_DEPTH`).
    pub fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth.clamp(1, MAX_DEPTH);
        self
    }

    /// A daemon start. A previous run that has no shutdown marker is closed here, at the latest
    /// record seen so far.
    pub fn add_boot(&mut self, b: &BootMarker) {
        self.coverage.boot(b.timestamp_ns);
        if let Some(prev) = self.sessions.last_mut() {
            if prev.end_ns.is_none() {
                prev.end_ns = Some(self.last_ts.min(b.timestamp_ns).max(prev.start_ns));
            }
        }
        self.sessions.push(Session {
            start_ns: b.timestamp_ns,
            end_ns: None,
            clean: false,
            boot_id: b.boot_id.clone(),
            boot_time_ns: b.boot_time_ns,
            snapshot_min_ns: None,
        });
    }

    /// A clean daemon stop, closing the current run.
    pub fn add_shutdown(&mut self, s: &ShutdownMarker) {
        self.coverage.shutdown(s.timestamp_ns);
        if let Some(cur) = self.sessions.last_mut() {
            if cur.end_ns.is_none() {
                cur.end_ns = Some(s.timestamp_ns.max(cur.start_ns));
                cur.clean = true;
            }
        }
    }

    /// A daemon heartbeat; see [`crate::coverage`].
    pub fn add_heartbeat(&mut self, h: &HeartbeatMarker) {
        self.coverage.heartbeat(h);
    }

    pub fn add(&mut self, rec: &TelemetryRecord) {
        let ts = rec.timestamp_ns();
        self.coverage.observe(ts);
        self.first_ts = Some(self.first_ts.map_or(ts, |f| f.min(ts)));
        self.last_ts = self.last_ts.max(ts);
        match rec {
            TelemetryRecord::ProcessExec(p) => self.add_exec(p),
            TelemetryRecord::ProcessExit(e) => self.add_exit(e),
            _ => {}
        }
        if record_pid(rec) == Some(self.pid) {
            self.events.push(rec.clone());
        }
    }

    fn add_exec(&mut self, p: &ProcessEvent) {
        if p.snapshot {
            if let Some(s) = self.sessions.last_mut() {
                s.snapshot_min_ns = Some(s.snapshot_min_ns.map_or(p.timestamp_ns, |m| m.min(p.timestamp_ns)));
            }
        }
        if let Some(&idx) = self.open.get(&p.pid) {
            let life = &mut self.lives[idx];
            // A lifetime that survives into another system boot is a different process even
            // when pid, ppid and comm repeat (pid 1 on every boot): ppid+comm only merge within
            // one boot, and never when the run that created the lifetime is unknown.
            let same_boot_run = match (life.created_session, self.sessions.last()) {
                (Some(c), Some(cur)) => same_boot(&self.sessions[c as usize], cur),
                _ => false,
            };
            if p.snapshot
                && (p.timestamp_ns <= life.start()
                    || (same_boot_run
                        && life.ppid == Some(p.ppid)
                        && life.comm.as_deref() == Some(p.comm.as_str())))
            {
                // A later daemon start scanned a process that is already tracked. Scan start
                // times drift between daemon starts (boot time re-read, clock steps; without a
                // boot time the boot marker is used), so a later start with the same parent and
                // comm is still the same process. Keep the earliest start seen.
                if p.timestamp_ns < life.start() {
                    life.start_ns = Some(p.timestamp_ns);
                }
                return;
            }
            if !p.snapshot && life.ppid == Some(p.ppid) {
                // Exec chain inside one process: same lifetime, newer image.
                let exe = exe_of(p);
                if life.comm.as_deref() != Some(p.comm.as_str()) || life.exe.as_deref() != Some(exe.as_str()) {
                    let trail = self.trails.entry(idx).or_insert_with(|| ExecTrail {
                        steps: vec![ExecStep {
                            timestamp_ns: life.start(),
                            comm: life.comm.clone().unwrap_or_default(),
                            exe: life.exe.clone().unwrap_or_default(),
                            exe_hash: life.exe_hash.clone(),
                        }],
                        dropped: 0,
                    });
                    if trail.steps.len() >= MAX_EXEC_STEPS {
                        trail.steps.remove(1);
                        trail.dropped += 1;
                    }
                    trail.steps.push(ExecStep {
                        timestamp_ns: p.timestamp_ns,
                        comm: p.comm.clone(),
                        exe: exe.clone(),
                        exe_hash: p.exe_hash.clone(),
                    });
                }
                life.comm = Some(p.comm.clone());
                life.exe = Some(exe);
                life.exe_hash = p.exe_hash.clone();
                return;
            }
            // Same pid, different parent (or a newer process found by a scan), no exit seen:
            // the pid was reused. Close the old lifetime where the new one starts.
            life.end_ns = Some(p.timestamp_ns);
        }
        let idx = self.lives.len();
        self.lives.push(Life {
            pid: p.pid,
            ppid: Some(p.ppid),
            comm: Some(p.comm.clone()),
            exe: Some(exe_of(p)),
            exe_hash: p.exe_hash.clone(),
            start_ns: Some(p.timestamp_ns),
            end_ns: None,
            exit_code: None,
            duration_ms: None,
            snapshot: p.snapshot,
            session: if p.snapshot {
                self.sessions.len().checked_sub(1).map(|i| i as u32)
            } else {
                None
            },
            created_session: self.sessions.len().checked_sub(1).map(|i| i as u32),
        });
        self.by_pid.entry(p.pid).or_default().push(idx);
        self.by_ppid.entry(p.ppid).or_default().push(idx);
        self.open.insert(p.pid, idx);
    }

    fn add_exit(&mut self, e: &ProcessExitEvent) {
        if let Some(idx) = self.open.remove(&e.pid) {
            let life = &mut self.lives[idx];
            life.end_ns = Some(e.timestamp_ns);
            life.exit_code = Some(e.exit_code);
            life.duration_ms = e.duration_ms;
        } else if !self.by_pid.contains_key(&e.pid) {
            // Exit of a process that started before the log: an implicit lifetime, so that
            // it can still appear as a parent.
            let idx = self.lives.len();
            self.lives.push(Life {
                pid: e.pid,
                ppid: None,
                comm: None,
                exe: None,
                exe_hash: None,
                start_ns: None,
                end_ns: Some(e.timestamp_ns),
                exit_code: Some(e.exit_code),
                duration_ms: e.duration_ms,
                snapshot: false,
                session: None,
                created_session: None,
            });
            self.by_pid.entry(e.pid).or_default().push(idx);
        }
    }

    /// The lifetime of `pid` covering `ts` (greatest start wins), else the nearest earlier
    /// one. The flag is true for an exact cover.
    fn resolve(&self, pid: u32, ts: u64) -> Option<(usize, bool)> {
        let all = self.by_pid.get(&pid)?;
        let latest = |covering: bool| {
            all.iter()
                .copied()
                .filter(|&i| {
                    let l = &self.lives[i];
                    if covering {
                        l.covers(ts)
                    } else {
                        l.start() <= ts
                    }
                })
                .max_by_key(|&i| (self.lives[i].start(), i))
        };
        latest(true)
            .map(|i| (i, true))
            .or_else(|| latest(false).map(|i| (i, false)))
    }

    /// The lifetime of `pid` with the greatest start at or before `ts`, covering `ts` or not.
    fn latest_before(&self, pid: u32, ts: u64) -> Option<usize> {
        self.by_pid
            .get(&pid)?
            .iter()
            .copied()
            .filter(|&i| self.lives[i].start() <= ts)
            .max_by_key(|&i| (self.lives[i].start(), i))
    }

    pub fn finish(mut self) -> Report {
        let (pid, at_ns, window_ns) = (self.pid, self.at_ns, self.window_ns);
        let mut events = std::mem::take(&mut self.events);
        events.sort_by_key(|r| r.timestamp_ns());

        let resolved = match self.resolve(pid, at_ns) {
            Some(r) => Some(r),
            None if !self.by_pid.contains_key(&pid) && !events.is_empty() => {
                // Only non-exec records exist for this pid (it started before the log).
                let idx = self.lives.len();
                self.lives.push(Life {
                    pid,
                    ppid: None,
                    comm: events.iter().find_map(own_comm).map(str::to_owned),
                    exe: None,
                    exe_hash: None,
                    start_ns: None,
                    end_ns: None,
                    exit_code: None,
                    duration_ms: None,
                    snapshot: false,
                    session: None,
                    created_session: None,
                });
                self.by_pid.entry(pid).or_default().push(idx);
                Some((idx, true))
            }
            None => None,
        };
        let Some((idx, exact)) = resolved else {
            return Report {
                pid,
                at_ns,
                window_ns,
                nearest: false,
                target: None,
                boot: None,
                coverage_gaps_at_t: Vec::new(),
                coverage_gaps_total: 0,
                coverage_gaps: Vec::new(),
                ancestry: Vec::new(),
                ancestry_depth: self.depth,
                ancestry_truncated: false,
                exec_chain: Vec::new(),
                children_total: 0,
                children: Vec::new(),
                siblings_total: 0,
                siblings: Vec::new(),
                boot_start_ns: None,
                boot_inferred: false,
                sockets_at_t: Vec::new(),
                events: Vec::new(),
                events_before_window: 0,
                events_after_window: 0,
            };
        };

        let target = self.lives[idx].clone();
        let coverage = std::mem::take(&mut self.coverage).finish();
        let (cov_lo, cov_hi) = (target.start_ns.unwrap_or(at_ns), target.end());
        let coverage_gaps_at_t: Vec<CoverageGap> =
            coverage.gaps.iter().filter(|g| g.contains(at_ns)).cloned().collect();
        let coverage_hits: Vec<&CoverageGap> = coverage
            .gaps
            .iter()
            .filter(|g| g.contains(at_ns) || g.overlaps(cov_lo, cov_hi))
            .collect();
        let alive = exact;
        let target_info = TargetInfo {
            pid,
            ppid: target.ppid,
            comm: target.comm.clone(),
            exe: target.exe.clone(),
            exe_hash: target.exe_hash.clone(),
            start_ns: target.start_ns,
            end_ns: target.end_ns,
            exit_code: target.exit_code,
            duration_ms: target.duration_ms,
            alive_at_t: alive,
            age_at_t_ms: target
                .start_ns
                .filter(|_| alive)
                .map(|s| at_ns.saturating_sub(s) / 1_000_000),
        };

        // Records of this pid belong to the lifetime from its start up to the next lifetime
        // of the same pid; that keeps late records (DNS logged after the exit) attached.
        let lo = target.start();
        let hi = self.by_pid[&pid]
            .iter()
            .copied()
            .filter(|&i| i != idx && (self.lives[i].start(), i) > (target.start(), idx))
            .map(|i| self.lives[i].start())
            .min()
            .unwrap_or(u64::MAX);
        let mine: Vec<TelemetryRecord> = events
            .into_iter()
            .filter(|r| (lo..hi).contains(&r.timestamp_ns()))
            .collect();

        let sockets_at_t = if target.end_ns.is_some_and(|end| end < at_ns) {
            // Dead before T: nothing can still be open.
            Vec::new()
        } else {
            open_sockets(&mine, at_ns)
        };

        let win_lo = at_ns.saturating_sub(window_ns);
        let win_hi = at_ns.saturating_add(window_ns);
        let mut events_before_window = 0;
        let mut events_after_window = 0;
        let mut windowed = Vec::new();
        for rec in mine {
            let ts = rec.timestamp_ns();
            if ts < win_lo {
                events_before_window += 1;
            } else if ts > win_hi {
                events_after_window += 1;
            } else {
                windowed.push(rec);
            }
        }

        let (anc, ancestry_truncated) = self.ancestry(idx, at_ns);
        let ancestry: Vec<AncestorInfo> = anc.iter().map(|a| self.ancestor_info(a)).collect();
        let exec_chain: Vec<ExecHop> = anc
            .iter()
            .rev()
            .map(|a| match *a {
                Anc::Known(i) => self.life_hop(i),
                Anc::Unknown(pid) => ExecHop::unknown(pid),
            })
            .chain(std::iter::once(self.life_hop(idx)))
            .collect();

        // Children that started at or after T, within the target's lifetime.
        let mut kids: Vec<usize> = self
            .by_ppid
            .get(&pid)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&i| {
                let l = &self.lives[i];
                i != idx
                    && l.start_ns.is_some()
                    && l.start() >= at_ns
                    && l.start() >= target.start()
                    && l.start() <= target.end()
            })
            .collect();
        kids.sort_by_key(|&i| (self.lives[i].start(), i));

        // Siblings: same ppid, same system run as the target. With boot markers the run is the
        // system boot (snapshot lifetimes belong to the boot of the daemon start that scanned
        // them); without, an inferred boot from the pid sequence.
        let model = (!self.sessions.is_empty()).then(|| BootModel::new(&self.sessions));
        let (boot_start_ns, boot_inferred, next_boot, target_boot) = match &model {
            Some(m) => {
                let tb = match (target.snapshot, target.session) {
                    (true, Some(s)) => Some(m.session_boot[s as usize]),
                    _ => m.boot_at(target.start_ns.unwrap_or(at_ns)),
                };
                // Before the first marker: from the start of the log up to the first boot.
                let start = tb.map(|b| m.sys[b].start_ns).or(self.first_ts);
                let next = match tb {
                    Some(b) => m.sys.get(b + 1),
                    None => m.sys.first(),
                };
                (start, false, next.map_or(u64::MAX, |b| b.start_ns), tb)
            }
            None => {
                let boots = detect_boots(&self.lives);
                let boot_at = boots.iter().copied().filter(|&b| b <= target.start()).max();
                let next = boots
                    .iter()
                    .copied()
                    .filter(|&b| b > target.start())
                    .min()
                    .unwrap_or(u64::MAX);
                (boot_at.or(self.first_ts), boot_at.is_some(), next, None)
            }
        };
        let in_scope = |l: &Life| -> bool {
            if let (Some(m), true, Some(s)) = (&model, l.snapshot, l.session) {
                return Some(m.session_boot[s as usize]) == target_boot;
            }
            l.start() >= boot_start_ns.unwrap_or(0) && l.start() < next_boot
        };
        let mut sibs: Vec<usize> = match target.ppid {
            Some(ppid) => self
                .by_ppid
                .get(&ppid)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&i| {
                    let l = &self.lives[i];
                    i != idx && l.start_ns.is_some() && in_scope(l)
                })
                .collect(),
            None => Vec::new(),
        };
        sibs.sort_by_key(|&i| (self.lives[i].start(), i));

        let boot = model.as_ref().map(|m| {
            let sb = target_boot.map(|b| &m.sys[b]);
            let (t_lo, t_hi) = (target.start_ns.unwrap_or(at_ns), target.end());
            let hits: Vec<&DaemonGap> = m
                .gaps
                .iter()
                .filter(|g| g.contains(at_ns) || (g.from_ns < t_hi && g.to_ns.is_none_or(|to| to > t_lo)))
                .collect();
            BootInfo {
                system_boot_ns: sb.map(|b| b.start_ns),
                boot_id: sb.and_then(|b| b.boot_id.clone()),
                daemon_starts: sb.map_or(0, |b| b.daemon_starts),
                origin: target.start_ns.map(|_| {
                    if target.snapshot {
                        TargetOrigin::Snapshot
                    } else {
                        TargetOrigin::Live
                    }
                }),
                daemon_down_at_t: m.gaps.iter().any(|g| g.contains(at_ns)),
                gaps_total: hits.len(),
                gaps: hits.into_iter().take(MAX_GAPS).cloned().collect(),
            }
        });

        Report {
            pid,
            at_ns,
            window_ns,
            nearest: !exact,
            target: Some(target_info),
            boot,
            coverage_gaps_at_t,
            coverage_gaps_total: coverage_hits.len(),
            coverage_gaps: coverage_hits.into_iter().take(MAX_GAPS).cloned().collect(),
            ancestry,
            ancestry_depth: self.depth,
            ancestry_truncated,
            exec_chain,
            children_total: kids.len(),
            children: kids.iter().take(MAX_CHILDREN).map(|&i| self.proc_ref(i)).collect(),
            siblings_total: sibs.len(),
            siblings: sibs.iter().take(MAX_SIBLINGS).map(|&i| self.proc_ref(i)).collect(),
            boot_start_ns,
            boot_inferred,
            sockets_at_t,
            events: windowed,
            events_before_window,
            events_after_window,
        }
    }

    fn proc_ref(&self, idx: usize) -> ProcRef {
        let l = &self.lives[idx];
        ProcRef {
            pid: l.pid,
            comm: l.comm.clone(),
            exe: l.exe.clone(),
            start_ns: l.start_ns,
            exit_code: l.exit_code,
        }
    }

    fn ancestor_info(&self, a: &Anc) -> AncestorInfo {
        match *a {
            Anc::Unknown(pid) => AncestorInfo {
                pid,
                unknown: true,
                ppid: None,
                comm: None,
                exe: None,
                start_ns: None,
                end_ns: None,
            },
            Anc::Known(i) => {
                let p = &self.lives[i];
                AncestorInfo {
                    pid: p.pid,
                    unknown: false,
                    ppid: p.ppid,
                    comm: p.comm.clone(),
                    exe: p.exe.clone(),
                    start_ns: p.start_ns,
                    end_ns: p.end_ns,
                }
            }
        }
    }

    /// A chain hop for one lifetime: its first image, then the later in-place images.
    fn life_hop(&self, idx: usize) -> ExecHop {
        let l = &self.lives[idx];
        let (comm, exe, exe_hash, execs, execs_dropped) = match self.trails.get(&idx) {
            Some(t) if !t.steps.is_empty() => {
                let first = &t.steps[0];
                (
                    Some(first.comm.clone()),
                    Some(first.exe.clone()),
                    first.exe_hash.clone(),
                    t.steps[1..].to_vec(),
                    t.dropped,
                )
            }
            _ => (l.comm.clone(), l.exe.clone(), l.exe_hash.clone(), Vec::new(), 0),
        };
        ExecHop {
            pid: l.pid,
            unknown: false,
            comm,
            exe,
            exe_hash,
            start_ns: l.start_ns,
            snapshot: l.snapshot,
            execs,
            execs_dropped,
        }
    }

    /// Parents from the target's parent upward, each the lifetime of that ppid with the greatest
    /// start at or before the child's start. Stops after pid 1, at pid 0 or an unknown ppid, on
    /// a missing record (emitting an `unknown` entry, except below a snapshot lifetime: its
    /// parent predates the daemon and is simply not part of the scan, so it is a real root), on
    /// a cycle, or at `self.depth` entries; the flag says the depth limit cut the chain short.
    fn ancestry(&self, target: usize, at_ns: u64) -> (Vec<Anc>, bool) {
        let mut out = Vec::new();
        let mut seen = HashSet::from([target]);
        let mut child = target;
        loop {
            let c = &self.lives[child];
            let Some(ppid) = c.ppid.filter(|&p| p != 0) else {
                return (out, false);
            };
            if out.len() >= self.depth {
                return (out, true);
            }
            let Some(pi) = self.latest_before(ppid, c.start_ns.unwrap_or(at_ns)) else {
                if !c.snapshot {
                    out.push(Anc::Unknown(ppid));
                }
                return (out, false);
            };
            if !seen.insert(pi) {
                return (out, false);
            }
            out.push(Anc::Known(pi));
            if ppid == 1 {
                return (out, false);
            }
            child = pi;
        }
    }
}

/// One step up the ancestry: a tracked lifetime or a ppid with no record.
enum Anc {
    Known(usize),
    Unknown(u32),
}

/// A system boot: consecutive daemon runs with the same boot id (daemon restarts within one boot).
#[derive(Debug)]
struct SysBoot {
    start_ns: u64,
    boot_id: Option<String>,
    daemon_starts: usize,
}

/// Boot boundaries and daemon-down periods derived from the daemon runs.
#[derive(Debug)]
struct BootModel {
    /// Sorted by start.
    sys: Vec<SysBoot>,
    /// Session index -> index into `sys`.
    session_boot: Vec<usize>,
    gaps: Vec<DaemonGap>,
}

fn same_boot(a: &Session, b: &Session) -> bool {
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
    fn new(sessions: &[Session]) -> Self {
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
                None => gaps.push(DaemonGap { from_ns: end, to_ns: None, unclean: !s.clean }),
            }
        }

        Self {
            sys,
            session_boot: raw_boot.into_iter().map(|g| rank[g]).collect(),
            gaps,
        }
    }

    /// The system boot with the greatest start at or before `ts`.
    fn boot_at(&self, ts: u64) -> Option<usize> {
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
fn detect_boots(lives: &[Life]) -> Vec<u64> {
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

fn own_comm(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::ProcessExec(e) => Some(e.comm.as_str()),
        TelemetryRecord::DnsQuery(e) => e.client_comm.as_deref(),
        TelemetryRecord::EncryptedDns(e) => e.comm.as_deref(),
        TelemetryRecord::ProcessExit(_) | TelemetryRecord::SocketState(_) => None,
    }
}

type SocketKey = (u8, u8, IpAddr, u16, IpAddr, u16);

fn socket_key(s: &SocketEvent) -> SocketKey {
    (s.family, s.protocol, s.saddr, s.sport, s.daddr, s.dport)
}

/// Last-known state per connection at or before `at_ns`, keeping those not CLOSE/TIME_WAIT.
/// `events` must be sorted by timestamp.
fn open_sockets(events: &[TelemetryRecord], at_ns: u64) -> Vec<OpenSocket> {
    let mut last: HashMap<SocketKey, &SocketEvent> = HashMap::new();
    for rec in events {
        if let TelemetryRecord::SocketState(s) = rec {
            if s.timestamp_ns <= at_ns {
                last.insert(socket_key(s), s);
            }
        }
    }
    let mut out: Vec<OpenSocket> = last
        .into_values()
        .filter(|s| s.new_state != proto::TCP_CLOSE && s.new_state != proto::TCP_TIME_WAIT)
        .map(|s| OpenSocket {
            protocol: s.protocol_name().to_owned(),
            local: SocketAddr::new(s.saddr, s.sport),
            remote: SocketAddr::new(s.daddr, s.dport),
            state: SocketEvent::tcp_state_name(s.new_state).to_owned(),
            remote_domain: s.remote_domain.clone(),
            since_ns: s.timestamp_ns,
        })
        .collect();
    out.sort_by_key(|s| (s.protocol.clone(), s.remote, s.local));
    out
}

#[derive(Debug, Serialize)]
pub struct TargetInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub exe_hash: Option<String>,
    pub start_ns: Option<u64>,
    pub end_ns: Option<u64>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub alive_at_t: bool,
    /// Only set when the process was alive at T and its start is known.
    pub age_at_t_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct AncestorInfo {
    pub pid: u32,
    /// No exec/exit record for this parent exists in the log.
    pub unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_ns: Option<u64>,
}

/// One hop of the exec chain (root-most known ancestor first, target last): the lifetime's
/// first image, then the images it exec'd into in place.
#[derive(Debug, Serialize)]
pub struct ExecHop {
    pub pid: u32,
    /// No exec/exit record for this parent exists in the log.
    pub unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    /// The process predates the daemon; its start is the real process start time.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub snapshot: bool,
    /// Later images of this process (exec in place with a different comm or exe).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub execs: Vec<ExecStep>,
    /// Middle steps dropped from `execs` (per-lifetime cap).
    #[serde(skip_serializing_if = "is_zero")]
    pub execs_dropped: u64,
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

impl ExecHop {
    fn unknown(pid: u32) -> Self {
        Self {
            pid,
            unknown: true,
            comm: None,
            exe: None,
            exe_hash: None,
            start_ns: None,
            snapshot: false,
            execs: Vec::new(),
            execs_dropped: 0,
        }
    }
}

/// How the target's first exec came to be in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOrigin {
    /// Seen by the daemon's start-up `/proc` scan: the process predates that daemon start.
    Snapshot,
    /// Observed live, after a daemon start.
    Live,
}

/// A period with no daemon running (between a shutdown or unclean end and the next boot marker).
#[derive(Debug, Clone, Serialize)]
pub struct DaemonGap {
    pub from_ns: u64,
    /// `None`: the daemon was still down at the end of the log.
    pub to_ns: Option<u64>,
    /// The run before the gap had no shutdown marker; `from_ns` is the last record it wrote.
    pub unclean: bool,
}

impl DaemonGap {
    fn contains(&self, ts: u64) -> bool {
        self.from_ns <= ts && self.to_ns.is_none_or(|to| ts < to)
    }
}

/// The system boot and daemon coverage around the target; present when the log has boot markers.
#[derive(Debug, Serialize)]
pub struct BootInfo {
    /// `None`: the target predates the first boot marker.
    pub system_boot_ns: Option<u64>,
    pub boot_id: Option<String>,
    /// Daemon starts (boot markers) within this system boot.
    pub daemon_starts: usize,
    /// `None` when the target's start is unknown.
    pub origin: Option<TargetOrigin>,
    /// T falls in a period with the daemon down.
    pub daemon_down_at_t: bool,
    /// Daemon-down periods that overlap the target's lifetime or contain T.
    pub gaps_total: usize,
    pub gaps: Vec<DaemonGap>,
}

/// A child or sibling process.
#[derive(Debug, Serialize)]
pub struct ProcRef {
    pub pid: u32,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub start_ns: Option<u64>,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct OpenSocket {
    pub protocol: String,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: String,
    pub remote_domain: Option<String>,
    /// Time of the last observed transition at or before T.
    pub since_ns: u64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub pid: u32,
    pub at_ns: u64,
    pub window_ns: u64,
    /// No lifetime covered T; `target` is the nearest earlier one.
    pub nearest: bool,
    pub target: Option<TargetInfo>,
    /// System boot and daemon coverage (boot markers); `None` for logs without markers.
    pub boot: Option<BootInfo>,
    /// Heartbeat coverage gaps containing T (the log cannot vouch for activity around T).
    /// Omitted from the JSON when empty, like the other coverage fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps_at_t: Vec<CoverageGap>,
    /// Coverage gaps that contain T or overlap the target's lifetime.
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub coverage_gaps_total: usize,
    /// The first `MAX_GAPS` of those.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<CoverageGap>,
    /// Parent first, then upward, at most `ancestry_depth` entries.
    pub ancestry: Vec<AncestorInfo>,
    pub ancestry_depth: usize,
    /// The depth limit cut the chain short (more ancestors exist).
    pub ancestry_truncated: bool,
    /// Root-most known ancestor first, the target last; cut at `ancestry_depth` ancestors.
    pub exec_chain: Vec<ExecHop>,
    /// Lifetimes with this pid as parent that started at or after T, within the target's lifetime.
    pub children_total: usize,
    pub children: Vec<ProcRef>,
    /// Other lifetimes with the target's ppid since `boot_start_ns` (see `detect_boots`).
    pub siblings_total: usize,
    pub siblings: Vec<ProcRef>,
    /// Start of the system run the siblings are taken from: the system boot (boot markers), an
    /// inferred boot, else the first record in the log.
    pub boot_start_ns: Option<u64>,
    /// `boot_start_ns` came from the pid-drop heuristic (logs without boot markers only).
    pub boot_inferred: bool,
    pub sockets_at_t: Vec<OpenSocket>,
    /// Target-lifetime records with `at - window <= ts <= at + window`, sorted by time.
    pub events: Vec<TelemetryRecord>,
    pub events_before_window: usize,
    pub events_after_window: usize,
}

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

fn or_q(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("?")
}

fn ts_or_q(v: Option<u64>) -> String {
    v.map_or_else(|| "?".to_owned(), format_utc)
}

fn write_proc_refs(out: &mut dyn Write, total: usize, list: &[ProcRef]) -> io::Result<()> {
    if list.is_empty() {
        return writeln!(out, "  (none)");
    }
    for p in list {
        writeln!(
            out,
            "  pid {}  {}  {}  {}  exit {}",
            p.pid,
            or_q(&p.comm),
            or_q(&p.exe),
            ts_or_q(p.start_ns),
            opt(p.exit_code),
        )?;
    }
    if total > list.len() {
        writeln!(out, "  ... and {} more", total - list.len())?;
    }
    Ok(())
}

impl Report {
    pub fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        let Some(t) = &self.target else {
            return writeln!(out, "no instance of pid {} found", self.pid);
        };
        if self.nearest {
            writeln!(
                out,
                "note: no instance of pid {} at {}; showing nearest earlier instance",
                self.pid,
                format_utc(self.at_ns)
            )?;
        }

        writeln!(out, "Process")?;
        writeln!(
            out,
            "  pid {}  ppid {}  {}  {}",
            t.pid,
            opt(t.ppid),
            or_q(&t.comm),
            or_q(&t.exe)
        )?;
        if let Some(h) = &t.exe_hash {
            writeln!(out, "  hash {h}")?;
        }
        writeln!(
            out,
            "  {} .. {}  exit {}  {}ms",
            ts_or_q(t.start_ns),
            t.end_ns.map_or_else(|| "running".to_owned(), format_utc),
            opt(t.exit_code),
            opt(t.duration_ms),
        )?;
        if t.alive_at_t {
            writeln!(
                out,
                "  alive at {}  age {}ms",
                format_utc(self.at_ns),
                opt(t.age_at_t_ms)
            )?;
        } else {
            writeln!(out, "  not alive at {}", format_utc(self.at_ns))?;
        }
        if let Some(b) = &self.boot {
            match (b.system_boot_ns, &b.boot_id) {
                (Some(ns), id) => writeln!(
                    out,
                    "  boot {}  id {}  {} daemon start(s) in this boot",
                    format_utc(ns),
                    id.as_deref().map_or("?", |id| id.get(..8).unwrap_or(id)),
                    b.daemon_starts
                )?,
                (None, _) => writeln!(out, "  boot: before the first daemon boot marker")?,
            }
            match b.origin {
                Some(TargetOrigin::Snapshot) => writeln!(out, "  started before daemon (snapshot)")?,
                Some(TargetOrigin::Live) if b.system_boot_ns.is_some() => {
                    writeln!(out, "  started after daemon start")?
                }
                _ => {}
            }
            if b.daemon_down_at_t {
                writeln!(
                    out,
                    "  note: daemon not running at T ({}); activity around T may be missing",
                    format_utc(self.at_ns)
                )?;
            }
            for g in &b.gaps {
                writeln!(
                    out,
                    "  daemon down {} .. {}{}",
                    format_utc(g.from_ns),
                    g.to_ns.map_or_else(|| "end of log".to_owned(), format_utc),
                    if g.unclean { "  (unclean stop; start of gap is the last record seen)" } else { "" },
                )?;
            }
            if b.gaps_total > b.gaps.len() {
                writeln!(out, "  ... and {} more daemon-down periods", b.gaps_total - b.gaps.len())?;
            }
        }
        for g in &self.coverage_gaps_at_t {
            writeln!(
                out,
                "  note: log coverage gap at T ({}, no heartbeat {} .. {})",
                g.kind,
                format_utc(g.start_ns),
                format_utc(g.end_ns)
            )?;
        }
        for g in &self.coverage_gaps {
            writeln!(
                out,
                "  coverage gap {} .. {}  {}  {}",
                format_utc(g.start_ns),
                format_utc(g.end_ns),
                g.kind,
                g.detail
            )?;
        }
        if self.coverage_gaps_total > self.coverage_gaps.len() {
            writeln!(out, "  ... and {} more coverage gaps", self.coverage_gaps_total - self.coverage_gaps.len())?;
        }

        writeln!(out, "\nAncestry")?;
        if self.ancestry.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for a in &self.ancestry {
            if a.unknown {
                writeln!(out, "  pid {}  (no exec/exit record in log)", a.pid)?;
            } else {
                writeln!(
                    out,
                    "  pid {}  {}  {}  {} .. {}",
                    a.pid,
                    or_q(&a.comm),
                    or_q(&a.exe),
                    ts_or_q(a.start_ns),
                    a.end_ns.map_or_else(|| "running".to_owned(), format_utc),
                )?;
            }
        }
        if self.ancestry_truncated {
            writeln!(out, "  ... (truncated at depth {})", self.ancestry_depth)?;
        }

        writeln!(out, "\nExec chain")?;
        if self.ancestry_truncated {
            writeln!(out, "  ... (truncated at depth {})", self.ancestry_depth)?;
        }
        for h in &self.exec_chain {
            if h.unknown {
                writeln!(out, "  pid {}  ?  ?  ?  (no exec/exit record in log)", h.pid)?;
                continue;
            }
            write!(
                out,
                "  pid {}  {}  {}  {}  {}",
                h.pid,
                or_q(&h.comm),
                or_q(&h.exe),
                h.exe_hash.as_deref().map_or("?", |x| x.get(..8).unwrap_or(x)),
                ts_or_q(h.start_ns),
            )?;
            if h.snapshot {
                write!(out, "  [snapshot]")?;
            }
            writeln!(out)?;
            if h.execs_dropped > 0 {
                writeln!(out, "      ... {} intermediate execs omitted", h.execs_dropped)?;
            }
            for s in &h.execs {
                writeln!(out, "      exec -> {}  {}  {}", s.exe, s.comm, format_utc(s.timestamp_ns))?;
            }
        }

        writeln!(out, "\nChildren")?;
        write_proc_refs(out, self.children_total, &self.children)?;
        writeln!(out, "\nSiblings")?;
        write_proc_refs(out, self.siblings_total, &self.siblings)?;
        match (&self.boot, self.boot_start_ns, self.boot_inferred) {
            (Some(BootInfo { system_boot_ns: Some(b), boot_id, .. }), _, _) => writeln!(
                out,
                "  since system boot {}  (boot {})",
                format_utc(*b),
                boot_id.as_deref().map_or("?", |id| id.get(..8).unwrap_or(id))
            )?,
            (_, Some(b), true) => writeln!(out, "  since inferred boot {}  (boot inferred)", format_utc(b))?,
            (_, Some(b), false) => writeln!(out, "  since start of log {}", format_utc(b))?,
            (_, None, _) => writeln!(out, "  since start of log")?,
        }

        writeln!(out, "\nSockets at T")?;
        if self.sockets_at_t.is_empty() {
            writeln!(out, "  (none)")?;
        }
        for s in &self.sockets_at_t {
            write!(out, "  {}  {} -> {}  {}", s.protocol, s.local, s.remote, s.state)?;
            if let Some(d) = &s.remote_domain {
                write!(out, "  ({d})")?;
            }
            writeln!(out, "  since {}", format_utc(s.since_ns))?;
        }
        writeln!(out, "  (unattributed pid 0 sockets are not included)")?;

        writeln!(out, "\nEvents")?;
        if self.events.is_empty() {
            writeln!(out, "  (none)")?;
        }
        let marker = self
            .events
            .iter()
            .position(|r| r.timestamp_ns() >= self.at_ns)
            .unwrap_or(self.events.len());
        for (i, rec) in self.events.iter().enumerate() {
            if i == marker {
                writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
            }
            writeln!(out, "  {}", rec.format_plain())?;
        }
        if !self.events.is_empty() && marker == self.events.len() {
            writeln!(out, "---- T = {} ----", format_utc(self.at_ns))?;
        }
        if self.events_before_window > 0 || self.events_after_window > 0 {
            writeln!(
                out,
                "  ({} earlier and {} later events of this instance are outside the window)",
                self.events_before_window, self.events_after_window
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::{Line, parse_line};

    fn rec(json: &str) -> TelemetryRecord {
        match parse_line(json) {
            Some(Line::Record(r)) => r,
            other => panic!("not a record: {other:?}"),
        }
    }

    fn exec(pid: u32, ppid: u32, comm: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exec","data":{{"pid":{pid},"ppid":{ppid},"uid":0,"gid":0,"comm":"{comm}","filename":"/bin/{comm}","timestamp_ns":{ts}}}}}"#
        ))
    }

    fn exit(pid: u32, code: i32, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exit","data":{{"pid":{pid},"exit_code":{code},"duration_ms":5,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn sock(pid: u32, dport: u16, new_state: u8, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"socket_state","data":{{"pid":{pid},"protocol":6,"family":2,"saddr":"10.0.0.1","daddr":"1.2.3.4","sport":1,"dport":{dport},"old_state":2,"new_state":{new_state},"timestamp_ns":{ts},"remote_domain":"example.com"}}}}"#
        ))
    }

    fn build(pid: u32, at: u64, window: u64, recs: &[TelemetryRecord]) -> Report {
        let mut b = ReportBuilder::new(pid, at, window);
        for r in recs {
            b.add(r);
        }
        b.finish()
    }

    fn text(r: &Report) -> String {
        let mut buf = Vec::new();
        r.render_text(&mut buf).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn pid_reuse_picks_the_covering_lifetime() {
        let recs = [
            exec(10, 1, "first", 100),
            sock(10, 80, 1, 120),
            exit(10, 0, 200),
            exec(10, 1, "second", 300),
            sock(10, 81, 1, 320),
            exit(10, 3, 400),
        ];
        let r = build(10, 350, 1_000, &recs);
        let t = r.target.as_ref().unwrap();
        assert_eq!(t.comm.as_deref(), Some("second"));
        assert!(t.alive_at_t && !r.nearest);
        assert_eq!(t.exit_code, Some(3));
        assert_eq!(t.age_at_t_ms, Some(0));
        // exec, socket, exit of the second lifetime only.
        assert_eq!(r.events.len(), 3);
        assert!(r.events.iter().all(|e| e.timestamp_ns() >= 300));

        let r = build(10, 150, 1_000, &recs);
        assert_eq!(r.target.as_ref().unwrap().comm.as_deref(), Some("first"));
        assert_eq!(r.events.len(), 3);
        assert!(r.events.iter().all(|e| e.timestamp_ns() < 300));
    }

    #[test]
    fn exec_chain_with_same_parent_is_one_lifetime() {
        let recs = [exec(10, 1, "sh", 100), exec(10, 1, "grep", 110), exit(10, 0, 200)];
        let r = build(10, 150, 1_000, &recs);
        let t = r.target.as_ref().unwrap();
        assert_eq!(t.comm.as_deref(), Some("grep"));
        assert_eq!(t.start_ns, Some(100));
        assert_eq!(r.events.len(), 3);
    }

    #[test]
    fn reuse_without_exit_closes_previous_at_new_start() {
        let recs = [exec(10, 1, "old", 100), exec(10, 2, "new", 300)];
        let r = build(10, 200, 1_000, &recs);
        let t = r.target.as_ref().unwrap();
        assert_eq!(t.comm.as_deref(), Some("old"));
        assert_eq!(t.end_ns, Some(300));
        assert!(t.alive_at_t);
        let r = build(10, 300, 1_000, &recs);
        assert_eq!(r.target.as_ref().unwrap().comm.as_deref(), Some("new"));
    }

    #[test]
    fn nearest_earlier_is_flagged() {
        let recs = [exec(10, 1, "a", 100), exit(10, 0, 200)];
        let r = build(10, 250, 1_000, &recs);
        assert!(r.nearest);
        let t = r.target.as_ref().unwrap();
        assert!(!t.alive_at_t);
        assert_eq!(t.age_at_t_ms, None);
        let out = text(&r);
        assert!(
            out.starts_with("note: no instance of pid 10 at 1970-01-01T00:00:00.000Z; showing nearest earlier instance"),
            "{out}"
        );

        // Before any lifetime, or an unknown pid: no target at all.
        let r = build(10, 50, 1_000, &recs);
        assert!(r.target.is_none());
        assert_eq!(text(&r), "no instance of pid 10 found\n");
        assert!(build(99, 150, 1_000, &recs).target.is_none());
    }

    #[test]
    fn ancestry_walks_up_and_marks_missing_parent() {
        let recs = [
            exec(20, 10, "mid", 50),
            exec(30, 20, "leaf", 100),
            exec(40, 30, "target", 150),
        ];
        // 40 -> 30 -> 20 -> 10 (no record).
        let r = build(40, 160, 1_000, &recs);
        let pids: Vec<u32> = r.ancestry.iter().map(|a| a.pid).collect();
        assert_eq!(pids, [30, 20, 10]);
        assert!(!r.ancestry[0].unknown && !r.ancestry[1].unknown);
        assert!(r.ancestry[2].unknown);
        assert_eq!(r.ancestry[0].comm.as_deref(), Some("leaf"));
        let json = serde_json::to_value(&r.ancestry[2]).unwrap();
        assert_eq!(json, serde_json::json!({"pid": 10, "unknown": true}));
        assert!(text(&r).contains("pid 10  (no exec/exit record in log)"));
    }

    #[test]
    fn ancestry_stops_at_init_and_on_cycles() {
        let recs = [exec(1, 0, "init", 1), exec(20, 1, "a", 50), exec(30, 20, "b", 100)];
        let r = build(30, 110, 1_000, &recs);
        assert_eq!(r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(), [20, 1]);

        // 5 -> 6 -> 5: terminates instead of looping.
        let recs = [exec(5, 6, "x", 10), exec(6, 5, "y", 10)];
        let r = build(5, 20, 1_000, &recs);
        assert_eq!(r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(), [6]);
    }

    #[test]
    fn children_and_siblings() {
        let recs = [
            exec(10, 1, "parent", 1_000),
            exec(20, 10, "target", 2_000),
            exec(21, 10, "near_sibling", 2_500),
            exec(22, 10, "far_sibling", 9_000),
            exec(25, 20, "early_child", 2_200),
            exec(30, 20, "child", 3_000),
            exit(30, 7, 3_500),
            exit(20, 0, 4_000),
            exec(31, 20, "late_child", 5_000),
        ];
        // T = 3000: the child spawned at 2200 (before T) is not listed; window is irrelevant.
        let r = build(20, 3_000, 1, &recs);
        assert_eq!(r.children_total, 1);
        assert_eq!(r.children[0].pid, 30);
        assert_eq!(r.children[0].exit_code, Some(7));
        // Siblings: everything with the same ppid in this run, however far from the target.
        assert_eq!(r.siblings_total, 2);
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [21, 22]);
        let out = text(&r);
        assert!(out.contains("pid 30  child"), "{out}");
        assert!(out.contains("pid 21  near_sibling"), "{out}");
        assert!(out.contains("pid 22  far_sibling"), "{out}");
        assert!(!out.contains("early_child") && !out.contains("late_child"), "{out}");
        assert!(out.contains("since start of log"), "{out}");
        assert!(!r.boot_inferred);
        assert_eq!(r.boot_start_ns, Some(1_000));

        // An earlier T lists the early child as well.
        let r = build(20, 2_000, 1, &recs);
        assert_eq!(r.children.iter().map(|c| c.pid).collect::<Vec<_>>(), [25, 30]);
    }

    #[test]
    fn children_and_siblings_are_capped_with_exact_totals() {
        let mut recs = vec![exec(10, 1, "parent", 1), exec(20, 10, "target", 2)];
        for i in 0..30u32 {
            recs.push(exec(100 + i, 20, "kid", 10 + u64::from(i)));
            recs.push(exec(200 + i, 10, "sib", 10 + u64::from(i)));
        }
        let r = build(20, 5, 1, &recs);
        assert_eq!((r.children_total, r.children.len()), (30, 20));
        assert_eq!((r.siblings_total, r.siblings.len()), (30, 20));
        assert_eq!(r.children[0].pid, 100);
        assert!(text(&r).contains("... and 10 more"));
    }

    #[test]
    fn ancestry_picks_latest_earlier_lifetime_of_reused_parent() {
        let recs = [
            exec(50, 1, "parent_a", 100),
            exit(50, 0, 150),
            exec(50, 1, "parent_b", 300),
            exec(60, 50, "kid_a", 200),
            exec(61, 50, "kid_b", 350),
        ];
        let r = build(60, 210, 1_000, &recs);
        assert_eq!(r.ancestry[0].comm.as_deref(), Some("parent_a"));
        let r = build(61, 360, 1_000, &recs);
        assert_eq!(r.ancestry[0].comm.as_deref(), Some("parent_b"));

        // Greatest start <= child start wins even when that lifetime ended before the child
        // started and an older lifetime is nominally still open.
        let recs = [
            exec(50, 1, "old_open", 100),
            exec(50, 2, "newer_ended", 300),
            exit(50, 0, 350),
            exec(62, 50, "kid", 500),
        ];
        let r = build(62, 510, 1_000, &recs);
        assert_eq!(r.ancestry[0].comm.as_deref(), Some("newer_ended"));
    }

    #[test]
    fn ancestry_truncates_at_depth() {
        let mut recs = vec![exec(100, 0, "root", 1)];
        for p in 101..=108u32 {
            recs.push(exec(p, p - 1, "n", u64::from(p)));
        }
        let r = build(108, 200, 1_000, &recs);
        assert_eq!(r.ancestry_depth, DEFAULT_DEPTH);
        assert_eq!(
            r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(),
            [107, 106, 105, 104, 103]
        );
        assert!(r.ancestry_truncated);
        assert!(text(&r).contains("  ... (truncated at depth 5)"));

        let mut b = ReportBuilder::new(108, 200, 1_000).with_depth(3);
        recs.iter().for_each(|r| b.add(r));
        let r = b.finish();
        assert_eq!(r.ancestry.len(), 3);
        assert!(r.ancestry_truncated);
        assert!(text(&r).contains("  ... (truncated at depth 3)"));

        // A chain that ends exactly at the limit is not truncated (root has ppid 0).
        let mut b = ReportBuilder::new(108, 200, 1_000).with_depth(8);
        recs.iter().for_each(|r| b.add(r));
        let r = b.finish();
        assert_eq!(r.ancestry.len(), 8);
        assert!(!r.ancestry_truncated);
        assert!(!text(&r).contains("truncated"));
    }

    #[test]
    fn boot_detection_splits_siblings_across_a_pid_reset() {
        let recs = [
            exec(20_000, 7, "before_a", 100),
            exec(20_001, 7, "before_b", 110),
            exec(20_002, 9, "before_other_parent", 120),
            // pid reset: a new boot.
            exec(40, 7, "after_a", 1_000),
            exec(41, 7, "after_target", 1_010),
            exec(42, 7, "after_c", 1_020),
            exec(43, 7, "after_d", 1_030),
        ];
        let r = build(41, 1_015, 1_000_000, &recs);
        assert!(r.boot_inferred);
        assert_eq!(r.boot_start_ns, Some(1_000));
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [40, 42, 43]);
        assert!(text(&r).contains("since inferred boot 1970-01-01T00:00:00.000Z  (boot inferred)"));

        // The earlier boot: siblings stop at the reset, and the start is the log start.
        let r = build(20_000, 105, 1_000_000, &recs);
        assert!(!r.boot_inferred);
        assert_eq!(r.boot_start_ns, Some(100));
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [20_001]);
        assert!(text(&r).contains("since start of log"));
    }

    #[test]
    fn detect_boots_ignores_a_lone_low_pid_exec() {
        let mut b = ReportBuilder::new(1, 0, 0);
        for (i, pid) in [20_000u32, 20_001, 5, 20_002, 20_003, 20_004].into_iter().enumerate() {
            b.add(&exec(pid, 1, "x", 10 + i as u64));
        }
        assert!(detect_boots(&b.lives).is_empty());

        let mut b = ReportBuilder::new(1, 0, 0);
        for (i, pid) in [20_000u32, 20_001, 5, 6, 7, 8].into_iter().enumerate() {
            b.add(&exec(pid, 1, "x", 10 + i as u64));
        }
        assert_eq!(detect_boots(&b.lives), [12]);
    }

    #[test]
    fn empty_sections_print_none() {
        let r = build(10, 150, 1_000, &[exec(10, 0, "solo", 100)]);
        let out = text(&r);
        for heading in ["Ancestry", "Children", "Siblings", "Sockets at T"] {
            let (_, rest) = out.split_once(&format!("{heading}\n")).unwrap();
            assert!(rest.starts_with("  (none)\n"), "{heading}: {out}");
        }
    }

    #[test]
    fn sockets_closed_before_t_are_excluded() {
        let recs = [
            exec(10, 1, "net", 100),
            sock(10, 80, proto::TCP_ESTABLISHED, 120),
            sock(10, 443, proto::TCP_ESTABLISHED, 130),
            sock(10, 80, proto::TCP_CLOSE, 160),
            sock(10, 443, proto::TCP_CLOSE, 500),
        ];
        let r = build(10, 140, 1_000, &recs);
        assert_eq!(r.sockets_at_t.len(), 2);
        let r = build(10, 170, 1_000, &recs);
        assert_eq!(r.sockets_at_t.len(), 1);
        assert_eq!(r.sockets_at_t[0].remote.port(), 443);
        assert_eq!(r.sockets_at_t[0].state, "ESTABLISHED");
        assert_eq!(r.sockets_at_t[0].remote_domain.as_deref(), Some("example.com"));
        let r = build(10, 600, 1_000, &recs);
        assert!(r.sockets_at_t.is_empty());
        // Other pids' sockets never leak in.
        let mut other = recs.to_vec();
        other.push(sock(11, 22, proto::TCP_ESTABLISHED, 125));
        assert_eq!(build(10, 140, 1_000, &other).sockets_at_t.len(), 2);
    }

    #[test]
    fn dead_process_has_no_open_sockets() {
        let recs = [
            exec(10, 1, "net", 100),
            sock(10, 80, proto::TCP_ESTABLISHED, 120),
            exit(10, 0, 200),
        ];
        assert!(build(10, 300, 1_000, &recs).sockets_at_t.is_empty());
    }

    #[test]
    fn events_window_and_marker() {
        let recs = [
            exec(10, 1, "w", 10),
            sock(10, 1, proto::TCP_ESTABLISHED, 100),
            sock(10, 2, proto::TCP_ESTABLISHED, 200),
            sock(10, 3, proto::TCP_ESTABLISHED, 300),
            sock(10, 4, proto::TCP_ESTABLISHED, 400),
            sock(10, 5, proto::TCP_ESTABLISHED, 500),
        ];
        let r = build(10, 300, 100, &recs);
        let ts: Vec<u64> = r.events.iter().map(|e| e.timestamp_ns()).collect();
        assert_eq!(ts, [200, 300, 400]);
        assert_eq!(r.events_before_window, 2);
        assert_eq!(r.events_after_window, 1);

        let out = text(&r);
        let lines: Vec<&str> = out.lines().collect();
        let h = lines.iter().position(|l| *l == "Events").unwrap();
        assert!(lines[h + 1].starts_with("  "), "{out}");
        assert_eq!(lines[h + 2], "---- T = 1970-01-01T00:00:00.000Z ----", "{out}");
        assert!(lines[h + 3].starts_with("  "), "{out}");
        assert!(lines[h + 4].starts_with("  "), "{out}");
        assert!(lines[h + 5].contains("2 earlier and 1 later"), "{out}");

        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["events"].as_array().unwrap().len(), 3);
        assert_eq!(json["events_before_window"], 2);
    }

    #[test]
    fn marker_goes_last_when_no_event_at_or_after_t() {
        let recs = [exec(10, 1, "w", 10), sock(10, 1, proto::TCP_ESTABLISHED, 100)];
        let out = text(&build(10, 200, 1_000, &recs));
        assert!(out.trim_end().ends_with("----"), "{out}");
    }

    #[test]
    fn pid_without_exec_gets_an_implicit_lifetime() {
        let recs = [sock(10, 80, proto::TCP_ESTABLISHED, 120)];
        let r = build(10, 130, 1_000, &recs);
        let t = r.target.as_ref().unwrap();
        assert!(t.alive_at_t && t.start_ns.is_none());
        assert_eq!(r.sockets_at_t.len(), 1);
    }

    fn snap(pid: u32, ppid: u32, comm: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exec","data":{{"pid":{pid},"ppid":{ppid},"uid":0,"gid":0,"comm":"{comm}","filename":"/bin/{comm}","snapshot":true,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn bm(id: Option<&str>, boot_time_ns: Option<u64>, ts: u64) -> BootMarker {
        BootMarker {
            timestamp_ns: ts,
            boot_id: id.map(str::to_owned),
            boot_time_ns,
            daemon_pid: 1,
            version: "t".into(),
            bpf: true,
            observe: false,
        }
    }

    fn sd(ts: u64) -> ShutdownMarker {
        ShutdownMarker { timestamp_ns: ts, boot_id: None }
    }

    fn builder(pid: u32, at: u64) -> ReportBuilder {
        ReportBuilder::new(pid, at, 1_000)
    }

    #[test]
    fn daemon_restart_in_same_boot_id_is_one_system_boot() {
        let feed = |pid: u32, at: u64| {
            let mut b = builder(pid, at);
            b.add_boot(&bm(Some("aaaaaaaa-1"), Some(900), 1_000));
            b.add(&exec(40, 7, "a", 1_100));
            b.add_boot(&bm(Some("aaaaaaaa-1"), Some(900), 2_000)); // restart, same system boot
            b.add(&exec(41, 7, "target", 2_100));
            b.add_boot(&bm(Some("bbbbbbbb-2"), Some(4_900), 5_000)); // reboot
            b.add(&exec(42, 7, "c", 5_100));
            b.finish()
        };
        let r = feed(41, 2_150);
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [40]);
        assert!(!r.boot_inferred);
        assert_eq!(r.boot_start_ns, Some(900));
        let b = r.boot.as_ref().unwrap();
        assert_eq!((b.system_boot_ns, b.daemon_starts), (Some(900), 2));
        assert_eq!(b.boot_id.as_deref(), Some("aaaaaaaa-1"));
        assert_eq!(b.origin, Some(TargetOrigin::Live));
        let out = text(&r);
        assert!(out.contains("  boot 1970-01-01T00:00:00.000Z  id aaaaaaaa  2 daemon start(s) in this boot"), "{out}");
        assert!(out.contains("started after daemon start"), "{out}");
        assert!(out.contains("since system boot 1970-01-01T00:00:00.000Z  (boot aaaaaaaa)"), "{out}");
        assert!(!out.contains("boot inferred"), "{out}");

        let r = feed(42, 5_150);
        assert!(r.siblings.is_empty());
        let b = r.boot.as_ref().unwrap();
        assert_eq!((b.system_boot_ns, b.daemon_starts), (Some(4_900), 1));
        assert_eq!(r.boot_start_ns, Some(4_900));

        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["boot"]["origin"], "live");
        assert_eq!(json["boot_inferred"], false);
    }

    #[test]
    fn markers_without_id_or_boot_time_cannot_be_merged() {
        let mut b = builder(41, 2_150);
        b.add_boot(&bm(None, None, 1_000));
        b.add(&exec(40, 7, "a", 1_100));
        b.add_boot(&bm(None, None, 2_000));
        b.add(&exec(41, 7, "target", 2_100));
        let r = b.finish();
        assert!(r.siblings.is_empty());
        assert_eq!(r.boot.as_ref().unwrap().daemon_starts, 1);

        // Matching boot times (within tolerance) merge even without an id.
        let mut b = builder(41, 2_150);
        b.add_boot(&bm(None, Some(500), 1_000));
        b.add(&exec(40, 7, "a", 1_100));
        b.add_boot(&bm(None, Some(500 + 1_000_000_000), 2_000));
        b.add(&exec(41, 7, "target", 2_100));
        let r = b.finish();
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [40]);
    }

    #[test]
    fn markers_take_precedence_and_old_logs_fall_back_to_the_heuristic() {
        let recs = [
            exec(20_000, 7, "before_a", 100),
            exec(20_001, 7, "before_b", 110),
            exec(40, 7, "after_a", 1_000),
            exec(41, 7, "after_target", 1_010),
            exec(42, 7, "after_c", 1_020),
            exec(43, 7, "after_d", 1_030),
        ];
        // No markers: inferred boot, no Boot block.
        let r = build(41, 1_015, 1_000_000, &recs);
        assert!(r.boot_inferred && r.boot.is_none());
        assert!(!text(&r).contains("started after daemon start"));

        // With a marker the heuristic is not consulted: one system boot starting at the marker
        // covers every sibling, and nothing is reported as inferred.
        let mut b = builder(41, 1_015);
        b.add_boot(&bm(Some("a"), Some(1), 50));
        for r in &recs {
            b.add(r);
        }
        let r = b.finish();
        assert!(!r.boot_inferred);
        assert_eq!(r.boot_start_ns, Some(1));
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [20_000, 20_001, 40, 42, 43]);
        assert!(!text(&r).contains("boot inferred"));
    }

    #[test]
    fn records_before_the_first_marker_form_their_own_period() {
        let mut b = builder(30, 150);
        b.add(&exec(30, 7, "old", 100));
        b.add(&exec(31, 7, "old_sib", 120));
        b.add_boot(&bm(Some("a"), Some(1_000), 1_000));
        b.add(&exec(32, 7, "new_sib", 1_100));
        let r = b.finish();
        assert_eq!(r.boot_start_ns, Some(100));
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [31]);
        let bi = r.boot.as_ref().unwrap();
        assert_eq!(bi.system_boot_ns, None);
        let out = text(&r);
        assert!(out.contains("boot: before the first daemon boot marker"), "{out}");
        assert!(!out.contains("started after daemon start"), "{out}");
    }

    #[test]
    fn snapshot_target_is_flagged_and_stays_in_its_boot() {
        let mut b = builder(32, 5_200);
        b.add_boot(&bm(Some("aaaaaaaa"), Some(900), 1_000));
        b.add(&snap(30, 7, "snap_a", 880)); // started slightly before the reported boot time
        b.add(&exec(31, 7, "live_a", 1_100));
        b.add_boot(&bm(Some("bbbbbbbb"), Some(4_900), 5_000));
        b.add(&snap(32, 7, "target", 4_890));
        let r = b.finish();
        let bi = r.boot.as_ref().unwrap();
        assert_eq!(bi.origin, Some(TargetOrigin::Snapshot));
        assert_eq!(bi.system_boot_ns, Some(4_900));
        assert!(r.siblings.is_empty(), "boot A processes are not siblings");
        assert!(r.exec_chain.last().unwrap().snapshot);
        let out = text(&r);
        assert!(out.contains("started before daemon (snapshot)"), "{out}");
        assert!(!out.contains("started after daemon start"), "{out}");
        assert_eq!(serde_json::to_value(&r).unwrap()["boot"]["origin"], "snapshot");

        // Snapshot lifetimes of the same boot are siblings of a live target.
        let mut b = builder(31, 1_150);
        b.add_boot(&bm(Some("aaaaaaaa"), Some(900), 1_000));
        b.add(&snap(30, 7, "snap_a", 880));
        b.add(&exec(31, 7, "live_a", 1_100));
        b.add_boot(&bm(Some("bbbbbbbb"), Some(4_900), 5_000));
        b.add(&snap(32, 7, "snap_b", 4_890));
        let r = b.finish();
        assert_eq!(r.siblings.iter().map(|s| s.pid).collect::<Vec<_>>(), [30]);
    }

    #[test]
    fn snapshot_start_without_boot_time_extends_the_boot_back() {
        let mut b = builder(10, 500);
        b.add_boot(&bm(Some("a"), None, 100));
        b.add(&snap(10, 1, "svc", 50));
        let r = b.finish();
        assert_eq!(r.boot.as_ref().unwrap().system_boot_ns, Some(50));
        assert!(r.target.as_ref().unwrap().alive_at_t);
    }

    #[test]
    fn rescan_of_a_tracked_process_is_not_a_new_lifetime() {
        let mut b = builder(10, 170);
        b.add_boot(&bm(Some("a"), Some(1), 50));
        b.add(&exec(10, 1, "svc", 100));
        b.add_boot(&bm(Some("a"), Some(1), 150));
        b.add(&snap(10, 1, "svc", 90)); // real start precedes our first sighting: same process
        let r = b.finish();
        let t = r.target.as_ref().unwrap();
        assert_eq!((t.start_ns, t.end_ns), (Some(90), None)); // earliest start wins
        assert_eq!(r.boot.as_ref().unwrap().origin, Some(TargetOrigin::Live));
        let hop = r.exec_chain.last().unwrap();
        assert!(!hop.snapshot && hop.execs.is_empty());

        // A scanned process that started after our last sighting is a different process
        // (missed exit while the daemon was down): the old lifetime closes at its start.
        let mut b = builder(10, 170);
        b.add_boot(&bm(Some("a"), Some(1), 50));
        b.add(&exec(10, 1, "svc", 100));
        b.add_boot(&bm(Some("a"), Some(1), 150));
        b.add(&snap(10, 1, "newer", 120));
        let r = b.finish();
        let t = r.target.as_ref().unwrap();
        assert_eq!((t.comm.as_deref(), t.start_ns), (Some("newer"), Some(120)));
        assert_eq!(r.boot.as_ref().unwrap().origin, Some(TargetOrigin::Snapshot));
    }

    #[test]
    fn rescan_with_drifted_start_is_the_same_lifetime() {
        // Scan start times drift between daemon starts: slightly later, same ppid and comm.
        let mut b = builder(10, 500);
        b.add_boot(&bm(Some("a"), Some(1), 50));
        b.add(&snap(10, 1, "svc", 100));
        b.add_boot(&bm(Some("a"), Some(1), 300));
        b.add(&snap(10, 1, "svc", 107));
        assert_eq!(b.lives.len(), 1);
        let r = b.finish();
        let t = r.target.as_ref().unwrap();
        assert_eq!((t.start_ns, t.end_ns), (Some(100), None));
        assert_eq!(r.boot.as_ref().unwrap().origin, Some(TargetOrigin::Snapshot));

        // Without a boot time the fallback start is the boot marker, which is always later.
        let mut b = builder(10, 500);
        b.add_boot(&bm(Some("a"), None, 150));
        b.add(&snap(10, 1, "svc", 150));
        b.add_boot(&bm(Some("a"), None, 400));
        b.add(&snap(10, 1, "svc", 400));
        assert_eq!(b.lives.len(), 1);
        let r = b.finish();
        let t = r.target.as_ref().unwrap();
        assert_eq!((t.start_ns, t.end_ns), (Some(150), None));

        // A lower start on a later scan moves the lifetime back.
        let mut b = builder(10, 500);
        b.add(&snap(10, 1, "svc", 120));
        b.add(&snap(10, 1, "svc", 100));
        assert_eq!(b.lives.len(), 1);
        assert_eq!(b.finish().target.unwrap().start_ns, Some(100));
    }

    #[test]
    fn rescan_with_changed_ppid_or_comm_opens_a_new_lifetime() {
        for (ppid, comm) in [(2u32, "svc"), (1, "other")] {
            let mut b = builder(10, 500);
            b.add_boot(&bm(Some("a"), Some(1), 50));
            b.add(&snap(10, 1, "svc", 100));
            b.add_boot(&bm(Some("a"), Some(1), 300));
            b.add(&snap(10, ppid, comm, 120));
            assert_eq!(b.lives.len(), 2, "{ppid} {comm}");
            let r = b.finish();
            let t = r.target.as_ref().unwrap();
            assert_eq!((t.comm.as_deref(), t.start_ns), (Some(comm), Some(120)));
        }
    }

    #[test]
    fn identical_snapshot_process_on_the_next_boot_is_a_new_lifetime() {
        // pid 1 / ppid 0 / systemd repeats on every boot and its lifetime is still open.
        let mut b = builder(1, 4_950);
        b.add_boot(&bm(Some("aaaaaaaa"), Some(900), 1_000));
        b.add(&snap(1, 0, "systemd", 880));
        b.add_boot(&bm(Some("bbbbbbbb"), Some(4_900), 5_000));
        b.add(&snap(1, 0, "systemd", 4_890));
        assert_eq!(b.lives.len(), 2);
        let r = b.finish();
        let t = r.target.as_ref().unwrap();
        assert_eq!(t.start_ns, Some(4_890));
        assert_eq!(r.boot.as_ref().unwrap().system_boot_ns, Some(4_900));

        // The first boot's lifetime was closed where the new one starts.
        let mut b = builder(1, 1_500);
        b.add_boot(&bm(Some("aaaaaaaa"), Some(900), 1_000));
        b.add(&snap(1, 0, "systemd", 880));
        b.add_boot(&bm(Some("bbbbbbbb"), Some(4_900), 5_000));
        b.add(&snap(1, 0, "systemd", 4_890));
        let t = b.finish().target.unwrap();
        assert_eq!((t.start_ns, t.end_ns), (Some(880), Some(4_890)));
    }

    #[test]
    fn lifetime_without_a_known_run_is_not_merged_on_ppid_and_comm() {
        // Created before any boot marker: nothing says it is in the scanning daemon's boot.
        let mut b = builder(10, 500);
        b.add(&exec(10, 1, "svc", 100));
        b.add_boot(&bm(Some("a"), Some(1), 300));
        b.add(&snap(10, 1, "svc", 150));
        assert_eq!(b.lives.len(), 2);
    }

    #[test]
    fn daemon_down_gap_is_noted_at_t() {
        let feed = |pid: u32, at: u64| {
            let mut b = builder(pid, at);
            b.add_boot(&bm(Some("a"), Some(1), 100));
            b.add(&exec(10, 1, "svc", 120));
            b.add_shutdown(&sd(200));
            b.add_boot(&bm(Some("a"), Some(1), 400));
            b.add(&exec(11, 1, "late", 450));
            b.finish()
        };
        // T inside the gap.
        let r = feed(10, 300);
        let bi = r.boot.as_ref().unwrap();
        assert!(bi.daemon_down_at_t);
        assert_eq!(bi.gaps_total, 1);
        assert_eq!((bi.gaps[0].from_ns, bi.gaps[0].to_ns, bi.gaps[0].unclean), (200, Some(400), false));
        let out = text(&r);
        assert!(out.contains("daemon not running at T"), "{out}");
        assert!(out.contains("daemon down 1970-01-01T00:00:00.000Z .. 1970-01-01T00:00:00.000Z"), "{out}");
        assert!(!out.contains("unclean stop"), "{out}");

        // T outside, but the target lived through the gap: listed, no note.
        let r = feed(10, 130);
        let bi = r.boot.as_ref().unwrap();
        assert!(!bi.daemon_down_at_t);
        assert_eq!(bi.gaps_total, 1);
        assert!(!text(&r).contains("daemon not running at T"));

        // A process started after the restart never overlaps the gap.
        let r = feed(11, 500);
        let bi = r.boot.as_ref().unwrap();
        assert!(!bi.daemon_down_at_t);
        assert_eq!(bi.gaps_total, 0);
        assert!(!text(&r).contains("daemon down"));
    }

    const S: u64 = 1_000_000_000;

    fn hbm(t_s: u64, seq: u64) -> HeartbeatMarker {
        HeartbeatMarker { timestamp_ns: t_s * S, boot_id: None, seq }
    }

    /// A run with heartbeats every minute except a 10-minute silence from 600 s to 1200 s;
    /// pid 10 starts at 100 s and never exits.
    fn with_silence(at_s: u64) -> Report {
        let mut b = builder(10, at_s * S);
        b.add_boot(&bm(Some("a"), Some(1), 0));
        b.add(&exec(10, 1, "svc", 100 * S));
        for i in 1..=10 {
            b.add_heartbeat(&hbm(i * 60, i));
        }
        for i in 11..=20 {
            b.add_heartbeat(&hbm(1200 + (i - 11) * 60, i));
        }
        b.finish()
    }

    #[test]
    fn t_inside_a_coverage_gap_is_noted() {
        let r = with_silence(900);
        assert_eq!(r.coverage_gaps_at_t.len(), 1);
        let g = &r.coverage_gaps_at_t[0];
        assert_eq!((g.kind.as_str(), g.start_ns, g.end_ns), ("heartbeat_gap", 600 * S, 1200 * S));
        assert_eq!((r.coverage_gaps_total, r.coverage_gaps.len()), (1, 1));
        let out = text(&r);
        assert!(
            out.contains(
                "note: log coverage gap at T (heartbeat_gap, no heartbeat 1970-01-01T00:10:00.000Z .. 1970-01-01T00:20:00.000Z)"
            ),
            "{out}"
        );
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["coverage_gaps_at_t"][0]["kind"], "heartbeat_gap");
        assert_eq!(json["coverage_gaps"][0]["start_ns"], 600 * S);
    }

    #[test]
    fn t_outside_a_coverage_gap_lists_it_without_the_note() {
        // The target lives through the gap, so it is listed; T is before it.
        let r = with_silence(300);
        assert!(r.coverage_gaps_at_t.is_empty());
        assert_eq!(r.coverage_gaps_total, 1);
        let out = text(&r);
        assert!(!out.contains("note: log coverage gap at T"), "{out}");
        assert!(out.contains("coverage gap 1970-01-01T00:10:00.000Z .. 1970-01-01T00:20:00.000Z  heartbeat_gap"), "{out}");

        // A process that started and ended before the gap never overlaps it.
        let mut b = builder(11, 150 * S);
        b.add_boot(&bm(Some("a"), Some(1), 0));
        b.add(&exec(11, 1, "short", 100 * S));
        b.add(&exit(11, 0, 200 * S));
        for i in 1..=10 {
            b.add_heartbeat(&hbm(i * 60, i));
        }
        for i in 11..=20 {
            b.add_heartbeat(&hbm(1200 + (i - 11) * 60, i));
        }
        let r = b.finish();
        assert_eq!(r.coverage_gaps_total, 0);
        assert!(!text(&r).contains("coverage gap"));
    }

    #[test]
    fn logs_without_heartbeats_are_unchanged() {
        let mut b = builder(10, 150 * S);
        b.add_boot(&bm(Some("a"), Some(1), 0));
        b.add(&exec(10, 1, "svc", 100 * S));
        b.add(&exec(12, 1, "late", 100_000 * S));
        let r = b.finish();
        assert!(r.coverage_gaps_at_t.is_empty() && r.coverage_gaps.is_empty());
        assert!(!text(&r).contains("coverage gap"));
        let json = serde_json::to_value(&r).unwrap();
        for key in ["coverage_gaps_at_t", "coverage_gaps", "coverage_gaps_total"] {
            assert!(json.get(key).is_none(), "{key} in {json}");
        }
    }

    #[test]
    fn seq_reset_gap_is_noted_at_t() {
        let mut b = builder(10, 3_000 * S);
        b.add_boot(&bm(Some("a"), Some(1), 0));
        b.add(&exec(10, 1, "svc", 100 * S));
        for i in 1..=40 {
            b.add_heartbeat(&hbm(i * 60, i));
        }
        for i in 1..=5 {
            b.add_heartbeat(&hbm(2400 + i * 60, i));
        }
        let r = b.finish();
        // T (3000 s) is after the reset; no gap there.
        assert!(r.coverage_gaps_at_t.is_empty());
        assert_eq!(r.coverage_gaps[0].kind, "seq_reset");
        assert!(text(&r).contains("seq_reset  seq went from 40 to 1"));
    }

    #[test]
    fn unclean_end_uses_the_last_record_and_open_gap_runs_to_end_of_log() {
        let mut b = builder(10, 300);
        b.add_boot(&bm(Some("a"), Some(1), 100));
        b.add(&exec(10, 1, "svc", 120));
        b.add(&sock(10, 80, proto::TCP_ESTABLISHED, 150));
        b.add_boot(&bm(Some("a"), Some(1), 400)); // no shutdown marker in between
        let r = b.finish();
        let bi = r.boot.as_ref().unwrap();
        assert!(bi.daemon_down_at_t);
        assert_eq!((bi.gaps[0].from_ns, bi.gaps[0].to_ns, bi.gaps[0].unclean), (150, Some(400), true));
        assert!(text(&r).contains("unclean stop"));

        // Clean shutdown as the last marker: down until the end of the log.
        let mut b = builder(10, 300);
        b.add_boot(&bm(Some("a"), Some(1), 100));
        b.add(&exec(10, 1, "svc", 120));
        b.add_shutdown(&sd(200));
        let r = b.finish();
        let bi = r.boot.as_ref().unwrap();
        assert!(bi.daemon_down_at_t);
        assert_eq!(bi.gaps[0].to_ns, None);
        assert!(text(&r).contains(".. end of log"));

        // Still running at the end of the log: no gap at all.
        let mut b = builder(10, 300);
        b.add_boot(&bm(Some("a"), Some(1), 100));
        b.add(&exec(10, 1, "svc", 120));
        let bi = b.finish().boot.unwrap();
        assert!(!bi.daemon_down_at_t && bi.gaps_total == 0);
    }

    #[test]
    fn exec_chain_shows_in_place_execs_and_ends_at_a_snapshot_root() {
        let mut b = builder(7, 250);
        b.add_boot(&bm(Some("aaaaaaaa"), Some(1), 20));
        b.add(&snap(5, 2, "sshd", 10)); // parent pid 2 is not part of the scan
        b.add(&exec(6, 5, "sh", 100));
        b.add(&exec(6, 5, "bash", 110)); // exec in place
        b.add(&exec(6, 5, "bash", 115)); // same image again: no new step
        b.add(&exec(7, 6, "target", 200));
        let r = b.finish();
        assert_eq!(r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(), [6, 5]);
        assert!(r.ancestry.iter().all(|a| !a.unknown), "snapshot root has no unknown marker");
        let pids: Vec<u32> = r.exec_chain.iter().map(|h| h.pid).collect();
        assert_eq!(pids, [5, 6, 7]);
        assert!(r.exec_chain[0].snapshot && !r.exec_chain[1].snapshot);
        let hop = &r.exec_chain[1];
        assert_eq!(hop.exe.as_deref(), Some("/bin/sh"));
        assert_eq!(hop.execs.len(), 1);
        assert_eq!((hop.execs[0].exe.as_str(), hop.execs[0].timestamp_ns), ("/bin/bash", 110));
        // The process itself reports its newest image.
        let out = text(&r);
        let chain = out.split_once("\nExec chain\n").unwrap().1.split_once("\nChildren").unwrap().0;
        let lines: Vec<&str> = chain.lines().collect();
        assert!(lines[0].starts_with("  pid 5  sshd  /bin/sshd  ?  ") && lines[0].ends_with("[snapshot]"), "{chain}");
        assert!(lines[1].starts_with("  pid 6  sh  /bin/sh"), "{chain}");
        assert!(lines[2].starts_with("      exec -> /bin/bash  bash  "), "{chain}");
        assert!(lines[3].starts_with("  pid 7  target"), "{chain}");
        assert_eq!(lines.len(), 4, "{chain}");

        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["exec_chain"][0]["snapshot"], true);
        assert_eq!(json["exec_chain"][1]["execs"][0]["exe"], "/bin/bash");
        assert!(json["exec_chain"][2].get("execs").is_none());
    }

    #[test]
    fn exec_chain_keeps_the_unknown_marker_for_a_missing_live_parent() {
        let r = build(40, 160, 1_000, &[exec(40, 30, "orphan", 150)]);
        assert_eq!(r.exec_chain.len(), 2);
        assert!(r.exec_chain[0].unknown && r.exec_chain[0].pid == 30);
        assert!(text(&r).contains("  pid 30  ?  ?  ?  (no exec/exit record in log)"));
        assert!(r.ancestry[0].unknown);
    }

    #[test]
    fn exec_chain_respects_the_depth_limit() {
        let mut recs = vec![exec(100, 0, "root", 1)];
        for p in 101..=108u32 {
            recs.push(exec(p, p - 1, "n", u64::from(p)));
        }
        let mut b = ReportBuilder::new(108, 200, 1_000).with_depth(3);
        recs.iter().for_each(|r| b.add(r));
        let r = b.finish();
        assert_eq!(
            r.exec_chain.iter().map(|h| h.pid).collect::<Vec<_>>(),
            [105, 106, 107, 108]
        );
        assert!(r.ancestry_truncated);

        let r = build(108, 200, 1_000, &recs);
        assert_eq!(r.exec_chain.len(), DEFAULT_DEPTH + 1);
    }

    #[test]
    fn exec_trail_is_capped() {
        let mut b = builder(10, 10_000);
        b.add(&exec(10, 1, "p0", 100));
        for i in 1..(MAX_EXEC_STEPS as u64 + 10) {
            b.add(&exec(10, 1, &format!("p{i}"), 100 + i));
        }
        let r = b.finish();
        let hop = r.exec_chain.last().unwrap();
        // First image plus at most MAX_EXEC_STEPS - 1 later ones; the rest are counted.
        assert_eq!(hop.execs.len() + 1, MAX_EXEC_STEPS);
        assert_eq!(hop.execs_dropped, 10);
        assert_eq!(hop.comm.as_deref(), Some("p0"));
        assert_eq!(hop.execs.last().unwrap().comm, format!("p{}", MAX_EXEC_STEPS as u64 + 9));
        assert_eq!(r.target.unwrap().comm.as_deref(), Some(format!("p{}", MAX_EXEC_STEPS as u64 + 9).as_str()));
    }
}
