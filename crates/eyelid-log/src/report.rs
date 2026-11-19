//! Point-in-time process report: what was pid N at time T, who started it, what it started,
//! which sockets it held and what it did around T.
//!
//! One pass over the log. Every exec/exit of every pid goes into a compact lifetime index
//! (needed for ancestry, children and siblings); full records are kept only for the target pid.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};

use eyelid_common::{ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord, proto};
use serde::Serialize;

use crate::filter::record_pid;
use crate::time::format_utc;

/// Children and siblings listed individually; the totals are always exact.
const MAX_CHILDREN: usize = 20;
const MAX_SIBLINGS: usize = 20;
/// Ancestry depth: default and upper bound for `ReportBuilder::with_depth`.
pub const DEFAULT_DEPTH: usize = 5;
pub const MAX_DEPTH: usize = 64;
/// Lifetimes after a candidate boot reset that must also show the pid drop.
const BOOT_CONFIRM: usize = 3;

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
    /// Every record whose pid is the target pid, in arrival order.
    events: Vec<TelemetryRecord>,
    /// Earliest record timestamp seen: the start of the log.
    first_ts: Option<u64>,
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
            events: Vec::new(),
            first_ts: None,
            depth: DEFAULT_DEPTH,
        }
    }

    /// Limits the ancestry chain to `depth` entries (clamped to `1..=MAX_DEPTH`).
    pub fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth.clamp(1, MAX_DEPTH);
        self
    }

    pub fn add(&mut self, rec: &TelemetryRecord) {
        let ts = rec.timestamp_ns();
        self.first_ts = Some(self.first_ts.map_or(ts, |f| f.min(ts)));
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
        if let Some(&idx) = self.open.get(&p.pid) {
            let life = &mut self.lives[idx];
            if life.ppid == Some(p.ppid) {
                // Exec chain inside one process: same lifetime, newer image.
                life.comm = Some(p.comm.clone());
                life.exe = Some(exe_of(p));
                life.exe_hash = p.exe_hash.clone();
                return;
            }
            // Same pid, different parent, no exit seen: the pid was reused. Close the old
            // lifetime where the new one starts.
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
                ancestry: Vec::new(),
                ancestry_depth: self.depth,
                ancestry_truncated: false,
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

        let (ancestry, ancestry_truncated) = self.ancestry(idx, at_ns);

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

        // Siblings: same ppid, same inferred system run as the target.
        let boots = detect_boots(&self.lives);
        let boot_at = boots.iter().copied().filter(|&b| b <= target.start()).max();
        let boot_start_ns = boot_at.or(self.first_ts);
        let next_boot = boots
            .iter()
            .copied()
            .filter(|&b| b > target.start())
            .min()
            .unwrap_or(u64::MAX);
        let mut sibs: Vec<usize> = match target.ppid {
            Some(ppid) => self
                .by_ppid
                .get(&ppid)
                .into_iter()
                .flatten()
                .copied()
                .filter(|&i| {
                    let l = &self.lives[i];
                    i != idx
                        && l.start_ns.is_some()
                        && l.start() >= boot_start_ns.unwrap_or(0)
                        && l.start() < next_boot
                })
                .collect(),
            None => Vec::new(),
        };
        sibs.sort_by_key(|&i| (self.lives[i].start(), i));

        Report {
            pid,
            at_ns,
            window_ns,
            nearest: !exact,
            target: Some(target_info),
            ancestry,
            ancestry_depth: self.depth,
            ancestry_truncated,
            children_total: kids.len(),
            children: kids.iter().take(MAX_CHILDREN).map(|&i| self.proc_ref(i)).collect(),
            siblings_total: sibs.len(),
            siblings: sibs.iter().take(MAX_SIBLINGS).map(|&i| self.proc_ref(i)).collect(),
            boot_start_ns,
            boot_inferred: boot_at.is_some(),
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

    /// Parents from the target's parent upward, each the lifetime of that ppid with the greatest
    /// start at or before the child's start. Stops after pid 1, at pid 0 or an unknown ppid, on
    /// a missing record (emitting an `unknown` entry), on a cycle, or at `self.depth` entries;
    /// the flag says the depth limit cut the chain short.
    fn ancestry(&self, target: usize, at_ns: u64) -> (Vec<AncestorInfo>, bool) {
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
                out.push(AncestorInfo {
                    pid: ppid,
                    unknown: true,
                    ppid: None,
                    comm: None,
                    exe: None,
                    start_ns: None,
                    end_ns: None,
                });
                return (out, false);
            };
            if !seen.insert(pi) {
                return (out, false);
            }
            let p = &self.lives[pi];
            out.push(AncestorInfo {
                pid: ppid,
                unknown: false,
                ppid: p.ppid,
                comm: p.comm.clone(),
                exe: p.exe.clone(),
                start_ns: p.start_ns,
                end_ns: p.end_ns,
            });
            if ppid == 1 {
                return (out, false);
            }
            child = pi;
        }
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
    /// Parent first, then upward, at most `ancestry_depth` entries.
    pub ancestry: Vec<AncestorInfo>,
    pub ancestry_depth: usize,
    /// The depth limit cut the chain short (more ancestors exist).
    pub ancestry_truncated: bool,
    /// Lifetimes with this pid as parent that started at or after T, within the target's lifetime.
    pub children_total: usize,
    pub children: Vec<ProcRef>,
    /// Other lifetimes with the target's ppid since `boot_start_ns` (see `detect_boots`).
    pub siblings_total: usize,
    pub siblings: Vec<ProcRef>,
    /// Start of the system run the siblings are taken from: an inferred boot, else the first
    /// record in the log.
    pub boot_start_ns: Option<u64>,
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

        writeln!(out, "\nChildren")?;
        write_proc_refs(out, self.children_total, &self.children)?;
        writeln!(out, "\nSiblings")?;
        write_proc_refs(out, self.siblings_total, &self.siblings)?;
        match (self.boot_start_ns, self.boot_inferred) {
            (Some(b), true) => writeln!(out, "  since inferred boot {}  (boot inferred)", format_utc(b))?,
            (Some(b), false) => writeln!(out, "  since start of log {}", format_utc(b))?,
            (None, _) => writeln!(out, "  since start of log")?,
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
}
