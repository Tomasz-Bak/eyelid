use std::collections::HashMap;

use super::boot::same_boot;
use super::{ExecStep, DEFAULT_DEPTH, MAX_DEPTH, MAX_DEVICES, MAX_EXEC_STEPS};
use crate::coverage::CoverageTracker;
use crate::filter::record_pid;
use eyelid_common::{DeviceEvent, ProcessEvent, ProcessExitEvent, TelemetryRecord};
use eyelid_logfmt::body::{Boot, Heartbeat, Shutdown};

/// One process lifetime: an exec chain ending at an exit, or implicitly at the next exec of
/// the same pid.
#[derive(Debug, Clone, Default)]
pub(super) struct Life {
    pub(super) pid: u32,
    /// `None` for lifetimes known only from an exit or from other records (no exec seen).
    pub(super) ppid: Option<u32>,
    pub(super) comm: Option<String>,
    pub(super) exe: Option<String>,
    pub(super) exe_hash: Option<[u8; 32]>,
    /// `None`: started before the log began.
    pub(super) start_ns: Option<u64>,
    /// `None`: still running (no exit seen).
    pub(super) end_ns: Option<u64>,
    pub(super) exit_code: Option<i32>,
    pub(super) duration_ms: Option<u64>,
    /// The first exec is a daemon-start `/proc` scan record: the process predates that start.
    pub(super) snapshot: bool,
    /// Index into `ReportBuilder::sessions` of the daemon start that scanned this process.
    pub(super) session: Option<u32>,
    /// Index into `ReportBuilder::sessions` of the daemon run current when the lifetime was
    /// created (live or snapshot). Only used to tell whether a re-scan is in the same boot.
    pub(super) created_session: Option<u32>,
}

impl Life {
    /// A lifetime with nothing known but the pid.
    pub(super) fn unseen(pid: u32) -> Self {
        Self {
            pid,
            ..Self::default()
        }
    }

    pub(super) fn start(&self) -> u64 {
        self.start_ns.unwrap_or(0)
    }

    pub(super) fn end(&self) -> u64 {
        self.end_ns.unwrap_or(u64::MAX)
    }

    pub(super) fn covers(&self, ts: u64) -> bool {
        self.start() <= ts && ts <= self.end()
    }
}

pub(super) fn exe_of(p: &ProcessEvent) -> String {
    p.exe_path.clone().unwrap_or_else(|| p.filename.clone())
}

/// Successive images of a lifetime that exec'd in place with a different comm or exe; kept
/// only for those lifetimes (the first image is `steps[0]`).
#[derive(Debug, Default)]
pub(super) struct ExecTrail {
    pub(super) steps: Vec<ExecStep>,
    /// Middle steps dropped once `MAX_EXEC_STEPS` was reached.
    pub(super) dropped: u64,
}

/// One daemon run, from a `boot` marker to its `shutdown` marker, the next `boot` marker
/// (unclean end) or the end of the log (still running).
#[derive(Debug)]
pub(super) struct Session {
    pub(super) start_ns: u64,
    pub(super) end_ns: Option<u64>,
    /// Ended by a shutdown marker.
    pub(super) clean: bool,
    pub(super) boot_id: Option<String>,
    pub(super) boot_time_ns: Option<u64>,
    /// Earliest start time among this run's snapshot execs.
    pub(super) snapshot_min_ns: Option<u64>,
}

/// Streaming builder; feed every record in log order, then `finish`.
pub struct ReportBuilder {
    pub(super) pid: u32,
    pub(super) at_ns: u64,
    pub(super) window_ns: u64,
    pub(super) lives: Vec<Life>,
    pub(super) by_pid: HashMap<u32, Vec<usize>>,
    pub(super) by_ppid: HashMap<u32, Vec<usize>>,
    /// Pid -> index of its currently open lifetime.
    pub(super) open: HashMap<u32, usize>,
    /// Lifetime index -> images, only for lifetimes that exec'd in place into another image.
    pub(super) trails: HashMap<usize, ExecTrail>,
    /// Daemon runs in log order (one per boot marker).
    pub(super) sessions: Vec<Session>,
    /// Every record whose pid is the target pid, in arrival order.
    pub(super) events: Vec<TelemetryRecord>,
    /// Earliest record timestamp seen: the start of the log.
    pub(super) first_ts: Option<u64>,
    /// Latest record timestamp seen; the estimated end of a daemon run without a shutdown marker.
    pub(super) last_ts: u64,
    /// Heartbeat-based coverage analysis (see [`crate::coverage`]); finished into the gaps that
    /// contain T or overlap the target's lifetime.
    pub(super) coverage: CoverageTracker,
    pub(super) depth: usize,
    /// The `MAX_DEVICES` device events nearest to T seen so far (unordered).
    pub(super) devices: Vec<DeviceEvent>,
    /// Device events within the window, including those beyond the held bound.
    pub(super) devices_total: usize,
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
            devices: Vec::new(),
            devices_total: 0,
        }
    }

    /// Limits the ancestry chain to `depth` entries (clamped to `1..=MAX_DEPTH`).
    pub fn with_depth(mut self, depth: usize) -> Self {
        self.depth = depth.clamp(1, MAX_DEPTH);
        self
    }

    /// A daemon start. A previous run that has no shutdown marker is closed here, at the latest
    /// record seen so far.
    pub fn add_boot(&mut self, b: &Boot) {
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
    pub fn add_shutdown(&mut self, s: &Shutdown) {
        self.coverage.shutdown(s.timestamp_ns);
        if let Some(cur) = self.sessions.last_mut() {
            if cur.end_ns.is_none() {
                cur.end_ns = Some(s.timestamp_ns.max(cur.start_ns));
                cur.clean = true;
            }
        }
    }

    /// A hardware event; kept when it falls inside the window around T.
    pub fn add_device_event(&mut self, ev: &DeviceEvent) {
        let ts = ev.timestamp_ns;
        let lo = self.at_ns.saturating_sub(self.window_ns);
        let hi = self.at_ns.saturating_add(self.window_ns);
        if !(lo..=hi).contains(&ts) {
            return;
        }
        self.devices_total += 1;
        if self.devices.len() < MAX_DEVICES {
            self.devices.push(ev.clone());
            return;
        }
        // Full: the farthest kept event makes room for a strictly nearer one.
        let at = self.at_ns;
        let dist = |e: &DeviceEvent| e.timestamp_ns.abs_diff(at);
        if let Some((far, _)) = self.devices.iter().enumerate().max_by_key(|(_, e)| dist(e)) {
            if dist(ev) < dist(&self.devices[far]) {
                self.devices[far] = ev.clone();
            }
        }
    }

    /// The `MAX_DEVICES` window events nearest to T, in time order, and the window total.
    pub(super) fn take_devices(&mut self) -> (Vec<DeviceEvent>, usize) {
        let mut list = std::mem::take(&mut self.devices);
        list.sort_by_key(|e| e.timestamp_ns);
        (list, self.devices_total)
    }

    /// A daemon heartbeat; see [`crate::coverage`].
    pub fn add_heartbeat(&mut self, h: &Heartbeat) {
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
                s.snapshot_min_ns = Some(
                    s.snapshot_min_ns
                        .map_or(p.timestamp_ns, |m| m.min(p.timestamp_ns)),
                );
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
                if life.comm.as_deref() != Some(p.comm.as_str())
                    || life.exe.as_deref() != Some(exe.as_str())
                {
                    let trail = self.trails.entry(idx).or_insert_with(|| ExecTrail {
                        steps: vec![ExecStep {
                            timestamp_ns: life.start(),
                            comm: life.comm.clone().unwrap_or_default(),
                            exe: life.exe.clone().unwrap_or_default(),
                            exe_hash: life.exe_hash,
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
                        exe_hash: p.exe_hash,
                    });
                }
                life.comm = Some(p.comm.clone());
                life.exe = Some(exe);
                life.exe_hash = p.exe_hash;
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
            exe_hash: p.exe_hash,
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
                end_ns: Some(e.timestamp_ns),
                exit_code: Some(e.exit_code),
                duration_ms: e.duration_ms,
                ..Life::unseen(e.pid)
            });
            self.by_pid.entry(e.pid).or_default().push(idx);
        }
    }

    /// The lifetime of `pid` covering `ts` (greatest start wins), else the nearest earlier
    /// one. The flag is true for an exact cover.
    pub(super) fn resolve(&self, pid: u32, ts: u64) -> Option<(usize, bool)> {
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
    pub(super) fn latest_before(&self, pid: u32, ts: u64) -> Option<usize> {
        self.by_pid
            .get(&pid)?
            .iter()
            .copied()
            .filter(|&i| self.lives[i].start() <= ts)
            .max_by_key(|&i| (self.lives[i].start(), i))
    }
}
