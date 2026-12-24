//! Per-process correlation timeline: exec -> sockets / DNS -> exit.

use std::collections::HashMap;
use std::io::{self, Write};

use eyelid_common::{util, ProcessEvent, ProcessExitEvent, TelemetryRecord};

use crate::filter::{record_pid, Filter, ProcIndex};
use crate::text::{end_or_running, opt, or_q, ts_or_q};

/// Which processes to build timelines for; every set field must hold.
#[derive(Debug, Clone, Default)]
pub struct Selector {
    pub pid: Option<u32>,
    /// Exact process name.
    pub comm: Option<String>,
    /// Substring of the executable path.
    pub exe: Option<String>,
    /// Case-insensitive prefix of the BLAKE3 hex digest.
    pub exe_hash: Option<String>,
}

fn exe_of(p: &ProcessEvent) -> &str {
    p.exe_path.as_deref().unwrap_or(&p.filename)
}

impl Selector {
    pub fn is_empty(&self) -> bool {
        self.pid.is_none() && self.comm.is_none() && self.exe.is_none() && self.exe_hash.is_none()
    }

    fn matches_exec(&self, p: &ProcessEvent) -> bool {
        if self.pid.is_some_and(|want| want != p.pid) {
            return false;
        }
        if self.comm.as_deref().is_some_and(|want| want != p.comm) {
            return false;
        }
        if self
            .exe
            .as_deref()
            .is_some_and(|want| !exe_of(p).contains(want))
        {
            return false;
        }
        if let Some(want) = &self.exe_hash {
            let hit = p
                .exe_hash
                .as_ref()
                .is_some_and(|h| util::hex_prefix_matches(h, want));
            if !hit {
                return false;
            }
        }
        true
    }

    /// Whether a non-exec record of `pid` can start an instance without an observed exec:
    /// only for pid-only or pid+comm selectors, where the record's own comm must agree.
    fn allows_implicit(&self, rec: &TelemetryRecord, pid: u32) -> bool {
        if self.pid != Some(pid) || self.exe.is_some() || self.exe_hash.is_some() {
            return false;
        }
        match &self.comm {
            None => true,
            Some(want) => own_comm(rec) == Some(want.as_str()),
        }
    }
}

/// The comm carried by the record itself, if the record type has one.
fn own_comm(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::ProcessExec(e) => Some(e.comm.as_str()),
        TelemetryRecord::DnsQuery(e) => e.client_comm.as_deref(),
        TelemetryRecord::EncryptedDns(e) => e.comm.as_deref(),
        TelemetryRecord::ProcessExit(_) | TelemetryRecord::SocketState(_) => None,
    }
}

/// One process lifetime (exec .. exit) and the records attributed to it.
#[derive(Debug, Default)]
pub struct ProcessInstance {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub start_ns: Option<u64>,
    pub end_ns: Option<u64>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    /// Sorted by `timestamp_ns` at `finish`.
    pub events: Vec<TelemetryRecord>,
}

/// One small entry per live pid; `matched` indexes `TimelineBuilder::matched`.
#[derive(Debug, Clone, Copy)]
struct Open {
    matched: Option<usize>,
}

pub struct TimelineBuilder {
    selector: Selector,
    event_filter: Filter,
    open: HashMap<u32, Open>,
    matched: Vec<ProcessInstance>,
    matched_by_pid: HashMap<u32, Vec<usize>>,
}

impl TimelineBuilder {
    /// `event_filter` only decides which records are kept in `events`. It is evaluated against
    /// an empty process index, so pid/comm/exe_hash criteria would match each record's own
    /// fields only; callers select processes with `selector` and leave those criteria unset.
    pub fn new(selector: Selector, event_filter: Filter) -> Self {
        Self {
            selector,
            event_filter,
            open: HashMap::new(),
            matched: Vec::new(),
            matched_by_pid: HashMap::new(),
        }
    }

    pub fn add(&mut self, rec: &TelemetryRecord) {
        match rec {
            TelemetryRecord::ProcessExec(p) => self.add_exec(rec, p),
            TelemetryRecord::ProcessExit(e) => self.add_exit(rec, e),
            _ => self.add_other(rec),
        }
    }

    pub fn finish(self) -> Vec<ProcessInstance> {
        let mut out = self.matched;
        for inst in &mut out {
            inst.events.sort_by_key(|r| r.timestamp_ns());
        }
        out.sort_by_key(|i| (i.start_ns.unwrap_or(0), i.pid));
        out
    }

    fn new_instance(&mut self, inst: ProcessInstance) -> usize {
        let idx = self.matched.len();
        self.matched_by_pid.entry(inst.pid).or_default().push(idx);
        self.matched.push(inst);
        idx
    }

    fn push_event(&mut self, idx: usize, rec: &TelemetryRecord) {
        if self.event_filter.matches(rec, &ProcIndex::default()) {
            self.matched[idx].events.push(rec.clone());
        }
    }

    /// The instance of `pid` with the greatest start that covers `ts`.
    fn find_cover(&self, pid: u32, ts: u64) -> Option<usize> {
        self.matched_by_pid
            .get(&pid)?
            .iter()
            .copied()
            .filter(|&i| {
                let m = &self.matched[i];
                m.start_ns.unwrap_or(0) <= ts && ts <= m.end_ns.unwrap_or(u64::MAX)
            })
            .max_by_key(|&i| (self.matched[i].start_ns.unwrap_or(0), i))
    }

    fn new_implicit(&mut self, pid: u32) -> usize {
        self.new_instance(ProcessInstance {
            pid,
            ..Default::default()
        })
    }

    fn add_exec(&mut self, rec: &TelemetryRecord, p: &ProcessEvent) {
        if let Some(Open { matched: Some(idx) }) = self.open.get(&p.pid).copied() {
            // Exec chain inside one process: same instance, newer comm/exe.
            let inst = &mut self.matched[idx];
            inst.comm = Some(p.comm.clone());
            inst.exe = Some(exe_of(p).to_owned());
            self.push_event(idx, rec);
            return;
        }
        if self.selector.matches_exec(p) {
            let idx = self.new_instance(ProcessInstance {
                pid: p.pid,
                ppid: Some(p.ppid),
                comm: Some(p.comm.clone()),
                exe: Some(exe_of(p).to_owned()),
                start_ns: Some(p.timestamp_ns),
                end_ns: None,
                exit_code: None,
                duration_ms: None,
                events: Vec::new(),
            });
            self.open.insert(p.pid, Open { matched: Some(idx) });
            self.push_event(idx, rec);
        } else {
            self.open.insert(p.pid, Open { matched: None });
        }
    }

    fn close(&mut self, idx: usize, e: &ProcessExitEvent) {
        let inst = &mut self.matched[idx];
        inst.end_ns = Some(e.timestamp_ns);
        inst.exit_code = Some(e.exit_code);
        inst.duration_ms = e.duration_ms;
    }

    fn add_exit(&mut self, rec: &TelemetryRecord, e: &ProcessExitEvent) {
        match self.open.remove(&e.pid) {
            Some(Open { matched: Some(idx) }) => {
                self.close(idx, e);
                self.push_event(idx, rec);
            }
            Some(Open { matched: None }) => {}
            None => {
                let Some(pid) = record_pid(rec) else { return };
                if let Some(idx) = self.find_cover(pid, e.timestamp_ns) {
                    self.push_event(idx, rec);
                } else if self.selector.allows_implicit(rec, pid) {
                    let idx = self.new_implicit(pid);
                    self.close(idx, e);
                    self.push_event(idx, rec);
                }
            }
        }
    }

    fn add_other(&mut self, rec: &TelemetryRecord) {
        let Some(pid) = record_pid(rec) else { return };
        if let Some(idx) = self.find_cover(pid, rec.timestamp_ns()) {
            self.push_event(idx, rec);
            return;
        }
        if self.open.contains_key(&pid) || !self.selector.allows_implicit(rec, pid) {
            return;
        }
        let idx = self.new_implicit(pid);
        self.open.insert(pid, Open { matched: Some(idx) });
        self.push_event(idx, rec);
    }
}

pub fn render_text(instances: &[ProcessInstance], out: &mut dyn Write) -> io::Result<()> {
    for i in instances {
        writeln!(
            out,
            "== pid {} ppid {} {} {}  {} .. {}  exit {}  {}ms",
            i.pid,
            opt(i.ppid),
            or_q(&i.comm),
            or_q(&i.exe),
            ts_or_q(i.start_ns),
            end_or_running(i.end_ns),
            opt(i.exit_code),
            opt(i.duration_ms),
        )?;
        for rec in &i.events {
            writeln!(out, "  {}", rec.format_plain())?;
        }
        writeln!(out)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
