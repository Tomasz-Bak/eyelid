//! Per-process correlation timeline: exec -> sockets / DNS -> exit.

use std::collections::HashMap;
use std::io::{self, Write};

use eyelid_common::{ProcessEvent, ProcessExitEvent, TelemetryRecord};
use serde::Serialize;

use crate::filter::{record_pid, Filter, ProcIndex};
use crate::time::format_utc;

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
        if self.exe.as_deref().is_some_and(|want| !exe_of(p).contains(want)) {
            return false;
        }
        if let Some(want) = &self.exe_hash {
            let hit = p.exe_hash.as_deref().is_some_and(|h| {
                h.len() >= want.len() && h.as_bytes()[..want.len()].eq_ignore_ascii_case(want.as_bytes())
            });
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
#[derive(Debug, Serialize)]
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
    /// `event_filter` only decides which records are kept in `events`; its pid/comm/exe_hash
    /// criteria are not consulted (it is evaluated against an empty process index).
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
            ppid: None,
            comm: None,
            exe: None,
            start_ns: None,
            end_ns: None,
            exit_code: None,
            duration_ms: None,
            events: Vec::new(),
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

fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

pub fn render_text(instances: &[ProcessInstance], out: &mut dyn Write) -> io::Result<()> {
    for i in instances {
        writeln!(
            out,
            "== pid {} ppid {} {} {}  {} .. {}  exit {}  {}ms",
            i.pid,
            opt(i.ppid),
            i.comm.as_deref().unwrap_or("?"),
            i.exe.as_deref().unwrap_or("?"),
            i.start_ns.map_or_else(|| "?".to_owned(), format_utc),
            i.end_ns.map_or_else(|| "running".to_owned(), format_utc),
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
mod tests {
    use super::*;
    use crate::reader::{parse_line, Line};
    use eyelid_common::EventType;

    fn rec(json: &str) -> TelemetryRecord {
        match parse_line(json) {
            Some(Line::Record(r)) => r,
            other => panic!("not a record: {other:?}"),
        }
    }

    fn exec(pid: u32, comm: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exec","data":{{"pid":{pid},"ppid":1,"uid":0,"gid":0,"comm":"{comm}","filename":"/bin/{comm}","timestamp_ns":{ts}}}}}"#
        ))
    }

    fn exit(pid: u32, code: i32, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exit","data":{{"pid":{pid},"exit_code":{code},"duration_ms":5,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn sock(pid: u32, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"socket_state","data":{{"pid":{pid},"protocol":6,"family":2,"saddr":"10.0.0.1","daddr":"1.2.3.4","sport":1,"dport":443,"old_state":2,"new_state":1,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn dns(pid: u32, comm: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"dns_query","data":{{"client_addr":"127.0.0.1:1","client_pid":{pid},"client_comm":"{comm}","domain":"example.com","qtype":1,"action":"observed","latency_us":1,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn comm_sel(c: &str) -> Selector {
        Selector { comm: Some(c.into()), ..Default::default() }
    }

    fn run(sel: Selector, filter: Filter, recs: &[TelemetryRecord]) -> Vec<ProcessInstance> {
        let mut b = TimelineBuilder::new(sel, filter);
        for r in recs {
            b.add(r);
        }
        b.finish()
    }

    #[test]
    fn comm_selector_picks_only_matching_pids() {
        let out = run(
            comm_sel("grep"),
            Filter::default(),
            &[
                exec(10, "grep", 100),
                exec(11, "sed", 110),
                sock(10, 120),
                sock(11, 125),
                exit(11, 0, 130),
                exit(10, 1, 140),
            ],
        );
        assert_eq!(out.len(), 1);
        let i = &out[0];
        assert_eq!(i.pid, 10);
        assert_eq!(i.comm.as_deref(), Some("grep"));
        assert_eq!(i.exe.as_deref(), Some("/bin/grep"));
        assert_eq!(i.ppid, Some(1));
        assert_eq!(i.start_ns, Some(100));
        assert_eq!(i.end_ns, Some(140));
        assert_eq!(i.exit_code, Some(1));
        assert_eq!(i.duration_ms, Some(5));
        let types: Vec<_> = i.events.iter().map(|r| r.event_type()).collect();
        assert_eq!(
            types,
            vec![EventType::ProcessExec, EventType::SocketState, EventType::ProcessExit]
        );
    }

    #[test]
    fn dns_after_exit_attaches_to_closed_instance() {
        let out = run(
            comm_sel("curl"),
            Filter::default(),
            &[exec(20, "curl", 100), exit(20, 0, 200), dns(20, "curl", 150)],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].events.len(), 3);
        // Sorted by timestamp at finish: the late DNS record lands between exec and exit.
        assert_eq!(out[0].events[1].event_type(), EventType::DnsQuery);
    }

    #[test]
    fn pid_reuse_does_not_leak_into_previous_instance() {
        let out = run(
            comm_sel("grep"),
            Filter::default(),
            &[
                exec(5, "grep", 100),
                exit(5, 0, 200),
                exec(5, "sed", 300),
                sock(5, 310),
                dns(5, "sed", 320),
                exit(5, 0, 400),
            ],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].events.len(), 2);
        assert_eq!(out[0].end_ns, Some(200));
    }

    #[test]
    fn implicit_instance_via_pid_without_exec() {
        let sel = Selector { pid: Some(7), ..Default::default() };
        let out = run(sel, Filter::default(), &[sock(7, 50), sock(8, 55), exit(7, 3, 60)]);
        assert_eq!(out.len(), 1);
        let i = &out[0];
        assert_eq!(i.pid, 7);
        assert_eq!(i.start_ns, None);
        assert_eq!(i.ppid, None);
        assert_eq!(i.end_ns, Some(60));
        assert_eq!(i.exit_code, Some(3));
        assert_eq!(i.events.len(), 2);
    }

    #[test]
    fn implicit_pid_comm_requires_agreeing_comm() {
        let sel = Selector { pid: Some(7), comm: Some("curl".into()), ..Default::default() };
        let out = run(sel.clone(), Filter::default(), &[sock(7, 50), dns(7, "wget", 60)]);
        assert!(out.is_empty());
        let out = run(sel, Filter::default(), &[dns(7, "curl", 60), sock(7, 70)]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].events.len(), 2);
    }

    #[test]
    fn event_filter_keeps_exec_exit_bookkeeping() {
        let filter = Filter { types: vec![EventType::SocketState], ..Default::default() };
        let out = run(
            comm_sel("grep"),
            filter,
            &[exec(10, "grep", 100), sock(10, 120), dns(10, "grep", 125), exit(10, 2, 130)],
        );
        assert_eq!(out.len(), 1);
        let i = &out[0];
        assert_eq!(i.start_ns, Some(100));
        assert_eq!(i.end_ns, Some(130));
        assert_eq!(i.exit_code, Some(2));
        assert_eq!(i.events.len(), 1);
        assert_eq!(i.events[0].event_type(), EventType::SocketState);
    }

    #[test]
    fn exec_chain_stays_in_one_instance() {
        let out = run(
            Selector { pid: Some(9), ..Default::default() },
            Filter::default(),
            &[exec(9, "sh", 100), exec(9, "grep", 110), exit(9, 0, 120)],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].comm.as_deref(), Some("grep"));
        assert_eq!(out[0].events.len(), 3);
    }

    #[test]
    fn unmatched_exec_then_matching_exec_starts_instance() {
        let out = run(
            comm_sel("grep"),
            Filter::default(),
            &[exec(9, "sh", 100), sock(9, 105), exec(9, "grep", 110), exit(9, 0, 120)],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].start_ns, Some(110));
        assert_eq!(out[0].events.len(), 2);
    }

    #[test]
    fn selector_empty_and_sorting() {
        assert!(Selector::default().is_empty());
        assert!(!comm_sel("x").is_empty());
        let out = run(
            comm_sel("grep"),
            Filter::default(),
            &[exec(2, "grep", 200), exec(1, "grep", 100)],
        );
        assert_eq!(out.iter().map(|i| i.pid).collect::<Vec<_>>(), vec![1, 2]);
    }

    #[test]
    fn render_text_layout() {
        let out = run(
            comm_sel("grep"),
            Filter::default(),
            &[exec(10, "grep", 1795107715_248_000_000), exit(10, 0, 1795107716_000_000_000)],
        );
        let mut buf = Vec::new();
        render_text(&out, &mut buf).unwrap();
        let s = String::from_utf8(buf).unwrap();
        let mut lines = s.lines();
        assert_eq!(
            lines.next().unwrap(),
            "== pid 10 ppid 1 grep /bin/grep  2026-11-19T17:01:55.248Z .. 2026-11-19T17:01:56.000Z  exit 0  5ms"
        );
        assert!(lines.next().unwrap().starts_with("  ["));
        assert!(lines.next().unwrap().starts_with("  ["));
        assert_eq!(lines.next().unwrap(), "");

        let running = run(comm_sel("grep"), Filter::default(), &[exec(10, "grep", 100)]);
        let mut buf = Vec::new();
        render_text(&running, &mut buf).unwrap();
        assert!(String::from_utf8(buf).unwrap().contains(".. running  exit ?  ?ms"));
    }
}
