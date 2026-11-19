//! Record filtering and the pid -> process info index used to join records.

use std::collections::HashMap;

use eyelid_common::{EventType, TelemetryRecord};

/// What is known about a process from its most recent exec.
#[derive(Debug, Clone, Default)]
pub struct ProcInfo {
    pub comm: String,
    pub exe_hash: Option<String>,
    pub filename: String,
}

/// Maps pid to the most recently observed exec. Entries are never removed: DNS records can
/// arrive after the exit, and pid reuse simply overwrites the entry.
#[derive(Debug, Default)]
pub struct ProcIndex {
    procs: HashMap<u32, ProcInfo>,
}

impl ProcIndex {
    pub fn observe(&mut self, rec: &TelemetryRecord) {
        if let TelemetryRecord::ProcessExec(p) = rec {
            self.procs.insert(
                p.pid,
                ProcInfo {
                    comm: p.comm.clone(),
                    exe_hash: p.exe_hash.clone(),
                    filename: p.exe_path.clone().unwrap_or_else(|| p.filename.clone()),
                },
            );
        }
    }

    pub fn get(&self, pid: u32) -> Option<&ProcInfo> {
        self.procs.get(&pid)
    }
}

/// Record selection criteria; every set criterion must hold.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Empty = all types.
    pub types: Vec<EventType>,
    pub pid: Option<u32>,
    pub comm: Option<String>,
    pub domain: Option<String>,
    pub exe_hash: Option<String>,
    pub since_ns: Option<u64>,
    pub until_ns: Option<u64>,
}

/// The pid a record is about (`pid` / `client_pid`); `None` when absent or 0 (unattributed).
pub fn record_pid(rec: &TelemetryRecord) -> Option<u32> {
    let pid = match rec {
        TelemetryRecord::ProcessExec(e) => Some(e.pid),
        TelemetryRecord::ProcessExit(e) => Some(e.pid),
        TelemetryRecord::SocketState(e) => Some(e.pid),
        TelemetryRecord::DnsQuery(e) => e.client_pid,
        TelemetryRecord::EncryptedDns(e) => Some(e.pid),
    };
    pid.filter(|&p| p != 0)
}

fn record_comm(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::ProcessExec(e) => Some(e.comm.as_str()),
        TelemetryRecord::ProcessExit(_) | TelemetryRecord::SocketState(_) => None,
        TelemetryRecord::DnsQuery(e) => e.client_comm.as_deref(),
        TelemetryRecord::EncryptedDns(e) => e.comm.as_deref(),
    }
}

fn record_domain(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::DnsQuery(e) => Some(e.domain.as_str()),
        TelemetryRecord::SocketState(e) => e.remote_domain.as_deref(),
        TelemetryRecord::EncryptedDns(e) => e.remote_domain.as_deref(),
        TelemetryRecord::ProcessExec(_) | TelemetryRecord::ProcessExit(_) => None,
    }
}

/// Case-insensitive match of `domain` against `wanted` on a label boundary.
fn domain_matches(domain: &str, wanted: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain).as_bytes();
    let wanted = wanted.strip_suffix('.').unwrap_or(wanted).as_bytes();
    if domain.len() < wanted.len() {
        return false;
    }
    let split = domain.len() - wanted.len();
    domain[split..].eq_ignore_ascii_case(wanted) && (split == 0 || domain[split - 1] == b'.')
}

fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

impl Filter {
    /// Callers must have called `procs.observe(rec)` first.
    pub fn matches(&self, rec: &TelemetryRecord, procs: &ProcIndex) -> bool {
        if !self.types.is_empty() && !self.types.contains(&rec.event_type()) {
            return false;
        }
        let ts = rec.timestamp_ns();
        if self.since_ns.is_some_and(|s| ts < s) || self.until_ns.is_some_and(|u| ts > u) {
            return false;
        }
        let pid = record_pid(rec);
        if let Some(want) = self.pid {
            let ppid_hit = matches!(rec, TelemetryRecord::ProcessExec(p) if p.ppid == want);
            if pid != Some(want) && !ppid_hit {
                return false;
            }
        }
        let info = pid.and_then(|p| procs.get(p));
        if let Some(want) = &self.comm {
            let comm = record_comm(rec).or(info.map(|i| i.comm.as_str()));
            if comm != Some(want.as_str()) {
                return false;
            }
        }
        if let Some(want) = &self.exe_hash {
            let own = match rec {
                TelemetryRecord::ProcessExec(p) => p.exe_hash.as_deref(),
                _ => None,
            };
            let hash = own.or(info.and_then(|i| i.exe_hash.as_deref()));
            if !hash.is_some_and(|h| starts_with_ignore_case(h, want)) {
                return false;
            }
        }
        if let Some(want) = &self.domain {
            if !record_domain(rec).is_some_and(|d| domain_matches(d, want)) {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::{parse_line, Line};

    fn rec(json: &str) -> TelemetryRecord {
        match parse_line(json) {
            Some(Line::Record(r)) => r,
            other => panic!("not a record: {other:?}"),
        }
    }

    fn dns(domain: &str) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"dns_query","data":{{"client_addr":"127.0.0.1:1","domain":"{domain}","qtype":1,"action":"observed","latency_us":1,"timestamp_ns":100}}}}"#
        ))
    }

    fn exec(pid: u32, ppid: u32, comm: &str, hash: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exec","data":{{"pid":{pid},"ppid":{ppid},"uid":0,"gid":0,"comm":"{comm}","filename":"/bin/{comm}","exe_hash":"{hash}","timestamp_ns":{ts}}}}}"#
        ))
    }

    fn exit(pid: u32, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exit","data":{{"pid":{pid},"exit_code":0,"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn domain_filter(d: &str) -> Filter {
        Filter { domain: Some(d.into()), ..Default::default() }
    }

    #[test]
    fn domain_label_boundary() {
        let procs = ProcIndex::default();
        let f = domain_filter("example.com");
        assert!(f.matches(&dns("example.com"), &procs));
        assert!(f.matches(&dns("a.example.com"), &procs));
        assert!(f.matches(&dns("A.Example.COM."), &procs));
        assert!(!f.matches(&dns("badexample.com"), &procs));
        assert!(!f.matches(&dns("example.org"), &procs));
        assert!(!f.matches(&dns("com"), &procs));
        let f = domain_filter("Example.com.");
        assert!(f.matches(&dns("www.example.com"), &procs));
    }

    #[test]
    fn domain_requires_domain_field() {
        let procs = ProcIndex::default();
        let f = domain_filter("example.com");
        assert!(!f.matches(&exit(5, 10), &procs));
        let sock = rec(
            r#"{"event_type":"socket_state","data":{"pid":7,"protocol":6,"family":2,"saddr":"10.0.0.1","daddr":"1.2.3.4","sport":1,"dport":443,"old_state":2,"new_state":1,"timestamp_ns":5,"remote_domain":"api.example.com"}}"#,
        );
        assert!(f.matches(&sock, &procs));
    }

    #[test]
    fn comm_joins_via_proc_index() {
        let mut procs = ProcIndex::default();
        let e = exec(42, 1, "grep", "abcdef", 10);
        procs.observe(&e);
        let x = exit(42, 20);
        procs.observe(&x);
        let f = Filter { comm: Some("grep".into()), ..Default::default() };
        assert!(f.matches(&e, &procs));
        assert!(f.matches(&x, &procs));
        assert!(!f.matches(&exit(43, 20), &procs));
        let f = Filter { comm: Some("sed".into()), ..Default::default() };
        assert!(!f.matches(&x, &procs));
    }

    #[test]
    fn exe_hash_prefix_case_insensitive() {
        let mut procs = ProcIndex::default();
        let e = exec(42, 1, "grep", "ABCDEF0123", 10);
        procs.observe(&e);
        let f = Filter { exe_hash: Some("abcd".into()), ..Default::default() };
        assert!(f.matches(&e, &procs));
        assert!(f.matches(&exit(42, 20), &procs));
        let f = Filter { exe_hash: Some("ffff".into()), ..Default::default() };
        assert!(!f.matches(&e, &procs));
    }

    #[test]
    fn pid_ppid_types_and_time() {
        let mut procs = ProcIndex::default();
        let e = exec(42, 7, "grep", "ab", 100);
        procs.observe(&e);
        let by_pid = Filter { pid: Some(42), ..Default::default() };
        let by_ppid = Filter { pid: Some(7), ..Default::default() };
        assert!(by_pid.matches(&e, &procs));
        assert!(by_ppid.matches(&e, &procs));
        assert!(!by_ppid.matches(&exit(42, 200), &procs));
        let f = Filter { types: vec![EventType::ProcessExit], ..Default::default() };
        assert!(!f.matches(&e, &procs));
        assert!(f.matches(&exit(42, 200), &procs));
        let f = Filter { since_ns: Some(100), until_ns: Some(150), ..Default::default() };
        assert!(f.matches(&e, &procs));
        assert!(!f.matches(&exit(42, 200), &procs));
        assert!(!Filter { since_ns: Some(101), ..Default::default() }.matches(&e, &procs));
    }

    #[test]
    fn record_pid_ignores_zero() {
        let sock = rec(
            r#"{"event_type":"socket_state","data":{"pid":0,"protocol":6,"family":2,"saddr":"10.0.0.1","daddr":"1.2.3.4","sport":1,"dport":443,"old_state":2,"new_state":1,"timestamp_ns":5}}"#,
        );
        assert_eq!(record_pid(&sock), None);
        assert_eq!(record_pid(&dns("a.com")), None);
        assert_eq!(record_pid(&exit(9, 1)), Some(9));
    }
}
