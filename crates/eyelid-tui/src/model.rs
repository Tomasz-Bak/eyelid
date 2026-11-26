use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use eyelid_common::proto::{TCP_CLOSE, TCP_ESTABLISHED};
use eyelid_common::{DnsEvent, TelemetryRecord};

pub const MAX_PROCS: usize = 32_768;
pub const MAX_CONNS: usize = 16_384;
pub const MAX_DNS_RECENT: usize = 1_000;
pub const MAX_DOMAINS: usize = 4_096;
pub const MAX_EVENTS: usize = 5_000;

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub filename: String,
    pub exe_hash: Option<String>,
    pub exe_path: Option<String>,
    pub started_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub protocol: u8,
    pub saddr: IpAddr,
    pub sport: u16,
    pub daddr: IpAddr,
    pub dport: u16,
}

#[derive(Debug, Clone)]
pub struct Conn {
    pub key: ConnKey,
    pub pid: u32,
    pub since_ns: u64,
    pub remote_domain: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DomainStat {
    pub domain: String,
    pub queries: u64,
    pub listed: u64,
    pub last_ns: u64,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counters {
    pub exec: u64,
    pub exit: u64,
    pub socket: u64,
    pub dns: u64,
    pub dns_listed: u64,
    pub encrypted_dns: u64,
    pub reloads: u64,
    pub skipped: u64,
}

#[derive(Debug, Default)]
pub struct Model {
    pub procs: HashMap<u32, Proc>,
    pub conns: HashMap<ConnKey, Conn>,
    /// Index of `conns` keys by owning PID. Invariant: a key is in `conns` iff it is in
    /// `pid_conns[conn.pid]`. Mutate both only through `insert_conn`/`remove_conn`/`remove_pid_conns`.
    pub pid_conns: HashMap<u32, Vec<ConnKey>>,
    pub dns_recent: VecDeque<DnsEvent>, // newest at back
    pub domains: HashMap<String, DomainStat>,
    pub events: VecDeque<TelemetryRecord>, // newest at back
    pub counters: Counters,
    /// Latest operator notice from the daemon (e.g. the exe helper was lost), shown in the header.
    pub notice: Option<String>,
}

/// Removes and returns the entry with the smallest `age` when inserting `incoming` would
/// exceed `cap`; returns `None` when no eviction was needed.
fn evict_oldest<K: Clone + Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    incoming: &K,
    cap: usize,
    age: impl Fn(&V) -> u64,
) -> Option<V> {
    if map.contains_key(incoming) || map.len() < cap {
        return None;
    }
    let oldest_key = map.iter().min_by_key(|(_, v)| age(v)).map(|(k, _)| k.clone())?;
    map.remove(&oldest_key)
}

/// Extracts the message of a daemon `{"event_type":"notice"}` line, if `line` is one.
fn parse_notice(line: &str) -> Option<String> {
    if !(line.contains("\"event_type\":\"notice\"") || line.contains(r#""event_type": "notice""#)) {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    value.get("message")?.as_str().map(str::to_owned)
}

/// Header message for a daemon `{"event_type":"log_tamper"}` line, if `line` is one with the
/// expected shape: `log tamper: <ops joined by ,> by pid <pid> (<comm or ?>)`. A line missing
/// `pid`, with an empty or non-string-array `ops`, or with a non-string `comm` is malformed.
fn parse_log_tamper(line: &str) -> Option<String> {
    if !line.contains("log_tamper") {
        return None;
    }
    let value: serde_json::Value = serde_json::from_str(line).ok()?;
    if value.get("event_type")?.as_str()? != "log_tamper" {
        return None;
    }
    let pid = value.get("pid")?.as_u64()?;
    let ops = value.get("ops")?.as_array()?;
    if ops.is_empty() {
        return None;
    }
    let ops = ops.iter().map(|op| op.as_str()).collect::<Option<Vec<_>>>()?;
    let comm = match value.get("comm") {
        None => "?",
        Some(c) => c.as_str()?,
    };
    Some(format!("log tamper: {} by pid {pid} ({comm})", ops.join(",")))
}

/// True for the daemon's `{"event_type":"boot"}` / `"shutdown"` / `"heartbeat"` lifecycle
/// markers. They carry nothing the dashboard shows, so they are ignored (not counted as skipped).
fn is_lifecycle_line(line: &str) -> bool {
    const KINDS: [&str; 3] = ["boot", "shutdown", "heartbeat"];
    let tagged = |kind: &str| {
        line.contains(&format!("\"event_type\":\"{kind}\""))
            || line.contains(&format!("\"event_type\": \"{kind}\""))
    };
    if !KINDS.iter().any(|k| tagged(k)) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v.get("event_type").and_then(|t| t.as_str()).map(|t| KINDS.contains(&t)))
        .unwrap_or(false)
}

impl Model {
    pub fn new() -> Self {
        Self::default()
    }

    fn unindex_conn(&mut self, pid: u32, key: &ConnKey) {
        if let Some(keys) = self.pid_conns.get_mut(&pid) {
            if let Some(i) = keys.iter().position(|k| k == key) {
                keys.swap_remove(i);
            }
            if keys.is_empty() {
                self.pid_conns.remove(&pid);
            }
        }
    }

    /// Inserts a connection, evicting the oldest at capacity, and keeps `pid_conns` in sync.
    fn insert_conn(&mut self, conn: Conn) {
        let key = conn.key;
        let pid = conn.pid;
        if let Some(evicted) = evict_oldest(&mut self.conns, &key, MAX_CONNS, |c| c.since_ns) {
            self.unindex_conn(evicted.pid, &evicted.key);
        }
        if let Some(old) = self.conns.insert(key, conn) {
            self.unindex_conn(old.pid, &key);
        }
        self.pid_conns.entry(pid).or_default().push(key);
    }

    fn remove_conn(&mut self, key: &ConnKey) {
        if let Some(c) = self.conns.remove(key) {
            self.unindex_conn(c.pid, key);
        }
    }

    /// Drops every connection owned by `pid` in O(that pid's connections).
    fn remove_pid_conns(&mut self, pid: u32) {
        if let Some(keys) = self.pid_conns.remove(&pid) {
            for key in keys {
                self.conns.remove(&key);
            }
        }
    }

    /// Records (or refreshes) the process table entry for an exec, evicting the oldest at capacity.
    fn insert_proc(&mut self, e: &eyelid_common::ProcessEvent) {
        evict_oldest(&mut self.procs, &e.pid, MAX_PROCS, |p| p.started_ns);
        self.procs.insert(
            e.pid,
            Proc {
                pid: e.pid,
                ppid: e.ppid,
                uid: e.uid,
                comm: e.comm.clone(),
                filename: e.filename.clone(),
                exe_hash: e.exe_hash.clone(),
                exe_path: e.exe_path.clone(),
                started_ns: e.timestamp_ns,
            },
        );
    }

    pub fn total_events(&self) -> u64 {
        self.counters.exec
            + self.counters.exit
            + self.counters.socket
            + self.counters.dns
            + self.counters.encrypted_dns
    }

    pub fn ingest_line(&mut self, line: &str) {
        let trimmed_end = line.trim_end_matches(|c: char| c == '\r' || c.is_whitespace());
        if trimmed_end.trim().is_empty() {
            return;
        }
        match serde_json::from_str::<TelemetryRecord>(trimmed_end) {
            Ok(rec) => self.apply(rec),
            Err(_) => {
                if trimmed_end.contains("\"event_type\":\"reload\"")
                    || trimmed_end.contains(r#""event_type": "reload""#)
                {
                    self.counters.reloads += 1;
                } else if is_lifecycle_line(trimmed_end) {
                    // Daemon boot/shutdown/heartbeat markers: nothing to show, and not a parse error.
                } else if let Some(message) = parse_notice(trimmed_end).or_else(|| parse_log_tamper(trimmed_end)) {
                    self.notice = Some(message);
                } else {
                    self.counters.skipped += 1;
                }
            }
        }
    }

    pub fn apply(&mut self, rec: TelemetryRecord) {
        match &rec {
            TelemetryRecord::ProcessExec(e) if e.snapshot => {
                // A boot-time `/proc` snapshot entry: the process table needs it, but it is
                // not a live exec, so it stays out of the exec counter (and thereby the event
                // rate) and out of the event feed (a few hundred rows would flood it).
                self.insert_proc(e);
                return;
            }
            TelemetryRecord::ProcessExec(e) => {
                self.counters.exec += 1;
                self.insert_proc(e);
            }
            TelemetryRecord::ProcessExit(e) => {
                self.counters.exit += 1;
                self.procs.remove(&e.pid);
                self.remove_pid_conns(e.pid);
            }
            TelemetryRecord::SocketState(s) => {
                self.counters.socket += 1;
                let key = ConnKey {
                    protocol: s.protocol,
                    saddr: s.saddr,
                    sport: s.sport,
                    daddr: s.daddr,
                    dport: s.dport,
                };
                if s.new_state == TCP_ESTABLISHED {
                    self.insert_conn(Conn {
                        key,
                        pid: s.pid,
                        since_ns: s.timestamp_ns,
                        remote_domain: s.remote_domain.clone(),
                    });
                } else if s.old_state == TCP_ESTABLISHED || s.new_state == TCP_CLOSE {
                    self.remove_conn(&key);
                }
            }
            TelemetryRecord::DnsQuery(d) => {
                self.counters.dns += 1;
                let is_listed = d.action.is_listed();
                if is_listed {
                    self.counters.dns_listed += 1;
                }
                self.dns_recent.push_back(d.clone());
                if self.dns_recent.len() > MAX_DNS_RECENT {
                    self.dns_recent.pop_front();
                }
                evict_oldest(&mut self.domains, &d.domain, MAX_DOMAINS, |ds| ds.last_ns);
                let entry = self
                    .domains
                    .entry(d.domain.clone())
                    .or_insert_with(|| DomainStat {
                        domain: d.domain.clone(),
                        queries: 0,
                        listed: 0,
                        last_ns: d.timestamp_ns,
                    });
                entry.queries += 1;
                if is_listed {
                    entry.listed += 1;
                }
                entry.last_ns = d.timestamp_ns;
            }
            TelemetryRecord::EncryptedDns(_) => {
                self.counters.encrypted_dns += 1;
            }
        }
        self.events.push_back(rec);
        if self.events.len() > MAX_EVENTS {
            self.events.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::proto::{TCP_CLOSE, TCP_ESTABLISHED};
    use eyelid_common::{DnsAction, ProcessEvent, ProcessExitEvent, SocketEvent};

    #[test]
    fn test_exec_exit_removes_process_and_its_connections() {
        let mut model = Model::new();

        // exec pid 10
        let exec_rec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "curl".to_string(),
            filename: "/usr/bin/curl".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000,
        });
        model.apply(exec_rec);

        // ESTABLISHED socket pid 10
        let sock_rec = TelemetryRecord::SocketState(SocketEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 40000,
            dport: 443,
            old_state: 2,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_500,
            remote_domain: None,
        });
        model.apply(sock_rec);

        assert_eq!(model.procs.len(), 1);
        assert_eq!(model.conns.len(), 1);

        // exit pid 10
        let exit_rec = TelemetryRecord::ProcessExit(ProcessExitEvent::new(10, 0, 2_000));
        model.apply(exit_rec);

        assert!(model.procs.is_empty());
        assert!(model.conns.is_empty());
        assert_eq!(model.counters.exec, 1);
        assert_eq!(model.counters.exit, 1);
        assert_eq!(model.counters.socket, 1);
        assert_eq!(model.total_events(), 3);
    }

    #[test]
    fn test_connections_keyed_by_five_tuple() {
        let mut model = Model::new();

        let s1 = TelemetryRecord::SocketState(SocketEvent {
            pid: 0,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "10.0.0.2".parse().unwrap(),
            sport: 443,
            dport: 50001,
            old_state: 3,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_000,
            remote_domain: None,
        });
        let s2 = TelemetryRecord::SocketState(SocketEvent {
            pid: 0,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "10.0.0.3".parse().unwrap(),
            sport: 443,
            dport: 50002,
            old_state: 3,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_001,
            remote_domain: None,
        });

        model.apply(s1);
        model.apply(s2);

        assert_eq!(model.conns.len(), 2);
    }

    #[test]
    fn test_connection_removed_when_leaving_established() {
        let mut model = Model::new();

        // 1. One connection gets old 1 -> new 4; it is removed.
        let c1_est = TelemetryRecord::SocketState(SocketEvent {
            pid: 100,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 30000,
            dport: 80,
            old_state: 2,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_000,
            remote_domain: None,
        });
        model.apply(c1_est);
        assert_eq!(model.conns.len(), 1);

        let c1_fin = TelemetryRecord::SocketState(SocketEvent {
            pid: 100,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 30000,
            dport: 80,
            old_state: TCP_ESTABLISHED,
            new_state: 4,
            timestamp_ns: 1_100,
            remote_domain: None,
        });
        model.apply(c1_fin);
        assert_eq!(model.conns.len(), 0);

        // 2. Another gets old 2 -> new 7; it was never inserted and stays absent.
        let c2_close = TelemetryRecord::SocketState(SocketEvent {
            pid: 200,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.2".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 30001,
            dport: 80,
            old_state: 2,
            new_state: TCP_CLOSE,
            timestamp_ns: 1_200,
            remote_domain: None,
        });
        model.apply(c2_close);
        assert_eq!(model.conns.len(), 0);

        // 3. A third is ESTABLISHED and then old 8 -> new 7 (CLOSE); it is removed.
        let c3_est = TelemetryRecord::SocketState(SocketEvent {
            pid: 300,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.3".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 30002,
            dport: 80,
            old_state: 2,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_300,
            remote_domain: None,
        });
        model.apply(c3_est);
        assert_eq!(model.conns.len(), 1);

        let c3_close = TelemetryRecord::SocketState(SocketEvent {
            pid: 300,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.3".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 30002,
            dport: 80,
            old_state: 8,
            new_state: TCP_CLOSE,
            timestamp_ns: 1_400,
            remote_domain: None,
        });
        model.apply(c3_close);
        assert_eq!(model.conns.len(), 0);
    }

    #[test]
    fn test_dns_stats_and_recent_cap() {
        let mut model = Model::new();

        let d1 = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:40000".parse().unwrap(),
            server_addr: None,
            client_pid: Some(10),
            client_comm: Some("app".to_string()),
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 50,
            timestamp_ns: 1_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });
        let d2 = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:40001".parse().unwrap(),
            server_addr: None,
            client_pid: Some(10),
            client_comm: Some("app".to_string()),
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 40,
            timestamp_ns: 1_050,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });
        let d3 = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:40002".parse().unwrap(),
            server_addr: None,
            client_pid: Some(10),
            client_comm: Some("app".to_string()),
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Listed,
            rcode: Some(0),
            latency_us: 10,
            timestamp_ns: 1_100,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });

        model.apply(d1);
        model.apply(d2);
        model.apply(d3);

        let stat = model.domains.get("example.com").expect("domain stat exists");
        assert_eq!(stat.queries, 3);
        assert_eq!(stat.listed, 1);
        assert_eq!(stat.last_ns, 1_100);
        assert_eq!(model.counters.dns, 3);
        assert_eq!(model.counters.dns_listed, 1);
        assert_eq!(model.dns_recent.len(), 3);

        // Push MAX_DNS_RECENT + 5 more
        for i in 0..(MAX_DNS_RECENT + 5) {
            let d = TelemetryRecord::DnsQuery(DnsEvent {
                client_addr: "127.0.0.1:40000".parse().unwrap(),
                server_addr: None,
                client_pid: Some(10),
                client_comm: Some("app".to_string()),
                domain: format!("sub{}.example.org", i),
                qtype: 1,
                action: DnsAction::Observed,
                rcode: Some(0),
                latency_us: 10,
                timestamp_ns: 2_000 + i as u64,
                answers: Vec::new(),
                truncated: false,
                unsolicited: false,
            });
            model.apply(d);
        }

        assert_eq!(model.dns_recent.len(), MAX_DNS_RECENT);
    }

    #[test]
    fn test_ingest_line_classifies_reload_skipped_and_blank() {
        let mut model = Model::new();

        // 1. A serialized exec record
        let exec_rec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 42,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "init".to_string(),
            filename: "/sbin/init".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 100,
        });
        let exec_json = serde_json::to_string(&exec_rec).expect("serialize exec");
        model.ingest_line(&exec_json);
        assert_eq!(model.counters.exec, 1);

        // 2. The reload line from Context
        let reload_line = r#"{"event_type":"reload","status":"success","rules":3,"path":"/etc/eyelid/blocklist.txt","elapsed_ms":0}"#;
        model.ingest_line(reload_line);
        assert_eq!(model.counters.reloads, 1);

        // 3. "not json"
        model.ingest_line("not json");
        assert_eq!(model.counters.skipped, 1);

        // 4. "" and "   "
        let counters_snapshot = model.counters.clone();
        model.ingest_line("");
        model.ingest_line("   ");
        model.ingest_line("\r\n");
        assert_eq!(model.counters, counters_snapshot);
    }

    #[test]
    fn test_process_cap_evicts_oldest() {
        let mut model = Model::new();

        for i in 0..MAX_PROCS {
            let e = TelemetryRecord::ProcessExec(ProcessEvent {
                pid: i as u32,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: "p".to_string(),
                filename: "/bin/p".to_string(),
                exe_hash: None,
                exe_path: None,
                snapshot: false,
                timestamp_ns: (i + 1) as u64,
            });
            model.apply(e);
        }
        assert_eq!(model.procs.len(), MAX_PROCS);
        assert!(model.procs.contains_key(&0));

        // Insert pid 999_999 with ts 10^12
        let e_new = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 999_999,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "new".to_string(),
            filename: "/bin/new".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000_000,
        });
        model.apply(e_new);

        assert_eq!(model.procs.len(), MAX_PROCS);
        assert!(!model.procs.contains_key(&0));
        assert!(model.procs.contains_key(&999_999));
    }

    #[test]
    fn test_established_conn_keeps_remote_domain() {
        let mut model = Model::new();
        let s = TelemetryRecord::SocketState(SocketEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "93.184.215.14".parse().unwrap(),
            sport: 40000,
            dport: 443,
            old_state: 2,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: 1_500,
            remote_domain: Some("example.com".to_string()),
        });
        model.apply(s);
        assert_eq!(model.conns.len(), 1);
        let conn = model.conns.values().next().expect("conn exists");
        assert_eq!(conn.remote_domain, Some("example.com".to_string()));
    }

    #[test]
    fn test_caps_bound_conns_domains_events() {
        let mut model = Model::new();

        for i in 0..=MAX_CONNS {
            let sport = (i + 1) as u16;
            let pid = (i + 1) as u32;
            let s = TelemetryRecord::SocketState(SocketEvent {
                pid,
                protocol: 6,
                family: 2,
                saddr: IpAddr::from([10, 0, 0, 1]),
                daddr: IpAddr::from([1, 1, 1, 1]),
                sport,
                dport: 443,
                old_state: 2,
                new_state: TCP_ESTABLISHED,
                timestamp_ns: (i + 1) as u64,
                remote_domain: None,
            });
            model.apply(s);
        }

        assert!(model.conns.len() <= MAX_CONNS);
        assert_eq!(
            model.pid_conns.values().map(Vec::len).sum::<usize>(),
            model.conns.len(),
            "pid index must track evictions"
        );
        let last_conn_key = ConnKey {
            protocol: 6,
            saddr: IpAddr::from([10, 0, 0, 1]),
            sport: (MAX_CONNS + 1) as u16,
            daddr: IpAddr::from([1, 1, 1, 1]),
            dport: 443,
        };
        assert!(
            model.conns.contains_key(&last_conn_key),
            "last inserted connection must be present"
        );

        for j in 0..=MAX_DOMAINS {
            let domain = format!("domain{}.example", j);
            let d = TelemetryRecord::DnsQuery(DnsEvent {
                client_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 53000)),
                server_addr: None,
                client_pid: None,
                client_comm: None,
                domain,
                qtype: 1,
                action: DnsAction::Observed,
                rcode: Some(0),
                latency_us: 10,
                timestamp_ns: (MAX_CONNS + 1 + j + 1) as u64,
                answers: Vec::new(),
                truncated: false,
                unsolicited: false,
            });
            model.apply(d);
        }

        assert!(model.domains.len() <= MAX_DOMAINS);
        let last_domain = format!("domain{}.example", MAX_DOMAINS);
        assert!(
            model.domains.contains_key(&last_domain),
            "last inserted domain must be present"
        );

        assert_eq!(model.events.len(), MAX_EVENTS);
        let front_ts = match model.events.front().expect("events front") {
            TelemetryRecord::ProcessExec(e) => e.timestamp_ns,
            TelemetryRecord::ProcessExit(e) => e.timestamp_ns,
            TelemetryRecord::SocketState(s) => s.timestamp_ns,
            TelemetryRecord::DnsQuery(d) => d.timestamp_ns,
            TelemetryRecord::EncryptedDns(e) => e.timestamp_ns,
        };
        assert!(
            front_ts > 1,
            "oldest event (timestamp 1) must have been evicted, found front timestamp {front_ts}"
        );
    }

    #[test]
    fn test_total_events_includes_dns() {
        let mut model = Model::new();
        model.counters.exec = 10;
        model.counters.exit = 5;
        model.counters.socket = 3;
        model.counters.dns = 7;
        model.counters.encrypted_dns = 2;
        assert_eq!(model.total_events(), 27);
    }

    #[test]
    fn test_dns_listed_counter_distinguishes_observed_and_malformed() {
        let mut model = Model::new();
        let make_dns = |domain: &str, action: DnsAction| {
            TelemetryRecord::DnsQuery(DnsEvent {
                client_addr: "127.0.0.1:53000".parse().unwrap(),
                server_addr: None,
                client_pid: None,
                client_comm: None,
                domain: domain.to_string(),
                qtype: 1,
                action,
                rcode: Some(0),
                latency_us: 10,
                timestamp_ns: 1_000,
                answers: Vec::new(),
                truncated: false,
                unsolicited: false,
            })
        };
        model.apply(make_dns("seen.com", DnsAction::Observed));
        model.apply(make_dns("seen.com", DnsAction::Observed));
        model.apply(make_dns("tracker.com", DnsAction::Listed));
        model.apply(make_dns("<malformed>", DnsAction::Malformed));

        assert_eq!(model.counters.dns, 4);
        assert_eq!(model.counters.dns_listed, 1);
        assert_eq!(model.domains.get("seen.com").unwrap().listed, 0);
        assert_eq!(model.domains.get("tracker.com").unwrap().listed, 1);
        assert_eq!(model.domains.get("<malformed>").unwrap().listed, 0);
    }

    #[test]
    fn test_events_ring_buffer_exact_capacity() {
        let mut model = Model::new();
        for i in 0..MAX_EVENTS {
            let rec = TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid: i as u32 + 1,
                exit_code: 0,
                duration_ms: Some(100),
                timestamp_ns: i as u64 + 1,
            });
            model.apply(rec);
        }
        assert_eq!(model.events.len(), MAX_EVENTS);

        let extra = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: MAX_EVENTS as u32 + 1,
            exit_code: 0,
            duration_ms: Some(100),
            timestamp_ns: MAX_EVENTS as u64 + 1,
        });
        model.apply(extra);
        assert_eq!(model.events.len(), MAX_EVENTS);
        if let Some(TelemetryRecord::ProcessExit(first)) = model.events.front() {
            assert_eq!(first.pid, 2, "pid 1 must have been evicted from front");
        } else {
            panic!("expected ProcessExit at front");
        }
    }

    fn established(pid: u32, sport: u16, ts: u64) -> TelemetryRecord {
        TelemetryRecord::SocketState(SocketEvent {
            pid,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport,
            dport: 443,
            old_state: 2,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: ts,
            remote_domain: None,
        })
    }

    #[test]
    fn test_exit_removes_only_that_pids_connections() {
        let mut model = Model::new();
        model.apply(established(10, 40000, 1));
        model.apply(established(10, 40001, 2));
        model.apply(established(20, 40002, 3));
        assert_eq!(model.pid_conns.get(&10).map(Vec::len), Some(2));

        model.apply(TelemetryRecord::ProcessExit(ProcessExitEvent::new(10, 0, 4)));

        assert_eq!(model.conns.len(), 1);
        assert!(model.conns.values().all(|c| c.pid == 20));
        assert!(!model.pid_conns.contains_key(&10));
        assert_eq!(model.pid_conns.get(&20).map(Vec::len), Some(1));
    }

    #[test]
    fn test_reestablished_tuple_moves_to_new_owner() {
        let mut model = Model::new();
        model.apply(established(10, 40000, 1));
        model.apply(established(20, 40000, 2)); // same five-tuple, new owner

        assert_eq!(model.conns.len(), 1);
        assert!(!model.pid_conns.contains_key(&10));
        assert_eq!(model.pid_conns.get(&20).map(Vec::len), Some(1));

        // Exit of the old owner must not drop the connection now owned by pid 20.
        model.apply(TelemetryRecord::ProcessExit(ProcessExitEvent::new(10, 0, 3)));
        assert_eq!(model.conns.len(), 1);
    }

    #[test]
    fn test_close_unindexes_connection() {
        let mut model = Model::new();
        model.apply(established(10, 40000, 1));
        let close = TelemetryRecord::SocketState(SocketEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "1.1.1.1".parse().unwrap(),
            sport: 40000,
            dport: 443,
            old_state: TCP_ESTABLISHED,
            new_state: TCP_CLOSE,
            timestamp_ns: 2,
            remote_domain: None,
        });
        model.apply(close);
        assert!(model.conns.is_empty());
        assert!(model.pid_conns.is_empty());
    }

    #[test]
    fn test_notice_line_sets_notice_and_is_not_skipped() {
        let mut model = Model::new();
        model.ingest_line(r#"{"event_type":"notice","level":"warning","message":"exe helper lost"}"#);
        assert_eq!(model.notice.as_deref(), Some("exe helper lost"));
        assert_eq!(model.counters.skipped, 0);

        // Whitespace variant, as emitted by other JSON writers.
        model.ingest_line(r#"{"event_type": "notice", "message": "second"}"#);
        assert_eq!(model.notice.as_deref(), Some("second"));

        // A notice without a string message is garbage, not a notice.
        model.ingest_line(r#"{"event_type":"notice","message":7}"#);
        assert_eq!(model.notice.as_deref(), Some("second"));
        assert_eq!(model.counters.skipped, 1);
    }

    #[test]
    fn test_encrypted_dns_records_are_counted_and_listed_in_events() {
        let mut model = Model::new();
        let rec = TelemetryRecord::EncryptedDns(eyelid_common::EncryptedDnsEvent {
            pid: 7,
            comm: Some("stubby".into()),
            kind: eyelid_common::EncryptedDnsKind::Dot,
            protocol: 6,
            daddr: "9.9.9.9".parse().unwrap(),
            dport: 853,
            basis: "port".into(),
            remote_domain: None,
            timestamp_ns: 1,
        });
        model.ingest_line(&serde_json::to_string(&rec).unwrap());
        assert_eq!(model.counters.encrypted_dns, 1);
        assert_eq!(model.counters.dns, 0, "encrypted DNS is not a parsed query");
        assert_eq!(model.counters.skipped, 0);
        assert_eq!(model.total_events(), 1);
        assert_eq!(model.events.len(), 1);
        assert!(model.dns_recent.is_empty());
    }

    #[test]
    fn test_legacy_resolver_change_lines_are_skipped() {
        let mut model = Model::new();
        model.ingest_line(r#"{"event_type":"resolver_change","timestamp_ns":1,"action":"reverted","found":[],"wrote":[]}"#);
        assert_eq!(model.counters.skipped, 1);
        assert_eq!(model.notice, None);
    }

    #[test]
    fn test_boot_and_shutdown_lines_are_ignored_not_skipped() {
        let mut model = Model::new();
        model.ingest_line(r#"{"event_type":"boot","timestamp_ns":5,"boot_id":"b","boot_time_ns":1,"daemon_pid":9,"version":"0.1.0","bpf":true,"observe":true}"#);
        model.ingest_line(r#"{"event_type": "shutdown", "timestamp_ns": 6, "boot_id": "b"}"#);
        assert_eq!(model.counters, Counters::default());
        assert_eq!(model.notice, None);
        assert!(model.events.is_empty());
        // A notice whose message merely mentions the word is still a notice.
        model.ingest_line(r#"{"event_type":"notice","message":"\"event_type\":\"boot\""}"#);
        assert_eq!(model.counters.skipped, 0);
        assert!(model.notice.is_some());
        // An unknown type that is not boot/shutdown is still skipped.
        model.ingest_line(r#"{"event_type":"bootleg"}"#);
        assert_eq!(model.counters.skipped, 1);
    }

    #[test]
    fn test_heartbeat_lines_are_ignored_not_skipped() {
        let mut model = Model::new();
        model.ingest_line(r#"{"event_type":"heartbeat","timestamp_ns":7,"boot_id":"b","seq":1}"#);
        model.ingest_line(r#"{"event_type": "heartbeat", "timestamp_ns": 8, "seq": 2}"#);
        assert_eq!(model.counters, Counters::default());
        assert_eq!(model.notice, None);
        assert!(model.events.is_empty());
        // A notice mentioning heartbeat is still a notice, and a lookalike type is skipped.
        model.ingest_line(r#"{"event_type":"notice","message":"\"event_type\":\"heartbeat\""}"#);
        assert_eq!(model.counters.skipped, 0);
        assert!(model.notice.is_some());
        model.ingest_line(r#"{"event_type":"heartbeats"}"#);
        assert_eq!(model.counters.skipped, 1);
    }

    #[test]
    fn test_log_tamper_line_sets_notice_and_malformed_shapes_are_skipped() {
        let mut model = Model::new();
        model.ingest_line(
            r#"{"event_type":"log_tamper","timestamp_ns":1,"pid":812,"comm":"chattr","ops":["attrib","move_self"],"path":"/var/log/eyelid/eyelidd.ndjson"}"#,
        );
        assert_eq!(model.notice.as_deref(), Some("log tamper: attrib,move_self by pid 812 (chattr)"));
        assert_eq!(model.counters, Counters::default());
        // comm omitted: question mark; the overflow form has pid 0.
        model.ingest_line(r#"{"event_type": "log_tamper", "pid": 0, "ops": ["overflow"]}"#);
        assert_eq!(model.notice.as_deref(), Some("log tamper: overflow by pid 0 (?)"));
        // Hostile comm stays inert text in the message.
        model.ingest_line(r#"{"event_type":"log_tamper","pid":5,"comm":"a\"b\n\u001b[2J","ops":["close_write"]}"#);
        assert_eq!(model.notice.as_deref(), Some("log tamper: close_write by pid 5 (a\"b\n\u{1b}[2J)"));
        let before = model.notice.clone();
        assert_eq!(model.counters.skipped, 0);
        // Malformed shapes: no pid, bad pid, no/empty/mistyped ops, mistyped comm, wrong type.
        for bad in [
            r#"{"event_type":"log_tamper","ops":["attrib"]}"#,
            r#"{"event_type":"log_tamper","pid":"7","ops":["attrib"]}"#,
            r#"{"event_type":"log_tamper","pid":7}"#,
            r#"{"event_type":"log_tamper","pid":7,"ops":[]}"#,
            r#"{"event_type":"log_tamper","pid":7,"ops":"attrib"}"#,
            r#"{"event_type":"log_tamper","pid":7,"ops":[1]}"#,
            r#"{"event_type":"log_tamper","pid":7,"ops":["attrib"],"comm":9}"#,
            r#"{"event_type":"log_tamper","pid":-1,"ops":["attrib"]}"#,
            r#"{"event_type":"log_tamper""#,
            r#"{"event_type":"log_tampered","pid":7,"ops":["attrib"]}"#,
        ] {
            model.ingest_line(bad);
        }
        assert_eq!(model.notice, before);
        assert_eq!(model.counters.skipped, 10);
    }

    #[test]
    fn test_snapshot_exec_fills_process_table_without_inflating_counters() {
        let mut model = Model::new();
        let exec = |pid: u32, snapshot: bool| {
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid,
                ppid: 1,
                uid: 0,
                gid: 0,
                comm: "sshd".to_string(),
                filename: "/usr/bin/sshd".to_string(),
                exe_hash: None,
                exe_path: None,
                snapshot,
                timestamp_ns: 10,
            })
        };
        model.ingest_line(&serde_json::to_string(&exec(5, true)).unwrap());
        assert!(model.procs.contains_key(&5));
        assert_eq!(model.counters.exec, 0);
        assert_eq!(model.total_events(), 0);
        assert!(model.events.is_empty());
        assert_eq!(model.counters.skipped, 0);

        model.ingest_line(&serde_json::to_string(&exec(6, false)).unwrap());
        assert_eq!(model.counters.exec, 1);
        assert_eq!(model.events.len(), 1);
        assert_eq!(model.procs.len(), 2);
    }
}
