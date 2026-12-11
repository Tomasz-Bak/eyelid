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

/// Cheap pre-filter: does `line` textually carry `"event_type":"<kind>"` (with or without the
/// space after the colon)? Callers still parse the JSON where the exact shape matters.
fn is_tagged(line: &str, kind: &str) -> bool {
    const KEY: &str = "\"event_type\":";
    line.match_indices(KEY).any(|(at, _)| {
        let rest = &line[at + KEY.len()..];
        let rest = rest.strip_prefix(' ').unwrap_or(rest);
        rest.strip_prefix('"')
            .and_then(|r| r.strip_prefix(kind))
            .is_some_and(|r| r.starts_with('"'))
    })
}

/// Extracts the message of a daemon `{"event_type":"notice"}` line, if `line` is one.
fn parse_notice(line: &str) -> Option<String> {
    if !is_tagged(line, "notice") {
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
    if !KINDS.iter().any(|k| is_tagged(line, k)) {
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
                if is_tagged(trimmed_end, "reload") {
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
