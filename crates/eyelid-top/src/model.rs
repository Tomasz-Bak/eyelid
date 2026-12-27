use eyelid_common::proto::{TCP_CLOSE, TCP_ESTABLISHED};
use eyelid_common::{DeviceEvent, DnsEvent, TelemetryRecord};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::reader::Item;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

mod alerts;
mod baseline;
mod hardware;
mod history;
#[cfg(test)]
pub(crate) mod support;

pub use alerts::{AlertEntry, MAX_ALERTS};
pub use baseline::{BaselineState, BaselineView, ItemStatus, DEFAULT_BASELINE_PATH};
pub use hardware::{Hardware, HwItem, InventoryCheck};
pub use history::HistoryFold;

pub const MAX_PROCS: usize = 32_768;
pub const MAX_CONNS: usize = 16_384;
pub const MAX_DNS_RECENT: usize = 1_000;
pub const MAX_DOMAINS: usize = 4_096;
pub const MAX_EVENTS: usize = 5_000;
pub const MAX_DEVICE_EVENTS: usize = 256;
/// First row number of the DNS and event rings: rows of a history merged in later are
/// numbered below the live ones, so a live row keeps its number (and its selection).
pub const SEQ_BASE: u64 = 1 << 40;

#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub filename: String,
    pub exe_hash: Option<[u8; 32]>,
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
    pub last_ns: u64,
}

/// The `/proc` snapshot a daemon run starts with (the `process_exec` records flagged
/// `snapshot` that follow its `Boot`).
///
/// The snapshot lists every live process that started before the run's taps were attached:
/// all of them when the run loaded new taps, only the oldest when it adopted taps pinned by an
/// earlier run (their backlog then carries what happened meanwhile). Either way it is complete
/// up to the latest start time it contains, so a known process that started no later and is
/// not in it is gone: it exited while no daemon was reading the taps.
#[derive(Debug, Clone, Default)]
pub(crate) struct RunSnapshot {
    pids: HashSet<u32>,
    latest_start_ns: u64,
}

/// What the daemon last announced about the hardware baseline it loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonBaseline {
    pub path: String,
    pub entries: usize,
    /// 16 hex characters.
    pub fingerprint: String,
}

/// Parses the daemon's `hardware baseline <path>: <N> entries, fingerprint <hex>` notice.
pub fn parse_baseline_notice(msg: &str) -> Option<DaemonBaseline> {
    let rest = msg.strip_prefix("hardware baseline ")?;
    let (head, fingerprint) = rest.rsplit_once(" entries, fingerprint ")?;
    let (path, entries) = head.rsplit_once(": ")?;
    if fingerprint.is_empty() || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(DaemonBaseline {
        path: path.to_string(),
        entries: entries.parse().ok()?,
        fingerprint: fingerprint.to_string(),
    })
}

/// The daemon's `manifest <path>: <N> entries, fingerprint <hex>` announcement (at every
/// reload and segment start).
fn is_manifest_notice(msg: &str) -> bool {
    msg.strip_prefix("manifest ")
        .is_some_and(|rest| rest.contains(": ") && rest.contains(" entries, fingerprint "))
}

/// The DNS thread's `DNS resolvers: ...` / `DNS resolvers changed: ...` records: routine
/// (a VPN reconnecting changes them); a change to a resolver that is not allowed is an alert.
fn is_resolver_notice(msg: &str) -> bool {
    msg.starts_with("DNS resolvers: ") || msg.starts_with("DNS resolvers changed: ")
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counters {
    pub exec: u64,
    pub exit: u64,
    pub socket: u64,
    pub dns: u64,
    pub encrypted_dns: u64,
    pub reloads: u64,
    pub anomalies: u64,
    /// `device_event` frames seen (not part of `Model::total_events`).
    pub device_events: u64,
}

#[derive(Debug, Default)]
pub struct Model {
    pub procs: HashMap<u32, Proc>,
    pub conns: HashMap<ConnKey, Conn>,
    /// Index of `conns` keys by owning PID. Invariant: a key is in `conns` iff it is in
    /// `pid_conns[conn.pid]`. Mutate both only through `insert_conn`/`remove_conn`/`remove_pid_conns`.
    pub pid_conns: HashMap<u32, Vec<ConnKey>>,
    pub dns_recent: VecDeque<DnsEvent>, // newest at back
    /// Sequence number of `dns_recent[0]`: stable row identity as the ring evicts.
    pub dns_first_seq: u64,
    pub domains: HashMap<String, DomainStat>,
    pub events: VecDeque<TelemetryRecord>, // newest at back
    /// Sequence number of `events[0]`: stable row identity as the ring evicts.
    pub events_first_seq: u64,
    pub counters: Counters,
    /// Latest operator notice from the daemon (e.g. the exe helper was lost), shown in the header.
    pub notice: Option<String>,
    /// The latest hardware-baseline announcement of the daemon (informational: it does not
    /// raise the header notice).
    pub daemon_baseline: Option<DaemonBaseline>,
    /// Recent device events, newest at back, at most `MAX_DEVICE_EVENTS`.
    pub device_events: VecDeque<DeviceEvent>,
    /// Alerts and log-tamper events, ordered by time (ties by arrival), at most `MAX_ALERTS`.
    pub alerts: VecDeque<AlertEntry>,
    next_seq: u64,
    /// Every hardware class: items, inventory checks, change counters.
    pub hardware: Hardware,
    history: Option<history::HistoryBuf>,
    /// The snapshot of the run whose `Boot` was seen last, until its first other record.
    run_snapshot: Option<RunSnapshot>,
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
    let oldest_key = map
        .iter()
        .min_by_key(|(_, v)| age(v))
        .map(|(k, _)| k.clone())?;
    map.remove(&oldest_key)
}

impl Model {
    pub fn new() -> Self {
        Self {
            dns_first_seq: SEQ_BASE,
            events_first_seq: SEQ_BASE,
            ..Self::default()
        }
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

    /// A daemon run starts: the snapshot records that follow describe the live processes.
    pub(crate) fn begin_run(&mut self) {
        self.run_snapshot = Some(RunSnapshot::default());
    }

    /// The run's snapshot is complete: drops the processes (and their connections) it shows
    /// to be gone.
    fn end_run_snapshot(&mut self) {
        let Some(snapshot) = self.run_snapshot.take() else {
            return;
        };
        if snapshot.pids.is_empty() {
            return;
        }
        self.prune_to_snapshot(&snapshot);
        if let Some(h) = &mut self.history {
            h.snapshots.push(snapshot);
        }
    }

    /// Removes the processes `snapshot` proves gone, with their connections.
    pub(crate) fn prune_to_snapshot(&mut self, snapshot: &RunSnapshot) {
        let gone: Vec<u32> = self
            .procs
            .values()
            .filter(|p| p.started_ns <= snapshot.latest_start_ns && !snapshot.pids.contains(&p.pid))
            .map(|p| p.pid)
            .collect();
        for pid in gone {
            self.procs.remove(&pid);
            self.remove_pid_conns(pid);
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
                exe_hash: e.exe_hash,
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

    /// Folds one decoded log item of unknown segment into the dashboard state.
    #[cfg(test)]
    pub fn ingest(&mut self, item: Item) {
        self.ingest_in(item, None);
    }

    /// Folds one decoded log item into the dashboard state; `segment` is the segment it was
    /// read from (as reported by the log source), `None` when unknown.
    pub fn ingest_in(&mut self, item: Item, segment: Option<u64>) {
        match item {
            Item::Frame(frame) => match frame.body {
                Body::Record(rec) => self.apply(rec),
                Body::Reload(_) => self.counters.reloads += 1,
                Body::Notice(n) => match parse_baseline_notice(&n.message) {
                    Some(b) => self.daemon_baseline = Some(b),
                    // The manifest and resolver announcements are as informational as the
                    // baseline one.
                    None if is_manifest_notice(&n.message) || is_resolver_notice(&n.message) => {}
                    None => self.notice = Some(n.message),
                },
                Body::LogTamper(_) | Body::Alert(_) => {
                    if let Some(n) = alerts::alert_of(&frame, segment) {
                        self.push_alert(n);
                    }
                }
                Body::Boot(_) => self.begin_run(),
                // Nothing the dashboard shows.
                Body::Shutdown(_)
                | Body::Heartbeat(_)
                | Body::SegmentStart(_)
                | Body::SegmentEnd(_)
                | Body::Retire(_) => {}
                Body::DeviceEvent(ev) => {
                    self.hardware.apply_event(&ev);
                    if let Some(h) = &mut self.history {
                        h.push(history::LiveHw::Event(ev.clone()));
                    }
                    self.apply_device_event(ev);
                }
                Body::HwInventory(inv) => {
                    self.hardware.apply_inventory(&inv);
                    if let Some(h) = &mut self.history {
                        h.push(history::LiveHw::Inventory(inv.clone()));
                    }
                }
            },
            Item::Anomaly(_) => self.counters.anomalies += 1,
        }
    }

    /// Keeps the device-event ring.
    fn apply_device_event(&mut self, ev: DeviceEvent) {
        self.counters.device_events += 1;
        self.device_events.push_back(ev);
        if self.device_events.len() > MAX_DEVICE_EVENTS {
            self.device_events.pop_front();
        }
    }

    pub fn apply(&mut self, rec: TelemetryRecord) {
        if let TelemetryRecord::ProcessExec(e) = &rec {
            if e.snapshot {
                // A boot-time `/proc` snapshot entry: the process table needs it, but it is
                // not a live exec, so it stays out of the exec counter (and thereby the event
                // rate) and out of the event feed (a few hundred rows would flood it).
                if let Some(s) = &mut self.run_snapshot {
                    s.pids.insert(e.pid);
                    s.latest_start_ns = s.latest_start_ns.max(e.timestamp_ns);
                }
                self.insert_proc(e);
                return;
            }
        }
        self.end_run_snapshot();
        match &rec {
            TelemetryRecord::ProcessExec(e) => {
                self.counters.exec += 1;
                self.insert_proc(e);
            }
            TelemetryRecord::ProcessExit(e) => {
                self.counters.exit += 1;
                self.procs.remove(&e.pid);
                self.remove_pid_conns(e.pid);
                if let Some(h) = &mut self.history {
                    h.note_exit(e.pid);
                }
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
                    if let Some(h) = &mut self.history {
                        h.note_close(key);
                    }
                }
            }
            TelemetryRecord::DnsQuery(d) => {
                self.counters.dns += 1;
                self.dns_recent.push_back(d.clone());
                if self.dns_recent.len() > MAX_DNS_RECENT {
                    self.dns_recent.pop_front();
                    self.dns_first_seq += 1;
                }
                evict_oldest(&mut self.domains, &d.domain, MAX_DOMAINS, |ds| ds.last_ns);
                let entry = self
                    .domains
                    .entry(d.domain.clone())
                    .or_insert_with(|| DomainStat {
                        domain: d.domain.clone(),
                        queries: 0,
                        last_ns: d.timestamp_ns,
                    });
                entry.queries += 1;
                entry.last_ns = d.timestamp_ns;
            }
            TelemetryRecord::EncryptedDns(_) => {
                self.counters.encrypted_dns += 1;
            }
        }
        self.events.push_back(rec);
        if self.events.len() > MAX_EVENTS {
            self.events.pop_front();
            self.events_first_seq += 1;
        }
    }
}

#[cfg(test)]
mod tests;
