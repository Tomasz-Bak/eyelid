use eyelid_common::proto::{TCP_CLOSE, TCP_ESTABLISHED};
use eyelid_common::{
    DeviceAction, DeviceClass, DeviceEvent, DeviceItem, DnsEvent, HwInventory, TelemetryRecord,
};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::reader::Item;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

pub const MAX_PROCS: usize = 32_768;
pub const MAX_CONNS: usize = 16_384;
pub const MAX_DNS_RECENT: usize = 1_000;
pub const MAX_DOMAINS: usize = 4_096;
pub const MAX_EVENTS: usize = 5_000;
pub const MAX_DEVICE_EVENTS: usize = 256;
pub const MAX_USB_DEVICES: usize = 1_024;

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

/// A USB device currently believed present: from the latest `usb` inventory, updated by
/// add/remove events.
#[derive(Debug, Clone)]
pub struct UsbDevice {
    pub item: DeviceItem,
    /// Kernel device path; empty for devices known only from an inventory.
    pub devpath: String,
    pub since_ns: u64,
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
    pub domains: HashMap<String, DomainStat>,
    pub events: VecDeque<TelemetryRecord>, // newest at back
    pub counters: Counters,
    /// Latest operator notice from the daemon (e.g. the exe helper was lost), shown in the header.
    pub notice: Option<String>,
    /// Recent device events, newest at back, at most `MAX_DEVICE_EVENTS`.
    pub device_events: VecDeque<DeviceEvent>,
    /// Current USB devices by item key, at most `MAX_USB_DEVICES`.
    pub usb_devices: HashMap<String, UsbDevice>,
    /// `(timestamp, digest)` of the `usb` inventory whose parts are being collected.
    usb_inventory: Option<(u64, [u8; 32])>,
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

    /// Folds one decoded log item into the dashboard state.
    pub fn ingest(&mut self, item: Item) {
        match item {
            Item::Frame(frame) => match frame.body {
                Body::Record(rec) => self.apply(rec),
                Body::Reload(_) => self.counters.reloads += 1,
                Body::Notice(n) => self.notice = Some(n.message),
                Body::LogTamper(t) => {
                    let ops = t.ops.names().collect::<Vec<_>>().join(",");
                    self.notice = Some(format!(
                        "log tamper: {ops} by pid {} ({})",
                        t.pid,
                        t.comm.as_deref().unwrap_or("?")
                    ));
                }
                Body::Alert(a) => {
                    let pid = a.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
                    self.notice = Some(format!(
                        "alert {} {}: {} (pid {pid}, {})",
                        a.severity.as_str().to_ascii_uppercase(),
                        a.rule,
                        a.summary,
                        a.comm.as_deref().unwrap_or("?")
                    ));
                }
                // Nothing the dashboard shows.
                Body::Boot(_)
                | Body::Shutdown(_)
                | Body::Heartbeat(_)
                | Body::SegmentStart(_)
                | Body::SegmentEnd(_)
                | Body::Retire(_) => {}
                Body::DeviceEvent(ev) => self.apply_device_event(ev),
                Body::HwInventory(inv) => self.apply_inventory(&inv),
            },
            Item::Anomaly(_) => self.counters.anomalies += 1,
        }
    }

    fn insert_usb(&mut self, item: DeviceItem, devpath: String, since_ns: u64) {
        evict_oldest(&mut self.usb_devices, &item.key, MAX_USB_DEVICES, |d| {
            d.since_ns
        });
        let since_ns = self
            .usb_devices
            .get(&item.key)
            .map_or(since_ns, |d| d.since_ns);
        self.usb_devices.insert(
            item.key.clone(),
            UsbDevice {
                item,
                devpath,
                since_ns,
            },
        );
    }

    /// Keeps the event ring and, for `usb`, the current-device table.
    fn apply_device_event(&mut self, ev: DeviceEvent) {
        self.counters.device_events += 1;
        if ev.class == DeviceClass::Usb {
            match ev.action {
                DeviceAction::Remove => {
                    // Inventory-known devices have no device path; never match on an empty one.
                    let key = ev.item.as_ref().map(|i| i.key.as_str());
                    self.usb_devices.retain(|k, d| {
                        Some(k.as_str()) != key
                            && (ev.devpath.is_empty() || d.devpath != ev.devpath)
                    });
                }
                DeviceAction::Add
                | DeviceAction::Change
                | DeviceAction::Move
                | DeviceAction::Rescan => {
                    if let Some(item) = &ev.item {
                        self.insert_usb(item.clone(), ev.devpath.clone(), ev.timestamp_ns);
                    }
                }
                DeviceAction::Bind | DeviceAction::Unbind => {}
            }
        }
        self.device_events.push_back(ev);
        if self.device_events.len() > MAX_DEVICE_EVENTS {
            self.device_events.pop_front();
        }
    }

    /// A `usb` inventory replaces the device table; the parts of one inventory share the
    /// timestamp and digest, and the first part seen of a new inventory starts the replacement.
    fn apply_inventory(&mut self, inv: &HwInventory) {
        if inv.class != DeviceClass::Usb {
            return;
        }
        let id = (inv.timestamp_ns, inv.digest);
        if self.usb_inventory != Some(id) {
            self.usb_inventory = Some(id);
            self.usb_devices.clear();
        }
        for item in &inv.items {
            self.insert_usb(item.clone(), String::new(), inv.timestamp_ns);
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
        }
    }
}

#[cfg(test)]
mod tests;
