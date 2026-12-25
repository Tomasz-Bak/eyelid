//! Record filtering and the pid -> process info index used to join records.

use std::collections::HashMap;

use eyelid_common::{util, DeviceEvent, EventType, HwInventory, TelemetryRecord};
use eyelid_logfmt::kind::{FrameKind, KindMask};

/// What is known about a process from its most recent exec.
#[derive(Debug, Clone, Default)]
pub struct ProcInfo {
    pub comm: String,
    pub exe_hash: Option<[u8; 32]>,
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
                    exe_hash: p.exe_hash,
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
    /// Telemetry record types; empty = all record types, unless only `devices` kinds were
    /// selected (then no record matches).
    pub types: Vec<EventType>,
    /// Hardware frame kinds (`device_event`, `hw_inventory`) selected with `--type`. These
    /// frames are shown only when selected; an empty mask leaves them out.
    pub devices: KindMask,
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

impl Filter {
    /// True when any process, name or hash criterion is set: hardware frames carry none of
    /// those, so they never match.
    fn has_record_criteria(&self) -> bool {
        self.pid.is_some()
            || self.comm.is_some()
            || self.domain.is_some()
            || self.exe_hash.is_some()
    }

    fn in_window(&self, ts: u64) -> bool {
        !(self.since_ns.is_some_and(|s| ts < s) || self.until_ns.is_some_and(|u| ts > u))
    }

    /// Whether a `device_event` frame is selected (kind, time window, no process criteria).
    pub fn matches_device_event(&self, ev: &DeviceEvent) -> bool {
        self.devices.contains(FrameKind::DeviceEvent)
            && !self.has_record_criteria()
            && self.in_window(ev.timestamp_ns)
    }

    /// Whether a `hw_inventory` frame is selected (kind, time window, no process criteria).
    pub fn matches_hw_inventory(&self, inv: &HwInventory) -> bool {
        self.devices.contains(FrameKind::HwInventory)
            && !self.has_record_criteria()
            && self.in_window(inv.timestamp_ns)
    }

    /// Callers must have called `procs.observe(rec)` first.
    pub fn matches(&self, rec: &TelemetryRecord, procs: &ProcIndex) -> bool {
        if self.types.is_empty() && self.devices != KindMask::empty() {
            return false;
        }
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
                TelemetryRecord::ProcessExec(p) => p.exe_hash,
                _ => None,
            };
            let hash = own.or(info.and_then(|i| i.exe_hash));
            if !hash.is_some_and(|h| util::hex_prefix_matches(&h, want)) {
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
mod tests;
