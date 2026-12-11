use std::collections::HashMap;
use std::sync::Arc;
use crate::domain_cache::DomainCache;
use crate::hasher::Blake3Hasher;
use crate::socket_table::SocketTable;
use crate::whitelist::Whitelist;
use eyelid_common::{proto, util, EncryptedDnsEvent, ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord};
use crate::encrypted_dns::{classify, ENCRYPTED_DNS_PORT};
use crate::helper::{HelperClient, Resolution};
use std::net::IpAddr;

/// Operator notice emitted once when the exe helper connection is lost.
const HELPER_LOST_NOTICE: &str =
    "exe helper lost: falling back to path-based hashing; relative and fd-based execs are now unresolved";

/// Maximum number of tracked live processes; on overflow the oldest quarter is evicted.
const MAX_LIVE_PROCESSES: usize = 65_536;

/// Overflow evicts `1 / EVICT_FRACTION_DIV` of the table.
const EVICT_FRACTION_DIV: usize = 4;

/// The same process reaching the same encrypted-DNS endpoint is reported at most this often.
const ENCRYPTED_DNS_DEDUP_NS: u64 = 30 * util::NANOS_PER_SEC;

/// Bound on the dedup table; it is simply reset when full (worst case: a few repeat reports).
const MAX_RECENT_ENCRYPTED: usize = 4096;

/// Per-PID state: exec start time (if the exec was observed), command name, and
/// whether the executable matched the whitelist (its exec/exit events are suppressed).
struct LiveProc {
    start_ns: Option<u64>,
    comm: String,
    trusted: bool,
}

pub struct TapProcessor {
    hasher: Blake3Hasher,
    socket_table: Arc<SocketTable>,
    domain_cache: Arc<DomainCache>,
    whitelist: Arc<Whitelist>,
    live: HashMap<u32, LiveProc>,
    helper: Option<HelperClient>,
    pending_notice: Option<String>,
    derived: Vec<TelemetryRecord>,
    /// Last report time per (pid, protocol, destination, port), to collapse reconnect storms.
    recent_encrypted: HashMap<(u32, u8, IpAddr, u16), u64>,
}

impl TapProcessor {
    pub fn new(
        socket_table: Arc<SocketTable>,
        domain_cache: Arc<DomainCache>,
        whitelist: Arc<Whitelist>,
        hash_cache_capacity: usize,
    ) -> Self {
        Self {
            hasher: Blake3Hasher::new(hash_cache_capacity),
            socket_table,
            domain_cache,
            whitelist,
            live: HashMap::new(),
            helper: None,
            pending_notice: None,
            derived: Vec::new(),
            recent_encrypted: HashMap::new(),
        }
    }

    /// Attaches the privileged exe helper. Without one, executables are hashed by path from
    /// this process, which cannot resolve relative or fd-based execs.
    pub fn with_exe_helper(mut self, helper: HelperClient) -> Self {
        self.helper = Some(helper);
        self
    }

    /// Returns and clears a pending operator-visible notice (e.g. the helper was lost).
    pub fn take_notice(&mut self) -> Option<String> {
        self.pending_notice.take()
    }

    /// Returns and clears records derived from processed events (currently encrypted-DNS
    /// detections); the caller emits them like any other record.
    pub fn take_derived(&mut self) -> Vec<TelemetryRecord> {
        std::mem::take(&mut self.derived)
    }

    /// Command name for `pid`: the tracked one, else read from `/proc` (and tracked if room).
    fn comm_for(&mut self, pid: u32) -> Option<String> {
        if let Some(p) = self.live.get(&pid) {
            return Some(p.comm.clone());
        }
        let resolved = crate::read_proc_comm(pid);
        if let Some(c) = &resolved {
            if self.live.len() < MAX_LIVE_PROCESSES {
                self.live.insert(pid, LiveProc { start_ns: None, comm: c.clone(), trusted: false });
            }
        }
        resolved
    }

    /// Queues an `EncryptedDns` record when the connection looks like DoT, DoQ or DoH. The same
    /// process reaching the same endpoint again within the dedup window is not repeated.
    fn note_encrypted_dns(&mut self, s: &SocketEvent) {
        if s.protocol == proto::IPPROTO_TCP && s.new_state != proto::TCP_ESTABLISHED {
            return;
        }
        let remote_domain = s.remote_domain.clone().or_else(|| self.domain_cache.lookup(s.daddr));
        let Some((kind, basis)) = classify(s.protocol, s.daddr, s.dport, remote_domain.as_deref()) else {
            return;
        };
        let key = (s.pid, s.protocol, s.daddr, s.dport);
        if let Some(&last) = self.recent_encrypted.get(&key) {
            if s.timestamp_ns.saturating_sub(last) < ENCRYPTED_DNS_DEDUP_NS {
                return;
            }
        }
        if self.recent_encrypted.len() >= MAX_RECENT_ENCRYPTED {
            self.recent_encrypted.clear();
        }
        self.recent_encrypted.insert(key, s.timestamp_ns);
        let comm = if s.pid != 0 { self.comm_for(s.pid) } else { None };
        self.derived.push(TelemetryRecord::EncryptedDns(EncryptedDnsEvent {
            pid: s.pid,
            comm,
            kind,
            protocol: s.protocol,
            daddr: s.daddr,
            dport: s.dport,
            basis: basis.to_string(),
            remote_domain,
            timestamp_ns: s.timestamp_ns,
        }));
    }

    /// Processes a telemetry record, updating internal state (inode hash cache, PID table,
    /// socket table, and domain cache).
    ///
    /// Returns `true` if the record should be emitted to downstream telemetry outputs,
    /// or `false` if the event should be suppressed (e.g. whitelisted trusted binaries
    /// or internal UDP DNS routing records).
    pub fn process(&mut self, record: &mut TelemetryRecord) -> bool {
        match record {
            TelemetryRecord::ProcessExec(e) => self.on_exec(e),
            TelemetryRecord::ProcessExit(e) => self.on_exit(e),
            TelemetryRecord::SocketState(s) => self.on_socket(s),
            TelemetryRecord::DnsQuery(_) | TelemetryRecord::EncryptedDns(_) => true,
        }
    }

    /// Hashes and whitelist-checks an exec, then starts tracking the process.
    fn on_exec(&mut self, e: &mut ProcessEvent) -> bool {
        let mut hash_bytes = None;
        let mut resolved_path = None;
        if let Some(helper) = &mut self.helper {
            match helper.resolve(e.pid, &e.comm) {
                Resolution::Resolved(r) => {
                    e.set_exe_hash_from_bytes(&r.hash);
                    hash_bytes = Some(r.hash);
                    resolved_path = Some(r.path);
                }
                Resolution::Unavailable => {}
                Resolution::Disconnected => {
                    self.helper = None;
                    self.pending_notice = Some(HELPER_LOST_NOTICE.to_string());
                }
            }
        }
        // Fallback (no helper, or process already gone): hash by path as the daemon
        // sees it. Only meaningful for absolute, non-pseudo paths.
        let hashable = is_hashable_path(&e.filename);
        if hash_bytes.is_none() && hashable {
            if let Ok(h) = self.hasher.hash_file(&e.filename) {
                e.set_exe_hash_from_bytes(&h);
                hash_bytes = Some(h);
            }
        }
        let is_trusted = if let Some(h) = &hash_bytes {
            // The digest authenticates the content; the path must match a rule too.
            // Try the literal execve path (absolute only: a relative one would be
            // canonicalized against the daemon's cwd) and the helper's resolved path.
            (hashable && self.whitelist.is_trusted(&e.filename, h))
                || resolved_path.as_deref().is_some_and(|p| self.whitelist.is_trusted(p, h))
        } else if let Some(hash_hex) = &e.exe_hash {
            self.whitelist.is_trusted_hex(&e.filename, hash_hex)
        } else {
            false
        };
        if let Some(path) = resolved_path {
            if path != e.filename {
                e.exe_path = Some(path);
            }
        }
        if self.live.len() >= MAX_LIVE_PROCESSES {
            evict_oldest(&mut self.live);
        }
        self.live.insert(
            e.pid,
            LiveProc { start_ns: Some(e.timestamp_ns), comm: e.comm.clone(), trusted: is_trusted },
        );
        !is_trusted
    }

    /// Stops tracking the process, filling in its lifetime when the exec was observed.
    fn on_exit(&mut self, e: &mut ProcessExitEvent) -> bool {
        let mut was_trusted = false;
        if let Some(p) = self.live.remove(&e.pid) {
            was_trusted = p.trusted;
            if let Some(start) = p.start_ns.filter(|&start| e.timestamp_ns >= start) {
                e.duration_ms = Some((e.timestamp_ns - start) / util::NANOS_PER_MILLI);
            }
        }
        self.socket_table.remove_pid(e.pid);
        !was_trusted
    }

    /// Updates the socket and domain tables and queues encrypted-DNS detections.
    fn on_socket(&mut self, s: &mut SocketEvent) -> bool {
        if s.new_state == proto::TCP_ESTABLISHED {
            s.remote_domain = self.domain_cache.lookup(s.daddr);
            if s.pid != 0 {
                let comm = self.comm_for(s.pid);
                self.socket_table.insert(s, comm);
            }
        } else if s.new_state == proto::TCP_CLOSE {
            self.socket_table.remove(s.protocol, s.sport);
        }
        self.note_encrypted_dns(s);
        // UDP routing records exist only to attribute DNS queries (and spot DoQ); they
        // are not connections worth showing.
        !(s.protocol == proto::IPPROTO_UDP && (s.dport == proto::DNS_PORT || s.dport == ENCRYPTED_DNS_PORT))
    }
}

/// Drops the oldest quarter of `live` by start time. Entries without a start time
/// (socket seen before exec) sort first. Ties at the cutoff are evicted too, so at
/// least a quarter of the table is always freed.
fn evict_oldest(live: &mut HashMap<u32, LiveProc>) {
    let mut starts: Vec<u64> = live.values().map(|p| p.start_ns.unwrap_or(0)).collect();
    if starts.is_empty() {
        return;
    }
    let k = starts.len() / EVICT_FRACTION_DIV;
    let cutoff = *starts.select_nth_unstable(k).1;
    live.retain(|_, p| p.start_ns.unwrap_or(0) > cutoff);
}

/// Returns true if `path` names a file the daemon can hash by path. Relative paths and
/// `/proc/self/*`, `/dev/fd/*` pseudo-paths are excluded: opened from the daemon they
/// resolve against the daemon's own cwd and fd table, not the exec'ing process.
fn is_hashable_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("/proc/") && !path.starts_with("/dev/fd/")
}
