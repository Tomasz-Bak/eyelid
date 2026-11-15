use std::collections::HashMap;
use std::sync::Arc;
use crate::domain_cache::DomainCache;
use crate::hasher::Blake3Hasher;
use crate::socket_table::SocketTable;
use crate::whitelist::Whitelist;
use eyelid_common::{proto, util, EncryptedDnsEvent, SocketEvent, TelemetryRecord};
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
            TelemetryRecord::ProcessExec(e) => {
                let mut hash_bytes = None;
                let mut resolved_path = None;
                let mut helper_lost = false;
                if let Some(helper) = &mut self.helper {
                    match helper.resolve(e.pid, &e.comm) {
                        Resolution::Resolved(r) => {
                            e.set_exe_hash_from_bytes(&r.hash);
                            hash_bytes = Some(r.hash);
                            resolved_path = Some(r.path);
                        }
                        Resolution::Unavailable => {}
                        Resolution::Disconnected => helper_lost = true,
                    }
                }
                if helper_lost {
                    self.helper = None;
                    self.pending_notice = Some(HELPER_LOST_NOTICE.to_string());
                }
                // Fallback (no helper, or process already gone): hash by path as the daemon
                // sees it. Only meaningful for absolute, non-pseudo paths.
                if hash_bytes.is_none() && is_hashable_path(&e.filename) {
                    if let Ok(h) = self.hasher.hash_file(&e.filename) {
                        e.set_exe_hash_from_bytes(&h);
                        hash_bytes = Some(h);
                    }
                }
                let is_trusted = if let Some(h) = &hash_bytes {
                    // The digest authenticates the content; the path must match a rule too.
                    // Try the literal execve path (absolute only: a relative one would be
                    // canonicalized against the daemon's cwd) and the helper's resolved path.
                    (is_hashable_path(&e.filename) && self.whitelist.is_trusted(&e.filename, h))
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
            TelemetryRecord::ProcessExit(e) => {
                let was_trusted = match self.live.remove(&e.pid) {
                    Some(p) => {
                        if let Some(start) = p.start_ns {
                            if e.timestamp_ns >= start {
                                e.duration_ms = Some((e.timestamp_ns - start) / util::NANOS_PER_MILLI);
                            }
                        }
                        p.trusted
                    }
                    None => false,
                };
                self.socket_table.remove_pid(e.pid);
                !was_trusted
            }
            TelemetryRecord::SocketState(s) => {
                if s.new_state == proto::TCP_ESTABLISHED {
                    s.remote_domain = self.domain_cache.lookup(s.daddr);
                }
                if s.new_state == proto::TCP_ESTABLISHED && s.pid != 0 {
                    let comm = self.comm_for(s.pid);
                    self.socket_table.insert(s, comm);
                } else if s.new_state == proto::TCP_CLOSE {
                    self.socket_table.remove(s.protocol, s.sport);
                }
                self.note_encrypted_dns(s);
                // UDP routing records exist only to attribute DNS queries (and spot DoQ); they
                // are not connections worth showing.
                !(s.protocol == proto::IPPROTO_UDP
                    && (s.dport == proto::DNS_PORT || s.dport == ENCRYPTED_DNS_PORT))
            }
            TelemetryRecord::DnsQuery(_) | TelemetryRecord::EncryptedDns(_) => true,
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::{
        DnsAction, DnsEvent, EncryptedDnsKind, ProcessEvent, ProcessExitEvent,
        SocketEvent as SocketStateEvent,
    };
    use crate::test_support::TempTestFile;

    #[test]
    fn test_exec_then_exit_sets_duration() {
        let mut proc = TapProcessor::new(Arc::new(SocketTable::new()), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);
        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "test".into(),
            filename: "/bin/test".into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        proc.process(&mut exec);

        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 10,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 3_500_000_000,
        });
        proc.process(&mut exit);

        if let TelemetryRecord::ProcessExit(e) = exit {
            assert_eq!(e.duration_ms, Some(2500));
        } else {
            panic!("expected ProcessExit");
        }
    }

    #[test]
    fn test_established_inserts_with_comm_and_close_removes() {
        let table = Arc::new(SocketTable::new());
        let mut proc = TapProcessor::new(Arc::clone(&table), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);

        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "curl".into(),
            filename: "/usr/bin/curl".into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        proc.process(&mut exec);

        let mut est = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40001,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_100_000,
            remote_domain: None,
        });
        proc.process(&mut est);

        let entry = table.get(6, 40001).expect("entry must exist");
        assert_eq!(entry.pid, 10);
        assert_eq!(entry.comm.as_deref(), Some("curl"));

        let mut close = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 1,
            new_state: 7,
            sport: 40001,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_200_000,
            remote_domain: None,
        });
        proc.process(&mut close);
        assert!(table.get(6, 40001).is_none());
    }

    #[test]
    fn test_syn_sent_and_unattributed_do_not_insert() {
        let table = Arc::new(SocketTable::new());
        let mut proc = TapProcessor::new(Arc::clone(&table), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);

        let mut syn = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 7,
            new_state: 2,
            sport: 0,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_000_000,
            remote_domain: None,
        });
        proc.process(&mut syn);

        let mut unattributed = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 0,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40002,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_100_000,
            remote_domain: None,
        });
        proc.process(&mut unattributed);

        assert!(table.is_empty());
    }

    #[test]
    fn test_exit_purges_pid_sockets() {
        let table = Arc::new(SocketTable::new());
        let mut proc = TapProcessor::new(Arc::clone(&table), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);

        let mut s1 = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40003,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_000_000,
            remote_domain: None,
        });
        let mut s2 = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40004,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_000_000,
            remote_domain: None,
        });
        proc.process(&mut s1);
        proc.process(&mut s2);
        assert_eq!(table.len(), 2);

        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 10,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 1_001_000_000,
        });
        proc.process(&mut exit);
        assert!(table.is_empty());
    }

    #[test]
    fn test_absolute_filename_hashed() {
        let mut proc = TapProcessor::new(Arc::new(SocketTable::new()), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);
        let temp = TempTestFile::new("proc_test", b"eyelid");

        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "test".into(),
            filename: temp.path.to_str().unwrap().into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        proc.process(&mut exec);
        drop(temp);
        if let TelemetryRecord::ProcessExec(e) = exec {
            let expected_hash = util::hex_encode_32(blake3::hash(b"eyelid").as_bytes());
            assert_eq!(e.exe_hash, Some(expected_hash));
        } else {
            panic!("expected ProcessExec");
        }
    }

    #[test]
    fn test_established_enriched_with_cached_domain() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use eyelid_common::{DnsAction, DnsEvent};

        let table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(16));
        let mut proc = TapProcessor::new(Arc::clone(&table), Arc::clone(&domain_cache), Arc::new(Whitelist::new()), 16);

        let dns_event = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53000)),
            server_addr: None,
            client_pid: Some(10),
            client_comm: Some("curl".into()),
            domain: "example.com".into(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 100,
            timestamp_ns: 1_000_000_000,
            answers: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14))],
        };
        domain_cache.record_event(&dns_event);

        let mut est = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40001,
            dport: 443,
            saddr: "10.0.0.2".parse().unwrap(),
            daddr: "93.184.215.14".parse().unwrap(),
            timestamp_ns: 1_000_100_000,
            remote_domain: None,
        });
        proc.process(&mut est);

        if let TelemetryRecord::SocketState(s) = est {
            assert_eq!(s.remote_domain, Some("example.com".to_string()));
        } else {
            panic!("expected SocketState");
        }

        let mut other = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: 6,
            family: 2,
            old_state: 2,
            new_state: 1,
            sport: 40002,
            dport: 80,
            saddr: "10.0.0.2".parse().unwrap(),
            daddr: "10.0.0.9".parse().unwrap(),
            timestamp_ns: 1_000_200_000,
            remote_domain: None,
        });
        proc.process(&mut other);

        if let TelemetryRecord::SocketState(s) = other {
            assert_eq!(s.remote_domain, None);
        } else {
            panic!("expected SocketState");
        }
    }

    #[test]
    fn test_whitelisted_binary_suppresses_exec_and_exit() {
        let table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(16));
        let whitelist = Arc::new(Whitelist::new());

        let temp = TempTestFile::new("proc_wl", b"eyelid-trusted");
        let path_str = temp.path.to_str().unwrap().to_string();

        let trusted_hash = util::hex_encode_32(blake3::hash(b"eyelid-trusted").as_bytes());
        whitelist.load_from_str(&format!("{trusted_hash}  {path_str}\n"));

        let mut proc = TapProcessor::new(table, domain_cache, Arc::clone(&whitelist), 16);

        // 1. Whitelisted exec is suppressed
        let mut exec_trusted = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 4242,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "trusted".into(),
            filename: path_str,
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        let emit_exec_trusted = proc.process(&mut exec_trusted);
        assert!(!emit_exec_trusted, "trusted exec should be suppressed");

        // 2. Whitelisted exit is also suppressed
        let mut exit_trusted = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 4242,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 2_000_000_000,
        });
        let emit_exit_trusted = proc.process(&mut exit_trusted);
        assert!(!emit_exit_trusted, "trusted exit should be suppressed");

        // 3. Untrusted exec is emitted
        let mut exec_untrusted = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 4243,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "curl".into(),
            filename: "/usr/bin/curl".into(),
            exe_hash: Some("1111111111111111111111111111111111111111111111111111111111111111".to_string()),
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        let emit_exec_untrusted = proc.process(&mut exec_untrusted);
        assert!(emit_exec_untrusted, "untrusted exec should be emitted");

        // 4. Untrusted exit is emitted
        let mut exit_untrusted = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 4243,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 2_000_000_000,
        });
        let emit_exit_untrusted = proc.process(&mut exit_untrusted);
        assert!(emit_exit_untrusted, "untrusted exit should be emitted");

    }

    #[test]
    fn test_socket_first_process_exit_has_no_duration() {
        let table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(16));
        let whitelist = Arc::new(Whitelist::new());
        let mut proc = TapProcessor::new(table, domain_cache, whitelist, 16);

        let pid = std::process::id();
        let mut est = TelemetryRecord::SocketState(SocketStateEvent {
            pid,
            protocol: proto::IPPROTO_TCP,
            family: proto::AF_INET,
            old_state: proto::TCP_SYN_SENT,
            new_state: proto::TCP_ESTABLISHED,
            sport: 40001,
            dport: 80,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_100_000,
            remote_domain: None,
        });
        proc.process(&mut est);

        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 1_000_200_000,
        });
        proc.process(&mut exit);

        if let TelemetryRecord::ProcessExit(e) = exit {
            assert_eq!(e.duration_ms, None);
        } else {
            panic!("expected ProcessExit");
        }
    }

    #[test]
    fn test_udp_dns_socket_events_suppressed() {
        let table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(16));
        let whitelist = Arc::new(Whitelist::new());
        let mut proc = TapProcessor::new(table, domain_cache, whitelist, 16);

        // UDP dport 53 -> suppressed (returns false)
        let mut udp_dns = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: proto::IPPROTO_UDP,
            family: proto::AF_INET,
            old_state: 0,
            new_state: 0,
            sport: 45000,
            dport: 53,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_000_000,
            remote_domain: None,
        });
        assert!(!proc.process(&mut udp_dns));

        // UDP dport 5353 -> emitted (returns true)
        let mut udp_other = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: proto::IPPROTO_UDP,
            family: proto::AF_INET,
            old_state: 0,
            new_state: 0,
            sport: 45000,
            dport: 5353,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_100_000,
            remote_domain: None,
        });
        assert!(proc.process(&mut udp_other));

        // TCP dport 53 -> emitted (returns true)
        let mut tcp_dns = TelemetryRecord::SocketState(SocketStateEvent {
            pid: 10,
            protocol: proto::IPPROTO_TCP,
            family: proto::AF_INET,
            old_state: proto::TCP_SYN_SENT,
            new_state: proto::TCP_ESTABLISHED,
            sport: 45000,
            dport: 53,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            timestamp_ns: 1_000_200_000,
            remote_domain: None,
        });
        assert!(proc.process(&mut tcp_dns));
    }

    #[test]
    fn test_untrusted_reexec_clears_trust() {
        let table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(16));
        let whitelist = Arc::new(Whitelist::new());

        let temp1 = TempTestFile::new("proc_reexec_trusted", b"eyelid-trusted-reexec");
        let path1_str = temp1.path.to_str().unwrap().to_string();

        let trusted_hash = util::hex_encode_32(blake3::hash(b"eyelid-trusted-reexec").as_bytes());
        whitelist.load_from_str(&format!("{trusted_hash}  {path1_str}\n"));

        let temp2 = TempTestFile::new("proc_reexec_untrusted", b"eyelid-untrusted-reexec");
        let path2_str = temp2.path.to_str().unwrap().to_string();

        let mut proc = TapProcessor::new(table, domain_cache, Arc::clone(&whitelist), 16);

        // 1. Trusted exec for pid 500 -> false
        let mut exec_trusted = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 500,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "trusted".into(),
            filename: path1_str,
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        assert!(!proc.process(&mut exec_trusted));

        // 2. Untrusted exec for pid 500 -> true
        let mut exec_untrusted = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 500,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "untrusted".into(),
            filename: path2_str,
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 2_000_000_000,
        });
        assert!(proc.process(&mut exec_untrusted));

        // 3. Exit for pid 500 -> true
        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 500,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 3_000_000_000,
        });
        assert!(proc.process(&mut exit));

    }

    #[test]
    fn test_exit_before_exec_timestamp_has_no_duration() {
        let mut proc = TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        );
        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "skew".into(),
            filename: "/bin/skew".into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 2_000,
        });
        proc.process(&mut exec);

        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 10,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 1_000,
        });
        proc.process(&mut exit);

        if let TelemetryRecord::ProcessExit(e) = exit {
            assert_eq!(e.duration_ms, None);
        } else {
            panic!("expected ProcessExit");
        }
    }

    #[test]
    fn test_exec_of_missing_absolute_path_is_emitted_unhashed() {
        let mut proc = TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        );
        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 10,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "eyelid-bin".into(),
            filename: "/nonexistent/eyelid-bin".into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000_000_000,
        });
        let emitted = proc.process(&mut exec);
        assert!(emitted, "exec of missing binary should be emitted");
        if let TelemetryRecord::ProcessExec(e) = exec {
            assert_eq!(e.exe_hash, None);
        } else {
            panic!("expected ProcessExec");
        }
    }

    #[test]
    fn test_dns_query_passthrough_unmodified() {
        let mut proc = TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        );
        let event = DnsEvent {
            client_addr: "127.0.0.1:53000".parse().unwrap(),
            server_addr: Some("192.168.1.1:53".parse().unwrap()),
            client_pid: Some(1234),
            client_comm: Some("curl".into()),
            domain: "example.com".into(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 42,
            timestamp_ns: 1_000_000_000,
            answers: vec!["93.184.215.14".parse().unwrap()],
        };
        let mut record = TelemetryRecord::DnsQuery(event);
        let original = record.clone();
        let emitted = proc.process(&mut record);
        assert!(emitted);
        assert_eq!(record, original);
    }

    fn sock(pid: u32, protocol: u8, new_state: u8, dport: u16, daddr: &str, timestamp_ns: u64) -> TelemetryRecord {
        TelemetryRecord::SocketState(SocketStateEvent {
            pid,
            protocol,
            family: 2,
            old_state: 2,
            new_state,
            sport: 41000,
            dport,
            saddr: "10.0.0.2".parse().unwrap(),
            daddr: daddr.parse().unwrap(),
            timestamp_ns,
            remote_domain: None,
        })
    }

    fn processor() -> TapProcessor {
        TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        )
    }

    #[test]
    fn test_tcp_853_established_derives_one_dot_record_and_still_emits_the_socket_event() {
        let mut p = processor();
        let mut rec = sock(u32::MAX, 6, proto::TCP_ESTABLISHED, 853, "9.9.9.9", 5);
        assert!(p.process(&mut rec), "the TCP socket event itself is kept");
        let derived = p.take_derived();
        assert_eq!(derived.len(), 1);
        let TelemetryRecord::EncryptedDns(e) = &derived[0] else { panic!("expected EncryptedDns, got {:?}", derived[0]) };
        assert_eq!((e.kind, e.basis.as_str(), e.dport, e.pid, e.timestamp_ns), (EncryptedDnsKind::Dot, "port", 853, u32::MAX, 5));
        assert_eq!(e.daddr, "9.9.9.9".parse::<IpAddr>().unwrap());
        assert!(p.take_derived().is_empty(), "drained once");
    }

    #[test]
    fn test_udp_853_is_suppressed_as_a_socket_event_but_derives_doq() {
        let mut p = processor();
        let mut rec = sock(u32::MAX, 17, 1, 853, "203.0.113.5", 7);
        assert!(!p.process(&mut rec));
        let derived = p.take_derived();
        assert_eq!(derived.len(), 1);
        let TelemetryRecord::EncryptedDns(e) = &derived[0] else { panic!("expected EncryptedDns") };
        assert_eq!((e.kind, e.protocol), (EncryptedDnsKind::Doq, 17));
    }

    #[test]
    fn test_only_established_tcp_is_classified() {
        let mut p = processor();
        for state in [proto::TCP_SYN_SENT, proto::TCP_CLOSE, proto::TCP_FIN_WAIT1] {
            p.process(&mut sock(u32::MAX, 6, state, 853, "9.9.9.9", 5));
        }
        assert!(p.take_derived().is_empty());
    }

    #[test]
    fn test_repeat_connections_are_deduplicated_per_pid_endpoint_within_the_window() {
        let mut p = processor();
        let t = 10 * util::NANOS_PER_SEC;
        let est = |pid, daddr, ts| sock(pid, 6, proto::TCP_ESTABLISHED, 853, daddr, ts);
        p.process(&mut est(u32::MAX, "9.9.9.9", t));
        p.process(&mut est(u32::MAX, "9.9.9.9", t + 29 * util::NANOS_PER_SEC));
        assert_eq!(p.take_derived().len(), 1, "inside the window");
        p.process(&mut est(u32::MAX, "9.9.9.9", t + 31 * util::NANOS_PER_SEC));
        assert_eq!(p.take_derived().len(), 1, "window elapsed");
        p.process(&mut est(u32::MAX - 1, "9.9.9.9", t + 32 * util::NANOS_PER_SEC));
        p.process(&mut est(u32::MAX, "8.8.8.8", t + 32 * util::NANOS_PER_SEC));
        assert_eq!(p.take_derived().len(), 2, "other pid or other endpoint is a new report");
    }

    #[test]
    fn test_https_to_known_resolver_by_address_or_cached_hostname_derives_doh() {
        let mut p = processor();
        p.process(&mut sock(u32::MAX, 6, proto::TCP_ESTABLISHED, 443, "1.1.1.1", 1));
        p.process(&mut sock(u32::MAX, 6, proto::TCP_ESTABLISHED, 443, "203.0.113.77", 2)); // ordinary HTTPS
        let derived = p.take_derived();
        assert_eq!(derived.len(), 1);
        let TelemetryRecord::EncryptedDns(e) = &derived[0] else { panic!("expected EncryptedDns") };
        assert_eq!((e.kind, e.basis.as_str()), (EncryptedDnsKind::Doh, "known_address"));

        // Same unlisted address, but the cache knows it was resolved from a DoH hostname.
        let cache = Arc::new(DomainCache::new(16));
        cache.record_event(&DnsEvent {
            client_addr: "127.0.0.1:1".parse().unwrap(),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "mozilla.cloudflare-dns.com".into(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 0,
            timestamp_ns: 1,
            answers: vec!["203.0.113.77".parse().unwrap()],
        });
        let mut p = TapProcessor::new(Arc::new(SocketTable::new()), cache, Arc::new(Whitelist::new()), 16);
        p.process(&mut sock(u32::MAX, 6, proto::TCP_ESTABLISHED, 443, "203.0.113.77", 3));
        let derived = p.take_derived();
        let TelemetryRecord::EncryptedDns(e) = &derived[0] else { panic!("expected EncryptedDns") };
        assert_eq!((e.basis.as_str(), e.remote_domain.as_deref()), ("known_hostname", Some("mozilla.cloudflare-dns.com")));
    }

    fn live_entry(start_ns: Option<u64>) -> LiveProc {
        LiveProc { start_ns, comm: String::new(), trusted: false }
    }

    #[test]
    fn test_evict_oldest_drops_oldest_quarter_and_unstarted_first() {
        let mut live = HashMap::new();
        live.insert(1, live_entry(None));
        for pid in 2..=8u32 {
            live.insert(pid, live_entry(Some(pid as u64 * 100)));
        }
        // 8 entries: k = 2, cutoff = key at sorted index 2 (pid 3, start 300).
        // Entries <= cutoff go: the unstarted pid 1, then pids 2 and 3.
        evict_oldest(&mut live);
        assert!(!live.contains_key(&1));
        assert!(!live.contains_key(&2));
        assert!(!live.contains_key(&3));
        assert_eq!(live.len(), 5);
        assert!(live.contains_key(&4) && live.contains_key(&8));
    }

    #[test]
    fn test_evict_oldest_frees_space_when_all_starts_tie() {
        let mut live = HashMap::new();
        for pid in 0..16u32 {
            live.insert(pid, live_entry(None));
        }
        evict_oldest(&mut live);
        assert!(live.len() < 16);
    }

    #[test]
    fn test_exec_overflow_keeps_recent_durations_and_trust() {
        let mut proc = TapProcessor::new(Arc::new(SocketTable::new()), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);
        let exec = |pid: u32| {
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: "p".into(),
                filename: "rel".into(), // not absolute: skips hashing
                exe_hash: None,
                exe_path: None,
                timestamp_ns: pid as u64 * 1_000_000,
            })
        };
        let last = MAX_LIVE_PROCESSES as u32 + 1;
        for pid in 1..=last {
            proc.process(&mut exec(pid));
        }
        assert!(proc.live.len() < MAX_LIVE_PROCESSES);

        let exit = |pid: u32| {
            TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid,
                exit_code: 0,
                duration_ms: None,
                timestamp_ns: pid as u64 * 1_000_000 + 5_000_000,
            })
        };
        let mut newest = exit(last);
        proc.process(&mut newest);
        let mut oldest = exit(1);
        proc.process(&mut oldest);
        match (newest, oldest) {
            (TelemetryRecord::ProcessExit(n), TelemetryRecord::ProcessExit(o)) => {
                assert_eq!(n.duration_ms, Some(5));
                assert_eq!(o.duration_ms, None);
            }
            _ => panic!("expected ProcessExit"),
        }
    }

    #[test]
    fn test_proc_self_exe_is_not_hashed_as_daemon_binary() {
        let mut proc = TapProcessor::new(Arc::new(SocketTable::new()), Arc::new(DomainCache::new(16)), Arc::new(Whitelist::new()), 16);
        for filename in ["/proc/self/exe", "/proc/self/fd/3", "/dev/fd/4"] {
            let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
                pid: 10,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: "exe".into(),
                filename: filename.into(),
                exe_hash: None,
                exe_path: None,
                timestamp_ns: 1,
            });
            assert!(proc.process(&mut exec));
            match exec {
                TelemetryRecord::ProcessExec(e) => {
                    assert_eq!(e.exe_hash, None, "{filename} resolves to the daemon's own fd table, not the exec'd binary");
                }
                _ => panic!("expected ProcessExec"),
            }
        }
    }

    fn self_comm() -> String {
        std::fs::read_to_string("/proc/self/comm").unwrap().trim_end().to_string()
    }

    fn self_exec(filename: &str) -> TelemetryRecord {
        TelemetryRecord::ProcessExec(ProcessEvent {
            pid: std::process::id(),
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: self_comm(),
            filename: filename.into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000,
        })
    }

    fn processor_with_whitelist(whitelist: Arc<Whitelist>) -> TapProcessor {
        TapProcessor::new(Arc::new(SocketTable::new()), Arc::new(DomainCache::new(16)), whitelist, 16)
    }

    /// Helper client served by the real `serve` loop on a thread; the thread ends when the
    /// returned processor (which owns the client) is dropped.
    fn with_serving_helper(p: TapProcessor) -> (TapProcessor, std::thread::JoinHandle<std::io::Result<()>>) {
        let (daemon, helper) = crate::helper::socketpair().unwrap();
        let t = std::thread::spawn(move || crate::helper::serve::serve(helper, 8));
        (p.with_exe_helper(HelperClient::new(daemon).unwrap()), t)
    }

    #[test]
    fn test_helper_resolves_relative_exec_to_actual_binary() {
        let (mut proc, t) = with_serving_helper(processor_with_whitelist(Arc::new(Whitelist::new())));
        let mut exec = self_exec("./relative-name");
        assert!(proc.process(&mut exec));

        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        match exec {
            TelemetryRecord::ProcessExec(e) => {
                assert_eq!(e.exe_hash, Some(util::hex_encode_32(blake3::hash(&std::fs::read(&exe).unwrap()).as_bytes())));
                assert_eq!(e.exe_path.as_deref(), Some(exe.to_str().unwrap()));
                assert_eq!(e.filename, "./relative-name", "filename stays the literal execve argument");
            }
            _ => panic!("expected ProcessExec"),
        }
        drop(proc);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn test_helper_resolved_path_matches_whitelist_for_relative_exec() {
        let exe = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let hash = util::hex_encode_32(blake3::hash(&std::fs::read(&exe).unwrap()).as_bytes());
        let whitelist = Arc::new(Whitelist::new());
        whitelist.load_from_str(&format!("{hash}  {}\n", exe.display()));

        let (mut proc, t) = with_serving_helper(processor_with_whitelist(whitelist));
        let mut exec = self_exec("./relative-name");
        assert!(!proc.process(&mut exec), "trusted binary must be suppressed even when exec'd by relative path");

        // Same PID exits: the trusted flag recorded at exec suppresses the exit too.
        let mut exit = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: std::process::id(),
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 2_000,
        });
        assert!(!proc.process(&mut exit));
        drop(proc);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn test_helper_unavailable_falls_back_to_path_hash_without_notice() {
        let (mut proc, t) = with_serving_helper(processor_with_whitelist(Arc::new(Whitelist::new())));
        let temp = TempTestFile::new("helper_fallback", b"fallback-bytes");
        let mut exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: u32::MAX, // no such process: helper answers Gone
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "x".into(),
            filename: temp.path.to_str().unwrap().into(),
            exe_hash: None,
            exe_path: None,
            timestamp_ns: 1_000,
        });
        proc.process(&mut exec);
        match exec {
            TelemetryRecord::ProcessExec(e) => {
                assert_eq!(e.exe_hash, Some(util::hex_encode_32(blake3::hash(b"fallback-bytes").as_bytes())));
                assert_eq!(e.exe_path, None);
            }
            _ => panic!("expected ProcessExec"),
        }
        assert_eq!(proc.take_notice(), None, "a per-PID miss is not a helper failure");
        drop(proc);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn test_helper_loss_raises_one_notice_and_falls_back() {
        let (daemon, helper) = crate::helper::socketpair().unwrap();
        drop(helper); // helper "died"
        let mut proc = processor_with_whitelist(Arc::new(Whitelist::new()))
            .with_exe_helper(HelperClient::new(daemon).unwrap());

        let temp = TempTestFile::new("helper_lost", b"lost-bytes");
        let mk = || {
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid: 77,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                comm: "x".into(),
                filename: temp.path.to_str().unwrap().into(),
                exe_hash: None,
                exe_path: None,
                timestamp_ns: 1_000,
            })
        };
        let mut first = mk();
        proc.process(&mut first);
        assert!(proc.take_notice().unwrap().contains("exe helper lost"));
        assert_eq!(proc.take_notice(), None, "notice is consumed once");

        let mut second = mk();
        proc.process(&mut second);
        assert_eq!(proc.take_notice(), None, "no repeat notice after the helper is dropped");
        match first {
            TelemetryRecord::ProcessExec(e) => {
                assert_eq!(e.exe_hash, Some(util::hex_encode_32(blake3::hash(b"lost-bytes").as_bytes())));
            }
            _ => panic!("expected ProcessExec"),
        }
    }
}
