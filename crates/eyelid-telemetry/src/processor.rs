use std::collections::HashMap;
use std::sync::Arc;
use crate::domain_cache::DomainCache;
use crate::hasher::Blake3Hasher;
use crate::socket_table::SocketTable;
use crate::rules::{Rules, RULE_HASH_MISMATCH};
use crate::whitelist::Whitelist;
use eyelid_common::{proto, util, Alert, EncryptedDnsEvent, ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord};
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

/// The same (binary path, digest) mismatch is alerted at most this often.
const HASH_MISMATCH_DEDUP_NS: u64 = 600 * util::NANOS_PER_SEC;

/// Bound on the mismatch dedup table; it is simply reset when full.
const MAX_RECENT_MISMATCHES: usize = 4096;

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
    rules: Arc<Rules>,
    live: HashMap<u32, LiveProc>,
    helper: Option<HelperClient>,
    pending_notice: Option<String>,
    derived: Vec<TelemetryRecord>,
    /// Last report time per (pid, protocol, destination, port), to collapse reconnect storms.
    recent_encrypted: HashMap<(u32, u8, IpAddr, u16), u64>,
    /// Detection alerts raised since the last `take_alerts`.
    alerts: Vec<Alert>,
    /// Last `hash_mismatch` alert time per (manifest path, actual digest).
    recent_mismatches: HashMap<(String, [u8; 32]), u64>,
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
            rules: Arc::new(Rules::default()),
            live: HashMap::new(),
            helper: None,
            pending_notice: None,
            derived: Vec::new(),
            recent_encrypted: HashMap::new(),
            alerts: Vec::new(),
            recent_mismatches: HashMap::new(),
        }
    }

    /// Evaluates the detection rules in `rules` (shared, so the coordinator can swap the
    /// ruleset on `SIGHUP`). Without this call every rule is disabled.
    pub fn with_rules(mut self, rules: Arc<Rules>) -> Self {
        self.rules = rules;
        self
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

    /// Returns and clears the detection alerts raised since the last call; the caller emits
    /// them after the record that triggered them.
    pub fn take_alerts(&mut self) -> Vec<Alert> {
        std::mem::take(&mut self.alerts)
    }

    /// `hash_mismatch`: the manifest lists the exec'd binary but its digest differs. Looks up
    /// the helper-resolved path, then the literal `execve` path; only when neither exists as a
    /// resolved path and the literal one missed is the path canonicalized (a syscall).
    fn check_hash_mismatch(&mut self, e: &ProcessEvent, actual: &[u8; 32], resolved: Option<&str>, hashable: bool) {
        let (severity, path, expected) = {
            let rules = self.rules.read();
            let rule = &rules.hash_mismatch;
            if !rule.enabled {
                return;
            }
            let found = resolved
                .and_then(|p| rule.manifest.get(p))
                .or_else(|| hashable.then(|| rule.manifest.get(&e.filename)).flatten())
                .or_else(|| (resolved.is_none() && hashable).then(|| rule.manifest.get_canonical(&e.filename)).flatten());
            let Some((path, expected)) = found else { return };
            if expected == actual {
                return;
            }
            (rule.severity, path.to_string_lossy().into_owned(), *expected)
        };
        let timestamp_ns = if e.snapshot { util::now_epoch_ns() } else { e.timestamp_ns };
        let key = (path, *actual);
        if let Some(&last) = self.recent_mismatches.get(&key) {
            if timestamp_ns.saturating_sub(last) < HASH_MISMATCH_DEDUP_NS {
                return;
            }
        }
        if self.recent_mismatches.len() >= MAX_RECENT_MISMATCHES {
            self.recent_mismatches.clear();
        }
        let path = key.0.clone();
        self.recent_mismatches.insert(key, timestamp_ns);
        let mut details = vec![
            ("path".to_string(), path.clone()),
            ("expected".to_string(), util::hex_encode_32(&expected)),
            ("actual".to_string(), util::hex_encode_32(actual)),
        ];
        if e.filename != path {
            details.push(("filename".to_string(), e.filename.clone()));
        }
        details.push(("uid".to_string(), e.uid.to_string()));
        details.push(("ppid".to_string(), e.ppid.to_string()));
        if e.snapshot {
            details.push(("snapshot".to_string(), "true".to_string()));
        }
        self.alerts.push(Alert {
            timestamp_ns,
            rule: RULE_HASH_MISMATCH.to_string(),
            severity,
            pid: Some(e.pid),
            comm: Some(e.comm.clone()),
            summary: format!("binary {path} does not match the manifest"),
            details,
        });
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
            basis,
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
                    e.exe_hash = Some(r.hash);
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
                e.exe_hash = Some(h);
                hash_bytes = Some(h);
            }
        }
        if let Some(h) = &hash_bytes {
            self.check_hash_mismatch(e, h, resolved_path.as_deref(), hashable);
        }
        let is_trusted = if let Some(h) = &hash_bytes {
            // The digest authenticates the content; the path must match a rule too.
            // Try the literal execve path (absolute only: a relative one would be
            // canonicalized against the daemon's cwd) and the helper's resolved path.
            (hashable && self.whitelist.is_trusted(&e.filename, h))
                || resolved_path.as_deref().is_some_and(|p| self.whitelist.is_trusted(p, h))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;
    use crate::rules::Ruleset;
    use eyelid_common::Severity;
    use std::path::PathBuf;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("eyelid-proc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn processor(manifest_text: &str, enabled: bool) -> TapProcessor {
        let mut ruleset = Ruleset::default();
        ruleset.hash_mismatch.enabled = enabled;
        ruleset.hash_mismatch.severity = Severity::High;
        ruleset.hash_mismatch.manifest = Manifest::parse(manifest_text);
        TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        )
        .with_rules(Arc::new(Rules::new(ruleset)))
    }

    fn exec(filename: &str, ts: u64, snapshot: bool) -> TelemetryRecord {
        TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 42,
            ppid: 7,
            uid: 1000,
            gid: 1000,
            comm: "prog".into(),
            filename: filename.into(),
            exe_hash: None,
            exe_path: None,
            snapshot,
            timestamp_ns: ts,
        })
    }

    fn binary(dir: &std::path::Path, content: &[u8]) -> (String, [u8; 32]) {
        let path = dir.join("prog");
        std::fs::write(&path, content).unwrap();
        let path = path.to_str().unwrap().to_string();
        let digest = Blake3Hasher::new(4).hash_file(&path).unwrap();
        (path, digest)
    }

    #[test]
    fn mismatch_alerts_with_the_contract_details() {
        let dir = scratch("mismatch");
        let (path, actual) = binary(&dir, b"tampered");
        let manifest = format!("{}  {path}\n", util::hex_encode_32(&[0xab; 32]));
        let mut p = processor(&manifest, true);
        assert!(p.process(&mut exec(&path, 5, false)));
        let alerts = p.take_alerts();
        assert_eq!(alerts.len(), 1);
        let a = &alerts[0];
        assert_eq!((a.rule.as_str(), a.severity, a.pid, a.timestamp_ns), ("hash_mismatch", Severity::High, Some(42), 5));
        assert_eq!(a.comm.as_deref(), Some("prog"));
        assert_eq!(a.summary, format!("binary {path} does not match the manifest"));
        let keys: Vec<&str> = a.details.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["path", "expected", "actual", "uid", "ppid"]);
        assert_eq!(a.detail("path"), Some(path.as_str()));
        assert_eq!(a.detail("expected"), Some(util::hex_encode_32(&[0xab; 32]).as_str()));
        assert_eq!(a.detail("actual"), Some(util::hex_encode_32(&actual).as_str()));
        assert_eq!((a.detail("uid"), a.detail("ppid")), (Some("1000"), Some("7")));
        assert!(p.take_alerts().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_alert_is_flagged_and_symlinked_exec_reports_the_filename() {
        let dir = scratch("snapshot");
        let (path, _) = binary(&dir, b"tampered");
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let manifest = format!("{}  {path}\n", util::hex_encode_32(&[1; 32]));
        let mut p = processor(&manifest, true);
        let link = link.to_str().unwrap().to_string();
        p.process(&mut exec(&link, 5, true));
        let alerts = p.take_alerts();
        assert_eq!(alerts.len(), 1);
        let canonical = std::fs::canonicalize(&path).unwrap();
        // The canonical alias of the listed path matched; the literal argument is reported too.
        assert_eq!(alerts[0].detail("path"), Some(canonical.to_str().unwrap()));
        assert_eq!(alerts[0].detail("filename"), Some(link.as_str()));
        assert_eq!(alerts[0].detail("snapshot"), Some("true"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn matching_unlisted_unhashed_and_disabled_do_not_alert() {
        let dir = scratch("quiet");
        let (path, actual) = binary(&dir, b"genuine");
        let good = format!("{}  {path}\n", util::hex_encode_32(&actual));
        let mut p = processor(&good, true);
        p.process(&mut exec(&path, 1, false));
        assert!(p.take_alerts().is_empty(), "matching digest");

        let other = format!("{}  /usr/bin/something-else\n", util::hex_encode_32(&[9; 32]));
        let mut p = processor(&other, true);
        p.process(&mut exec(&path, 1, false));
        assert!(p.take_alerts().is_empty(), "unlisted path");

        let bad = format!("{}  /nonexistent/eyelid-test-bin\n", util::hex_encode_32(&[9; 32]));
        let mut p = processor(&bad, true);
        p.process(&mut exec("/nonexistent/eyelid-test-bin", 1, false));
        assert!(p.take_alerts().is_empty(), "unhashable exec");

        let bad = format!("{}  {path}\n", util::hex_encode_32(&[9; 32]));
        let mut p = processor(&bad, false);
        p.process(&mut exec(&path, 1, false));
        assert!(p.take_alerts().is_empty(), "rule disabled");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeat_is_deduplicated_per_digest_and_expires() {
        let dir = scratch("dedup");
        let (path, _) = binary(&dir, b"first");
        let manifest = format!("{}  {path}\n", util::hex_encode_32(&[3; 32]));
        let mut p = processor(&manifest, true);
        p.process(&mut exec(&path, 1_000, false));
        assert_eq!(p.take_alerts().len(), 1);
        p.process(&mut exec(&path, 1_000 + HASH_MISMATCH_DEDUP_NS - 1, false));
        assert!(p.take_alerts().is_empty(), "repeat inside the window");
        // The binary changes again: a different digest is a new finding.
        std::fs::write(&path, b"second, different").unwrap();
        // The inode cache keys on mtime/size; the length differs, so it rehashes.
        p.process(&mut exec(&path, 2_000, false));
        assert_eq!(p.take_alerts().len(), 1, "different digest");
        p.process(&mut exec(&path, 2_000 + HASH_MISMATCH_DEDUP_NS, false));
        assert_eq!(p.take_alerts().len(), 1, "after the window");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
