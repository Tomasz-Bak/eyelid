use crate::domain_cache::DomainCache;
use crate::encrypted_dns::{classify, ENCRYPTED_DNS_PORT};
use crate::hasher::Blake3Hasher;
use crate::helper::wire::{FileKind, Origin};
use crate::helper::{HelperClient, Resolution, ResolvedExe};
use crate::lineage::{Lineage, ProcInfo};
use crate::manifest::Manifest;
use crate::rules::{
    glob_match, Rules, RULE_FILELESS_EXEC, RULE_FOREIGN_EXEC, RULE_FOREIGN_EXEC_DROPPED,
    RULE_HASH_MISMATCH, RULE_IMAGE_MISMATCH, RULE_NEW_LISTENER, RULE_PRIVILEGE_CHANGE,
    RULE_SERVICE_SHELL, RULE_SHELL_CONNECT, RULE_STALE_BINARY, RULE_WRITABLE_DIR_EXEC,
};
use crate::socket_table::SocketTable;
use crate::whitelist::Whitelist;
use eyelid_common::{
    proto, util, Alert, EncryptedDnsEvent, ProcessEvent, ProcessExitEvent, Severity, SocketEvent,
    TelemetryRecord,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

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

/// The same (rule, key) finding from the exec/socket rules is alerted at most this often.
const ALERT_DEDUP_NS: u64 = 600 * util::NANOS_PER_SEC;

/// Bound on the shared dedup table of the exec/socket rules; it is simply reset when full.
const MAX_RECENT_ALERTS: usize = 4096;

/// Bound on the container ids remembered for the first-sighting notice; the oldest is dropped.
const MAX_SEEN_CONTAINERS: usize = 4096;

/// Container id used when the helper could not read the cgroup.
const UNKNOWN_CONTAINER: &str = "unknown";

/// Bounded set of container ids already announced.
#[derive(Default)]
struct SeenContainers {
    ids: HashSet<String>,
    order: VecDeque<String>,
}

impl SeenContainers {
    /// Records `id`; true when it was not present.
    fn insert(&mut self, id: &str) -> bool {
        if self.ids.contains(id) {
            return false;
        }
        if self.order.len() >= MAX_SEEN_CONTAINERS {
            if let Some(oldest) = self.order.pop_front() {
                self.ids.remove(&oldest);
            }
        }
        self.ids.insert(id.to_owned());
        self.order.push_back(id.to_owned());
        true
    }
}

/// Per-PID state: exec start time (if the exec was observed), command name, real uid (from
/// the exec/snapshot record), and whether the executable matched the whitelist (its
/// exec/exit events are suppressed).
struct LiveProc {
    start_ns: Option<u64>,
    comm: String,
    uid: Option<u32>,
    trusted: bool,
}

/// Returns true (and records `now`) unless `(rule, key)` was already reported within the window.
fn dedup_allows(
    table: &mut HashMap<(&'static str, String), u64>,
    rule: &'static str,
    key: String,
    now: u64,
) -> bool {
    if let Some(&last) = table.get(&(rule, key.clone())) {
        if now.saturating_sub(last) < ALERT_DEDUP_NS {
            return false;
        }
    }
    if table.len() >= MAX_RECENT_ALERTS {
        table.clear();
    }
    table.insert((rule, key), now);
    true
}

/// `p == dir || p` is below `dir`.
fn path_under(p: &str, dir: &str) -> bool {
    p.strip_prefix(dir)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// What an audited layer's manifest says about an exec'd file.
struct ImageVerdict {
    /// Digest the manifest lists for the path (`None`: not listed).
    expected: Option<[u8; 32]>,
    image: Option<String>,
    severity: Severity,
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
    /// Last alert time per (rule, key) for the exec and socket rules.
    recent_alerts: HashMap<(&'static str, String), u64>,
    /// Containers whose first foreign exec was already announced.
    seen_containers: SeenContainers,
    /// First-sighting notices raised since the last `take_container_notices`.
    container_notices: Vec<String>,
    /// Execs and exits recorded for process attribution outside the processor.
    lineage: Option<Arc<Lineage>>,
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
            recent_alerts: HashMap::new(),
            seen_containers: SeenContainers::default(),
            container_notices: Vec::new(),
            lineage: None,
        }
    }

    /// Records every exec (with its parent and resolved executable) and exit in `lineage`.
    pub fn with_lineage(mut self, lineage: Arc<Lineage>) -> Self {
        self.lineage = Some(lineage);
        self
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

    /// Returns and clears the notices about containers seen executing files no manifest covers
    /// (one per container id); the caller writes them as `containers` notices.
    pub fn take_container_notices(&mut self) -> Vec<String> {
        std::mem::take(&mut self.container_notices)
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
    fn check_hash_mismatch(
        &mut self,
        e: &ProcessEvent,
        actual: &[u8; 32],
        resolved: Option<&str>,
        hashable: bool,
    ) {
        let (severity, path, expected) = {
            let rules = self.rules.read();
            let rule = &rules.hash_mismatch;
            if !rule.enabled {
                return;
            }
            let found = resolved
                .and_then(|p| rule.manifest.get(p))
                .or_else(|| hashable.then(|| rule.manifest.get(&e.filename)).flatten())
                .or_else(|| {
                    (resolved.is_none() && hashable)
                        .then(|| rule.manifest.get_canonical(&e.filename))
                        .flatten()
                });
            let Some((path, expected)) = found else {
                return;
            };
            if expected == actual {
                return;
            }
            (
                rule.severity,
                path.to_string_lossy().into_owned(),
                *expected,
            )
        };
        let timestamp_ns = if e.snapshot {
            util::now_epoch_ns()
        } else {
            e.timestamp_ns
        };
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

    /// `image_mismatch`: a container file from an audited layer that its manifest does not
    /// list with this digest.
    fn raise_image_mismatch(
        &mut self,
        e: &ProcessEvent,
        hash: &[u8; 32],
        path: &str,
        origin: &Origin,
        verdict: ImageVerdict,
    ) {
        let ImageVerdict {
            expected,
            image,
            severity,
        } = verdict;
        let container = if origin.cgroup.is_empty() {
            UNKNOWN_CONTAINER
        } else {
            origin.cgroup.as_str()
        };
        let timestamp_ns = if e.snapshot {
            util::now_epoch_ns()
        } else {
            e.timestamp_ns
        };
        let digest = util::hex_encode_32(hash);
        if !dedup_allows(
            &mut self.recent_alerts,
            RULE_IMAGE_MISMATCH,
            format!("{container}\0{digest}\0{path}"),
            timestamp_ns,
        ) {
            return;
        }
        let layer = &origin.layer;
        let summary = if expected.is_some() {
            format!("container binary {path} does not match the audited layer {layer}")
        } else {
            format!("container binary {path} is not in the audited layer {layer}")
        };
        let mut details = vec![
            ("path".to_string(), path.to_string()),
            ("hash".to_string(), digest),
        ];
        if let Some(expected) = expected {
            details.push(("expected".to_string(), util::hex_encode_32(&expected)));
        }
        details.push(("layer".to_string(), layer.clone()));
        if let Some(image) = image {
            details.push(("image".to_string(), image));
        }
        details.push(("cgroup".to_string(), container.to_string()));
        if origin.mntns != 0 {
            details.push(("mntns".to_string(), origin.mntns.to_string()));
        }
        if e.snapshot {
            details.push(("snapshot".to_string(), "true".to_string()));
        }
        self.alerts.push(Alert {
            timestamp_ns,
            rule: RULE_IMAGE_MISMATCH.to_string(),
            severity,
            pid: Some(e.pid),
            comm: Some(e.comm.clone()),
            summary,
            details,
        });
    }

    /// `foreign_exec` and `foreign_exec_dropped`: the helper reported a file that is not the
    /// host's own. Also announces each container id once. A file from an audited layer
    /// (`image_mismatch`) is checked against its manifest first: a match raises nothing and
    /// does not announce the container, a difference raises `image_mismatch` instead.
    fn check_foreign_exec(
        &mut self,
        e: &ProcessEvent,
        hash: &[u8; 32],
        path: &str,
        origin: &Origin,
    ) {
        if !origin.kind.is_foreign() {
            return;
        }
        if origin.kind == FileKind::Foreign && !origin.layer.is_empty() {
            let audited = {
                let rules = self.rules.read();
                let r = &rules.image_mismatch;
                r.enabled
                    .then(|| r.layers.get(&origin.layer))
                    .flatten()
                    .map(|m| ImageVerdict {
                        expected: m.get(path).copied(),
                        image: m.image.clone(),
                        severity: r.severity,
                    })
            };
            if let Some(verdict) = audited {
                if verdict.expected.as_ref() != Some(hash) {
                    self.raise_image_mismatch(e, hash, path, origin, verdict);
                }
                return;
            }
        }
        let dropped = origin.kind == FileKind::ForeignDropped;
        let container = if origin.cgroup.is_empty() {
            UNKNOWN_CONTAINER
        } else {
            origin.cgroup.as_str()
        };
        let rules = self.rules.read();
        let (rule, severity, active) = if dropped {
            let r = &rules.foreign_exec_dropped;
            (RULE_FOREIGN_EXEC_DROPPED, r.severity, r.enabled)
        } else {
            let r = &rules.foreign_exec;
            let allowed = r.allow.iter().any(|p| glob_match(p, &origin.cgroup));
            (RULE_FOREIGN_EXEC, r.severity, r.enabled && !allowed)
        };
        if (rules.foreign_exec.enabled || rules.foreign_exec_dropped.enabled)
            && self.seen_containers.insert(container)
        {
            self.container_notices.push(format!(
                "container {container}: executables not covered by a manifest"
            ));
        }
        if !active {
            return;
        }
        let timestamp_ns = if e.snapshot {
            util::now_epoch_ns()
        } else {
            e.timestamp_ns
        };
        let digest = util::hex_encode_32(hash);
        if !dedup_allows(
            &mut self.recent_alerts,
            rule,
            format!("{container}\0{digest}"),
            timestamp_ns,
        ) {
            return;
        }
        let mut details = vec![
            ("path".to_string(), path.to_string()),
            ("hash".to_string(), digest),
            ("cgroup".to_string(), container.to_string()),
        ];
        if origin.mntns != 0 {
            details.push(("mntns".to_string(), origin.mntns.to_string()));
        }
        if dropped {
            details.push(("upperdir".to_string(), origin.upperdir.clone()));
        }
        if e.snapshot {
            details.push(("snapshot".to_string(), "true".to_string()));
        }
        let summary = if dropped {
            format!(
                "{} runs {path}, written in the writable layer of container {container}",
                e.comm
            )
        } else {
            format!(
                "{} runs {path} from container {container}, not covered by a manifest",
                e.comm
            )
        };
        self.alerts.push(Alert {
            timestamp_ns,
            rule: rule.to_string(),
            severity,
            pid: Some(e.pid),
            comm: Some(e.comm.clone()),
            summary,
            details,
        });
    }

    /// Exec rules: `stale_binary`, `fileless_exec`, `writable_dir_exec`, `service_shell`,
    /// `privilege_change`. Runs before the exec'ing process is tracked, so parent lookups never
    /// see itself.
    ///
    /// `host_digest` is the exe helper's digest of the running file of a host process; `None`
    /// for containers and without the helper, so `stale_binary` never matches those.
    fn check_exec_rules(&mut self, e: &ProcessEvent, host_digest: Option<&[u8; 32]>) {
        let rules = self.rules.read();
        let path = e.exe_path.as_deref().unwrap_or(&e.filename);
        let timestamp_ns = if e.snapshot {
            util::now_epoch_ns()
        } else {
            e.timestamp_ns
        };
        let comm = e.comm.as_str();
        let parent = self.live.get(&e.ppid).filter(|_| e.ppid != e.pid);
        let alerts = &mut self.alerts;
        let recent = &mut self.recent_alerts;
        let mut raise =
            |rule: &'static str, severity, summary: String, mut details: Vec<(String, String)>| {
                if e.snapshot {
                    details.push(("snapshot".to_string(), "true".to_string()));
                }
                alerts.push(Alert {
                    timestamp_ns,
                    rule: rule.to_string(),
                    severity,
                    pid: Some(e.pid),
                    comm: Some(e.comm.clone()),
                    summary,
                    details,
                });
            };

        let stale = host_digest.and_then(|digest| {
            let r = &rules.stale_binary;
            let original = path.strip_suffix(" (deleted)")?;
            if !r.enabled {
                return None;
            }
            let listed = |m: &Manifest| m.get(original).is_some_and(|(_, d)| d == digest);
            let matched = if listed(&rules.hash_mismatch.manifest) {
                "current"
            } else if listed(&r.previous) {
                "previous"
            } else {
                return None;
            };
            Some((original, matched, digest))
        });
        if let Some((original, matched, digest)) = stale {
            if dedup_allows(
                recent,
                RULE_STALE_BINARY,
                format!("{path}\0{comm}"),
                timestamp_ns,
            ) {
                raise(
                    RULE_STALE_BINARY,
                    rules.stale_binary.severity,
                    format!("process {comm} runs a replaced binary {original}; restart it"),
                    vec![
                        ("path".to_string(), original.to_string()),
                        ("hash".to_string(), util::hex_encode_32(digest)),
                        ("matched".to_string(), matched.to_string()),
                        ("uid".to_string(), e.uid.to_string()),
                        ("ppid".to_string(), e.ppid.to_string()),
                    ],
                );
            }
        }

        let r = &rules.fileless_exec;
        if stale.is_none()
            && r.enabled
            && (e.unlinked
                || path.starts_with("/memfd:")
                || path.starts_with("memfd:")
                || path.ends_with(" (deleted)"))
            && dedup_allows(
                recent,
                RULE_FILELESS_EXEC,
                format!("{path}\0{comm}"),
                timestamp_ns,
            )
        {
            raise(
                RULE_FILELESS_EXEC,
                r.severity,
                format!("process {comm} runs from a fileless or deleted binary {path}"),
                vec![
                    ("path".to_string(), path.to_string()),
                    ("uid".to_string(), e.uid.to_string()),
                    ("ppid".to_string(), e.ppid.to_string()),
                ],
            );
        }

        let r = &rules.writable_dir_exec;
        if r.enabled
            && r.dirs.iter().any(|d| path_under(path, d))
            && !r.allow_paths.iter().any(|d| path_under(path, d))
            && !parent.is_some_and(|p| r.allow_parents.contains(p.comm.as_str()))
            && dedup_allows(
                recent,
                RULE_WRITABLE_DIR_EXEC,
                path.to_string(),
                timestamp_ns,
            )
        {
            raise(
                RULE_WRITABLE_DIR_EXEC,
                r.severity,
                format!("binary executed from writable directory: {path}"),
                vec![
                    ("path".to_string(), path.to_string()),
                    ("uid".to_string(), e.uid.to_string()),
                    ("ppid".to_string(), e.ppid.to_string()),
                    (
                        "parent_comm".to_string(),
                        parent.map_or("?", |p| p.comm.as_str()).to_string(),
                    ),
                ],
            );
        }

        let r = &rules.service_shell;
        if r.enabled && r.shells.contains(comm) {
            if let Some(p) = parent.filter(|p| r.services.contains(p.comm.as_str())) {
                if dedup_allows(
                    recent,
                    RULE_SERVICE_SHELL,
                    format!("{}\0{comm}", p.comm),
                    timestamp_ns,
                ) {
                    raise(
                        RULE_SERVICE_SHELL,
                        r.severity,
                        format!("{} (pid {}) started {comm}", p.comm, e.ppid),
                        vec![
                            ("parent_comm".to_string(), p.comm.clone()),
                            ("ppid".to_string(), e.ppid.to_string()),
                            ("path".to_string(), path.to_string()),
                            ("uid".to_string(), e.uid.to_string()),
                        ],
                    );
                }
            }
        }

        let r = &rules.privilege_change;
        if r.enabled && e.uid == 0 {
            if let Some((p, parent_uid)) =
                parent.and_then(|p| p.uid.filter(|&u| u != 0).map(|u| (p, u)))
            {
                if !r.allow_parents.contains(p.comm.as_str())
                    && dedup_allows(
                        recent,
                        RULE_PRIVILEGE_CHANGE,
                        format!("{}\0{comm}", p.comm),
                        timestamp_ns,
                    )
                {
                    raise(
                        RULE_PRIVILEGE_CHANGE,
                        r.severity,
                        format!(
                            "{comm} runs as root, started by {} running as uid {parent_uid}",
                            p.comm
                        ),
                        vec![
                            ("parent_comm".to_string(), p.comm.clone()),
                            ("parent_uid".to_string(), parent_uid.to_string()),
                            ("ppid".to_string(), e.ppid.to_string()),
                            ("path".to_string(), path.to_string()),
                        ],
                    );
                }
            }
        }
    }

    /// Socket rules: `shell_connect` (SYN_SENT -> ESTABLISHED) and `new_listener` (-> LISTEN).
    fn check_socket_rules(&mut self, s: &SocketEvent) {
        if s.protocol != proto::IPPROTO_TCP {
            return;
        }
        let connect = s.old_state == proto::TCP_SYN_SENT
            && s.new_state == proto::TCP_ESTABLISHED
            && s.pid != 0;
        let listen = s.new_state == proto::TCP_LISTEN;
        if !connect && !listen {
            return;
        }
        {
            let rules = self.rules.read();
            if !((connect && rules.shell_connect.enabled) || (listen && rules.new_listener.enabled))
            {
                return;
            }
        }
        let comm = if s.pid != 0 {
            self.comm_for(s.pid)
        } else {
            None
        };
        let rules = self.rules.read();
        let ts = s.timestamp_ns;
        if connect {
            let r = &rules.shell_connect;
            let Some(comm) = comm.as_deref() else { return };
            if r.enabled
                && r.comms.contains(comm)
                && (r.ports.is_empty() || r.ports.contains(&s.dport))
                && !(r.ignore_loopback && s.daddr.is_loopback())
            {
                let remote = std::net::SocketAddr::new(s.daddr, s.dport).to_string();
                if dedup_allows(
                    &mut self.recent_alerts,
                    RULE_SHELL_CONNECT,
                    format!("{} {remote}", s.pid),
                    ts,
                ) {
                    let summary = match &s.remote_domain {
                        Some(d) => format!("{comm} connected to {remote} ({d})"),
                        None => format!("{comm} connected to {remote}"),
                    };
                    let mut details = vec![("remote".to_string(), remote)];
                    if let Some(d) = &s.remote_domain {
                        details.push(("remote_domain".to_string(), d.clone()));
                    }
                    details.push(("local_port".to_string(), s.sport.to_string()));
                    self.alerts.push(Alert {
                        timestamp_ns: ts,
                        rule: RULE_SHELL_CONNECT.to_string(),
                        severity: r.severity,
                        pid: Some(s.pid),
                        comm: Some(comm.to_string()),
                        summary,
                        details,
                    });
                }
            }
        } else {
            let r = &rules.new_listener;
            let name = comm.as_deref().unwrap_or("?");
            if r.enabled
                && !r.allow_ports.contains(&s.sport)
                && !r.allow_comms.contains(name)
                && (!r.ignore_loopback || !s.saddr.is_loopback())
                && dedup_allows(
                    &mut self.recent_alerts,
                    RULE_NEW_LISTENER,
                    format!("{name}\0{}", s.sport),
                    ts,
                )
            {
                self.alerts.push(Alert {
                    timestamp_ns: ts,
                    rule: RULE_NEW_LISTENER.to_string(),
                    severity: r.severity,
                    pid: (s.pid != 0).then_some(s.pid),
                    comm: comm.clone(),
                    summary: format!("{name} listens on {}:{}", s.saddr, s.sport),
                    details: vec![
                        ("address".to_string(), s.saddr.to_string()),
                        ("port".to_string(), s.sport.to_string()),
                    ],
                });
            }
        }
    }

    /// Command name for `pid`: the tracked one, else read from `/proc` (and tracked if room).
    fn comm_for(&mut self, pid: u32) -> Option<String> {
        if let Some(p) = self.live.get(&pid) {
            return Some(p.comm.clone());
        }
        let resolved = crate::read_proc_comm(pid);
        if let Some(c) = &resolved {
            if self.live.len() < MAX_LIVE_PROCESSES {
                self.live.insert(
                    pid,
                    LiveProc {
                        start_ns: None,
                        comm: c.clone(),
                        uid: None,
                        trusted: false,
                    },
                );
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
        let remote_domain = s
            .remote_domain
            .clone()
            .or_else(|| self.domain_cache.lookup(s.daddr));
        let Some((kind, basis)) = classify(s.protocol, s.daddr, s.dport, remote_domain.as_deref())
        else {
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
        let comm = if s.pid != 0 {
            self.comm_for(s.pid)
        } else {
            None
        };
        self.derived
            .push(TelemetryRecord::EncryptedDns(EncryptedDnsEvent {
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
        let mut resolved = None;
        if let Some(helper) = &mut self.helper {
            match helper.resolve(e.pid, &e.comm) {
                Resolution::Resolved(r) => resolved = Some(r),
                Resolution::Unavailable => {}
                Resolution::Disconnected => {
                    self.helper = None;
                    self.pending_notice = Some(HELPER_LOST_NOTICE.to_string());
                }
            }
        }
        self.on_exec_resolved(e, resolved)
    }

    /// [`on_exec`](Self::on_exec) after the helper's answer (`None`: no helper, or no answer).
    fn on_exec_resolved(&mut self, e: &mut ProcessEvent, resolved: Option<ResolvedExe>) -> bool {
        let mut hash_bytes = None;
        let mut resolved_path = None;
        let mut origin = Origin::default();
        let mut host_digest = None;
        if let Some(r) = resolved {
            host_digest = (!r.origin.kind.is_foreign()).then_some(r.hash);
            e.exe_hash = Some(r.hash);
            hash_bytes = Some(r.hash);
            resolved_path = Some(r.path);
            origin = r.origin;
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
            // A container's own file is never compared with the host manifest.
            if origin.kind.is_foreign() {
                let path = resolved_path.as_deref().unwrap_or(&e.filename);
                self.check_foreign_exec(e, h, path, &origin);
            } else {
                self.check_hash_mismatch(e, h, resolved_path.as_deref(), hashable);
            }
        }
        let is_trusted = if let Some(h) = &hash_bytes {
            // The digest authenticates the content; the path must match a rule too.
            // Try the literal execve path (absolute only: a relative one would be
            // canonicalized against the daemon's cwd) and the helper's resolved path.
            (hashable && self.whitelist.is_trusted(&e.filename, h))
                || resolved_path
                    .as_deref()
                    .is_some_and(|p| self.whitelist.is_trusted(p, h))
        } else {
            false
        };
        if let Some(path) = resolved_path {
            if path != e.filename {
                e.exe_path = Some(path);
            }
        } else if e.unlinked {
            e.exe_path = Some(unlinked_exe_path(&e.filename, &e.exe_name));
        }
        // Trusted binaries are still evaluated: an attacker may abuse one.
        self.check_exec_rules(e, host_digest.as_ref());
        if let Some(lineage) = &self.lineage {
            let exe = e.exe_path.as_deref().unwrap_or(&e.filename);
            lineage.record_exec(
                e.pid,
                ProcInfo {
                    comm: e.comm.clone(),
                    ppid: e.ppid,
                    exe: is_hashable_path(exe).then(|| exe.to_owned()),
                    started_ns: None,
                },
                util::now_epoch_ns(),
            );
        }
        if self.live.len() >= MAX_LIVE_PROCESSES {
            evict_oldest(&mut self.live);
        }
        self.live.insert(
            e.pid,
            LiveProc {
                start_ns: Some(e.timestamp_ns),
                comm: e.comm.clone(),
                uid: Some(e.uid),
                trusted: is_trusted,
            },
        );
        !is_trusted
    }

    /// Stops tracking the process, filling in its lifetime when the exec was observed.
    fn on_exit(&mut self, e: &mut ProcessExitEvent) -> bool {
        if let Some(lineage) = &self.lineage {
            lineage.record_exit(e.pid, util::now_epoch_ns());
        }
        let mut was_trusted = false;
        if let Some(p) = self.live.remove(&e.pid) {
            was_trusted = p.trusted;
            if let Some(start) = p.start_ns.filter(|&start| e.timestamp_ns >= start) {
                e.duration_ms = Some((e.timestamp_ns - start) / util::NANOS_PER_MILLI);
            }
        }
        self.socket_table.mark_exited(e.pid, util::now_epoch_ns());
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
            self.socket_table.remove(s.protocol, s.family, s.sport);
        }
        self.note_encrypted_dns(s);
        self.check_socket_rules(s);
        // UDP routing records exist only to attribute DNS queries (and spot DoQ); they
        // are not connections worth showing.
        !(s.protocol == proto::IPPROTO_UDP
            && (s.dport == proto::DNS_PORT || s.dport == ENCRYPTED_DNS_PORT))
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
/// Path of an unlinked executable the helper could not resolve, in the form of the kernel's
/// `/proc/<pid>/exe` link: `/memfd:<name> (deleted)`, or `<filename> (deleted)` for a path
/// exec. An exec through a descriptor (`/dev/fd/N`, `/proc/<pid>/fd/N`) names the dentry:
/// `/dev/fd/N (deleted, <name>)`.
fn unlinked_exe_path(filename: &str, exe_name: &str) -> String {
    if let Some(name) = exe_name.strip_prefix("memfd:") {
        return format!("/memfd:{name} (deleted)");
    }
    let by_descriptor = filename.starts_with("/dev/fd/")
        || filename
            .strip_prefix("/proc/")
            .is_some_and(|rest| rest.split_once("/fd/").is_some());
    match (by_descriptor, exe_name.is_empty()) {
        (false, _) => format!("{filename} (deleted)"),
        (true, true) => format!("{filename} (deleted)"),
        (true, false) => format!("{filename} (deleted, {exe_name})"),
    }
}

fn is_hashable_path(path: &str) -> bool {
    path.starts_with('/') && !path.starts_with("/proc/") && !path.starts_with("/dev/fd/")
}

#[cfg(test)]
mod tests;
