use std::net::SocketAddr;

use eyelid_common::TelemetryRecord;
use serde::Serialize;

use crate::coverage::CoverageGap;

/// One image of a process that exec'd in place.
#[derive(Debug, Clone, Serialize)]
pub struct ExecStep {
    pub timestamp_ns: u64,
    pub comm: String,
    pub exe: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TargetInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub exe_hash: Option<String>,
    pub start_ns: Option<u64>,
    pub end_ns: Option<u64>,
    pub exit_code: Option<i32>,
    pub duration_ms: Option<u64>,
    pub alive_at_t: bool,
    /// Only set when the process was alive at T and its start is known.
    pub age_at_t_ms: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct AncestorInfo {
    pub pid: u32,
    /// No exec/exit record for this parent exists in the log.
    pub unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_ns: Option<u64>,
}

/// One hop of the exec chain (root-most known ancestor first, target last): the lifetime's
/// first image, then the images it exec'd into in place.
#[derive(Debug, Serialize)]
pub struct ExecHop {
    pub pid: u32,
    /// No exec/exit record for this parent exists in the log.
    pub unknown: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_ns: Option<u64>,
    /// The process predates the daemon; its start is the real process start time.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub snapshot: bool,
    /// Later images of this process (exec in place with a different comm or exe).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub execs: Vec<ExecStep>,
    /// Middle steps dropped from `execs` (per-lifetime cap).
    #[serde(skip_serializing_if = "is_zero")]
    pub execs_dropped: u64,
}

fn is_zero<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

impl ExecHop {
    pub(super) fn unknown(pid: u32) -> Self {
        Self {
            pid,
            unknown: true,
            comm: None,
            exe: None,
            exe_hash: None,
            start_ns: None,
            snapshot: false,
            execs: Vec::new(),
            execs_dropped: 0,
        }
    }
}

/// How the target's first exec came to be in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOrigin {
    /// Seen by the daemon's start-up `/proc` scan: the process predates that daemon start.
    Snapshot,
    /// Observed live, after a daemon start.
    Live,
}

/// A period with no daemon running (between a shutdown or unclean end and the next boot marker).
#[derive(Debug, Clone, Serialize)]
pub struct DaemonGap {
    pub from_ns: u64,
    /// `None`: the daemon was still down at the end of the log.
    pub to_ns: Option<u64>,
    /// The run before the gap had no shutdown marker; `from_ns` is the last record it wrote.
    pub unclean: bool,
}

impl DaemonGap {
    pub(super) fn contains(&self, ts: u64) -> bool {
        self.from_ns <= ts && self.to_ns.is_none_or(|to| ts < to)
    }
}

/// The system boot and daemon coverage around the target; present when the log has boot markers.
#[derive(Debug, Serialize)]
pub struct BootInfo {
    /// `None`: the target predates the first boot marker.
    pub system_boot_ns: Option<u64>,
    pub boot_id: Option<String>,
    /// Daemon starts (boot markers) within this system boot.
    pub daemon_starts: usize,
    /// `None` when the target's start is unknown.
    pub origin: Option<TargetOrigin>,
    /// T falls in a period with the daemon down.
    pub daemon_down_at_t: bool,
    /// Daemon-down periods that overlap the target's lifetime or contain T.
    pub gaps_total: usize,
    pub gaps: Vec<DaemonGap>,
}

/// A child or sibling process.
#[derive(Debug, Serialize)]
pub struct ProcRef {
    pub pid: u32,
    pub comm: Option<String>,
    pub exe: Option<String>,
    pub start_ns: Option<u64>,
    pub exit_code: Option<i32>,
}

#[derive(Debug, Serialize)]
pub struct OpenSocket {
    pub protocol: String,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: String,
    pub remote_domain: Option<String>,
    /// Time of the last observed transition at or before T.
    pub since_ns: u64,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub pid: u32,
    pub at_ns: u64,
    pub window_ns: u64,
    /// No lifetime covered T; `target` is the nearest earlier one.
    pub nearest: bool,
    pub target: Option<TargetInfo>,
    /// System boot and daemon coverage (boot markers); `None` for logs without markers.
    pub boot: Option<BootInfo>,
    /// Heartbeat coverage gaps containing T (the log cannot vouch for activity around T).
    /// Omitted from the JSON when empty, like the other coverage fields.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps_at_t: Vec<CoverageGap>,
    /// Coverage gaps that contain T or overlap the target's lifetime.
    #[serde(skip_serializing_if = "is_zero")]
    pub coverage_gaps_total: usize,
    /// The first `MAX_GAPS` of those.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<CoverageGap>,
    /// Parent first, then upward, at most `ancestry_depth` entries.
    pub ancestry: Vec<AncestorInfo>,
    pub ancestry_depth: usize,
    /// The depth limit cut the chain short (more ancestors exist).
    pub ancestry_truncated: bool,
    /// Root-most known ancestor first, the target last; cut at `ancestry_depth` ancestors.
    pub exec_chain: Vec<ExecHop>,
    /// Lifetimes with this pid as parent that started at or after T, within the target's lifetime.
    pub children_total: usize,
    pub children: Vec<ProcRef>,
    /// Other lifetimes with the target's ppid since `boot_start_ns` (see `detect_boots`).
    pub siblings_total: usize,
    pub siblings: Vec<ProcRef>,
    /// Start of the system run the siblings are taken from: the system boot (boot markers), an
    /// inferred boot, else the first record in the log.
    pub boot_start_ns: Option<u64>,
    /// `boot_start_ns` came from the pid-drop heuristic (logs without boot markers only).
    pub boot_inferred: bool,
    pub sockets_at_t: Vec<OpenSocket>,
    /// Target-lifetime records with `at - window <= ts <= at + window`, sorted by time.
    pub events: Vec<TelemetryRecord>,
    pub events_before_window: usize,
    pub events_after_window: usize,
}

impl Report {
    /// The report for a pid with no instance in the log.
    pub(super) fn not_found(pid: u32, at_ns: u64, window_ns: u64, ancestry_depth: usize) -> Self {
        Self {
            pid,
            at_ns,
            window_ns,
            nearest: false,
            target: None,
            boot: None,
            coverage_gaps_at_t: Vec::new(),
            coverage_gaps_total: 0,
            coverage_gaps: Vec::new(),
            ancestry: Vec::new(),
            ancestry_depth,
            ancestry_truncated: false,
            exec_chain: Vec::new(),
            children_total: 0,
            children: Vec::new(),
            siblings_total: 0,
            siblings: Vec::new(),
            boot_start_ns: None,
            boot_inferred: false,
            sockets_at_t: Vec::new(),
            events: Vec::new(),
            events_before_window: 0,
            events_after_window: 0,
        }
    }
}
