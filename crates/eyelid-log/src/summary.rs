//! Aggregate statistics over a stream of decoded log frames, with a text rendering.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use eyelid_common::{Alert, DnsAction, EventType, TelemetryRecord, proto};
use eyelid_logfmt::body::{Body, Boot, Heartbeat, LogTamper, Shutdown};
use eyelid_logfmt::decoder::Anomaly;

use crate::coverage::{CoverageGap, CoverageTracker};
use crate::filter::{ProcIndex, record_pid};
use crate::text::short_id;
use eyelid_common::util::format_utc;

/// Event types in the fixed order used by `by_type`.
const ALL_TYPES: [EventType; 5] = [
    EventType::ProcessExec,
    EventType::ProcessExit,
    EventType::SocketState,
    EventType::DnsQuery,
    EventType::EncryptedDns,
];

/// How many example locations are kept for integrity anomalies.
const MAX_EXAMPLES: usize = 5;

/// Coverage gap rows printed in the text rendering.
const MAX_GAP_ROWS: usize = 20;

/// Log tamper events kept (and printed) by the summary; the total is always exact.
const MAX_TAMPER_KEPT: usize = 50;

/// Detection alerts kept (and printed) by the summary; the total is always exact.
const MAX_ALERTS_KEPT: usize = 50;

fn type_index(t: EventType) -> usize {
    match t {
        EventType::ProcessExec => 0,
        EventType::ProcessExit => 1,
        EventType::SocketState => 2,
        EventType::DnsQuery => 3,
        EventType::EncryptedDns => 4,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Latency {
    pub p50: u64,
    pub p95: u64,
    pub max: u64,
    pub samples: u64,
}

/// How a daemon start relates to the run before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartKind {
    /// No earlier boot or shutdown marker in the input.
    First,
    /// The previous run ended with a shutdown marker.
    AfterShutdown,
    /// The previous run was followed by another boot marker without a shutdown marker.
    Unclean,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStart {
    pub timestamp_ns: u64,
    pub boot_id: Option<String>,
    pub version: String,
    pub previous: StartKind,
}

/// One `log_tamper` marker: another process touched the log directory. `comm` is the raw
/// string from the log (the text rendering escapes control characters).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TamperEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub comm: Option<String>,
    pub ops: Vec<String>,
    pub path: String,
}

/// Anomaly names in the fixed order the Integrity section lists them
/// (see `eyelid_logfmt::decoder::Anomaly::name`).
const ANOMALY_NAMES: [&str; 6] =
    ["corrupt", "chain-break", "undecodable", "seq-gap", "bad-seq", "truncated-tail"];

/// Where a stream anomaly was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityExample {
    pub source: String,
    pub offset: u64,
    pub reason: String,
}

/// Stream anomalies reported by the decoder, over all inputs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Integrity {
    /// Every anomaly name in fixed order, including zero counts.
    pub by_name: Vec<Count>,
    pub total: u64,
    /// The first few anomalies in input order.
    pub examples: Vec<IntegrityExample>,
}

/// Segment bookkeeping frames seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SegmentStats {
    /// `segment_start` frames.
    pub segments: u64,
    /// `segment_end` frames (rotations).
    pub rotations: u64,
    /// `retire` frames.
    pub retired: u64,
    /// Bytes the retired segments held.
    pub retired_bytes: u64,
}

#[derive(Debug)]
pub struct Summary {
    pub first_ns: Option<u64>,
    pub last_ns: Option<u64>,
    pub records: u64,
    pub by_type: Vec<Count>,
    pub integrity: Integrity,
    pub segments: SegmentStats,
    pub notices: Vec<String>,
    pub reloads: u64,
    /// Daemon start markers, in log order.
    pub daemon_starts: Vec<DaemonStart>,
    /// Starts whose previous run left no shutdown marker.
    pub unclean_starts: u64,
    pub shutdowns: u64,
    /// Heartbeat lines seen; 0 means coverage cannot be checked (daemon without heartbeats).
    pub heartbeats: u64,
    /// Periods the log cannot be proven complete (see [`crate::coverage`]): the first
    /// [`crate::coverage::MAX_GAPS_KEPT`] in log order.
    pub coverage_gaps: Vec<CoverageGap>,
    /// All coverage gaps found, including those beyond the kept list.
    pub coverage_gaps_total: u64,
    /// Log tamper events: the first [`MAX_TAMPER_KEPT`] chronologically.
    pub log_tamper: Vec<TamperEvent>,
    /// All `log_tamper` markers seen, including those beyond the kept list.
    pub log_tamper_total: u64,
    /// Detection alerts: the first [`MAX_ALERTS_KEPT`] chronologically.
    pub alerts: Vec<Alert>,
    /// All `alert` frames seen, including those beyond the kept list.
    pub alerts_total: u64,
    /// `process_exec` records synthesized from the `/proc` scan at daemon start. Counted in
    /// `by_type` but excluded from `top_exec_paths` / `top_exec_comms`.
    pub snapshot_execs: u64,
    pub top_exec_paths: Vec<Count>,
    pub top_exec_comms: Vec<Count>,
    pub exit_codes: Vec<Count>,
    pub top_failing_comms: Vec<Count>,
    pub top_domains: Vec<Count>,
    pub top_dns_clients: Vec<Count>,
    pub rcodes: Vec<Count>,
    /// Decoded records whose `action` is `malformed` (a bad DNS datagram).
    pub dns_malformed: u64,
    pub dns_unsolicited: u64,
    pub dns_truncated: u64,
    pub dns_latency_us: Option<Latency>,
    pub top_remote_endpoints: Vec<Count>,
    pub top_connecting_comms: Vec<Count>,
    pub unattributed_sockets: u64,
    pub encrypted_dns: Vec<Count>,
}

/// Key -> count map that avoids allocating when the key already exists.
#[derive(Debug, Default)]
struct Tally(HashMap<String, u64>);

impl Tally {
    fn add(&mut self, key: &str) {
        if let Some(c) = self.0.get_mut(key) {
            *c += 1;
        } else {
            self.0.insert(key.to_owned(), 1);
        }
    }

    /// Count descending, then key ascending; truncated to `limit` when given.
    fn into_sorted(self, limit: Option<usize>) -> Vec<Count> {
        let mut v: Vec<Count> = self
            .0
            .into_iter()
            .map(|(key, count)| Count { key, count })
            .collect();
        v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        if let Some(n) = limit {
            v.truncate(n);
        }
        v
    }
}

pub struct SummaryBuilder {
    top_n: usize,
    first_ns: Option<u64>,
    last_ns: Option<u64>,
    records: u64,
    by_type: [u64; 5],
    anomalies: [u64; 6],
    anomaly_examples: Vec<IntegrityExample>,
    segments: SegmentStats,
    notices: Vec<String>,
    daemon_starts: Vec<DaemonStart>,
    shutdowns: u64,
    coverage: CoverageTracker,
    log_tamper: Vec<TamperEvent>,
    log_tamper_total: u64,
    alerts: Vec<Alert>,
    alerts_total: u64,
    snapshot_execs: u64,
    /// Whether the most recent marker was a boot (`true`) or a shutdown (`false`).
    last_marker_boot: Option<bool>,
    reloads: u64,
    exec_paths: Tally,
    exec_comms: Tally,
    exit_codes: Tally,
    failing_comms: Tally,
    domains: Tally,
    dns_clients: Tally,
    rcodes: Tally,
    dns_malformed: u64,
    dns_unsolicited: u64,
    dns_truncated: u64,
    latencies: Vec<u64>,
    remote_endpoints: Tally,
    connecting_comms: Tally,
    unattributed_sockets: u64,
    encrypted_dns: Tally,
}

impl SummaryBuilder {
    pub fn new(top_n: usize) -> Self {
        Self {
            top_n,
            first_ns: None,
            last_ns: None,
            records: 0,
            by_type: [0; 5],
            anomalies: [0; 6],
            anomaly_examples: Vec::new(),
            segments: SegmentStats::default(),
            notices: Vec::new(),
            daemon_starts: Vec::new(),
            shutdowns: 0,
            coverage: CoverageTracker::new(),
            log_tamper: Vec::new(),
            log_tamper_total: 0,
            alerts: Vec::new(),
            alerts_total: 0,
            snapshot_execs: 0,
            last_marker_boot: None,
            reloads: 0,
            exec_paths: Tally::default(),
            exec_comms: Tally::default(),
            exit_codes: Tally::default(),
            failing_comms: Tally::default(),
            domains: Tally::default(),
            dns_clients: Tally::default(),
            rcodes: Tally::default(),
            dns_malformed: 0,
            dns_unsolicited: 0,
            dns_truncated: 0,
            latencies: Vec::new(),
            remote_endpoints: Tally::default(),
            connecting_comms: Tally::default(),
            unattributed_sockets: 0,
            encrypted_dns: Tally::default(),
        }
    }

    /// Takes every decoded frame body, before any filtering. Records only advance the coverage
    /// clock (every record counts, whatever the filter): they need the process index and the
    /// caller's filter, so they are tallied through [`SummaryBuilder::add_record`]. Markers
    /// feed the boot, shutdown, heartbeat, notice, reload, tamper and segment statistics.
    pub fn add_body(&mut self, body: &Body) {
        match body {
            Body::Record(r) => self.coverage.observe(r.timestamp_ns()),
            Body::Boot(b) => self.add_boot(b),
            Body::Shutdown(s) => self.add_shutdown(s),
            Body::Heartbeat(h) => self.add_heartbeat(h),
            Body::Notice(n) => self.notices.push(n.message.clone()),
            Body::Reload(_) => self.reloads += 1,
            Body::LogTamper(t) => self.add_log_tamper(t),
            Body::Alert(a) => self.add_alert(a),
            Body::SegmentStart(_) => self.segments.segments += 1,
            Body::SegmentEnd(_) => self.segments.rotations += 1,
            Body::Retire(r) => {
                self.segments.retired += 1;
                self.segments.retired_bytes = self.segments.retired_bytes.saturating_add(r.bytes);
            }
        }
    }

    /// Counts a stream anomaly of `source`; only the first few locations are kept.
    pub fn add_anomaly(&mut self, source: &str, anomaly: &Anomaly) {
        let name = anomaly.name();
        if let Some(i) = ANOMALY_NAMES.iter().position(|n| *n == name) {
            self.anomalies[i] += 1;
        }
        if self.anomaly_examples.len() < MAX_EXAMPLES {
            self.anomaly_examples.push(IntegrityExample {
                source: source.to_owned(),
                offset: anomaly.offset(),
                reason: anomaly.to_string(),
            });
        }
    }

    fn add_boot(&mut self, b: &Boot) {
        let previous = match self.last_marker_boot {
            None => StartKind::First,
            Some(false) => StartKind::AfterShutdown,
            Some(true) => StartKind::Unclean,
        };
        self.last_marker_boot = Some(true);
        self.coverage.boot(b.timestamp_ns);
        self.daemon_starts.push(DaemonStart {
            timestamp_ns: b.timestamp_ns,
            boot_id: b.boot_id.clone(),
            version: b.version.clone(),
            previous,
        });
    }

    fn add_shutdown(&mut self, s: &Shutdown) {
        self.last_marker_boot = Some(false);
        self.shutdowns += 1;
        self.coverage.shutdown(s.timestamp_ns);
    }

    fn add_heartbeat(&mut self, h: &Heartbeat) {
        self.coverage.heartbeat(h);
    }

    /// Counts a `log_tamper` marker. The kept list stays sorted by timestamp (stable for
    /// ties), so multi-file input cannot push a later event ahead of an earlier one.
    fn add_log_tamper(&mut self, t: &LogTamper) {
        self.log_tamper_total += 1;
        let at = self.log_tamper.partition_point(|e| e.timestamp_ns <= t.timestamp_ns);
        if at >= MAX_TAMPER_KEPT {
            return;
        }
        self.log_tamper.insert(
            at,
            TamperEvent {
                timestamp_ns: t.timestamp_ns,
                pid: t.pid,
                comm: t.comm.clone(),
                ops: t.ops.names().map(str::to_owned).collect(),
                path: t.path.clone(),
            },
        );
        self.log_tamper.truncate(MAX_TAMPER_KEPT);
    }

    /// Counts an `alert` frame; the kept list is ordered like the tamper list.
    fn add_alert(&mut self, a: &Alert) {
        self.alerts_total += 1;
        let at = self.alerts.partition_point(|e| e.timestamp_ns <= a.timestamp_ns);
        if at >= MAX_ALERTS_KEPT {
            return;
        }
        self.alerts.insert(at, a.clone());
        self.alerts.truncate(MAX_ALERTS_KEPT);
    }

    /// The caller has already applied its filter; `procs` must have observed `rec`.
    pub fn add_record(&mut self, rec: &TelemetryRecord, procs: &ProcIndex) {
        let ts = rec.timestamp_ns();
        self.first_ns = Some(self.first_ns.map_or(ts, |f| f.min(ts)));
        self.last_ns = Some(self.last_ns.map_or(ts, |l| l.max(ts)));
        self.records += 1;
        self.by_type[type_index(rec.event_type())] += 1;
        let comm_of = |pid: u32| -> &str {
            procs.get(pid).map_or("?", |p| p.comm.as_str())
        };

        match rec {
            TelemetryRecord::ProcessExec(e) => {
                if e.snapshot {
                    self.snapshot_execs += 1;
                } else {
                    self.exec_paths
                        .add(e.exe_path.as_deref().unwrap_or(&e.filename));
                    self.exec_comms.add(&e.comm);
                }
            }
            TelemetryRecord::ProcessExit(e) => {
                if e.exit_code != 0 {
                    self.exit_codes.add(&e.exit_code.to_string());
                    self.failing_comms.add(comm_of(e.pid));
                }
            }
            TelemetryRecord::DnsQuery(e) => {
                self.domains.add(&e.domain);
                let client = e
                    .client_comm
                    .as_deref()
                    .or_else(|| record_pid(rec).and_then(|p| procs.get(p)).map(|p| p.comm.as_str()))
                    .unwrap_or("?");
                self.dns_clients.add(client);
                self.rcodes.add(e.rcode_name());
                if e.action == DnsAction::Malformed {
                    self.dns_malformed += 1;
                }
                if e.unsolicited {
                    self.dns_unsolicited += 1;
                }
                if e.truncated {
                    self.dns_truncated += 1;
                }
                if e.rcode.is_some() && !e.unsolicited {
                    self.latencies.push(e.latency_us);
                }
            }
            TelemetryRecord::SocketState(e) => {
                if e.pid == 0 {
                    self.unattributed_sockets += 1;
                }
                if e.new_state == proto::TCP_ESTABLISHED {
                    let key = match &e.remote_domain {
                        Some(d) => format!("{}:{} ({})", e.daddr, e.dport, d),
                        None => format!("{}:{}", e.daddr, e.dport),
                    };
                    self.remote_endpoints.add(&key);
                    self.connecting_comms.add(if e.pid == 0 { "?" } else { comm_of(e.pid) });
                }
            }
            TelemetryRecord::EncryptedDns(e) => {
                let key = format!(
                    "{} {} -> {}:{} [{}]",
                    e.kind.as_str(),
                    e.comm.as_deref().unwrap_or("?"),
                    e.daddr,
                    e.dport,
                    e.basis.as_str()
                );
                self.encrypted_dns.add(&key);
            }
        }
    }

    pub fn finish(mut self) -> Summary {
        let top = Some(self.top_n);
        let counts = |arr: [u64; 5]| -> Vec<Count> {
            ALL_TYPES
                .iter()
                .map(|t| Count {
                    key: t.as_str().to_owned(),
                    count: arr[type_index(*t)],
                })
                .collect()
        };
        self.latencies.sort_unstable();
        let dns_latency_us = latency(&self.latencies);
        let coverage = self.coverage.finish();
        Summary {
            first_ns: self.first_ns,
            last_ns: self.last_ns,
            records: self.records,
            by_type: counts(self.by_type),
            integrity: Integrity {
                by_name: ANOMALY_NAMES
                    .iter()
                    .zip(self.anomalies)
                    .map(|(n, count)| Count { key: (*n).to_owned(), count })
                    .collect(),
                total: self.anomalies.iter().sum(),
                examples: self.anomaly_examples,
            },
            segments: self.segments,
            notices: self.notices,
            reloads: self.reloads,
            unclean_starts: self
                .daemon_starts
                .iter()
                .filter(|d| d.previous == StartKind::Unclean)
                .count() as u64,
            daemon_starts: self.daemon_starts,
            shutdowns: self.shutdowns,
            heartbeats: coverage.heartbeats,
            coverage_gaps: coverage.gaps,
            coverage_gaps_total: coverage.gaps_total,
            log_tamper: self.log_tamper,
            log_tamper_total: self.log_tamper_total,
            alerts: self.alerts,
            alerts_total: self.alerts_total,
            snapshot_execs: self.snapshot_execs,
            top_exec_paths: self.exec_paths.into_sorted(top),
            top_exec_comms: self.exec_comms.into_sorted(top),
            exit_codes: self.exit_codes.into_sorted(None),
            top_failing_comms: self.failing_comms.into_sorted(top),
            top_domains: self.domains.into_sorted(top),
            top_dns_clients: self.dns_clients.into_sorted(top),
            rcodes: self.rcodes.into_sorted(top),
            dns_malformed: self.dns_malformed,
            dns_unsolicited: self.dns_unsolicited,
            dns_truncated: self.dns_truncated,
            dns_latency_us,
            top_remote_endpoints: self.remote_endpoints.into_sorted(top),
            top_connecting_comms: self.connecting_comms.into_sorted(top),
            unattributed_sockets: self.unattributed_sockets,
            encrypted_dns: self.encrypted_dns.into_sorted(top),
        }
    }
}

/// Nearest-rank percentiles over an already sorted slice.
fn latency(sorted: &[u64]) -> Option<Latency> {
    let n = sorted.len();
    if n == 0 {
        return None;
    }
    let rank = |p: usize| sorted[(p * n).div_ceil(100).max(1) - 1];
    Some(Latency {
        p50: rank(50),
        p95: rank(95),
        max: sorted[n - 1],
        samples: n as u64,
    })
}

fn section(f: &mut fmt::Formatter<'_>, title: &str, rows: &[Count]) -> fmt::Result {
    writeln!(f, "\n{title}")?;
    if rows.is_empty() {
        return writeln!(f, "  (none)");
    }
    for r in rows {
        writeln!(f, "  {:>10}  {}", r.count, r.key)?;
    }
    Ok(())
}

fn count_row(f: &mut fmt::Formatter<'_>, count: u64, label: &str) -> fmt::Result {
    writeln!(f, "  {count:>10}  {label}")
}

/// Writes `s` with control characters escaped (`\x1b`, `\x0a`, `\u{85}`...), so a hostile
/// process name from the log cannot inject terminal escapes into the text report.
fn write_escaped(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    for c in s.chars() {
        if c.is_control() {
            match u8::try_from(u32::from(c)) {
                Ok(b) => write!(f, "\\x{b:02x}")?,
                Err(_) => write!(f, "\\u{{{:x}}}", u32::from(c))?,
            }
        } else {
            f.write_char(c)?;
        }
    }
    Ok(())
}

impl fmt::Display for Summary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.first_ns, self.last_ns) {
            (Some(a), Some(b)) => writeln!(f, "Span: {} .. {}", format_utc(a), format_utc(b))?,
            _ => writeln!(f, "Span: (no records)")?,
        }

        section(f, "Records", &self.by_type)?;

        writeln!(f, "\nIntegrity")?;
        if self.integrity.total == 0 {
            writeln!(f, "  (none)")?;
        } else {
            for r in self.integrity.by_name.iter().filter(|r| r.count > 0) {
                count_row(f, r.count, &r.key)?;
            }
            for e in &self.integrity.examples {
                writeln!(f, "  {}:{}  {}", e.source, e.offset, e.reason)?;
            }
        }

        writeln!(f, "\nSegments")?;
        writeln!(
            f,
            "  {} segments, {} rotations, {} retired ({} bytes)",
            self.segments.segments,
            self.segments.rotations,
            self.segments.retired,
            self.segments.retired_bytes
        )?;

        writeln!(f, "\nNotices")?;
        if self.notices.is_empty() {
            writeln!(f, "  (none)")?;
        }
        for n in &self.notices {
            writeln!(f, "  {n}")?;
        }
        writeln!(f, "\nReloads")?;
        count_row(f, self.reloads, "reload markers")?;

        writeln!(f, "\nDaemon starts")?;
        if self.daemon_starts.is_empty() {
            writeln!(f, "  (none)")?;
        } else {
            writeln!(
                f,
                "  {} starts, {} unclean, {} clean shutdowns",
                self.daemon_starts.len(),
                self.unclean_starts,
                self.shutdowns
            )?;
            for d in &self.daemon_starts {
                let boot = short_id(d.boot_id.as_deref());
                let previous = match d.previous {
                    StartKind::First => "first in log",
                    StartKind::AfterShutdown => "after clean shutdown",
                    StartKind::Unclean => "unclean: no shutdown recorded before this start",
                };
                writeln!(
                    f,
                    "  {}  boot {}  v{}  {}",
                    format_utc(d.timestamp_ns),
                    boot,
                    d.version,
                    previous
                )?;
            }
        }

        writeln!(f, "\nCoverage gaps")?;
        if self.heartbeats == 0 {
            writeln!(f, "  (no heartbeat records; coverage not checkable)")?;
        } else if self.coverage_gaps_total == 0 {
            writeln!(f, "  (none)")?;
        } else {
            for g in self.coverage_gaps.iter().take(MAX_GAP_ROWS) {
                writeln!(
                    f,
                    "  {} .. {}  {}  {}",
                    format_utc(g.start_ns),
                    format_utc(g.end_ns),
                    g.kind,
                    g.detail
                )?;
            }
            let more = self.coverage_gaps_total.saturating_sub(MAX_GAP_ROWS as u64);
            if more > 0 {
                writeln!(f, "  ... and {more} more")?;
            }
        }

        writeln!(f, "\nLog tamper events")?;
        if self.log_tamper_total == 0 {
            writeln!(f, "  (none)")?;
        } else {
            for t in &self.log_tamper {
                write!(f, "  {}  pid {} ", format_utc(t.timestamp_ns), t.pid)?;
                match &t.comm {
                    Some(comm) => write_escaped(f, comm)?,
                    None => f.write_str("?")?,
                }
                f.write_str("  ")?;
                for (i, op) in t.ops.iter().enumerate() {
                    if i > 0 {
                        f.write_str(",")?;
                    }
                    write_escaped(f, op)?;
                }
                writeln!(f)?;
            }
            let more = self.log_tamper_total.saturating_sub(self.log_tamper.len() as u64);
            if more > 0 {
                writeln!(f, "  ... and {more} more")?;
            }
        }

        writeln!(f, "\nAlerts")?;
        if self.alerts_total == 0 {
            writeln!(f, "  (none)")?;
        } else {
            for a in &self.alerts {
                write!(f, "  {}  {}  ", format_utc(a.timestamp_ns), a.severity.as_str().to_ascii_uppercase())?;
                write_escaped(f, &a.rule)?;
                match a.pid {
                    Some(pid) => write!(f, "  pid {pid} ")?,
                    None => f.write_str("  ")?,
                }
                if let Some(comm) = &a.comm {
                    write_escaped(f, comm)?;
                    f.write_str("  ")?;
                }
                write_escaped(f, &a.summary)?;
                writeln!(f)?;
            }
            let more = self.alerts_total.saturating_sub(self.alerts.len() as u64);
            if more > 0 {
                writeln!(f, "  ... and {more} more")?;
            }
        }

        writeln!(f, "\nSnapshot execs")?;
        count_row(
            f,
            self.snapshot_execs,
            "already-running processes seen at daemon start (not in the exec lists below)",
        )?;

        section(f, "Top exec paths", &self.top_exec_paths)?;
        section(f, "Top exec comms", &self.top_exec_comms)?;
        section(f, "Exit codes (non-zero)", &self.exit_codes)?;
        section(f, "Top failing comms", &self.top_failing_comms)?;

        section(f, "Top DNS domains", &self.top_domains)?;
        section(f, "Top DNS clients", &self.top_dns_clients)?;
        section(f, "DNS response codes", &self.rcodes)?;
        writeln!(f, "\nDNS anomalies")?;
        count_row(f, self.dns_malformed, "malformed datagrams")?;
        count_row(f, self.dns_unsolicited, "unsolicited responses")?;
        count_row(f, self.dns_truncated, "truncated responses")?;
        writeln!(f, "\nDNS latency (us)")?;
        match &self.dns_latency_us {
            Some(l) => writeln!(
                f,
                "  p50 {}  p95 {}  max {}  samples {}",
                l.p50, l.p95, l.max, l.samples
            )?,
            None => writeln!(f, "  (none)")?,
        }

        section(f, "Top remote endpoints (established)", &self.top_remote_endpoints)?;
        section(f, "Top connecting comms", &self.top_connecting_comms)?;
        writeln!(f, "\nUnattributed sockets")?;
        count_row(f, self.unattributed_sockets, "pid 0")?;

        section(f, "Encrypted DNS", &self.encrypted_dns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_logfmt::body::{Reload, Retire, RetireReason, SegmentEnd, SegmentStart, TamperOps};
    use eyelid_logfmt::kind::FrameKind;

    fn corrupt(offset: u64) -> Anomaly {
        Anomaly::Corrupt { offset, skipped: 3, reason: "bad crc".into() }
    }

    #[test]
    fn clean_input_has_no_integrity_findings() {
        let s = SummaryBuilder::new(5).finish();
        assert_eq!(s.integrity.total, 0);
        assert!(s.to_string().contains("\nIntegrity\n  (none)\n"));
    }

    #[test]
    fn anomalies_are_counted_per_name_with_five_examples() {
        let mut b = SummaryBuilder::new(5);
        for i in 0..4 {
            b.add_anomaly("a.log", &corrupt(i * 10));
        }
        b.add_anomaly("b.log", &Anomaly::ChainBreak { offset: 7, seq: 9 });
        b.add_anomaly("b.log", &Anomaly::TruncatedTail { offset: 99, have: 4 });
        b.add_anomaly(
            "b.log",
            &Anomaly::Undecodable { offset: 1, kind: FrameKind::Boot, reason: "x".into() },
        );
        let s = b.finish();
        let counts: Vec<(&str, u64)> =
            s.integrity.by_name.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(
            counts,
            [
                ("corrupt", 4),
                ("chain-break", 1),
                ("undecodable", 1),
                ("seq-gap", 0),
                ("bad-seq", 0),
                ("truncated-tail", 1),
            ]
        );
        assert_eq!(s.integrity.total, 7);
        assert_eq!(s.integrity.examples.len(), 5);
        assert_eq!(s.integrity.examples[4].source, "b.log");
        assert_eq!(s.integrity.examples[4].offset, 7);
        let text = s.to_string();
        assert!(text.contains("  a.log:30  corrupt data at 30"));
        assert!(!text.contains("b.log:99"));
    }

    #[test]
    fn segment_markers_are_counted() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }));
        b.add_body(&Body::SegmentEnd(SegmentEnd { timestamp_ns: 2, next_segment: 2 }));
        b.add_body(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 3,
            segment: 2,
            prev: None,
            prev_unreadable: false,
        }));
        for (segment, bytes) in [(1, 100), (0, 50)] {
            b.add_body(&Body::Retire(Retire {
                timestamp_ns: 4,
                segment,
                bytes,
                last_ts: 2,
                reason: RetireReason::RetainBytes,
            }));
        }
        let s = b.finish();
        assert_eq!(
            s.segments,
            SegmentStats { segments: 2, rotations: 1, retired: 2, retired_bytes: 150 }
        );
        assert!(s.to_string().contains("2 segments, 1 rotations, 2 retired (150 bytes)"));
    }

    #[test]
    fn markers_feed_reloads_and_tamper() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::Reload(Reload {
            timestamp_ns: 1,
            target: "rules".into(),
            rules: 1,
            elapsed_ms: 1,
            path: "/x".into(),
        }));
        b.add_body(&Body::LogTamper(LogTamper {
            timestamp_ns: 5,
            pid: 42,
            ops: TamperOps::CLOSE_WRITE | TamperOps::DELETE,
            comm: Some("evil".into()),
            path: "/var/log/eyelid".into(),
        }));
        let s = b.finish();
        assert_eq!(s.reloads, 1);
        assert_eq!(s.log_tamper_total, 1);
        assert_eq!(s.log_tamper[0].ops, ["close_write", "delete"]);
        assert!(s.to_string().contains("pid 42 evil  close_write,delete"));
    }

    #[test]
    fn alerts_are_listed_in_time_order_and_escaped() {
        let mut b = SummaryBuilder::new(5);
        let alert = |ts: u64, comm: &str| Alert {
            timestamp_ns: ts,
            rule: "hash_mismatch".into(),
            severity: eyelid_common::Severity::Critical,
            pid: Some(7),
            comm: Some(comm.into()),
            summary: "binary /usr/bin/ls does not match the manifest".into(),
            details: Vec::new(),
        };
        b.add_body(&Body::Alert(alert(9, "late")));
        b.add_body(&Body::Alert(alert(3, "ev\x1bil")));
        let s = b.finish();
        assert_eq!(s.alerts_total, 2);
        assert_eq!(s.alerts[0].timestamp_ns, 3);
        let text = s.to_string();
        assert!(text.contains("CRITICAL  hash_mismatch  pid 7 ev\\x1bil  binary /usr/bin/ls"), "{text}");
        assert!(!text.contains('\x1b'));
    }
}
