//! Aggregate statistics over a stream of log lines, with a text and a JSON rendering.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use eyelid_common::{DnsAction, EventType, TelemetryRecord, proto};
use serde::Serialize;

use crate::coverage::{CoverageGap, CoverageTracker};
use crate::filter::{ProcIndex, record_pid};
use crate::reader::{BootMarker, HeartbeatMarker, Line, LogTamperMarker, ShutdownMarker};
use crate::text::short_id;
use crate::time::format_utc;

/// Event types in the fixed order used by `by_type` and `malformed_by_type`.
const ALL_TYPES: [EventType; 5] = [
    EventType::ProcessExec,
    EventType::ProcessExit,
    EventType::SocketState,
    EventType::DnsQuery,
    EventType::EncryptedDns,
];

/// How many example locations are kept for unparsed and malformed lines.
const MAX_EXAMPLES: usize = 5;

/// Coverage gap rows printed in the text rendering; the JSON carries every kept gap.
const MAX_GAP_ROWS: usize = 20;

/// Log tamper events kept (and printed) by the summary; the total is always exact.
const MAX_TAMPER_KEPT: usize = 50;

fn type_index(t: EventType) -> usize {
    match t {
        EventType::ProcessExec => 0,
        EventType::ProcessExit => 1,
        EventType::SocketState => 2,
        EventType::DnsQuery => 3,
        EventType::EncryptedDns => 4,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Count {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnparsedExample {
    pub source: String,
    pub line: u64,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MalformedExample {
    pub source: String,
    pub line: u64,
    pub event_type: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Latency {
    pub p50: u64,
    pub p95: u64,
    pub max: u64,
    pub samples: u64,
}

/// How a daemon start relates to the run before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartKind {
    /// No earlier boot or shutdown marker in the input.
    First,
    /// The previous run ended with a shutdown marker.
    AfterShutdown,
    /// The previous run was followed by another boot marker without a shutdown marker.
    Unclean,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DaemonStart {
    pub timestamp_ns: u64,
    pub boot_id: Option<String>,
    pub version: String,
    pub previous: StartKind,
}

/// One `log_tamper` marker: another process touched the log file itself. `comm` is the raw
/// string from the log (the text rendering escapes control characters; the JSON does not).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TamperEvent {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub comm: Option<String>,
    pub ops: Vec<String>,
    pub path: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub first_ns: Option<u64>,
    pub last_ns: Option<u64>,
    pub records: u64,
    pub by_type: Vec<Count>,
    pub malformed: u64,
    pub malformed_by_type: Vec<Count>,
    pub malformed_examples: Vec<MalformedExample>,
    pub unparsed: u64,
    pub unparsed_examples: Vec<UnparsedExample>,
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
    pub listed_domains: Vec<Count>,
    /// Decoded records whose `action` is `malformed` (a bad DNS datagram); unrelated to
    /// [`Summary::malformed`], which counts log lines that failed the schema.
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
    malformed_by_type: [u64; 5],
    malformed_examples: Vec<MalformedExample>,
    unparsed: u64,
    unparsed_examples: Vec<UnparsedExample>,
    notices: Vec<String>,
    daemon_starts: Vec<DaemonStart>,
    shutdowns: u64,
    coverage: CoverageTracker,
    log_tamper: Vec<TamperEvent>,
    log_tamper_total: u64,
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
    listed_domains: Tally,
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
            malformed_by_type: [0; 5],
            malformed_examples: Vec::new(),
            unparsed: 0,
            unparsed_examples: Vec::new(),
            notices: Vec::new(),
            daemon_starts: Vec::new(),
            shutdowns: 0,
            coverage: CoverageTracker::new(),
            log_tamper: Vec::new(),
            log_tamper_total: 0,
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
            listed_domains: Tally::default(),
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

    /// Counts notices, reloads, malformed and unparsed lines and feeds the boot, shutdown and
    /// heartbeat markers to the coverage analysis. A `Line::Record` only advances the coverage
    /// clock (every record counts, whatever the filter): records need the process index and
    /// the caller's filter, so they are tallied through [`SummaryBuilder::add_record`].
    pub fn add_line(&mut self, line: &Line) {
        match line {
            Line::Record(r) => self.coverage.observe(r.timestamp_ns()),
            Line::Notice { message, .. } => self.notices.push(message.clone()),
            Line::Reload => self.reloads += 1,
            Line::Boot(b) => self.add_boot(b),
            Line::Shutdown(s) => self.add_shutdown(s),
            Line::Heartbeat(h) => self.add_heartbeat(h),
            Line::LogTamper(t) => self.add_log_tamper(t),
            Line::Malformed { event_type, .. } => {
                self.malformed_by_type[type_index(*event_type)] += 1;
            }
            Line::Unparsed { .. } => self.unparsed += 1,
        }
    }

    fn add_boot(&mut self, b: &BootMarker) {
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

    fn add_shutdown(&mut self, s: &ShutdownMarker) {
        self.last_marker_boot = Some(false);
        self.shutdowns += 1;
        self.coverage.shutdown(s.timestamp_ns);
    }

    /// Feeds the coverage analysis; also reached through [`SummaryBuilder::add_line`].
    pub fn add_heartbeat(&mut self, h: &HeartbeatMarker) {
        self.coverage.heartbeat(h);
    }

    /// Counts a `log_tamper` marker; also reached through [`SummaryBuilder::add_line`]. The
    /// kept list stays sorted by timestamp (stable for ties), so multi-file input cannot push
    /// a later event ahead of an earlier one.
    pub fn add_log_tamper(&mut self, t: &LogTamperMarker) {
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
                ops: t.ops.clone(),
                path: t.path.clone(),
            },
        );
        self.log_tamper.truncate(MAX_TAMPER_KEPT);
    }

    /// Remembers where an unparsed line was seen; only the first few are kept.
    pub fn add_unparsed_location(&mut self, source: &str, line_no: u64, error: &str) {
        if self.unparsed_examples.len() < MAX_EXAMPLES {
            self.unparsed_examples.push(UnparsedExample {
                source: source.to_owned(),
                line: line_no,
                error: error.to_owned(),
            });
        }
    }

    /// Remembers where a malformed line was seen; only the first few are kept.
    pub fn add_malformed_location(
        &mut self,
        source: &str,
        line_no: u64,
        event_type: EventType,
        error: &str,
    ) {
        if self.malformed_examples.len() < MAX_EXAMPLES {
            self.malformed_examples.push(MalformedExample {
                source: source.to_owned(),
                line: line_no,
                event_type: event_type.as_str().to_owned(),
                error: error.to_owned(),
            });
        }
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
                if e.action.is_listed() {
                    self.listed_domains.add(&e.domain);
                }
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
                    e.basis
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
            malformed: self.malformed_by_type.iter().sum(),
            malformed_by_type: counts(self.malformed_by_type),
            malformed_examples: self.malformed_examples,
            unparsed: self.unparsed,
            unparsed_examples: self.unparsed_examples,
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
            snapshot_execs: self.snapshot_execs,
            top_exec_paths: self.exec_paths.into_sorted(top),
            top_exec_comms: self.exec_comms.into_sorted(top),
            exit_codes: self.exit_codes.into_sorted(None),
            top_failing_comms: self.failing_comms.into_sorted(top),
            top_domains: self.domains.into_sorted(top),
            top_dns_clients: self.dns_clients.into_sorted(top),
            rcodes: self.rcodes.into_sorted(top),
            listed_domains: self.listed_domains.into_sorted(None),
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

        writeln!(f, "\nMalformed records")?;
        if self.malformed == 0 {
            writeln!(f, "  (none)")?;
        } else {
            for r in self.malformed_by_type.iter().filter(|r| r.count > 0) {
                count_row(f, r.count, &r.key)?;
            }
            for e in &self.malformed_examples {
                writeln!(f, "  {}:{}  {}: {}", e.source, e.line, e.event_type, e.error)?;
            }
        }

        writeln!(f, "\nUnparsed lines")?;
        if self.unparsed == 0 {
            writeln!(f, "  (none)")?;
        } else {
            count_row(f, self.unparsed, "lines")?;
            for e in &self.unparsed_examples {
                writeln!(f, "  {}:{}  {}", e.source, e.line, e.error)?;
            }
        }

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
        section(f, "Listed domains", &self.listed_domains)?;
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
