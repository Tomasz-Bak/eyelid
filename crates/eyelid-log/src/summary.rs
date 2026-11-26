//! Aggregate statistics over a stream of log lines, with a text and a JSON rendering.

use std::collections::HashMap;
use std::fmt::{self, Write as _};

use eyelid_common::{DnsAction, EventType, TelemetryRecord, proto};
use serde::Serialize;

use crate::coverage::{CoverageGap, CoverageTracker};
use crate::filter::{ProcIndex, record_pid};
use crate::reader::{BootMarker, HeartbeatMarker, Line, LogTamperMarker, ShutdownMarker};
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
                let boot = d.boot_id.as_deref().map_or("?", |id| id.get(..8).unwrap_or(id));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::parse_line;

    fn rec(json: &str) -> TelemetryRecord {
        match parse_line(json) {
            Some(Line::Record(r)) => r,
            other => panic!("not a record: {other:?} for {json}"),
        }
    }

    fn exec(pid: u32, comm: &str, path: &str, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exec","data":{{"pid":{pid},"ppid":1,"uid":0,"gid":0,"comm":"{comm}","filename":"{path}","timestamp_ns":{ts}}}}}"#
        ))
    }

    fn exit(pid: u32, code: i32, ts: u64) -> TelemetryRecord {
        rec(&format!(
            r#"{{"event_type":"process_exit","data":{{"pid":{pid},"exit_code":{code},"timestamp_ns":{ts}}}}}"#
        ))
    }

    fn sock(pid: u32, new_state: u8, daddr: &str, dport: u16, dom: Option<&str>, ts: u64) -> TelemetryRecord {
        let dom = dom.map_or(String::new(), |d| format!(r#","remote_domain":"{d}""#));
        rec(&format!(
            r#"{{"event_type":"socket_state","data":{{"pid":{pid},"protocol":6,"family":2,"saddr":"10.0.0.1","daddr":"{daddr}","sport":4000,"dport":{dport},"old_state":2,"new_state":{new_state},"timestamp_ns":{ts}{dom}}}}}"#
        ))
    }

    fn dns(domain: &str, pid: Option<u32>, comm: Option<&str>, latency_us: u64, extra: &str, ts: u64) -> TelemetryRecord {
        let pid = pid.map_or(String::new(), |p| format!(r#""client_pid":{p},"#));
        let comm = comm.map_or(String::new(), |c| format!(r#""client_comm":"{c}","#));
        rec(&format!(
            r#"{{"event_type":"dns_query","data":{{"client_addr":"127.0.0.1:5000",{pid}{comm}"domain":"{domain}","qtype":1,"action":"observed","timestamp_ns":{ts},"latency_us":{latency_us}{extra}}}}}"#
        ))
    }

    fn feed(b: &mut SummaryBuilder, procs: &mut ProcIndex, r: &TelemetryRecord) {
        procs.observe(r);
        b.add_record(r, procs);
    }

    fn get<'a>(v: &'a [Count], key: &str) -> Option<&'a Count> {
        v.iter().find(|c| c.key == key)
    }

    #[test]
    fn counts_ordering_and_exit_join() {
        let mut b = SummaryBuilder::new(2);
        let mut p = ProcIndex::default();
        let recs = [
            exec(10, "curl", "/usr/bin/curl", 100),
            exec(11, "curl", "/usr/bin/curl", 200),
            exec(12, "bash", "/bin/bash", 300),
            exec(13, "awk", "/usr/bin/awk", 400),
            exit(10, 0, 500),
            exit(11, 22, 600),
            exit(12, 22, 700),
            exit(12, 1, 800),
            exit(99, 1, 900),
        ];
        for r in &recs {
            feed(&mut b, &mut p, r);
        }
        let s = b.finish();
        assert_eq!(s.records, 9);
        assert_eq!((s.first_ns, s.last_ns), (Some(100), Some(900)));
        assert_eq!(s.by_type.len(), 5);
        assert_eq!(s.by_type[0].key, "process_exec");
        assert_eq!(s.by_type[0].count, 4);
        assert_eq!(s.by_type[1].count, 5);
        assert_eq!(s.by_type[4].key, "encrypted_dns");

        // curl=2 first; ties (1 each) broken by key ascending; truncated to top_n=2.
        let paths: Vec<_> = s.top_exec_paths.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(paths, [("/usr/bin/curl", 2), ("/bin/bash", 1)]);
        assert_eq!(s.top_exec_comms.len(), 2);

        // Exit codes are not truncated: 22 x2, 1 x2 -> tie broken by key ("1" < "22").
        let codes: Vec<_> = s.exit_codes.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(codes, [("1", 2), ("22", 2)]);
        // Failing comms via the ProcIndex join: bash x2, curl x1, "?" x1 -> top 2.
        let failing: Vec<_> = s.top_failing_comms.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(failing, [("bash", 2), ("?", 1)]);
    }

    #[test]
    fn exec_prefers_exe_path() {
        let mut b = SummaryBuilder::new(5);
        let mut p = ProcIndex::default();
        let r = rec(
            r#"{"event_type":"process_exec","data":{"pid":5,"ppid":1,"uid":0,"gid":0,"comm":"x","filename":"./x","exe_path":"/opt/x","timestamp_ns":1}}"#,
        );
        feed(&mut b, &mut p, &r);
        let s = b.finish();
        assert_eq!(s.top_exec_paths[0].key, "/opt/x");
    }

    #[test]
    fn dns_latency_excludes_unanswered_and_unsolicited() {
        let mut b = SummaryBuilder::new(10);
        let mut p = ProcIndex::default();
        feed(&mut b, &mut p, &exec(7, "curl", "/usr/bin/curl", 1));
        // 10 answered queries with latency 100..=1000.
        for i in 1..=10u64 {
            let r = dns(
                "a.example.com",
                Some(7),
                None,
                i * 100,
                r#","rcode":0"#,
                10 + i,
            );
            feed(&mut b, &mut p, &r);
        }
        // No response: excluded. Unsolicited: excluded.
        feed(&mut b, &mut p, &dns("b.example.com", None, None, 0, "", 30));
        feed(
            &mut b,
            &mut p,
            &dns("c.example.com", None, Some("dig"), 0, r#","rcode":3,"unsolicited":true,"truncated":true"#, 31),
        );
        let s = b.finish();
        let l = s.dns_latency_us.expect("latency");
        assert_eq!(l.samples, 10);
        assert_eq!(l.p50, 500);
        assert_eq!(l.p95, 1000);
        assert_eq!(l.max, 1000);
        assert_eq!(s.dns_unsolicited, 1);
        assert_eq!(s.dns_truncated, 1);
        assert_eq!(get(&s.rcodes, "NOERROR").unwrap().count, 10);
        assert_eq!(get(&s.rcodes, "NO-RESPONSE").unwrap().count, 1);
        assert_eq!(get(&s.rcodes, "NXDOMAIN").unwrap().count, 1);
        // Client attribution: record's own comm, else ProcIndex, else "?".
        assert_eq!(get(&s.top_dns_clients, "curl").unwrap().count, 10);
        assert_eq!(get(&s.top_dns_clients, "dig").unwrap().count, 1);
        assert_eq!(get(&s.top_dns_clients, "?").unwrap().count, 1);
    }

    #[test]
    fn dns_actions_listed_and_malformed() {
        let mut b = SummaryBuilder::new(10);
        let mut p = ProcIndex::default();
        let listed = rec(
            r#"{"event_type":"dns_query","data":{"client_addr":"127.0.0.1:1","domain":"bad.test","qtype":1,"action":"listed","latency_us":0,"timestamp_ns":1}}"#,
        );
        let bad = rec(
            r#"{"event_type":"dns_query","data":{"client_addr":"127.0.0.1:1","domain":"","qtype":0,"action":"malformed","latency_us":0,"timestamp_ns":2}}"#,
        );
        feed(&mut b, &mut p, &listed);
        feed(&mut b, &mut p, &listed);
        feed(&mut b, &mut p, &bad);
        let s = b.finish();
        assert_eq!(s.listed_domains.len(), 1);
        assert_eq!(s.listed_domains[0].count, 2);
        assert_eq!(s.dns_malformed, 1);
        assert_eq!(s.malformed, 0);
        assert!(s.dns_latency_us.is_none());
    }

    #[test]
    fn sockets_only_established_counted_as_endpoints() {
        let mut b = SummaryBuilder::new(10);
        let mut p = ProcIndex::default();
        feed(&mut b, &mut p, &exec(20, "ssh", "/usr/bin/ssh", 1));
        let est = proto::TCP_ESTABLISHED;
        feed(&mut b, &mut p, &sock(20, est, "1.2.3.4", 22, None, 2));
        feed(&mut b, &mut p, &sock(20, est, "140.82.0.1", 443, Some("github.com"), 3));
        feed(&mut b, &mut p, &sock(0, est, "140.82.0.1", 443, Some("github.com"), 4));
        feed(&mut b, &mut p, &sock(20, 7, "1.2.3.4", 22, None, 5));
        feed(&mut b, &mut p, &sock(0, 7, "1.2.3.4", 22, None, 6));
        let s = b.finish();
        let eps: Vec<_> = s.top_remote_endpoints.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(eps, [("140.82.0.1:443 (github.com)", 2), ("1.2.3.4:22", 1)]);
        let comms: Vec<_> = s.top_connecting_comms.iter().map(|c| (c.key.as_str(), c.count)).collect();
        assert_eq!(comms, [("ssh", 2), ("?", 1)]);
        assert_eq!(s.unattributed_sockets, 2);
    }

    #[test]
    fn encrypted_dns_key() {
        let mut b = SummaryBuilder::new(10);
        let mut p = ProcIndex::default();
        let r = rec(
            r#"{"event_type":"encrypted_dns","data":{"pid":3,"comm":"firefox","kind":"doh","protocol":6,"daddr":"1.1.1.1","dport":443,"basis":"known_address","timestamp_ns":1}}"#,
        );
        let anon = rec(
            r#"{"event_type":"encrypted_dns","data":{"pid":0,"kind":"dot","protocol":6,"daddr":"9.9.9.9","dport":853,"basis":"port","timestamp_ns":2}}"#,
        );
        feed(&mut b, &mut p, &r);
        feed(&mut b, &mut p, &anon);
        let s = b.finish();
        assert!(get(&s.encrypted_dns, "doh firefox -> 1.1.1.1:443 [known_address]").is_some());
        assert!(get(&s.encrypted_dns, "dot ? -> 9.9.9.9:853 [port]").is_some());
    }

    #[test]
    fn lines_are_counted_separately_from_records() {
        let mut b = SummaryBuilder::new(5);
        let malformed = Line::Malformed {
            event_type: EventType::DnsQuery,
            error: "unknown variant `allowed`".into(),
        };
        b.add_line(&malformed);
        b.add_line(&malformed);
        b.add_malformed_location("log", 3, EventType::DnsQuery, "unknown variant `allowed`");
        b.add_line(&Line::Unparsed { error: "expected value".into() });
        b.add_unparsed_location("log", 9, "expected value");
        b.add_line(&Line::Reload);
        b.add_line(&Line::Notice {
            level: Some("warning".into()),
            message: "queue full".into(),
        });
        let s = b.finish();
        assert_eq!(s.records, 0);
        assert_eq!(s.first_ns, None);
        assert_eq!(s.malformed, 2);
        assert_eq!(get(&s.malformed_by_type, "dns_query").unwrap().count, 2);
        assert_eq!(s.malformed_by_type.len(), 5);
        assert_eq!(s.malformed_examples.len(), 1);
        assert_eq!(s.malformed_examples[0].event_type, "dns_query");
        assert_eq!(s.unparsed, 1);
        assert_eq!(s.unparsed_examples[0].line, 9);
        assert_eq!(s.reloads, 1);
        assert_eq!(s.notices, ["queue full"]);
        assert!(s.by_type.iter().all(|c| c.count == 0));
    }

    fn boot(ts: u64, id: &str) -> Line {
        Line::Boot(BootMarker {
            timestamp_ns: ts,
            boot_id: Some(id.to_owned()),
            boot_time_ns: None,
            daemon_pid: 1,
            version: "0.4.0".into(),
            bpf: true,
            observe: false,
        })
    }

    #[test]
    fn daemon_starts_detect_unclean_restarts() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(1_000, "aaaaaaaa-1111"));
        b.add_line(&Line::Shutdown(ShutdownMarker { timestamp_ns: 2_000, boot_id: None }));
        b.add_line(&boot(3_000, "aaaaaaaa-1111")); // after a clean shutdown
        b.add_line(&boot(4_000, "bbbbbbbb-2222")); // boot after boot: unclean
        let s = b.finish();
        let kinds: Vec<StartKind> = s.daemon_starts.iter().map(|d| d.previous).collect();
        assert_eq!(kinds, [StartKind::First, StartKind::AfterShutdown, StartKind::Unclean]);
        assert_eq!((s.unclean_starts, s.shutdowns), (1, 1));
        assert_eq!(s.unparsed, 0);
        assert_eq!(s.records, 0);

        let text = s.to_string();
        assert!(text.contains("3 starts, 1 unclean, 1 clean shutdowns"), "{text}");
        assert!(text.contains("boot aaaaaaaa  v0.4.0  first in log"), "{text}");
        assert!(text.contains("after clean shutdown"), "{text}");
        assert!(text.contains("unclean: no shutdown recorded"), "{text}");

        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["daemon_starts"].as_array().unwrap().len(), 3);
        assert_eq!(json["daemon_starts"][2]["previous"], "unclean");
        assert_eq!(json["unclean_starts"], 1);
    }

    #[test]
    fn no_markers_prints_none() {
        let text = SummaryBuilder::new(5).finish().to_string();
        let (_, rest) = text.split_once("Daemon starts\n").unwrap();
        assert!(rest.starts_with("  (none)\n"), "{text}");
    }

    #[test]
    fn snapshot_execs_are_counted_but_not_ranked() {
        let live = exec(10, "bash", "/bin/bash", 100);
        let snap = rec(
            r#"{"event_type":"process_exec","data":{"pid":1,"ppid":0,"uid":0,"gid":0,"comm":"systemd","filename":"/sbin/init","snapshot":true,"timestamp_ns":50}}"#,
        );
        let procs = ProcIndex::default();
        let mut b = SummaryBuilder::new(5);
        b.add_record(&live, &procs);
        b.add_record(&snap, &procs);
        b.add_record(&snap, &procs);
        let s = b.finish();
        assert_eq!(s.snapshot_execs, 2);
        assert_eq!(get(&s.by_type, "process_exec").unwrap().count, 3);
        assert_eq!(s.top_exec_paths.len(), 1);
        assert_eq!(s.top_exec_paths[0].key, "/bin/bash");
        assert!(s.top_exec_comms.iter().all(|c| c.key != "systemd"));
        assert!(s.to_string().contains("Snapshot execs\n"));
    }

    #[test]
    fn examples_are_capped() {
        let mut b = SummaryBuilder::new(5);
        for i in 0..20 {
            b.add_unparsed_location("log", i, "e");
            b.add_malformed_location("log", i, EventType::ProcessExit, "e");
        }
        let s = b.finish();
        assert_eq!(s.unparsed_examples.len(), 5);
        assert_eq!(s.malformed_examples.len(), 5);
        assert_eq!(s.unparsed_examples[0].line, 0);
    }

    #[test]
    fn display_and_json_render() {
        let mut b = SummaryBuilder::new(5);
        let mut p = ProcIndex::default();
        feed(&mut b, &mut p, &exec(1, "init", "/sbin/init", 1_795_107_715_248_111_855));
        b.add_line(&Line::Malformed {
            event_type: EventType::DnsQuery,
            error: "bad".into(),
        });
        b.add_malformed_location("log", 4, EventType::DnsQuery, "bad");
        let s = b.finish();
        let text = s.to_string();
        assert!(text.starts_with("Span: 2026-11-19T17:01:55.248Z .. 2026-11-19T17:01:55.248Z"));
        assert!(text.contains("Records\n"));
        assert!(text.contains("Malformed records\n"));
        assert!(text.contains("  log:4  dns_query: bad"));
        assert!(text.contains("Unparsed lines\n  (none)"));
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains(r#""malformed":1"#));
        assert!(json.contains(r#""dns_latency_us":null"#));
    }

    const S: u64 = 1_000_000_000;

    fn heartbeat(t_s: u64, seq: u64) -> Line {
        Line::Heartbeat(HeartbeatMarker { timestamp_ns: t_s * S, boot_id: None, seq })
    }

    /// Heartbeats `from..=to` (seq numbers) every 60 s, seq `n` at `n * 60` s.
    fn beats(b: &mut SummaryBuilder, from: u64, to: u64) {
        for n in from..=to {
            b.add_line(&heartbeat(n * 60, n));
        }
    }

    fn coverage_section(text: &str) -> &str {
        let (_, rest) = text.split_once("\nCoverage gaps\n").expect("coverage section");
        rest.split_once("\n\n").map_or(rest, |(section, _)| section)
    }

    #[test]
    fn steady_heartbeats_report_no_coverage_gaps() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 30);
        let s = b.finish();
        assert_eq!((s.heartbeats, s.coverage_gaps_total), (30, 0));
        assert!(s.coverage_gaps.is_empty());
        let text = s.to_string();
        assert_eq!(coverage_section(&text), "  (none)");
        // Section order: after Daemon starts, before Snapshot execs.
        let at = |h: &str| text.find(h).unwrap();
        assert!(at("\nDaemon starts\n") < at("\nCoverage gaps\n") && at("\nCoverage gaps\n") < at("\nSnapshot execs\n"));
    }

    #[test]
    fn ten_minute_silence_is_one_heartbeat_gap() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 10);
        for seq in 11..=20u64 {
            b.add_line(&heartbeat(1200 + (seq - 11) * 60, seq));
        }
        let s = b.finish();
        assert_eq!(s.coverage_gaps_total, 1);
        let g = &s.coverage_gaps[0];
        assert_eq!((g.kind.as_str(), g.start_ns, g.end_ns), ("heartbeat_gap", 600 * S, 1200 * S));
        let text = s.to_string();
        assert_eq!(
            coverage_section(&text),
            "  1970-01-01T00:10:00.000Z .. 1970-01-01T00:20:00.000Z  heartbeat_gap  no heartbeat for 10m00s (expected every 1m00s)"
        );
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["heartbeats"], 20);
        assert_eq!(json["coverage_gaps"][0]["kind"], "heartbeat_gap");
        assert_eq!(json["coverage_gaps"][0]["end_ns"], 1200 * S);
    }

    #[test]
    fn seq_jump_and_reset_are_listed() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 5);
        for seq in 9..=12u64 {
            b.add_line(&heartbeat(300 + 240 + (seq - 9) * 60, seq));
        }
        // Replaced file: the counter starts over.
        b.add_line(&heartbeat(1000, 1));
        let s = b.finish();
        let kinds: Vec<&str> = s.coverage_gaps.iter().map(|g| g.kind.as_str()).collect();
        assert_eq!(kinds, ["seq_jump", "seq_reset"]);
        assert!(s.coverage_gaps[0].detail.starts_with("3 heartbeats missing"), "{:?}", s.coverage_gaps[0]);
        assert!(s.coverage_gaps[1].detail.contains("seq went from 12 to 1"), "{:?}", s.coverage_gaps[1]);
        let text = s.to_string();
        assert!(coverage_section(&text).contains("  seq_jump  3 heartbeats missing"), "{text}");
    }

    #[test]
    fn heartbeats_in_two_runs_do_not_leak_across_the_boundary() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 20);
        b.add_line(&Line::Shutdown(ShutdownMarker { timestamp_ns: 1230 * S, boot_id: None }));
        b.add_line(&boot(5000 * S, "aaaaaaaa-1111"));
        for seq in 1..=20u64 {
            b.add_line(&heartbeat(5000 + seq * 60, seq));
        }
        let s = b.finish();
        assert_eq!((s.heartbeats, s.coverage_gaps_total), (40, 0), "{:?}", s.coverage_gaps);
    }

    #[test]
    fn no_heartbeats_means_coverage_is_not_checkable() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        b.add_line(&Line::Record(exec(1, "init", "/sbin/init", 100_000 * S)));
        let s = b.finish();
        assert_eq!((s.heartbeats, s.coverage_gaps_total), (0, 0));
        let text = s.to_string();
        assert_eq!(coverage_section(&text), "  (no heartbeat records; coverage not checkable)");
        assert_eq!(serde_json::to_value(&s).unwrap()["heartbeats"], 0);
        // An empty log says the same.
        let text = SummaryBuilder::new(5).finish().to_string();
        assert_eq!(coverage_section(&text), "  (no heartbeat records; coverage not checkable)");
    }

    #[test]
    fn open_run_ending_in_silence_reports_a_gap_to_the_last_record() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 5); // last heartbeat at 300 s
        b.add_line(&Line::Record(exec(1, "init", "/sbin/init", 1000 * S)));
        let s = b.finish();
        assert_eq!(s.coverage_gaps_total, 1);
        let g = &s.coverage_gaps[0];
        assert_eq!((g.kind.as_str(), g.start_ns, g.end_ns), ("heartbeat_gap", 300 * S, 1000 * S));
    }

    #[test]
    fn coverage_rows_are_capped_at_twenty() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        for i in 0..25u64 {
            b.add_line(&heartbeat(60 + i * 60, 1 + (i % 2) * 5)); // 24 sequence anomalies
        }
        let s = b.finish();
        assert_eq!(s.coverage_gaps_total, 24);
        let text = s.to_string();
        let section = coverage_section(&text);
        assert_eq!(section.lines().count(), 21, "{section}");
        assert!(section.ends_with("  ... and 4 more"), "{section}");
    }

    fn tamper(t_s: u64, pid: u32, comm: Option<&str>, ops: &[&str]) -> Line {
        Line::LogTamper(LogTamperMarker {
            timestamp_ns: t_s * S,
            pid,
            comm: comm.map(Into::into),
            ops: ops.iter().map(|o| (*o).to_string()).collect(),
            path: Some("/var/log/eyelid/eyelidd.ndjson".into()),
        })
    }

    fn tamper_section(text: &str) -> &str {
        let (_, rest) = text.split_once("\nLog tamper events\n").expect("tamper section");
        rest.split_once("\n\n").map_or(rest, |(section, _)| section)
    }

    #[test]
    fn no_tamper_events_prints_none() {
        let text = SummaryBuilder::new(5).finish().to_string();
        assert_eq!(tamper_section(&text), "  (none)");
        let s = SummaryBuilder::new(5).finish();
        assert_eq!(s.log_tamper_total, 0);
        assert_eq!(serde_json::to_value(&s).unwrap()["log_tamper"], serde_json::json!([]));
    }

    #[test]
    fn tamper_events_are_listed_after_coverage_gaps() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&tamper(100, 4242, Some("logrotate"), &["move_self", "attrib"]));
        b.add_line(&tamper(200, 0, None, &["overflow"]));
        let s = b.finish();
        assert_eq!(s.log_tamper_total, 2);
        assert_eq!(s.log_tamper[0].pid, 4242);
        let text = s.to_string();
        assert_eq!(
            tamper_section(&text),
            "  1970-01-01T00:01:40.000Z  pid 4242 logrotate  move_self,attrib\n  1970-01-01T00:03:20.000Z  pid 0 ?  overflow"
        );
        let at = |h: &str| text.find(h).unwrap();
        assert!(at("\nCoverage gaps\n") < at("\nLog tamper events\n") && at("\nLog tamper events\n") < at("\nSnapshot execs\n"));
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["log_tamper_total"], 2);
        assert_eq!(json["log_tamper"][0]["comm"], "logrotate");
        assert_eq!(json["log_tamper"][0]["ops"], serde_json::json!(["move_self", "attrib"]));
        assert_eq!(json["log_tamper"][1]["comm"], serde_json::Value::Null);
    }

    #[test]
    fn tamper_events_are_capped_at_fifty_keeping_the_earliest_with_an_exact_total() {
        let mut b = SummaryBuilder::new(5);
        // Fed newest first (e.g. files given in reverse order): the earliest 50 must survive.
        for t in (1..=60u64).rev() {
            b.add_line(&tamper(t, 10, Some("chattr"), &["attrib"]));
        }
        let s = b.finish();
        assert_eq!(s.log_tamper_total, 60);
        assert_eq!(s.log_tamper.len(), 50);
        let times: Vec<u64> = s.log_tamper.iter().map(|e| e.timestamp_ns / S).collect();
        assert_eq!(times, (1..=50).collect::<Vec<_>>());
        let text = s.to_string();
        let section = tamper_section(&text);
        assert_eq!(section.lines().count(), 51, "{section}");
        assert!(section.ends_with("  ... and 10 more"), "{section}");
        assert_eq!(serde_json::to_value(&s).unwrap()["log_tamper_total"], 60);
    }

    #[test]
    fn hostile_comm_is_escaped_in_text_and_raw_in_json() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&tamper(1, 66, Some("evil\u{1b}[2J\nfake\u{85}\u{7f}"), &["close_write"]));
        let s = b.finish();
        let text = s.to_string();
        let section = tamper_section(&text);
        assert!(section.contains(r"evil\x1b[2J\x0afake\x85\x7f"), "{section}");
        assert!(!text.contains('\u{1b}') && !text.contains('\u{85}') && !text.contains('\u{7f}'));
        assert_eq!(section.lines().count(), 1, "{section}");
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["log_tamper"][0]["comm"], "evil\u{1b}[2J\nfake\u{85}\u{7f}");
    }

    #[test]
    fn boot_heartbeat_and_tamper_mix_does_not_disturb_coverage() {
        let mut b = SummaryBuilder::new(5);
        b.add_line(&boot(0, "aaaaaaaa-1111"));
        beats(&mut b, 1, 5);
        b.add_line(&tamper(310, 4242, Some("logrotate"), &["move_self"]));
        beats(&mut b, 6, 10);
        b.add_line(&Line::Record(exec(1, "init", "/sbin/init", 600 * S)));
        b.add_line(&tamper(620, 4243, Some("chattr"), &["attrib"]));
        let s = b.finish();
        assert_eq!((s.heartbeats, s.coverage_gaps_total), (10, 0), "{:?}", s.coverage_gaps);
        assert_eq!((s.unparsed, s.malformed), (0, 0));
        assert_eq!(s.daemon_starts.len(), 1);
        assert_eq!(s.log_tamper_total, 2);
        assert_eq!(s.log_tamper[1].comm.as_deref(), Some("chattr"));
    }
}
