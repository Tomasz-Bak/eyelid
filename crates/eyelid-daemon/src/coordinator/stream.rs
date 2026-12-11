//! Telemetry stream output: stdout emission and the formatting of the daemon's own lines
//! (`boot`, `heartbeat`, `notice`, `reload`, `shutdown`).

use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use eyelid_common::events::TelemetryRecord;

use crate::config::OutputFormat;
use crate::log_guard;

/// Writes one pre-formatted stream line to stdout and flushes it.
pub(super) fn emit_line(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

/// Writes a telemetry record to the stream in `format`; records that fail to serialize are dropped.
pub(super) fn emit_record(format: OutputFormat, record: &TelemetryRecord) {
    match format {
        OutputFormat::Ansi => emit_line(&record.format_ansi()),
        OutputFormat::Ndjson => {
            if let Ok(json) = serde_json::to_string(record) {
                emit_line(&json);
            }
        }
    }
}

/// Path of the kernel's per-boot random id.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Reads the kernel boot id; `None` when unreadable or empty (the field is then omitted from
/// the stream rather than failing startup).
fn read_boot_id() -> Option<String> {
    let id = std::fs::read_to_string(BOOT_ID_PATH).ok()?;
    let id = id.trim();
    (!id.is_empty()).then(|| id.to_string())
}

/// What the `boot` stream line reports about this daemon run.
pub(super) struct BootInfo {
    /// Epoch nanoseconds at emit time.
    pub(super) timestamp_ns: u64,
    pub(super) boot_id: Option<String>,
    /// Epoch nanoseconds of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`); `None` if the
    /// clocks could not be read, in which case the field is omitted.
    pub(super) boot_time_ns: Option<u64>,
    daemon_pid: u32,
    version: &'static str,
    bpf: bool,
    observe: bool,
}

impl BootInfo {
    pub(super) fn capture(bpf: bool, observe: bool) -> Self {
        Self {
            timestamp_ns: eyelid_common::util::now_epoch_ns(),
            boot_id: read_boot_id(),
            boot_time_ns: eyelid_bpf::realtime_boot_offset_ns().ok(),
            daemon_pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION"),
            bpf,
            observe,
        }
    }
}

/// JSON string literal (quoted and escaped) for `s`.
pub(crate) fn json_string(s: &str) -> String {
    serde_json::Value::String(s.to_owned()).to_string()
}

/// Appends `,"boot_id":"<id>"` when the id is known.
fn push_boot_id(line: &mut String, boot_id: Option<&str>) {
    if let Some(id) = boot_id {
        line.push_str(&format!(r#","boot_id":{}"#, json_string(id)));
    }
}

/// Formats the `boot` line, the first line the daemon writes. In NDJSON:
/// `{"event_type":"boot","timestamp_ns":..,"boot_id":"..","boot_time_ns":..,"daemon_pid":..,"version":"..","bpf":..,"observe":..}`
/// with `boot_id` / `boot_time_ns` omitted when they could not be determined.
pub(super) fn boot_line(format: OutputFormat, boot: &BootInfo) -> String {
    match format {
        OutputFormat::Ansi => format!(
            "\x1b[1;34m[BOOT]\x1b[0m     eyelidd {} pid {} boot_id {} bpf={} observe={}",
            boot.version,
            boot.daemon_pid,
            boot.boot_id.as_deref().unwrap_or("-"),
            boot.bpf,
            boot.observe
        ),
        OutputFormat::Ndjson => {
            let mut line = format!(
                r#"{{"event_type":"boot","timestamp_ns":{}"#,
                boot.timestamp_ns
            );
            push_boot_id(&mut line, boot.boot_id.as_deref());
            if let Some(ns) = boot.boot_time_ns {
                line.push_str(&format!(r#","boot_time_ns":{ns}"#));
            }
            line.push_str(&format!(
                r#","daemon_pid":{},"version":{},"bpf":{},"observe":{}}}"#,
                boot.daemon_pid,
                json_string(boot.version),
                boot.bpf,
                boot.observe
            ));
            line
        }
    }
}

/// Formats the `shutdown` line written last on a clean shutdown. In NDJSON:
/// `{"event_type":"shutdown","timestamp_ns":..,"boot_id":".."}` (`boot_id` omitted when unknown).
pub(super) fn shutdown_line(
    format: OutputFormat,
    timestamp_ns: u64,
    boot_id: Option<&str>,
) -> String {
    match format {
        OutputFormat::Ansi => format!(
            "\x1b[1;34m[SHUTDOWN]\x1b[0m eyelidd stopped, boot_id {}",
            boot_id.unwrap_or("-")
        ),
        OutputFormat::Ndjson => {
            let mut line = format!(r#"{{"event_type":"shutdown","timestamp_ns":{timestamp_ns}"#);
            push_boot_id(&mut line, boot_id);
            line.push('}');
            line
        }
    }
}

/// Schedules `heartbeat` lines on the monotonic clock: the first one an interval after the
/// boot line, then one per interval, `seq` counting from 1 for this daemon run.
pub(super) struct Heartbeat {
    interval: Duration,
    next: Instant,
    seq: u64,
}

impl Heartbeat {
    /// `None` when the interval is zero (heartbeats disabled) or so large that the first due
    /// time is not representable as an `Instant`.
    pub(super) fn new(interval: Duration, start: Instant) -> Option<Self> {
        if interval.is_zero() {
            return None;
        }
        let next = start.checked_add(interval)?;
        Some(Self { interval, next, seq: 0 })
    }

    /// Returns the `seq` of the heartbeat due at `now`, if any. After a stall longer than one
    /// interval the schedule restarts from `now` instead of emitting a catch-up burst.
    pub(super) fn poll(&mut self, now: Instant) -> Option<u64> {
        if now < self.next {
            return None;
        }
        self.seq += 1;
        self.next += self.interval;
        if self.next <= now {
            self.next = now + self.interval;
        }
        Some(self.seq)
    }
}

/// Formats a `heartbeat` line proving the daemon was alive at `timestamp_ns`. In NDJSON:
/// `{"event_type":"heartbeat","timestamp_ns":..,"boot_id":"..","seq":..}` (`boot_id` omitted when
/// unknown). ANSI mode prints nothing for it (`None`).
pub(super) fn heartbeat_line(
    format: OutputFormat,
    boot_id: Option<&str>,
    seq: u64,
    timestamp_ns: u64,
) -> Option<String> {
    match format {
        OutputFormat::Ansi => None,
        OutputFormat::Ndjson => {
            let mut line = format!(r#"{{"event_type":"heartbeat","timestamp_ns":{timestamp_ns}"#);
            push_boot_id(&mut line, boot_id);
            line.push_str(&format!(r#","seq":{seq}}}"#));
            Some(line)
        }
    }
}

/// Formats an operator-visible warning for the telemetry stream. In NDJSON it is a
/// `{"event_type":"notice"}` line that `eyelid-top` surfaces in its header.
fn notice_line(format: OutputFormat, message: &str) -> String {
    match format {
        OutputFormat::Ansi => format!("\x1b[1;33m[WARN]\x1b[0m     {message}"),
        OutputFormat::Ndjson => serde_json::json!({
            "event_type": "notice",
            "level": "warning",
            "message": message,
        })
        .to_string(),
    }
}

/// Prints an operator-visible warning to stderr and the telemetry stream.
pub(super) fn emit_notice(format: OutputFormat, message: &str) {
    eprintln!("Warning: {message}");
    emit_line(&notice_line(format, message));
}

/// Runs one orphaned-output check and emits a notice on a healthy/broken transition. Skipped
/// when fd 1 is not a regular file.
pub(super) fn check_log_output(
    guard: &mut log_guard::LogGuard,
    log_path: Option<&Path>,
    format: OutputFormat,
) {
    if let Some(verdict) = log_guard::check(log_path) {
        if let Some(message) = guard.observe(verdict, log_path) {
            emit_notice(format, &message);
        }
    }
}

/// Formats the `reload` line announcing that `target` (`"blocklist"` / `"whitelist"`) was
/// re-read; `label` is its capitalised form for ANSI output.
pub(super) fn reload_line(
    format: OutputFormat,
    target: &str,
    label: &str,
    count: usize,
    path: &Path,
    elapsed_ms: u128,
) -> String {
    match format {
        OutputFormat::Ansi => format!(
            "\x1b[1;32m[RELOAD]\x1b[0m   {label} reloaded: {count} rules from '{}' ({elapsed_ms}ms)",
            path.display()
        ),
        OutputFormat::Ndjson => serde_json::json!({
            "event_type": "reload",
            "target": target,
            "status": "success",
            "rules": count,
            "path": path.to_string_lossy(),
            "elapsed_ms": elapsed_ms,
        })
        .to_string(),
    }
}
