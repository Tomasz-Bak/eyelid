//! Line-oriented reader for eyelidd NDJSON logs.

use std::fs::File;
use std::io::{self, BufRead, BufReader};

use eyelid_common::{EventType, TelemetryRecord};

pub const DEFAULT_LOG_PATH: &str = "/var/log/eyelid/eyelidd.ndjson";

/// One classified line of the log.
#[derive(Debug, Clone, PartialEq)]
pub enum Line {
    /// A telemetry record in the current schema.
    Record(TelemetryRecord),
    /// A daemon `notice` line.
    Notice { level: Option<String>, message: String },
    /// A daemon `reload` marker.
    Reload,
    /// Daemon start marker; precedes the process snapshot records of that start.
    Boot(BootMarker),
    /// Clean daemon shutdown marker.
    Shutdown(ShutdownMarker),
    /// Daemon liveness heartbeat; lets a reader prove the log was written continuously.
    Heartbeat(HeartbeatMarker),
    /// The daemon's fanotify tap saw another process touch the log file itself.
    LogTamper(LogTamperMarker),
    /// Valid JSON with a known record `event_type` whose payload fails the current schema.
    Malformed { event_type: EventType, error: String },
    /// Not JSON, or an unknown/missing `event_type`.
    Unparsed { error: String },
}

/// `{"event_type":"boot",...}`: written once per daemon start. Only `timestamp_ns` is
/// required; older or reduced daemons may omit the rest.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BootMarker {
    pub timestamp_ns: u64,
    /// Kernel boot id (identifies one system boot across daemon restarts).
    #[serde(default)]
    pub boot_id: Option<String>,
    /// Epoch time the system booted, when the daemon could determine it.
    #[serde(default)]
    pub boot_time_ns: Option<u64>,
    #[serde(default)]
    pub daemon_pid: u32,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub bpf: bool,
    #[serde(default)]
    pub observe: bool,
}

/// `{"event_type":"shutdown",...}`: written when the daemon stops cleanly.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ShutdownMarker {
    pub timestamp_ns: u64,
    #[serde(default)]
    pub boot_id: Option<String>,
}

/// `{"event_type":"heartbeat",...}`: written every `heartbeat_secs` while the daemon runs.
/// `seq` starts at 1 for each daemon run and grows by exactly 1 per heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HeartbeatMarker {
    pub timestamp_ns: u64,
    #[serde(default)]
    pub boot_id: Option<String>,
    pub seq: u64,
}

/// `{"event_type":"log_tamper",...}`: the daemon observed a process other than itself closing
/// the log after writing, changing its attributes, renaming it or deleting it (or the kernel
/// event queue overflowed, in which case events were lost). Legitimate rotation produces these
/// too; `comm` and `pid` let a human tell. Not a telemetry record: it never takes part in
/// filtering, timelines or reports.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LogTamperMarker {
    pub timestamp_ns: u64,
    pub pid: u32,
    /// Absent when the process had exited or its name was unreadable.
    #[serde(default)]
    pub comm: Option<String>,
    /// Non-empty: `close_write`, `attrib`, `move_self`, `delete_self` and/or `overflow`.
    pub ops: Vec<String>,
    /// The configured log path the daemon was watching.
    #[serde(default)]
    pub path: Option<String>,
}

/// Decodes a `log_tamper` line: numeric `timestamp_ns` and `pid` (fitting `u32`) and a
/// non-empty array of strings `ops` are required.
fn log_tamper(value: serde_json::Value) -> Result<LogTamperMarker, String> {
    match value["pid"].as_u64() {
        Some(pid) if u32::try_from(pid).is_ok() => {}
        _ => return Err("log_tamper line without numeric pid".into()),
    }
    match value["ops"].as_array() {
        Some(ops) if !ops.is_empty() && ops.iter().all(serde_json::Value::is_string) => {}
        _ => return Err("log_tamper line without non-empty ops array of strings".into()),
    }
    marker(value, "log_tamper", &["timestamp_ns", "pid"])
}

/// Decodes a marker line; a missing or non-numeric required field is unparseable.
fn marker<T: serde::de::DeserializeOwned>(
    value: serde_json::Value,
    what: &str,
    required: &[&str],
) -> Result<T, String> {
    for field in required {
        if value[*field].as_u64().is_none() {
            return Err(format!("{what} line without numeric {field}"));
        }
    }
    serde_json::from_value(value).map_err(|e| format!("invalid {what} line: {e}"))
}

/// Classifies one line. Returns `None` for blank or whitespace-only lines.
pub fn parse_line(line: &str) -> Option<Line> {
    let line = line.trim_end();
    if line.trim_start().is_empty() {
        return None;
    }
    let record_err = match serde_json::from_str::<TelemetryRecord>(line) {
        Ok(rec) => return Some(Line::Record(rec)),
        Err(e) => e,
    };
    let value: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => return Some(Line::Unparsed { error: e.to_string() }),
    };
    let tag = &value["event_type"];
    match tag.as_str() {
        Some("notice") => {
            return Some(match value["message"].as_str() {
                Some(message) => Line::Notice {
                    level: value["level"].as_str().map(Into::into),
                    message: message.to_string(),
                },
                None => Line::Unparsed { error: "notice without string message".into() },
            });
        }
        Some("reload") => return Some(Line::Reload),
        Some("boot") => {
            return Some(match marker(value, "boot", &["timestamp_ns"]) {
                Ok(b) => Line::Boot(b),
                Err(error) => Line::Unparsed { error },
            });
        }
        Some("shutdown") => {
            return Some(match marker(value, "shutdown", &["timestamp_ns"]) {
                Ok(s) => Line::Shutdown(s),
                Err(error) => Line::Unparsed { error },
            });
        }
        Some("heartbeat") => {
            return Some(match marker(value, "heartbeat", &["timestamp_ns", "seq"]) {
                Ok(h) => Line::Heartbeat(h),
                Err(error) => Line::Unparsed { error },
            });
        }
        Some("log_tamper") => {
            return Some(match log_tamper(value) {
                Ok(t) => Line::LogTamper(t),
                Err(error) => Line::Unparsed { error },
            });
        }
        _ => {}
    }
    match serde_json::from_value::<EventType>(tag.clone()) {
        Ok(event_type) => Some(Line::Malformed { event_type, error: record_err.to_string() }),
        Err(_) => Some(Line::Unparsed { error: record_err.to_string() }),
    }
}

/// Opens `path` for buffered reading; `-` means stdin.
pub fn open_input(path: &str) -> io::Result<Box<dyn BufRead>> {
    if path == "-" {
        Ok(Box::new(io::stdin().lock()))
    } else {
        Ok(Box::new(BufReader::with_capacity(1 << 20, File::open(path)?)))
    }
}

/// Iterates over the classified lines of a log with 1-based line numbers.
/// Blank lines are skipped but counted. An I/O error is yielded once and ends iteration.
pub struct LogReader<R: BufRead> {
    inner: R,
    buf: Vec<u8>,
    line_no: u64,
    done: bool,
}

impl<R: BufRead> LogReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, buf: Vec::with_capacity(1024), line_no: 0, done: false }
    }
}

impl<R: BufRead> Iterator for LogReader<R> {
    type Item = io::Result<(u64, Line)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            self.buf.clear();
            match self.inner.read_until(b'\n', &mut self.buf) {
                Ok(0) => {
                    self.done = true;
                    return None;
                }
                Ok(_) => {}
                Err(e) => {
                    self.done = true;
                    return Some(Err(e));
                }
            }
            self.line_no += 1;
            let parsed = match std::str::from_utf8(&self.buf) {
                Ok(s) => parse_line(s),
                Err(_) => {
                    if self.buf.iter().all(u8::is_ascii_whitespace) {
                        None
                    } else {
                        Some(Line::Unparsed { error: "invalid UTF-8".into() })
                    }
                }
            };
            if let Some(line) = parsed {
                return Some(Ok((self.line_no, line)));
            }
        }
    }
}
