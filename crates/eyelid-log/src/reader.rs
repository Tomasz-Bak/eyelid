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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const CURRENT_DNS: &str = r#"{"event_type":"dns_query","data":{"client_addr":"127.0.0.1:6096","domain":"accounts.google.com","qtype":65,"action":"observed","rcode":0,"latency_us":88240,"timestamp_ns":1794073078516076221}}"#;
    const LEGACY_DNS: &str = r#"{"event_type":"dns_query","data":{"client_addr":"127.0.0.1:6096","domain":"accounts.google.com","qtype":65,"action":"allowed","latency_us":88240,"timestamp_ns":1794073078516076221}}"#;

    #[test]
    fn current_dns_is_record() {
        match parse_line(CURRENT_DNS) {
            Some(Line::Record(TelemetryRecord::DnsQuery(d))) => {
                assert_eq!(d.domain, "accounts.google.com");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn legacy_dns_is_malformed() {
        match parse_line(LEGACY_DNS) {
            Some(Line::Malformed { event_type, error }) => {
                assert_eq!(event_type, EventType::DnsQuery);
                assert!(error.contains("allowed"), "error was: {error}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn missing_fields_is_malformed() {
        match parse_line(r#"{"event_type":"process_exit","data":{"pid":1}}"#) {
            Some(Line::Malformed { event_type, .. }) => assert_eq!(event_type, EventType::ProcessExit),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_and_non_json_are_unparsed() {
        assert!(matches!(parse_line(r#"{"event_type":"bogus","data":{}}"#), Some(Line::Unparsed { .. })));
        assert!(matches!(parse_line(r#"{"data":{}}"#), Some(Line::Unparsed { .. })));
        assert!(matches!(parse_line("not json"), Some(Line::Unparsed { .. })));
    }

    #[test]
    fn notice_and_reload() {
        match parse_line(r#"{"event_type":"notice","level":"warning","message":"hello"}"#) {
            Some(Line::Notice { level, message }) => {
                assert_eq!(level.as_deref(), Some("warning"));
                assert_eq!(message, "hello");
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            parse_line(r#"{"event_type":"notice","message":"x"}"#),
            Some(Line::Notice { level: None, .. })
        ));
        assert!(matches!(parse_line(r#"{"event_type":"notice","message":7}"#), Some(Line::Unparsed { .. })));
        assert_eq!(parse_line(r#"{"event_type":"reload","timestamp_ns":1}"#), Some(Line::Reload));
    }

    #[test]
    fn boot_and_shutdown_markers() {
        let full = r#"{"event_type":"boot","timestamp_ns":1000,"boot_id":"abc-123","boot_time_ns":900,"daemon_pid":42,"version":"0.4.0","bpf":true,"observe":false}"#;
        match parse_line(full) {
            Some(Line::Boot(b)) => {
                assert_eq!(b.timestamp_ns, 1000);
                assert_eq!(b.boot_id.as_deref(), Some("abc-123"));
                assert_eq!(b.boot_time_ns, Some(900));
                assert_eq!((b.daemon_pid, b.version.as_str(), b.bpf, b.observe), (42, "0.4.0", true, false));
            }
            other => panic!("unexpected {other:?}"),
        }
        match parse_line(r#"{"event_type":"shutdown","timestamp_ns":2000,"boot_id":"abc-123"}"#) {
            Some(Line::Shutdown(s)) => {
                assert_eq!(s.timestamp_ns, 2000);
                assert_eq!(s.boot_id.as_deref(), Some("abc-123"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn boot_without_optional_fields_is_still_a_boot() {
        let line = r#"{"event_type":"boot","timestamp_ns":5,"daemon_pid":1,"version":"x","bpf":false,"observe":true}"#;
        match parse_line(line) {
            Some(Line::Boot(b)) => assert_eq!((b.boot_id, b.boot_time_ns), (None, None)),
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            parse_line(r#"{"event_type":"shutdown","timestamp_ns":9}"#),
            Some(Line::Shutdown(ShutdownMarker { boot_id: None, .. }))
        ));
    }

    #[test]
    fn markers_without_timestamp_are_unparsed_with_a_clear_error() {
        for line in [
            r#"{"event_type":"boot","boot_id":"x"}"#,
            r#"{"event_type":"shutdown"}"#,
            r#"{"event_type":"boot","timestamp_ns":"soon"}"#,
        ] {
            match parse_line(line) {
                Some(Line::Unparsed { error }) => {
                    assert!(error.contains("timestamp_ns"), "{error}");
                }
                other => panic!("unexpected {other:?} for {line}"),
            }
        }
    }

    #[test]
    fn heartbeat_marker() {
        match parse_line(r#"{"event_type":"heartbeat","timestamp_ns":7000,"boot_id":"abc-123","seq":3}"#) {
            Some(Line::Heartbeat(h)) => {
                assert_eq!(h, HeartbeatMarker { timestamp_ns: 7000, boot_id: Some("abc-123".into()), seq: 3 });
            }
            other => panic!("unexpected {other:?}"),
        }
        // boot_id is omitted when the daemon could not read it.
        match parse_line(r#"{"event_type":"heartbeat","timestamp_ns":7,"seq":1}"#) {
            Some(Line::Heartbeat(h)) => assert_eq!((h.boot_id, h.seq), (None, 1)),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn heartbeat_without_numeric_timestamp_or_seq_is_unparsed_naming_the_field() {
        for (line, field) in [
            (r#"{"event_type":"heartbeat","seq":1}"#, "timestamp_ns"),
            (r#"{"event_type":"heartbeat","timestamp_ns":"soon","seq":1}"#, "timestamp_ns"),
            (r#"{"event_type":"heartbeat","timestamp_ns":5}"#, "seq"),
            (r#"{"event_type":"heartbeat","timestamp_ns":5,"seq":"one"}"#, "seq"),
        ] {
            match parse_line(line) {
                Some(Line::Unparsed { error }) => assert!(error.contains(field), "{error} for {line}"),
                other => panic!("unexpected {other:?} for {line}"),
            }
        }
    }

    #[test]
    fn log_tamper_marker() {
        let full = r#"{"event_type":"log_tamper","timestamp_ns":9000,"pid":4242,"comm":"logrotate","ops":["move_self","attrib"],"path":"/var/log/eyelid/eyelidd.ndjson"}"#;
        match parse_line(full) {
            Some(Line::LogTamper(t)) => assert_eq!(
                t,
                LogTamperMarker {
                    timestamp_ns: 9000,
                    pid: 4242,
                    comm: Some("logrotate".into()),
                    ops: vec!["move_self".into(), "attrib".into()],
                    path: Some("/var/log/eyelid/eyelidd.ndjson".into()),
                }
            ),
            other => panic!("unexpected {other:?}"),
        }
        // comm and path are optional (overflow: pid 0, no comm).
        match parse_line(r#"{"event_type":"log_tamper","timestamp_ns":1,"pid":0,"ops":["overflow"]}"#) {
            Some(Line::LogTamper(t)) => {
                assert_eq!((t.pid, t.comm, t.path, t.ops), (0, None, None, vec!["overflow".to_string()]));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn log_tamper_hostile_comm_is_kept_verbatim() {
        let line = r#"{"event_type":"log_tamper","timestamp_ns":1,"pid":7,"comm":"a\u001b[31m\nb\"c","ops":["close_write"]}"#;
        match parse_line(line) {
            Some(Line::LogTamper(t)) => assert_eq!(t.comm.as_deref(), Some("a\u{1b}[31m\nb\"c")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn log_tamper_with_bad_fields_is_unparsed_naming_the_field() {
        for (line, field) in [
            (r#"{"event_type":"log_tamper","pid":1,"ops":["attrib"]}"#, "timestamp_ns"),
            (r#"{"event_type":"log_tamper","timestamp_ns":"soon","pid":1,"ops":["attrib"]}"#, "timestamp_ns"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"ops":["attrib"]}"#, "pid"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":"x","ops":["attrib"]}"#, "pid"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":4294967296,"ops":["attrib"]}"#, "pid"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":1}"#, "ops"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":1,"ops":[]}"#, "ops"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":1,"ops":"attrib"}"#, "ops"),
            (r#"{"event_type":"log_tamper","timestamp_ns":5,"pid":1,"ops":["attrib",3]}"#, "ops"),
        ] {
            match parse_line(line) {
                Some(Line::Unparsed { error }) => assert!(error.contains(field), "{error} for {line}"),
                other => panic!("unexpected {other:?} for {line}"),
            }
        }
    }

    #[test]
    fn blank_is_none() {
        assert_eq!(parse_line("   "), None);
        assert_eq!(parse_line(""), None);
        assert_eq!(parse_line("\r\n"), None);
    }

    #[test]
    fn crlf_is_trimmed() {
        let l = format!("{CURRENT_DNS}\r\n");
        assert!(matches!(parse_line(&l), Some(Line::Record(_))));
    }

    #[test]
    fn reader_numbers_lines_and_skips_blanks() {
        let text = format!("{CURRENT_DNS}\n\n  \nnot json\n{LEGACY_DNS}");
        let items: Vec<_> = LogReader::new(Cursor::new(text.into_bytes())).map(Result::unwrap).collect();
        let nums: Vec<u64> = items.iter().map(|(n, _)| *n).collect();
        assert_eq!(nums, vec![1, 4, 5]);
        assert!(matches!(items[0].1, Line::Record(_)));
        assert!(matches!(items[1].1, Line::Unparsed { .. }));
        assert!(matches!(items[2].1, Line::Malformed { .. }));
    }

    #[test]
    fn reader_flags_invalid_utf8() {
        let mut bytes = b"\xff\xfe\n".to_vec();
        bytes.extend_from_slice(CURRENT_DNS.as_bytes());
        bytes.push(b'\n');
        let items: Vec<_> = LogReader::new(Cursor::new(bytes)).map(Result::unwrap).collect();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0], (1, Line::Unparsed { error: "invalid UTF-8".into() }));
        assert!(matches!(items[1].1, Line::Record(_)));
    }
}
