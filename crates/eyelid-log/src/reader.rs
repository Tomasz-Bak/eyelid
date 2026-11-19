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
    /// Valid JSON with a known record `event_type` whose payload fails the current schema.
    Malformed { event_type: EventType, error: String },
    /// Not JSON, or an unknown/missing `event_type`.
    Unparsed { error: String },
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
