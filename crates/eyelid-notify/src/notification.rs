//! Notifications built from log frames and decoder anomalies: severity filter, JSON and
//! stderr rendering.

use std::fmt::Write as _;

use eyelid_common::util::format_utc;
use eyelid_common::Severity;
use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::Anomaly;

/// What produced a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A detection-rule `Alert` frame.
    Alert,
    /// A `LogTamper` frame: something touched the log directory.
    LogTamper,
    /// A daemon `Notice` frame.
    Notice,
    /// A decoder anomaly seen while following the log.
    Anomaly,
}

impl Kind {
    /// Value of the JSON `type` field.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Alert => "alert",
            Kind::LogTamper => "log_tamper",
            Kind::Notice => "notice",
            Kind::Anomaly => "anomaly",
        }
    }
}

/// One event to deliver to the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    /// Source of the event.
    pub kind: Kind,
    /// Rule name (`log_tamper`, `daemon_notice`, `log_integrity` for non-alert kinds).
    pub rule: String,
    /// How urgent the event is.
    pub severity: Severity,
    /// Event time, epoch nanoseconds.
    pub timestamp_ns: u64,
    /// Process involved, when known.
    pub pid: Option<u32>,
    /// Command name of that process, when known.
    pub comm: Option<String>,
    /// One-line description.
    pub summary: String,
    /// Ordered key/value context.
    pub details: Vec<(String, String)>,
}

impl Notification {
    /// Maps a decoded frame body; bodies that are not notifications yield `None`.
    pub fn from_body(body: &Body) -> Option<Notification> {
        match body {
            Body::Alert(a) => Some(Notification {
                kind: Kind::Alert,
                rule: a.rule.clone(),
                severity: a.severity,
                timestamp_ns: a.timestamp_ns,
                pid: a.pid,
                comm: a.comm.clone(),
                summary: a.summary.clone(),
                details: a.details.clone(),
            }),
            Body::LogTamper(t) => Some(Notification {
                kind: Kind::LogTamper,
                rule: "log_tamper".to_owned(),
                severity: Severity::High,
                timestamp_ns: t.timestamp_ns,
                pid: Some(t.pid),
                comm: t.comm.clone(),
                summary: format!(
                    "log directory modified: {} ({})",
                    t.path,
                    t.ops.names().collect::<Vec<_>>().join(",")
                ),
                details: vec![
                    (
                        "ops".to_owned(),
                        t.ops.names().collect::<Vec<_>>().join(","),
                    ),
                    ("path".to_owned(), t.path.clone()),
                ],
            }),
            Body::Notice(n) => Some(Notification {
                kind: Kind::Notice,
                rule: "daemon_notice".to_owned(),
                severity: Severity::Medium,
                timestamp_ns: n.timestamp_ns,
                pid: None,
                comm: None,
                summary: n.message.clone(),
                details: Vec::new(),
            }),
            _ => None,
        }
    }

    /// Maps a decoder anomaly seen at `now_ns` while following `source`.
    pub fn from_anomaly(anomaly: &Anomaly, source: &str, now_ns: u64) -> Notification {
        Notification {
            kind: Kind::Anomaly,
            rule: "log_integrity".to_owned(),
            severity: Severity::High,
            timestamp_ns: now_ns,
            pid: None,
            comm: None,
            summary: anomaly.to_string(),
            details: vec![
                ("source".to_owned(), source.to_owned()),
                ("offset".to_owned(), anomaly.offset().to_string()),
            ],
        }
    }

    /// Renders the one-line JSON object handed to the hook (no trailing newline).
    pub fn to_json(&self, host: &str) -> String {
        let mut o = String::with_capacity(256);
        o.push_str("{\"type\":");
        json_str(&mut o, self.kind.as_str());
        o.push_str(",\"rule\":");
        json_str(&mut o, &self.rule);
        o.push_str(",\"severity\":");
        json_str(&mut o, self.severity.as_str());
        o.push_str(",\"time\":");
        json_str(&mut o, &format_utc(self.timestamp_ns));
        let _ = write!(o, ",\"timestamp_ns\":{}", self.timestamp_ns);
        o.push_str(",\"host\":");
        json_str(&mut o, host);
        match self.pid {
            Some(p) => {
                let _ = write!(o, ",\"pid\":{p}");
            }
            None => o.push_str(",\"pid\":null"),
        }
        o.push_str(",\"comm\":");
        match &self.comm {
            Some(c) => json_str(&mut o, c),
            None => o.push_str("null"),
        }
        o.push_str(",\"summary\":");
        json_str(&mut o, &self.summary);
        o.push_str(",\"details\":{");
        for (i, (k, v)) in self.details.iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            json_str(&mut o, k);
            o.push(':');
            json_str(&mut o, v);
        }
        o.push_str("}}");
        o
    }

    /// Renders the stderr line; control characters in untrusted text are escaped.
    pub fn to_line(&self) -> String {
        let mut s = format!(
            "eyelid-notify: [{}] {}: {}",
            self.severity.as_str().to_ascii_uppercase(),
            sanitize(&self.rule),
            sanitize(&self.summary)
        );
        match (self.pid, &self.comm) {
            (Some(p), Some(c)) => {
                let _ = write!(s, " (pid {p}, comm {})", sanitize(c));
            }
            (Some(p), None) => {
                let _ = write!(s, " (pid {p})");
            }
            (None, Some(c)) => {
                let _ = write!(s, " (comm {})", sanitize(c));
            }
            (None, None) => {}
        }
        s
    }
}

/// Escapes control characters so untrusted text cannot forge terminal output or extra lines.
pub fn sanitize(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            o.extend(c.escape_default());
        } else {
            o.push(c);
        }
    }
    o
}

/// Appends `s` as a JSON string literal (quotes included).
pub fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::Alert;
    use eyelid_logfmt::body::{LogTamper, Notice, NoticeLevel, TamperOps};

    fn esc(s: &str) -> String {
        let mut o = String::new();
        json_str(&mut o, s);
        o
    }

    #[test]
    fn json_escaping() {
        assert_eq!(esc("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(esc("l1\nl2\r\t"), r#""l1\nl2\r\t""#);
        assert_eq!(esc("\u{1}\u{1f}\u{7f}"), r#""\u0001\u001f\u007f""#);
        assert_eq!(esc("\u{8}\u{c}"), r#""\b\f""#);
        assert_eq!(esc("héllo ✓ 😀"), "\"héllo ✓ 😀\"");
    }

    #[test]
    fn alert_json_shape() {
        let body = Body::Alert(Alert {
            timestamp_ns: 1_700_000_000_123_456_789,
            rule: "hash_mismatch".into(),
            severity: Severity::Critical,
            pid: Some(42),
            comm: Some("true".into()),
            summary: "binary /tmp/x does not match the manifest".into(),
            details: vec![
                ("path".into(), "/tmp/x".into()),
                ("expected".into(), "aa".into()),
            ],
        });
        let n = Notification::from_body(&body).unwrap();
        assert_eq!(n.kind, Kind::Alert);
        assert_eq!(
            n.to_json("h"),
            "{\"type\":\"alert\",\"rule\":\"hash_mismatch\",\"severity\":\"critical\",\
             \"time\":\"2023-11-14T22:13:20.123Z\",\"timestamp_ns\":1700000000123456789,\
             \"host\":\"h\",\"pid\":42,\"comm\":\"true\",\
             \"summary\":\"binary /tmp/x does not match the manifest\",\
             \"details\":{\"path\":\"/tmp/x\",\"expected\":\"aa\"}}"
        );
        assert_eq!(
            n.to_line(),
            "eyelid-notify: [CRITICAL] hash_mismatch: binary /tmp/x does not match the manifest (pid 42, comm true)"
        );
    }

    #[test]
    fn tamper_and_notice_mapping() {
        let mut ops = TamperOps::empty();
        ops.insert(TamperOps::DELETE);
        ops.insert(TamperOps::ATTRIB);
        let t = Notification::from_body(&Body::LogTamper(LogTamper {
            timestamp_ns: 5,
            pid: 7,
            ops,
            comm: None,
            path: "/var/log/eyelid/x".into(),
        }))
        .unwrap();
        assert_eq!(
            (t.kind, t.rule.as_str(), t.severity),
            (Kind::LogTamper, "log_tamper", Severity::High)
        );
        assert_eq!(t.pid, Some(7));
        assert_eq!(t.details[0], ("ops".to_owned(), "attrib,delete".to_owned()));
        assert_eq!(
            t.details[1],
            ("path".to_owned(), "/var/log/eyelid/x".to_owned())
        );
        assert!(t
            .to_json("h")
            .contains("\"type\":\"log_tamper\",\"rule\":\"log_tamper\",\"severity\":\"high\""));
        assert!(t.to_json("h").contains("\"pid\":7,\"comm\":null"));

        let n = Notification::from_body(&Body::Notice(Notice {
            timestamp_ns: 9,
            level: NoticeLevel::Warning,
            message: "queue overflow".into(),
        }))
        .unwrap();
        assert_eq!(
            (n.kind, n.rule.as_str(), n.severity),
            (Kind::Notice, "daemon_notice", Severity::Medium)
        );
        assert_eq!(n.summary, "queue overflow");
        assert!(n
            .to_json("h")
            .contains("\"pid\":null,\"comm\":null,\"summary\":\"queue overflow\",\"details\":{}}"));
    }

    #[test]
    fn anomaly_mapping() {
        let a = Anomaly::ChainBreak {
            offset: 128,
            seq: 3,
        };
        let n = Notification::from_anomaly(&a, "/l/current.elog", 1_000_000_000);
        assert_eq!(
            (n.kind, n.rule.as_str(), n.severity),
            (Kind::Anomaly, "log_integrity", Severity::High)
        );
        assert_eq!(n.summary, a.to_string());
        assert_eq!(
            n.details[0],
            ("source".to_owned(), "/l/current.elog".to_owned())
        );
        assert_eq!(n.details[1], ("offset".to_owned(), "128".to_owned()));
        assert!(n
            .to_json("h")
            .contains("\"time\":\"1970-01-01T00:00:01.000Z\""));
    }

    #[test]
    fn untrusted_text_is_sanitized_on_stderr_line() {
        let n = Notification {
            kind: Kind::Alert,
            rule: "r".into(),
            severity: Severity::Low,
            timestamp_ns: 0,
            pid: None,
            comm: Some("a\x1b[31m".into()),
            summary: "x\ny".into(),
            details: Vec::new(),
        };
        let l = n.to_line();
        assert!(!l.contains('\n') && !l.contains('\x1b'));
        assert_eq!(l, "eyelid-notify: [LOW] r: x\\ny (comm a\\u{1b}[31m)");
    }
}
