//! Notifications built from log frames and decoder anomalies (alerts, log tamper, notices,
//! integrity anomalies): the shared JSON object (eyelid-notify adapters, alert exports) and
//! stderr rendering.

use std::borrow::Cow;
use std::fmt::Write as _;

use crate::body::Body;
use crate::decoder::{Anomaly, Frame};
use eyelid_common::util::format_utc;
use eyelid_common::Severity;

/// Version of the notification JSON object (`v` field).
pub const SCHEMA_VERSION: u32 = 1;

/// Where in the sealed log a notification comes from: `(segment, seq, link)` identify the
/// frame, and `link` alone is enough to find it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance {
    /// Index of the segment file the frame was read from; `None` when the reader did not know.
    pub segment: Option<u64>,
    /// The frame's sequence number within its segment (0 = `SegmentStart`).
    pub seq: u64,
    /// The frame's 16-byte chain link.
    pub link: [u8; 16],
}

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
    /// The log frame this was made from; `None` for decoder anomalies.
    pub src: Option<Provenance>,
}

impl Notification {
    /// Maps a decoded frame read from `segment` (when known); frames that are not
    /// notifications yield `None`.
    pub fn from_frame(frame: &Frame, segment: Option<u64>) -> Option<Notification> {
        let mut n = Self::of_body(&frame.body)?;
        n.src = Some(Provenance {
            segment,
            seq: frame.seq,
            link: frame.link,
        });
        Some(n)
    }

    fn of_body(body: &Body) -> Option<Notification> {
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
                src: None,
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
                src: None,
            }),
            Body::Notice(n) => Some(Notification {
                kind: Kind::Notice,
                rule: "daemon_notice".to_owned(),
                severity: n.severity,
                timestamp_ns: n.timestamp_ns,
                pid: None,
                comm: None,
                summary: n.message.clone(),
                details: vec![("category".to_owned(), n.category.clone())],
                src: None,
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
            src: None,
        }
    }

    /// Renders the one-line schema-v1 JSON object handed to the hook (no trailing newline).
    pub fn to_json(&self, host: &str) -> String {
        let mut o = String::with_capacity(256);
        let _ = write!(o, "{{\"v\":{SCHEMA_VERSION},\"type\":");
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
        for (i, (k, v)) in unique_detail_keys(&self.details).iter().enumerate() {
            if i > 0 {
                o.push(',');
            }
            json_str(&mut o, k);
            o.push(':');
            json_str(&mut o, v);
        }
        o.push_str("},\"src\":");
        match &self.src {
            Some(p) => {
                o.push_str("{\"segment\":");
                match p.segment {
                    Some(s) => {
                        let _ = write!(o, "{s}");
                    }
                    None => o.push_str("null"),
                }
                let _ = write!(o, ",\"seq\":{},\"link\":\"{}\"}}", p.seq, hex(&p.link));
            }
            None => o.push_str("null"),
        }
        o.push('}');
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

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The detail pairs with unique keys: the 2nd, 3rd, ... occurrence of a key is renamed
/// `key#2`, `key#3`, ... (counting on while the name is taken). The first keeps its name.
/// Every writer (JSON, CSV) uses this.
pub fn unique_detail_keys(details: &[(String, String)]) -> Vec<(Cow<'_, str>, &str)> {
    let mut out: Vec<(Cow<'_, str>, &str)> = Vec::with_capacity(details.len());
    for (k, v) in details {
        if !out.iter().any(|(u, _)| u == k) {
            out.push((Cow::Borrowed(k), v));
            continue;
        }
        let name = (2u64..)
            .map(|n| format!("{k}#{n}"))
            .find(|c| !out.iter().any(|(u, _)| u == c))
            .expect("an unused suffix exists");
        out.push((Cow::Owned(name), v));
    }
    out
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
    use crate::body::SegmentStart;
    use crate::body::{LogTamper, Notice, NoticeLevel, TamperOps};
    use crate::reader::{Item, SegmentTracker};
    use eyelid_common::Alert;

    fn frame(seq: u64, body: Body) -> Frame {
        Frame {
            offset: 0,
            seq,
            body,
            link: *b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\xff",
            seal: crate::decoder::SealCheck::NotApplicable,
        }
    }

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
        let n = Notification::from_frame(&frame(7, body), Some(3)).unwrap();
        assert_eq!(n.kind, Kind::Alert);
        assert_eq!(
            n.to_json("h"),
            "{\"v\":1,\"type\":\"alert\",\"rule\":\"hash_mismatch\",\"severity\":\"critical\",\
             \"time\":\"2023-11-14T22:13:20.123Z\",\"timestamp_ns\":1700000000123456789,\
             \"host\":\"h\",\"pid\":42,\"comm\":\"true\",\
             \"summary\":\"binary /tmp/x does not match the manifest\",\
             \"details\":{\"path\":\"/tmp/x\",\"expected\":\"aa\"},\
             \"src\":{\"segment\":3,\"seq\":7,\"link\":\"000102030405060708090a0b0c0d0eff\"}}"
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
        let t = Notification::from_frame(
            &frame(
                1,
                Body::LogTamper(LogTamper {
                    timestamp_ns: 5,
                    pid: 7,
                    ops,
                    comm: None,
                    path: "/var/log/eyelid/x".into(),
                }),
            ),
            None,
        )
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

        let n = Notification::from_frame(
            &frame(
                2,
                Body::Notice(Notice {
                    timestamp_ns: 9,
                    level: NoticeLevel::Warning,
                    message: "queue overflow".into(),
                    category: "devices".into(),
                    severity: Severity::High,
                }),
            ),
            Some(0),
        )
        .unwrap();
        assert_eq!(
            (n.kind, n.rule.as_str(), n.severity),
            (Kind::Notice, "daemon_notice", Severity::High)
        );
        assert_eq!(n.summary, "queue overflow");
        assert!(n
            .to_json("h")
            .contains("\"pid\":null,\"comm\":null,\"summary\":\"queue overflow\",\"details\":{\"category\":\"devices\"},\"src\":{\"segment\":0,\"seq\":2,\"link\":"));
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
        assert_eq!(n.summary, "chain break at 128 (seq 3)");
        assert_eq!(
            n.details[0],
            ("source".to_owned(), "/l/current.elog".to_owned())
        );
        assert_eq!(n.details[1], ("offset".to_owned(), "128".to_owned()));
        assert!(n
            .to_json("h")
            .contains("\"time\":\"1970-01-01T00:00:01.000Z\""));
        assert_eq!(n.src, None);
        assert!(n.to_json("h").ends_with(",\"src\":null}"));
    }

    #[test]
    fn from_frame_skips_non_notifications_and_records_provenance() {
        let start = frame(
            0,
            Body::SegmentStart(SegmentStart {
                timestamp_ns: 1,
                segment: 4,
                prev: None,
                prev_unreadable: false,
            }),
        );
        assert_eq!(Notification::from_frame(&start, Some(4)), None);
        let n = Notification::from_frame(
            &frame(
                9,
                Body::Notice(Notice {
                    timestamp_ns: 1,
                    level: NoticeLevel::Warning,
                    message: "m".into(),
                    category: "general".into(),
                    severity: eyelid_common::Severity::Medium,
                }),
            ),
            None,
        )
        .unwrap();
        let p = n.src.unwrap();
        assert_eq!((p.segment, p.seq, p.link[15]), (None, 9, 0xff));
        assert!(n
            .to_json("h")
            .contains("\"src\":{\"segment\":null,\"seq\":9,"));
    }

    #[test]
    fn segment_tracker_follows_segment_start() {
        let start = |segment| {
            Item::Frame(frame(
                0,
                Body::SegmentStart(SegmentStart {
                    timestamp_ns: 1,
                    segment,
                    prev: None,
                    prev_unreadable: false,
                }),
            ))
        };
        let mut t = SegmentTracker::new(None);
        assert_eq!(t.current(), None);
        t.observe(&Item::Anomaly(Anomaly::ChainBreak { offset: 0, seq: 1 }));
        assert_eq!(t.current(), None);
        t.observe(&start(5));
        assert_eq!(t.current(), Some(5));
        t.observe(&Item::Frame(frame(
            3,
            Body::Notice(Notice {
                timestamp_ns: 1,
                level: NoticeLevel::Warning,
                message: "m".into(),
                category: "general".into(),
                severity: eyelid_common::Severity::Medium,
            }),
        )));
        assert_eq!(t.current(), Some(5));
        t.observe(&start(6));
        assert_eq!(t.current(), Some(6));
    }

    fn dup(k: &str, v: &str) -> (String, String) {
        (k.to_owned(), v.to_owned())
    }

    fn names(d: &[(String, String)]) -> Vec<String> {
        unique_detail_keys(d)
            .into_iter()
            .map(|(k, _)| k.into_owned())
            .collect()
    }

    #[test]
    fn duplicate_detail_keys_are_renamed_in_order() {
        let d = [dup("a", "1"), dup("b", "2"), dup("a", "3"), dup("a", "4")];
        assert_eq!(names(&d), ["a", "b", "a#2", "a#3"]);
        // A pre-existing `a#2` forces counting on.
        let d = [dup("a", "1"), dup("a#2", "2"), dup("a", "3")];
        assert_eq!(names(&d), ["a", "a#2", "a#3"]);
        let d = [dup("a", "1"), dup("a", "2"), dup("a#2", "3")];
        assert_eq!(names(&d), ["a", "a#2", "a#2#2"]);
        assert!(Notification {
            kind: Kind::Alert,
            rule: "r".into(),
            severity: Severity::Low,
            timestamp_ns: 0,
            pid: None,
            comm: None,
            summary: "s".into(),
            details: vec![dup("k", "1"), dup("k", "2")],
            src: None,
        }
        .to_json("h")
        .contains("\"details\":{\"k\":\"1\",\"k#2\":\"2\"}"));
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
            src: None,
        };
        let l = n.to_line();
        assert!(!l.contains('\n') && !l.contains('\x1b'));
        assert_eq!(l, "eyelid-notify: [LOW] r: x\\ny (comm a\\u{1b}[31m)");
    }
}
