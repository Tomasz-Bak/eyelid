//! Detection alerts: a rule matched something the telemetry saw.
//!
//! Alerts are written to the log as their own frame kind (`alert`) and are what the
//! notifier forwards. Every text field is bounded so the worst-case frame stays below the
//! log's payload limit; the encoder truncates, the decoder rejects anything longer.

use std::fmt;
use std::str::FromStr;

use crate::events::format_time;

/// Longest rule id, in bytes.
pub const ALERT_MAX_RULE: usize = 64;
/// Longest `comm`, summary and detail value, in bytes.
pub const ALERT_MAX_TEXT: usize = 4096;
/// Longest detail key, in bytes.
pub const ALERT_MAX_KEY: usize = 64;
/// Most detail entries one alert carries; further entries are dropped.
pub const ALERT_MAX_DETAILS: usize = 8;

/// How urgent an alert is, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

impl Severity {
    /// Every severity, lowest first.
    pub const ALL: [Severity; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// Lowercase name, as used in rule files and alert JSON.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The severity with wire value `b`.
    pub fn from_u8(b: u8) -> Option<Severity> {
        Self::ALL.into_iter().find(|s| *s as u8 == b)
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|v| v.as_str() == s)
            .ok_or_else(|| {
                format!("unknown severity '{s}' (expected low, medium, high or critical)")
            })
    }
}

/// One rule match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub timestamp_ns: u64,
    /// Id of the rule that fired, e.g. `hash_mismatch`.
    pub rule: String,
    pub severity: Severity,
    /// Process the alert is about, when there is one.
    pub pid: Option<u32>,
    pub comm: Option<String>,
    /// One-line human-readable description.
    pub summary: String,
    /// Rule-specific facts, in a fixed order per rule (e.g. `path`, `expected`, `actual`).
    pub details: Vec<(String, String)>,
}

impl Alert {
    /// One line: time, badge, severity, rule, process and summary.
    pub fn format_line(&self, ansi: bool) -> String {
        let badge = if ansi {
            "\x1b[1;31m[ALERT]\x1b[0m"
        } else {
            "[ALERT]"
        };
        let pid = self.pid.map_or_else(|| "-".to_string(), |p| p.to_string());
        let comm = self.comm.as_deref().unwrap_or("-");
        format!(
            "[{}] {}    {} {} PID: {} COMM: {} {}",
            format_time(self.timestamp_ns),
            badge,
            self.severity.as_str().to_ascii_uppercase(),
            self.rule,
            pid,
            comm,
            self.summary
        )
    }

    /// The first detail key that appears more than once, if any. Rules must emit unique keys;
    /// writers rename repeats (`key#2`) so the JSON `details` object stays well-formed.
    pub fn duplicate_detail_key(&self) -> Option<&str> {
        self.details.iter().enumerate().find_map(|(i, (k, _))| {
            self.details[..i]
                .iter()
                .any(|(p, _)| p == k)
                .then_some(k.as_str())
        })
    }

    /// The value of detail `key`, if present.
    pub fn detail(&self, key: &str) -> Option<&str> {
        self.details
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_detail_key_reports_the_first_repeat() {
        let mut a = Alert {
            timestamp_ns: 0,
            rule: "r".into(),
            severity: Severity::Low,
            pid: None,
            comm: None,
            summary: String::new(),
            details: vec![],
        };
        assert_eq!(a.duplicate_detail_key(), None);
        for k in ["a", "b", "c", "b", "a"] {
            a.details.push((k.into(), "v".into()));
        }
        assert_eq!(a.duplicate_detail_key(), Some("b"));
        a.details.truncate(3);
        a.details.push(("a#2".into(), "v".into()));
        assert_eq!(a.duplicate_detail_key(), None);
    }

    #[test]
    fn severity_names_wire_values_and_order() {
        assert_eq!(
            Severity::ALL.map(|s| (s.as_str(), s as u8)),
            [("low", 1), ("medium", 2), ("high", 3), ("critical", 4)]
        );
        assert_eq!("high".parse::<Severity>(), Ok(Severity::High));
        assert_eq!(Severity::from_u8(3), Some(Severity::High));
        assert!(Severity::Low < Severity::Critical);
        assert_eq!(
            "urgent".parse::<Severity>(),
            Err("unknown severity 'urgent' (expected low, medium, high or critical)".to_string())
        );
        assert!(
            "High".parse::<Severity>().is_err(),
            "names are case-sensitive"
        );
        assert_eq!(Severity::from_u8(0), None);
        assert_eq!(Severity::from_u8(5), None);
    }
}
