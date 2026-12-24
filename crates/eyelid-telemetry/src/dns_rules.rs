//! Detection rules evaluated on the DNS observer path, which bypasses the tap processor.

use std::collections::HashMap;
use std::sync::Arc;

use eyelid_common::{Alert, DnsAction, DnsEvent};

use crate::rules::{Rules, RULE_DNS_BLOCKLIST};

/// A rule reports the same key at most once per this many nanoseconds.
const ALERT_DEDUP_NS: u64 = 600_000_000_000;
/// The dedup table is cleared when it reaches this many entries.
const MAX_RECENT_ALERTS: usize = 4096;

/// Evaluates DNS events against the active ruleset. Owned by the observer thread.
pub struct DnsRuleChecker {
    rules: Arc<Rules>,
    /// (client pid or "-", listed entry) -> timestamp of the last alert.
    recent: HashMap<(String, String), u64>,
}

impl DnsRuleChecker {
    pub fn new(rules: Arc<Rules>) -> Self {
        Self {
            rules,
            recent: HashMap::new(),
        }
    }

    /// Alert for a query to a blocklisted domain. Only observed queries count: malformed
    /// datagrams and unsolicited responses (no query seen) never alert.
    pub fn check(&mut self, e: &DnsEvent) -> Option<Alert> {
        if e.action != DnsAction::Observed || e.unsolicited {
            return None;
        }
        let alert = {
            let ruleset = self.rules.read();
            let rule = &ruleset.dns_blocklist;
            if !rule.enabled {
                return None;
            }
            let listed = rule.blocklist.matches(&e.domain)?;
            let key = (
                e.client_pid
                    .map_or_else(|| "-".to_string(), |p| p.to_string()),
                listed.to_owned(),
            );
            if let Some(&last) = self.recent.get(&key) {
                if e.timestamp_ns.saturating_sub(last) < ALERT_DEDUP_NS {
                    return None;
                }
            }
            if self.recent.len() >= MAX_RECENT_ALERTS {
                self.recent.clear();
            }
            self.recent.insert(key, e.timestamp_ns);
            Alert {
                timestamp_ns: e.timestamp_ns,
                rule: RULE_DNS_BLOCKLIST.to_string(),
                severity: rule.severity,
                pid: e.client_pid,
                comm: e.client_comm.clone(),
                summary: format!("DNS query for blocklisted domain {}", e.domain),
                details: vec![
                    ("domain".to_string(), e.domain.clone()),
                    ("listed".to_string(), listed.to_owned()),
                    ("qtype".to_string(), e.qtype_name().to_string()),
                    ("server".to_string(), e.server_addr.to_string()),
                ],
            }
        };
        Some(alert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::Blocklist;
    use crate::rules::Ruleset;
    use eyelid_common::{proto, Severity};

    fn rules(enabled: bool, list: &str) -> Arc<Rules> {
        let mut rs = Ruleset::default();
        rs.dns_blocklist.enabled = enabled;
        rs.dns_blocklist.severity = Severity::Critical;
        rs.dns_blocklist.blocklist = Blocklist::parse(list);
        Arc::new(Rules::new(rs))
    }

    fn event(domain: &str, pid: Option<u32>, ts: u64) -> DnsEvent {
        DnsEvent {
            client_addr: "10.0.0.2:5353".parse().unwrap(),
            server_addr: "1.1.1.1:53".parse().unwrap(),
            client_pid: pid,
            client_comm: pid.map(|_| "curl".to_string()),
            domain: domain.to_string(),
            qtype: proto::QTYPE_A,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 10,
            timestamp_ns: ts,
            answers: vec![],
            truncated: false,
            unsolicited: false,
        }
    }

    #[test]
    fn alert_fields() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\n"));
        let a = c.check(&event("Www.Example.com.", Some(7), 5)).unwrap();
        assert_eq!(a.rule, "dns_blocklist");
        assert_eq!(a.severity, Severity::Critical);
        assert_eq!(
            (a.pid, a.comm.as_deref(), a.timestamp_ns),
            (Some(7), Some("curl"), 5)
        );
        assert_eq!(
            a.summary,
            "DNS query for blocklisted domain Www.Example.com."
        );
        let d: Vec<(&str, &str)> = a
            .details
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            d,
            [
                ("domain", "Www.Example.com."),
                ("listed", "example.com"),
                ("qtype", "A"),
                ("server", "1.1.1.1:53")
            ]
        );
    }

    #[test]
    fn non_matches() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\n"));
        assert!(c.check(&event("evilexample.com", None, 1)).is_none());
        assert!(c.check(&event("example.org", None, 1)).is_none());
        assert!(c.check(&event("com", None, 1)).is_none());
        assert!(c.check(&event("", None, 1)).is_none());
    }

    #[test]
    fn unknown_client_has_no_pid() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        let a = c.check(&event("example.com", None, 1)).unwrap();
        assert_eq!((a.pid, a.comm), (None, None));
    }

    #[test]
    fn dedup_per_pid_and_entry_within_window() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com\nother.net"));
        assert!(c.check(&event("a.example.com", Some(1), 1_000)).is_some());
        // Same pid, same listed entry, different name: deduped.
        assert!(c.check(&event("b.example.com", Some(1), 2_000)).is_none());
        // Other pid and other entry are separate keys.
        assert!(c.check(&event("a.example.com", Some(2), 2_000)).is_some());
        assert!(c.check(&event("other.net", Some(1), 2_000)).is_some());
        // Exactly at the window boundary it reports again.
        assert!(c
            .check(&event("a.example.com", Some(1), 1_000 + ALERT_DEDUP_NS - 1))
            .is_none());
        assert!(c
            .check(&event("a.example.com", Some(1), 1_000 + ALERT_DEDUP_NS))
            .is_some());
    }

    #[test]
    fn dedup_table_is_bounded() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        for pid in 0..MAX_RECENT_ALERTS as u32 + 10 {
            assert!(c.check(&event("example.com", Some(pid), 1)).is_some());
            assert!(c.recent.len() <= MAX_RECENT_ALERTS);
        }
    }

    #[test]
    fn disabled_rule_and_empty_list_never_alert() {
        let mut c = DnsRuleChecker::new(rules(false, "example.com"));
        assert!(c.check(&event("example.com", Some(1), 1)).is_none());
        let mut c = DnsRuleChecker::new(rules(true, "# nothing\n\n"));
        assert!(c.check(&event("example.com", Some(1), 1)).is_none());
    }

    #[test]
    fn malformed_and_unsolicited_never_alert() {
        let mut c = DnsRuleChecker::new(rules(true, "example.com"));
        let mut e = event("example.com", Some(1), 1);
        e.action = DnsAction::Malformed;
        assert!(c.check(&e).is_none());
        let mut e = event("example.com", Some(1), 1);
        e.unsolicited = true;
        assert!(c.check(&e).is_none());
        assert!(c.check(&event("example.com", Some(1), 1)).is_some());
    }

    #[test]
    fn reload_is_picked_up() {
        let r = rules(true, "example.com");
        let mut c = DnsRuleChecker::new(Arc::clone(&r));
        assert!(c.check(&event("example.com", Some(1), 1)).is_some());
        let mut rs = Ruleset::default();
        rs.dns_blocklist.enabled = true;
        rs.dns_blocklist.blocklist = Blocklist::parse("new.org");
        r.replace(rs);
        assert!(c.check(&event("example.com", Some(2), 1)).is_none());
        assert!(c.check(&event("new.org", Some(2), 1)).is_some());
    }
}
