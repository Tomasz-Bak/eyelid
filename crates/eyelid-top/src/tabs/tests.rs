use super::alerts::{alert_device, alert_lines};
use super::*;
use eyelid_logfmt::notification::Kind;

fn note(rule: &str, details: &[(&str, &str)]) -> Notification {
    Notification {
        kind: Kind::Alert,
        rule: rule.into(),
        severity: Severity::High,
        timestamp_ns: 0,
        pid: Some(4),
        comm: None,
        summary: "s".into(),
        details: details
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        src: None,
    }
}

#[test]
fn tab_names_parse_case_insensitively() {
    assert_eq!(TabId::parse("DNS"), Some(TabId::Dns));
    assert_eq!(TabId::parse("hardware"), Some(TabId::Hardware));
    assert_eq!(TabId::parse("usb"), None);
}

#[test]
fn device_alerts_name_their_item() {
    assert_eq!(
        alert_device(&note("usb_new", &[("key", "a:b")])),
        Some((DeviceClass::Usb, "a:b".into()))
    );
    assert_eq!(
        alert_device(&note("hw_change", &[("class", "pci"), ("key", "k")])),
        Some((DeviceClass::Pci, "k".into()))
    );
    assert_eq!(alert_device(&note("hw_change", &[("key", "k")])), None);
    assert_eq!(
        alert_device(&note("hw_change", &[("class", "zz"), ("key", "k")])),
        None
    );
    assert_eq!(alert_device(&note("usb_new", &[])), None);
}

#[test]
fn alert_detail_lists_every_field_and_detail() {
    assert_eq!(
        alert_lines(&note("r", &[("a", "1"), ("b", "2")])),
        [
            "time:      1970-01-01T00:00:00.000Z",
            "type:      alert",
            "rule:      r",
            "severity:  high",
            "pid:       4",
            "comm:      -",
            "summary:   s",
            "details:",
            "  a: 1",
            "  b: 2",
        ]
    );
    assert_eq!(
        alert_lines(&note("r", &[])).last().map(String::as_str),
        Some("details:   -")
    );
}

#[test]
fn short_utc_has_date_and_time() {
    assert_eq!(short_utc(1_700_000_000 * 1_000_000_000), "11-14 22:13:20");
}
