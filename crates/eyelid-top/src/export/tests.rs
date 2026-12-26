use super::*;
use eyelid_common::Severity;
use eyelid_logfmt::notification::Kind;

fn n(rule: &str) -> Notification {
    Notification {
        kind: Kind::Alert,
        rule: rule.into(),
        severity: Severity::Low,
        timestamp_ns: 1_700_000_000_000_000_000,
        pid: None,
        comm: None,
        summary: "=cmd".into(),
        details: Vec::new(),
        src: None,
    }
}

fn tmp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-top-exp-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn names_and_formats() {
    assert_eq!(compact_utc(1_700_000_000_000_000_000), "20231114T221320Z");
    assert_eq!(
        default_path(1_700_000_000_000_000_000),
        "./eyelid-alerts-20231114T221320Z.jsonl"
    );
    assert_eq!(format_of("x.CSV"), Format::Csv);
    assert_eq!(format_of("x.jsonl"), Format::Jsonl);
    assert_eq!(format_of("x"), Format::Jsonl);
}

#[test]
fn write_refuses_to_replace_without_force() {
    let d = tmp("force");
    let f = d.join("a.csv");
    let f = f.to_str().unwrap();
    assert_eq!(write_alerts(f, Format::Csv, false, &[n("a")]).unwrap(), 1);
    let err = write_alerts(f, Format::Csv, false, &[n("b")]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert!(std::fs::read_to_string(f).unwrap().contains("\"a\""));
    assert_eq!(
        write_alerts(f, Format::Csv, true, &[n("b"), n("c")]).unwrap(),
        2
    );
    let text = std::fs::read_to_string(f).unwrap();
    assert!(text.contains("\"b\"") && !text.contains("\"a\""));
    assert!(text.contains("\"'=cmd\""), "formula defused: {text}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn flow_steps() {
    let d = tmp("flow");
    let f = d.join("o.jsonl");
    let mut flow = ExportFlow::new(vec![n("a")], f.to_str().unwrap());
    assert_eq!(flow.handle_key(Key::Char('x')), Step::Pending);
    assert!(flow.edit().unwrap().text().ends_with("o.jsonlx"));
    assert_eq!(flow.handle_key(Key::Backspace), Step::Pending);
    assert!(
        matches!(flow.handle_key(Key::Enter), Step::Done(Ok(m)) if m.starts_with("exported 1 alerts"))
    );
    assert!(f.exists());

    let mut flow = ExportFlow::new(vec![n("a")], f.to_str().unwrap());
    assert_eq!(flow.handle_key(Key::Enter), Step::Pending);
    assert!(flow.confirming().is_some());
    assert_eq!(flow.handle_key(Key::Char('x')), Step::Cancelled);

    let mut flow = ExportFlow::new(vec![n("a")], "");
    assert_eq!(flow.handle_key(Key::Enter), Step::Cancelled, "empty name");
    let _ = std::fs::remove_dir_all(&d);
}
