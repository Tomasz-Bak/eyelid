use super::*;
use crate::model::support::frame;
use eyelid_common::{Alert, Severity};
use eyelid_logfmt::body::{LogTamper, Notice, NoticeLevel, TamperOps};

fn alert(ts: u64, rule: &str, sev: Severity) -> eyelid_logfmt::reader::Item {
    frame(Body::Alert(Alert {
        timestamp_ns: ts,
        rule: rule.into(),
        severity: sev,
        pid: None,
        comm: None,
        summary: "s".into(),
        details: Vec::new(),
    }))
}

fn rules(m: &Model) -> Vec<&str> {
    m.alerts.iter().map(|e| e.n.rule.as_str()).collect()
}

#[test]
fn alerts_are_ordered_by_time_with_ties_by_arrival() {
    let mut m = Model::new();
    m.ingest(alert(20, "b", Severity::Low));
    m.ingest(alert(10, "a", Severity::Low));
    m.ingest(alert(20, "c", Severity::Low));
    m.ingest(alert(15, "d", Severity::Low));
    m.ingest(alert(20, "e", Severity::Low));
    assert_eq!(rules(&m), ["a", "d", "b", "c", "e"]);
}

#[test]
fn alert_list_is_capped_and_drops_the_oldest() {
    let mut m = Model::new();
    for i in 0..(MAX_ALERTS as u64 + 5) {
        m.ingest(alert(100 + i, &format!("r{i}"), Severity::Low));
    }
    assert_eq!(m.alerts.len(), MAX_ALERTS);
    assert_eq!(m.alerts.front().unwrap().n.rule, "r5");
    // An alert older than everything kept is not retained.
    m.ingest(alert(1, "ancient", Severity::Low));
    assert_eq!(m.alerts.len(), MAX_ALERTS);
    assert_eq!(m.alerts.front().unwrap().n.rule, "r5");
    // One in the middle pushes the oldest out.
    m.ingest(alert(200, "mid", Severity::Low));
    assert_eq!(m.alerts.len(), MAX_ALERTS);
    assert_eq!(m.alerts.front().unwrap().n.rule, "r6");
    assert!(m.alerts.iter().any(|e| e.n.rule == "mid"));
}

#[test]
fn seen_tracking_counts_by_severity() {
    let mut m = Model::new();
    m.ingest(alert(1, "a", Severity::Low));
    m.ingest(alert(2, "b", Severity::Critical));
    m.ingest(alert(3, "c", Severity::Critical));
    m.ingest(alert(4, "d", Severity::Medium));
    assert_eq!(m.unseen_counts(), [1, 1, 0, 2]);
    let seq_b = m.alerts.iter().find(|e| e.n.rule == "b").unwrap().seq;
    m.mark_seen(seq_b);
    assert_eq!(m.unseen_counts(), [1, 1, 0, 1]);
    m.mark_seen(9999);
    assert_eq!(m.unseen_counts(), [1, 1, 0, 1]);
    m.mark_all_seen();
    assert_eq!(m.unseen_counts(), [0; 4]);
    // New alerts start unseen; sequence numbers are unique.
    m.ingest(alert(0, "e", Severity::High));
    assert_eq!(m.unseen_counts(), [0, 0, 1, 0]);
    let mut seqs: Vec<_> = m.alerts.iter().map(|e| e.seq).collect();
    seqs.sort_unstable();
    seqs.dedup();
    assert_eq!(seqs.len(), 5);
}

#[test]
fn log_tamper_is_an_alert_and_notices_are_not() {
    let mut m = Model::new();
    m.ingest(frame(Body::LogTamper(LogTamper {
        timestamp_ns: 7,
        pid: 4242,
        ops: TamperOps::DELETE,
        comm: Some("rm".into()),
        path: "/var/log/eyelid/x".into(),
    })));
    assert_eq!(m.alerts.len(), 1);
    let e = &m.alerts[0];
    assert_eq!(e.n.kind, Kind::LogTamper);
    assert_eq!(e.n.pid, Some(4242));
    assert_eq!(e.n.comm.as_deref(), Some("rm"));
    assert_eq!(m.notice, None);
    assert_eq!(m.unseen_counts(), [0, 0, 1, 0]);

    m.ingest(frame(Body::Notice(Notice {
        timestamp_ns: 8,
        level: NoticeLevel::Warning,
        category: "general".into(),
        severity: eyelid_common::Severity::Medium,
        message: "exe helper lost".into(),
    })));
    assert_eq!(m.notice.as_deref(), Some("exe helper lost"));
    assert_eq!(m.alerts.len(), 1, "a notice is not an alert");

    m.ingest(alert(9, "r", Severity::Low));
    assert_eq!(
        m.notice.as_deref(),
        Some("exe helper lost"),
        "alerts leave it alone"
    );
    assert_eq!(m.counters, crate::model::Counters::default());

    // A tamper report without the offending process name keeps `comm` empty.
    m.ingest(frame(Body::LogTamper(LogTamper {
        timestamp_ns: 10,
        pid: 1,
        ops: TamperOps::ATTRIB,
        comm: None,
        path: "/var/log/eyelid/y".into(),
    })));
    assert_eq!(m.alerts.len(), 3);
    assert_eq!(m.alerts[2].n.comm, None);
    assert_eq!(m.notice.as_deref(), Some("exe helper lost"));
}

fn segment_of(n: &eyelid_logfmt::notification::Notification) -> Option<u64> {
    n.src.expect("frame notifications carry provenance").segment
}

#[test]
fn alerts_carry_the_segment_the_source_reported() {
    let mut m = Model::new();
    m.ingest_in(alert(1, "a", Severity::Low), Some(4));
    m.ingest_in(alert(2, "b", Severity::Low), Some(5));
    m.ingest(alert(3, "c", Severity::Low));
    let segs: Vec<_> = m.alerts.iter().map(|e| segment_of(&e.n)).collect();
    assert_eq!(segs, [Some(4), Some(5), None]);
    assert_eq!(m.alerts[0].n.src.unwrap().seq, 1);
}

#[test]
fn history_fold_uses_the_segment_it_is_given() {
    let mut fold = crate::model::history::HistoryFold::new();
    fold.ingest(&alert(1, "a", Severity::Low), Some(7));
    fold.ingest(&alert(2, "b", Severity::Low), Some(8));
    fold.ingest(&alert(3, "c", Severity::Low), None);
    let segs: Vec<_> = fold.alerts.iter().map(segment_of).collect();
    assert_eq!(segs, [Some(7), Some(8), None]);
}
