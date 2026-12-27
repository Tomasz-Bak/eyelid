use super::*;
use crate::model::support::{frame, usb};
use eyelid_common::{Alert, DeviceAction, Severity};
use eyelid_hw::digest::class_digest;

fn alert(ts: u64, rule: &str) -> Item {
    frame(Body::Alert(Alert {
        timestamp_ns: ts,
        rule: rule.into(),
        severity: Severity::Low,
        pid: None,
        comm: None,
        summary: "s".into(),
        details: Vec::new(),
    }))
}

fn event(action: DeviceAction, key: &str, ts: u64) -> DeviceEvent {
    DeviceEvent {
        timestamp_ns: ts,
        action,
        class: DeviceClass::Usb,
        devpath: format!("/d/{key}"),
        item: Some(usb(key, "P")),
    }
}

fn ev_item(action: DeviceAction, key: &str, ts: u64) -> Item {
    frame(Body::DeviceEvent(event(action, key, ts)))
}

fn inv_item(ts: u64, keys: &[&str]) -> Item {
    let items: Vec<_> = keys.iter().map(|k| usb(k, "P")).collect();
    frame(Body::HwInventory(HwInventory {
        timestamp_ns: ts,
        class: DeviceClass::Usb,
        part: 1,
        parts: 1,
        digest: class_digest(&items),
        items,
    }))
}

/// `(key, present, first_seen, last_change, action)` of every usb item, sorted.
fn snapshot(hw: &Hardware) -> Vec<(String, bool, u64, u64, Option<u8>)> {
    let mut v: Vec<_> = hw
        .items(DeviceClass::Usb)
        .map(|h| {
            (
                h.item.key.clone(),
                h.present,
                h.first_seen_ns,
                h.last_change_ns,
                h.last_action.map(|a| a as u8),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn merge_equals_applying_history_then_live() {
    let history = [
        inv_item(10, &["a", "b"]),
        ev_item(DeviceAction::Add, "c", 11),
        ev_item(DeviceAction::Remove, "a", 12),
    ];
    let live = [
        ev_item(DeviceAction::Add, "a", 20),
        ev_item(DeviceAction::Remove, "b", 21),
        ev_item(DeviceAction::Add, "d", 22),
    ];
    let mut m = Model::new();
    m.start_history();
    for i in live.iter().cloned() {
        m.ingest(i);
    }
    let live_only = snapshot(&m.hardware);
    assert_eq!(live_only.len(), 3);

    let mut fold = HistoryFold::new();
    for i in &history {
        fold.ingest(i, None);
    }
    let gen_before = m.hardware.generation(DeviceClass::Usb);
    assert!(!m.merge_history(fold));
    assert!(m.history.is_none(), "buffering stops");

    let mut expect = Model::new();
    for i in history.iter().chain(&live).cloned() {
        expect.ingest(i);
    }
    assert_eq!(snapshot(&m.hardware), snapshot(&expect.hardware));
    assert_eq!(
        m.hardware.inventory(DeviceClass::Usb),
        expect.hardware.inventory(DeviceClass::Usb)
    );
    assert!(m.hardware.generation(DeviceClass::Usb) > gen_before);
    // Frames after the merge are not buffered.
    m.ingest(ev_item(DeviceAction::Add, "e", 30));
    assert!(m.history.is_none());
}

#[test]
fn live_inventory_after_history_keeps_earlier_items_as_gone() {
    let mut m = Model::new();
    m.start_history();
    m.ingest(inv_item(50, &["x"]));
    let mut fold = HistoryFold::new();
    fold.ingest(&inv_item(10, &["old"]), None);
    m.merge_history(fold);
    let presence: Vec<_> = snapshot(&m.hardware)
        .into_iter()
        .map(|s| (s.0, s.1))
        .collect();
    assert_eq!(
        presence,
        [("old".to_string(), false), ("x".to_string(), true)]
    );
    // Same as reading the run in order.
    let mut expect = Model::new();
    expect.ingest(inv_item(10, &["old"]));
    expect.ingest(inv_item(50, &["x"]));
    assert_eq!(snapshot(&m.hardware), snapshot(&expect.hardware));
}

#[test]
fn buffer_overflow_is_flagged_and_keeps_live_state() {
    let mut m = Model::new();
    m.start_history();
    let n = MAX_HISTORY_BUFFER as u64 + 3;
    for i in 0..n {
        // Few keys, many frames: the buffer overflows but the live table stays small.
        m.ingest(ev_item(
            DeviceAction::Change,
            &format!("l{}", i % 4),
            100 + i,
        ));
    }
    assert!(m.history_overflowed());
    let mut fold = HistoryFold::new();
    fold.ingest(&ev_item(DeviceAction::Add, "h", 1), None);
    fold.ingest(&ev_item(DeviceAction::Add, "l0", 2), None);
    assert!(m.merge_history(fold), "reports the lossy merge");
    let hw = &m.hardware;
    assert_eq!(hw.class(DeviceClass::Usb).items.len(), 5);
    assert!(hw.get(DeviceClass::Usb, "h").is_some());
    // The live state wins, including the frames that did not fit the buffer.
    let l0 = hw.get(DeviceClass::Usb, "l0").unwrap();
    assert_eq!(l0.last_change_ns, 100 + (n - 1) / 4 * 4);
    assert_eq!(l0.first_seen_ns, 100);
}

#[test]
fn abandon_drops_the_buffer_and_changes_nothing() {
    let mut m = Model::new();
    m.start_history();
    m.ingest(ev_item(DeviceAction::Add, "a", 1));
    m.abandon_history();
    assert!(m.history.is_none());
    assert!(m.hardware.get(DeviceClass::Usb, "a").is_some());
    m.ingest(ev_item(DeviceAction::Add, "b", 2));
    assert!(m.history.is_none());
}

#[test]
fn alerts_merge_by_time_history_first_on_ties_and_respect_the_cap() {
    let mut m = Model::new();
    m.start_history();
    m.ingest(alert(10, "live10"));
    m.ingest(alert(30, "live30"));
    m.ingest(alert(30, "live30b"));
    let mut fold = HistoryFold::new();
    for (t, r) in [(5, "h5"), (10, "h10"), (30, "h30"), (20, "h20")] {
        fold.ingest(&alert(t, r), None);
    }
    let seqs_before: Vec<_> = m.alerts.iter().map(|e| (e.n.rule.clone(), e.seq)).collect();
    m.merge_history(fold);
    let order: Vec<_> = m.alerts.iter().map(|e| e.n.rule.as_str()).collect();
    assert_eq!(
        order,
        ["h5", "h10", "live10", "h20", "h30", "live30", "live30b"]
    );
    for (rule, seq) in seqs_before {
        let e = m.alerts.iter().find(|e| e.n.rule == rule).unwrap();
        assert_eq!(e.seq, seq, "live entries keep their identity");
    }
    let mut seqs: Vec<_> = m.alerts.iter().map(|e| e.seq).collect();
    seqs.sort_unstable();
    seqs.dedup();
    assert_eq!(seqs.len(), 7);

    // Cap: the oldest are dropped, in the fold and in the merge.
    let mut m = Model::new();
    m.start_history();
    for i in 0..10u64 {
        m.ingest(alert(1_000_000 + i, "live"));
    }
    let mut fold = HistoryFold::new();
    for i in 0..(MAX_ALERTS as u64 + 4) {
        fold.ingest(&alert(i, "h"), None);
    }
    assert_eq!(fold.alerts.len(), MAX_ALERTS);
    m.merge_history(fold);
    assert_eq!(m.alerts.len(), MAX_ALERTS);
    assert_eq!(m.alerts.iter().filter(|e| e.n.rule == "live").count(), 10);
    assert_eq!(m.alerts.front().unwrap().n.timestamp_ns, 14);
}

#[test]
fn fold_ignores_unrelated_frames() {
    use eyelid_logfmt::body::{Heartbeat, Notice, NoticeLevel, Reload};
    let mut fold = HistoryFold::new();
    let unrelated = [
        frame(Body::Heartbeat(Heartbeat {
            timestamp_ns: 1,
            beat: 1,
        })),
        frame(Body::Record(eyelid_common::TelemetryRecord::ProcessExit(
            eyelid_common::ProcessExitEvent::new(1, 0, 2),
        ))),
        frame(Body::Reload(Reload {
            timestamp_ns: 3,
            target: "rules".into(),
            rules: 1,
            elapsed_ms: 1,
            path: "/r".into(),
        })),
        frame(Body::Notice(Notice {
            timestamp_ns: 4,
            level: NoticeLevel::Warning,
            message: "exe helper lost".into(),
        })),
        Item::Anomaly(eyelid_logfmt::decoder::Anomaly::ChainBreak { offset: 0, seq: 1 }),
    ];
    for item in &unrelated {
        fold.ingest(item, None);
    }
    assert!(fold.alerts.is_empty());
    assert!(fold.daemon_baseline.is_none());
    for class in DeviceClass::ALL {
        assert_eq!(fold.hardware.generation(class), 0, "{class:?}");
    }
}

#[test]
fn hardware_ingested_before_start_history_is_not_lost() {
    let mut m = Model::new();
    // The replay window arrives before buffering starts.
    m.ingest(ev_item(DeviceAction::Add, "w", 50));
    m.start_history();
    m.ingest(ev_item(DeviceAction::Add, "l", 60));
    let mut fold = HistoryFold::new();
    fold.ingest(&ev_item(DeviceAction::Add, "h", 1), None);
    assert!(m.merge_history(fold), "approximate merge is reported");
    for k in ["h", "w", "l"] {
        assert!(m.hardware.get(DeviceClass::Usb, k).is_some(), "{k}");
    }
    // With nothing ingested earlier the merge is exact.
    let mut m = Model::new();
    m.start_history();
    m.ingest(ev_item(DeviceAction::Add, "l", 60));
    assert!(!m.merge_history(HistoryFold::new()));
}

fn baseline_notice(fp: &str) -> Item {
    frame(Body::Notice(eyelid_logfmt::body::Notice {
        timestamp_ns: 1,
        level: eyelid_logfmt::body::NoticeLevel::Warning,
        message: format!("hardware baseline /b.toml: 1 entries, fingerprint {fp}"),
    }))
}

#[test]
fn history_supplies_the_daemon_baseline_unless_a_live_one_is_newer() {
    let mut fold = HistoryFold::new();
    fold.ingest(&baseline_notice("aaaaaaaaaaaaaaaa"), None);
    fold.ingest(&baseline_notice("bbbbbbbbbbbbbbbb"), None);
    let mut m = Model::new();
    m.start_history();
    m.merge_history(fold);
    assert_eq!(
        m.daemon_baseline.as_ref().unwrap().fingerprint,
        "bbbbbbbbbbbbbbbb"
    );

    let mut fold = HistoryFold::new();
    fold.ingest(&baseline_notice("aaaaaaaaaaaaaaaa"), None);
    let mut m = Model::new();
    m.start_history();
    m.ingest(baseline_notice("cccccccccccccccc"));
    m.merge_history(fold);
    assert_eq!(
        m.daemon_baseline.as_ref().unwrap().fingerprint,
        "cccccccccccccccc"
    );
}
