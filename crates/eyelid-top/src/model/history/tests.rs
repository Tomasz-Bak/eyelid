use super::*;
use crate::model::support::*;
use crate::model::SEQ_BASE;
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
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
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
        category: "hardware_baseline".into(),
        severity: eyelid_common::Severity::Low,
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

fn boot_item(ts: u64) -> Item {
    boot_item_with(ts, false)
}

fn boot_item_with(ts: u64, taps_loaded: bool) -> Item {
    frame(Body::Boot(eyelid_logfmt::body::Boot {
        timestamp_ns: ts,
        daemon_pid: 1,
        version: "t".into(),
        bpf: true,
        observe: false,
        taps_loaded,
        boot_id: Some("b".into()),
        boot_time_ns: None,
        seal: None,
    }))
}

fn rec(r: eyelid_common::TelemetryRecord) -> Item {
    frame(Body::Record(r))
}

fn snapshot_exec(pid: u32, started: u64) -> Item {
    rec(eyelid_common::TelemetryRecord::ProcessExec(exec_ev(
        pid, 1, started, true,
    )))
}

fn pids(m: &Model) -> Vec<u32> {
    let mut v: Vec<u32> = m.procs.keys().copied().collect();
    v.sort_unstable();
    v
}

/// Folds `history` and live-ingests `live` after `start_history`, then merges.
fn merged(history: &[Item], live: &[Item]) -> Model {
    let mut m = Model::new();
    m.start_history();
    for i in live {
        m.ingest(i.clone());
    }
    let mut fold = HistoryFold::new();
    for i in history {
        fold.ingest(i, None);
    }
    assert!(!m.merge_history(fold), "exact merge");
    m
}

#[test]
fn processes_connections_and_dns_of_earlier_runs_survive_a_restart() {
    use eyelid_common::proto::{TCP_CLOSE, TCP_ESTABLISHED};
    let history = [
        boot_item(1),
        rec(exec(10, 100)),
        rec(exec(11, 110)),
        rec(exec(12, 120)),
        rec(sock(10, 1000, 0, TCP_ESTABLISHED, 130)),
        rec(sock(11, 1001, 0, TCP_ESTABLISHED, 131)),
        rec(sock(12, 1002, 0, TCP_ESTABLISHED, 132)),
        rec(dns("a.example", 140)),
        rec(dns("b.example", 141)),
    ];
    // The daemon restarted with its taps adopted: the snapshot holds only the process that
    // predates them, the backlog and live records the rest.
    let live = [
        boot_item(200),
        snapshot_exec(1, 5),
        rec(exit(11, 210)),
        rec(sock(12, 1002, TCP_ESTABLISHED, TCP_CLOSE, 211)),
        rec(exec(13, 220)),
        rec(dns("a.example", 230)),
    ];
    let m = merged(&history, &live);
    // 11 exited in the live part; 10 and 12 run on from before the restart.
    assert_eq!(pids(&m), [1, 10, 12, 13]);
    assert_eq!(m.procs[&10].started_ns, 100);
    // 10's connection is still open; 11's went with its process, 12's closed.
    let mut conns: Vec<u16> = m.conns.keys().map(|k| k.sport).collect();
    conns.sort_unstable();
    assert_eq!(conns, [1000]);
    assert_eq!(m.pid_conns[&10], [key_of(1000)]);
    // DNS queries of both runs, oldest first; per-domain counts add up.
    let names: Vec<&str> = m.dns_recent.iter().map(|d| d.domain.as_str()).collect();
    assert_eq!(names, ["a.example", "b.example", "a.example"]);
    assert_eq!(m.domains["a.example"].queries, 2);
    assert_eq!(m.domains["a.example"].last_ns, 230);
    assert_eq!(m.domains["b.example"].queries, 1);
    // The event feed has both runs too (snapshot entries stay out of it).
    assert_eq!(m.events.len(), 8 + 4);
}

#[test]
fn a_restart_snapshot_drops_processes_that_died_while_no_daemon_ran() {
    let history = [
        boot_item(1),
        rec(exec(10, 100)),
        rec(exec(11, 300)),
        rec(exec(14, 500)),
    ];
    // Adopted taps: the snapshot is complete only up to its latest entry (350). 11 is not in
    // it and started before: gone. 14 started later, which the snapshot cannot vouch for: kept.
    let run = |taps_loaded| {
        [
            boot_item_with(1000, taps_loaded),
            snapshot_exec(10, 100),
            snapshot_exec(12, 350),
            rec(exec(15, 1010)),
        ]
    };
    let m = merged(&history, &run(false));
    assert_eq!(pids(&m), [10, 12, 14, 15]);

    // The same inside the history, across two earlier runs.
    let mut fold_only = history.to_vec();
    fold_only.extend(run(false));
    let m = merged(&fold_only, &[]);
    assert_eq!(pids(&m), [10, 12, 14, 15]);
}

#[test]
fn loaded_taps_make_the_snapshot_complete_up_to_the_boot_frame() {
    let history = [
        boot_item(1),
        rec(exec(10, 100)),
        rec(exec(11, 300)),
        rec(exec(14, 500)),
        // Started after this run's Boot: not a snapshot candidate.
        rec(exec(16, 1500)),
    ];
    let run = [
        boot_item_with(1000, true),
        snapshot_exec(10, 100),
        snapshot_exec(12, 350),
        rec(exec(15, 1010)),
    ];
    // 11 and 14 started before Boot and are not listed: gone. 16 is later than Boot: kept.
    let m = merged(&history, &run);
    assert_eq!(pids(&m), [10, 12, 15, 16]);

    let mut fold_only = history.to_vec();
    fold_only.extend(run);
    let m = merged(&fold_only, &[]);
    assert_eq!(pids(&m), [10, 12, 15, 16]);
}

#[test]
fn live_rows_keep_their_numbers_when_history_rows_go_before_them() {
    let history: Vec<Item> = (0..3).map(|i| rec(dns("h.example", 10 + i))).collect();
    let mut m = Model::new();
    m.start_history();
    for i in 0..(MAX_DNS_RECENT as u64 + 5) {
        m.ingest(rec(dns("l.example", 100 + i)));
    }
    // Five live rows were evicted: the first kept one is number 5.
    assert_eq!(m.dns_first_seq, SEQ_BASE + 5);
    let newest = m.dns_recent.back().unwrap().timestamp_ns;
    let mut fold = HistoryFold::new();
    for i in &history {
        fold.ingest(i, None);
    }
    m.merge_history(fold);
    // The ring is full of newer live rows: nothing from the history fits, numbers unchanged.
    assert_eq!(m.dns_recent.len(), MAX_DNS_RECENT);
    assert_eq!(m.dns_first_seq, SEQ_BASE + 5);
    assert_eq!(m.dns_recent.back().unwrap().timestamp_ns, newest);
    assert_eq!(m.domains["h.example"].queries, 3);

    // With room, the history rows go first and live rows keep their numbers.
    let mut m = Model::new();
    m.start_history();
    m.ingest(rec(dns("l.example", 100)));
    let mut fold = HistoryFold::new();
    for i in &history {
        fold.ingest(i, None);
    }
    m.merge_history(fold);
    let names: Vec<&str> = m.dns_recent.iter().map(|d| d.domain.as_str()).collect();
    assert_eq!(names, ["h.example", "h.example", "h.example", "l.example"]);
    // The live row (number SEQ_BASE) keeps its number: the three history rows are below it.
    assert_eq!(m.dns_first_seq, SEQ_BASE - 3);
}

#[test]
fn header_counters_cover_history_plus_live() {
    let history = [
        boot_item(1),
        rec(exec(10, 100)),
        rec(exec(11, 110)),
        rec(exit(10, 120)),
        rec(sock(
            11,
            1000,
            0,
            eyelid_common::proto::TCP_ESTABLISHED,
            130,
        )),
        rec(dns("a.example", 140)),
        rec(dns("b.example", 141)),
        rec(enc_dns(150)),
    ];
    let live = [
        rec(exec(12, 200)),
        rec(exec(13, 210)),
        rec(exec(14, 220)),
        rec(exit(12, 230)),
        rec(dns("a.example", 240)),
        rec(enc_dns(250)),
        rec(enc_dns(251)),
    ];
    let m = merged(&history, &live);
    assert_eq!(m.counters.exec, 2 + 3);
    assert_eq!(m.counters.exit, 1 + 1);
    assert_eq!(m.counters.socket, 1);
    assert_eq!(m.counters.dns, 2 + 1);
    assert_eq!(m.counters.encrypted_dns, 1 + 2);
    assert_eq!(m.total_events(), 5 + 2 + 1 + 3 + 3);
}
