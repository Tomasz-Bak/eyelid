use super::*;
use crate::testutil::{SEC, T0};
use eyelid_common::{Alert, ProcessEvent, ProcessExitEvent, Severity, TelemetryRecord};
use eyelid_logfmt::body::{Boot, SegmentStart};
use eyelid_logfmt::encoder::FrameEncoder;
use std::cell::Cell;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-top-jobs-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn boot(t: u64) -> Body {
    Body::Boot(Boot {
        timestamp_ns: (T0 + t) * SEC,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal: None,
    })
}

fn seg(n: u64, t: u64) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: (T0 + t) * SEC,
        segment: n,
        prev: None,
        prev_unreadable: false,
    })
}

fn alert(t: u64, rule: &str) -> Body {
    Body::Alert(Alert {
        timestamp_ns: (T0 + t) * SEC,
        rule: rule.into(),
        severity: Severity::High,
        pid: None,
        comm: None,
        summary: "s".into(),
        details: Vec::new(),
    })
}

fn exec(pid: u32, t: u64) -> Body {
    Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid: 1,
        uid: 0,
        gid: 0,
        comm: "worker".into(),
        filename: "/bin/worker".into(),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: (T0 + t) * SEC,
    }))
}

fn exit(pid: u32, t: u64) -> Body {
    Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent::new(
        pid,
        0,
        (T0 + t) * SEC,
    )))
}

fn write(dir: &Path, n: u64, bodies: &[Body]) -> u64 {
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    for b in bodies {
        bytes.extend_from_slice(enc.encode(b));
    }
    std::fs::write(dir.join(format!("eyelidd-{n:010}.elog")), &bytes).unwrap();
    bytes.len() as u64
}

/// Two runs; the old one must never leak into the new one.
fn fixture(tag: &str) -> PathBuf {
    let d = dir(tag);
    write(&d, 1, &[seg(1, 0), boot(0), alert(1, "old_run")]);
    write(
        &d,
        2,
        &[
            seg(2, 100),
            boot(100),
            alert(101, "a1"),
            exec(7, 102),
            alert(103, "a2"),
        ],
    );
    write(
        &d,
        3,
        &[
            seg(3, 200),
            alert(201, "a3"),
            exit(7, 202),
            alert(203, "a4"),
        ],
    );
    d
}

struct Cancel(Cell<u32>, u32);

impl Ctl for Cancel {
    fn cancelled(&self) -> bool {
        self.0.set(self.0.get() + 1);
        self.0.get() > self.1
    }

    fn progress(&self, _: u64, _: u64) {}
}

#[test]
fn history_is_the_current_run_before_the_cutoff() {
    let d = fixture("hist");
    let size = std::fs::metadata(d.join("eyelidd-0000000003.elog"))
        .unwrap()
        .len();
    // The live follow began at the last alert of the newest segment.
    let first_frames = {
        let mut enc = FrameEncoder::new(None);
        [seg(3, 200), alert(201, "a3"), exit(7, 202)]
            .iter()
            .map(|b| enc.encode(b).len() as u64)
            .sum::<u64>()
    };
    assert!(first_frames < size);
    let cutoff = Cutoff {
        segment: 3,
        offset: first_frames,
    };
    let h = collect_history(&d, &cutoff, None, &Blocking)
        .unwrap()
        .unwrap();
    let rules: Vec<_> = h.fold.alerts.iter().map(|n| n.rule.as_str()).collect();
    assert_eq!(rules, ["a1", "a2", "a3"]);
    assert!(!h.truncated);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn history_budget_truncates_and_cancel_yields_nothing() {
    let d = fixture("budget");
    let cutoff = Cutoff {
        segment: 3,
        offset: u64::MAX,
    };
    let h = collect_history(&d, &cutoff, Some(1), &Blocking)
        .unwrap()
        .unwrap();
    assert!(h.truncated);
    assert_eq!(
        h.fold
            .alerts
            .iter()
            .map(|n| n.rule.as_str())
            .collect::<Vec<_>>(),
        ["a3", "a4"]
    );
    assert!(collect_history(&d, &cutoff, None, &Cancel(Cell::new(0), 2))
        .unwrap()
        .is_none());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn drills_cover_the_whole_current_run_including_the_live_end() {
    let d = fixture("drill");
    let scope = Scope::Dir(d.clone());
    let text = |drill| {
        run_drill(&scope, None, drill, None, &Blocking)
            .unwrap()
            .unwrap()
            .join("\n")
    };

    let report = text(Drill::Report {
        pid: 7,
        at_ns: (T0 + 150) * SEC,
    });
    assert!(
        report.contains("Process") && report.contains("pid 7") && report.contains("worker"),
        "{report}"
    );
    let tl = text(Drill::Timeline { pid: 7 });
    assert!(tl.contains("exit 0"), "{tl}");
    assert!(text(Drill::Timeline { pid: 999 }).contains("no instance of pid 999"));
    let summary = text(Drill::Summary);
    for r in ["a1", "a2", "a3", "a4"] {
        assert!(summary.contains(&format!("HIGH  {r}")), "{summary}");
    }
    assert!(!summary.contains("old_run"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn drills_can_be_cancelled_and_need_a_file() {
    let d = fixture("drillcancel");
    let scope = Scope::Dir(d.clone());
    assert_eq!(
        run_drill(&scope, None, Drill::Summary, None, &Cancel(Cell::new(0), 1)),
        Ok(None)
    );
    assert_eq!(
        run_drill(&Scope::None, None, Drill::Summary, None, &Blocking),
        Err("the log comes from a pipe".into())
    );
    let err = run_drill(
        &Scope::Dir(d.join("nope")),
        None,
        Drill::Summary,
        None,
        &Blocking,
    )
    .unwrap_err();
    assert!(err.contains("No such file"), "{err}");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_plain_file_is_scanned_whole() {
    let d = dir("file");
    write(&d, 1, &[seg(1, 0), exec(5, 1), exit(5, 2)]);
    let scope = Scope::File(d.join("eyelidd-0000000001.elog"));
    let tl = run_drill(&scope, None, Drill::Timeline { pid: 5 }, None, &Blocking)
        .unwrap()
        .unwrap()
        .join("\n");
    assert!(tl.contains("worker"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn scope_follows_the_replay_start() {
    assert_eq!(Scope::of(None), (Scope::None, None));
    let seg = ReplayStart {
        path: PathBuf::from("/var/log/eyelid/eyelidd-0000000004.elog"),
        segment: Some(4),
        offset: 9,
    };
    let (scope, cutoff) = Scope::of(Some(&seg));
    assert_eq!(scope, Scope::Dir(PathBuf::from("/var/log/eyelid")));
    assert_eq!(
        cutoff,
        Some(Cutoff {
            segment: 4,
            offset: 9
        })
    );
    let plain = ReplayStart {
        segment: None,
        ..seg
    };
    assert!(matches!(Scope::of(Some(&plain)), (Scope::File(_), None)));
}

#[test]
fn drills_stop_at_the_end_of_the_followed_segment() {
    let d = fixture("live");
    let scope = Scope::Dir(d.clone());
    let tl = |live| {
        run_drill(&scope, live, Drill::Timeline { pid: 7 }, None, &Blocking)
            .unwrap()
            .unwrap()
            .join("\n")
    };
    let newest = tl(None);
    assert_eq!(tl(Some(3)), newest);
    // The exit of pid 7 is in segment 3: followed segment 2 has not seen it yet.
    assert!(newest.contains("exit 0"), "{newest}");
    assert!(
        tl(Some(2)).contains(".. running  exit ?"),
        "{}",
        tl(Some(2))
    );
    assert!(run_drill(&scope, Some(9), Drill::Summary, None, &Blocking).is_err());
    let _ = std::fs::remove_dir_all(&d);
}
