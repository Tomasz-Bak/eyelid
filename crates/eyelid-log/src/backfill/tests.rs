use super::*;
use eyelid_logfmt::body::{Boot, Heartbeat, SegmentStart};
use eyelid_logfmt::decoder::Frame;
use eyelid_logfmt::encoder::FrameEncoder;

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-backfill-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn boot(ts: u64, boot_id: Option<&str>) -> Body {
    Body::Boot(Boot {
        timestamp_ns: ts,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: boot_id.map(str::to_string),
        boot_time_ns: None,
        seal: None,
    })
}

fn beat(n: u64) -> Body {
    Body::Heartbeat(Heartbeat {
        timestamp_ns: 1000 + n,
        beat: n,
    })
}

/// Writes segment `index`: `SegmentStart`, an optional `Boot` at `boot_ts` without a kernel
/// boot id, then heartbeats `beats`. Returns the start offset of every heartbeat.
fn segment(dir: &Path, index: u64, boot_ts: Option<u64>, beats: std::ops::Range<u64>) -> Vec<u64> {
    segment_in_boot(dir, index, boot_ts.map(|ts| (ts, None)), beats)
}

/// [`segment`] whose `Boot` is `(time, kernel boot id)`.
fn segment_in_boot(
    dir: &Path,
    index: u64,
    boot_at: Option<(u64, Option<&str>)>,
    beats: std::ops::Range<u64>,
) -> Vec<u64> {
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1,
        segment: index,
        prev: None,
        prev_unreadable: false,
    })));
    if let Some((ts, id)) = boot_at {
        bytes.extend_from_slice(enc.encode(&boot(ts, id)));
    }
    let mut offsets = Vec::new();
    for n in beats {
        offsets.push(bytes.len() as u64);
        bytes.extend_from_slice(enc.encode(&beat(n)));
    }
    std::fs::write(
        dir.join(eyelid_logfmt::segment::segment_name(index)),
        &bytes,
    )
    .unwrap();
    offsets
}

fn seg_path(dir: &Path, index: u64) -> std::path::PathBuf {
    dir.join(eyelid_logfmt::segment::segment_name(index))
}

fn indexes(plan: &RunPlan) -> Vec<u64> {
    plan.sources
        .iter()
        .map(|s| match s {
            Source::File { segment, .. } => segment.unwrap(),
            Source::Stdin => panic!("stdin in plan"),
        })
        .collect()
}

#[derive(Default)]
struct Ctl {
    cancel_after_progress: Option<usize>,
    cancel_now: bool,
    reports: Vec<u64>,
}

impl ScanCtl for Ctl {
    fn cancelled(&self) -> bool {
        self.cancel_now
            || self
                .cancel_after_progress
                .is_some_and(|n| self.reports.len() > n)
    }
    fn progress(&mut self, done: u64) {
        self.reports.push(done);
    }
}

fn beats_of(plan: &RunPlan, cutoff: &Cutoff, ctl: &mut Ctl) -> (Vec<u64>, usize, ScanEnd) {
    let mut beats = Vec::new();
    let mut anomalies = 0;
    let end = scan(plan, cutoff, ctl, &mut |item, _| match item {
        Item::Frame(f) => {
            if let Body::Heartbeat(h) = &f.body {
                beats.push(h.beat);
            }
        }
        Item::Anomaly(_) => anomalies += 1,
    })
    .unwrap();
    (beats, anomalies, end)
}

/// Run A: segments 1-3 (boot at 1); run B: segments 4-6 (boot at 4). Returns the heartbeat
/// offsets of segment 6.
fn two_runs(dir: &Path) -> Vec<u64> {
    segment(dir, 1, Some(100), 0..3);
    segment(dir, 2, None, 10..13);
    segment(dir, 3, None, 20..23);
    segment(dir, 4, Some(200), 30..33);
    segment(dir, 5, None, 40..43);
    segment(dir, 6, None, 50..55)
}

const BOOT_A: &str = "0f2c4e6a-0000-4000-8000-00000000000a";
const BOOT_B: &str = "0f2c4e6a-0000-4000-8000-00000000000b";

/// System boot A: daemon run at segment 1 (segments 1-2). System boot B: daemon runs at
/// segments 3 (3-4), 5 (5) and 6 (6-7), restarts within one boot. Returns the heartbeat
/// offsets of segment 7.
fn restarts_within_a_boot(dir: &Path) -> Vec<u64> {
    segment_in_boot(dir, 1, Some((100, Some(BOOT_A))), 0..2);
    segment(dir, 2, None, 10..12);
    segment_in_boot(dir, 3, Some((300, Some(BOOT_B))), 30..32);
    segment(dir, 4, None, 40..42);
    segment_in_boot(dir, 5, Some((500, Some(BOOT_B))), 50..52);
    segment_in_boot(dir, 6, Some((600, Some(BOOT_B))), 60..62);
    segment(dir, 7, None, 70..73)
}

#[test]
fn daemon_restarts_within_a_boot_are_planned_back_to_the_first_run_of_the_boot() {
    let dir = tmp_dir("sameboot");
    restarts_within_a_boot(&dir);
    let cutoff = Cutoff {
        segment: 7,
        offset: u64::MAX,
    };
    let plan = plan(&dir, &cutoff, None).unwrap();
    // Segment 2 continues system boot A's run: it stops at the boot boundary, untruncated.
    assert_eq!(indexes(&plan), vec![3, 4, 5, 6, 7]);
    assert_eq!(plan.run_start_ns, Some(300));
    assert_eq!(plan.runs, 3);
    assert!(!plan.truncated);
    assert_eq!(plan.total_bytes, plan.sizes.iter().sum::<u64>());
    let (beats, anomalies, end) = beats_of(&plan, &cutoff, &mut Ctl::default());
    assert_eq!(
        beats,
        [30, 31, 40, 41, 50, 51, 60, 61, 70, 71, 72],
        "every run of the boot, in order"
    );
    assert_eq!((anomalies, end), (0, ScanEnd::Completed));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_run_without_a_boot_id_never_spans_into_earlier_runs() {
    let dir = tmp_dir("noid");
    restarts_within_a_boot(&dir);
    // The newest run cannot tell its boot.
    segment(&dir, 8, Some(800), 80..81);
    let cutoff = Cutoff {
        segment: 8,
        offset: u64::MAX,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![8]);
    assert_eq!((p.runs, p.truncated), (1, false));
    // An earlier run without one is not taken for the same boot either.
    std::fs::remove_file(seg_path(&dir, 8)).unwrap();
    segment(&dir, 5, Some(500), 50..52);
    let cutoff = Cutoff {
        segment: 7,
        offset: u64::MAX,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![6, 7]);
    assert_eq!((p.run_start_ns, p.runs, p.truncated), (Some(600), 1, false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn segments_whose_run_start_is_gone_are_left_out_as_truncated() {
    let dir = tmp_dir("retired");
    restarts_within_a_boot(&dir);
    let cutoff = Cutoff {
        segment: 7,
        offset: u64::MAX,
    };
    // A budget that ends inside an earlier run of the boot (segment 4 fits, its `Boot` in
    // segment 3 does not) keeps only the runs whose start it reaches.
    let seg = |i| std::fs::metadata(seg_path(&dir, i)).unwrap().len();
    let budget = seg(7) + seg(6) + seg(5) + seg(4);
    let p = plan(&dir, &cutoff, Some(budget)).unwrap();
    assert_eq!(indexes(&p), vec![5, 6, 7]);
    assert_eq!((p.run_start_ns, p.runs), (Some(500), 2));
    assert!(p.truncated);
    assert_eq!(p.total_bytes, budget - seg(4));

    // Retention retired the oldest segments, up to the one holding the boot's first `Boot`:
    // segment 4 can no longer be told apart from an earlier boot's run.
    for i in 1..=3 {
        std::fs::remove_file(seg_path(&dir, i)).unwrap();
    }
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![5, 6, 7]);
    assert_eq!((p.run_start_ns, p.runs), (Some(500), 2));
    assert!(p.truncated);
    assert_eq!(p.total_bytes, p.sizes.iter().sum::<u64>());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_takes_the_newest_run_up_to_the_cutoff_segment() {
    let dir = tmp_dir("newest");
    let offs = two_runs(&dir);
    let cutoff = Cutoff {
        segment: 6,
        offset: offs[2],
    };
    let plan = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&plan), vec![4, 5, 6]);
    assert_eq!(plan.run_start_ns, Some(200));
    assert!(!plan.truncated);
    assert_eq!(plan.sizes[2], offs[2]);
    assert_eq!(plan.total_bytes, plan.sizes.iter().sum::<u64>());

    // A cutoff inside the older run sees only that run, even with newer segments around.
    let cutoff = Cutoff {
        segment: 3,
        offset: u64::MAX,
    };
    let plan = super::plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&plan), vec![1, 2, 3]);
    assert_eq!(plan.run_start_ns, Some(100));
    assert_eq!(
        plan.sizes[2],
        std::fs::metadata(seg_path(&dir, 3)).unwrap().len()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_stops_before_the_cutoff_frame() {
    let dir = tmp_dir("cutoff");
    let offs = two_runs(&dir);
    let cutoff = Cutoff {
        segment: 6,
        offset: offs[2],
    };
    let plan = plan(&dir, &cutoff, None).unwrap();
    let mut ctl = Ctl::default();
    let (beats, anomalies, end) = beats_of(&plan, &cutoff, &mut ctl);
    assert_eq!(end, ScanEnd::Completed);
    assert_eq!(anomalies, 0);
    assert_eq!(beats, vec![30, 31, 32, 40, 41, 42, 50, 51]);
    assert_eq!(*ctl.reports.last().unwrap(), plan.total_bytes);
    assert!(
        ctl.reports.windows(2).all(|w| w[0] <= w[1]),
        "{:?}",
        ctl.reports
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cutoff_at_segment_start_delivers_nothing_from_that_segment() {
    let dir = tmp_dir("cutoff0");
    two_runs(&dir);
    let cutoff = Cutoff {
        segment: 5,
        offset: 0,
    };
    let plan = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&plan), vec![4, 5]);
    let (beats, _, end) = beats_of(&plan, &cutoff, &mut Ctl::default());
    assert_eq!(end, ScanEnd::Completed);
    assert_eq!(beats, vec![30, 31, 32]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn byte_budget_drops_the_oldest_segments() {
    let dir = tmp_dir("budget");
    let offs = two_runs(&dir);
    let cutoff = Cutoff {
        segment: 6,
        offset: offs[2],
    };
    let full = plan(&dir, &cutoff, None).unwrap();
    let budget = full.sizes[1] + full.sizes[2];
    let cut = plan(&dir, &cutoff, Some(budget)).unwrap();
    assert_eq!(indexes(&cut), vec![5, 6]);
    assert!(cut.truncated);
    assert_eq!(cut.run_start_ns, None);
    assert_eq!(cut.total_bytes, budget);
    let (beats, _, _) = beats_of(&cut, &cutoff, &mut Ctl::default());
    assert_eq!(beats, vec![40, 41, 42, 50, 51]);

    // The newest segment is kept even when it alone exceeds the budget.
    let tiny = plan(&dir, &cutoff, Some(1)).unwrap();
    assert_eq!(indexes(&tiny), vec![6]);
    assert!(tiny.truncated);

    // A budget that covers the run is not a truncation.
    let all = plan(&dir, &cutoff, Some(full.total_bytes)).unwrap();
    assert!(!all.truncated);
    assert_eq!(all.run_start_ns, Some(200));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn without_a_boot_every_segment_up_to_the_cutoff_is_planned() {
    let dir = tmp_dir("noboot");
    segment(&dir, 3, None, 0..2);
    segment(&dir, 4, None, 2..4);
    let cutoff = Cutoff {
        segment: 4,
        offset: u64::MAX,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![3, 4]);
    assert_eq!(p.run_start_ns, None);
    assert!(!p.truncated);
    let (beats, _, _) = beats_of(&p, &cutoff, &mut Ctl::default());
    assert_eq!(beats, vec![0, 1, 2, 3]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_segment_reports_its_torn_tail() {
    let dir = tmp_dir("torn");
    let offs = segment(&dir, 1, Some(5), 0..4);
    let path = seg_path(&dir, 1);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, &bytes[..offs[3] as usize + 5]).unwrap();
    let cutoff = Cutoff {
        segment: 1,
        offset: u64::MAX,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    let (beats, anomalies, end) = beats_of(&p, &cutoff, &mut Ctl::default());
    assert_eq!(end, ScanEnd::Completed);
    assert_eq!(beats, vec![0, 1, 2]);
    assert_eq!(anomalies, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancel_stops_the_scan() {
    let dir = tmp_dir("cancel");
    two_runs(&dir);
    let cutoff = Cutoff {
        segment: 6,
        offset: u64::MAX,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    let mut ctl = Ctl {
        cancel_now: true,
        ..Ctl::default()
    };
    let (beats, _, end) = beats_of(&p, &cutoff, &mut ctl);
    assert_eq!(end, ScanEnd::Cancelled);
    assert!(beats.is_empty());

    // Cancelled while running: the reports are 0 and the end of segment 4, so the scan stops
    // at the first item of segment 5.
    let mut ctl = Ctl {
        cancel_after_progress: Some(1),
        ..Ctl::default()
    };
    let (beats, _, end) = beats_of(&p, &cutoff, &mut ctl);
    assert_eq!(end, ScanEnd::Cancelled);
    assert_eq!(beats, [30, 31, 32]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn segment_retired_after_planning_is_skipped() {
    let dir = tmp_dir("vanish");
    let offs = two_runs(&dir);
    let cutoff = Cutoff {
        segment: 6,
        offset: offs[1],
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    std::fs::remove_file(seg_path(&dir, 5)).unwrap();
    let mut ctl = Ctl::default();
    let (beats, _, end) = beats_of(&p, &cutoff, &mut ctl);
    assert_eq!(end, ScanEnd::Completed);
    assert_eq!(beats, vec![30, 31, 32, 50]);
    assert_eq!(*ctl.reports.last().unwrap(), p.total_bytes);

    // A segment that is gone at planning time is simply not part of the plan.
    std::fs::remove_file(seg_path(&dir, 6)).unwrap();
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![4]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_directory_gives_an_empty_plan() {
    let dir = tmp_dir("empty");
    let cutoff = Cutoff {
        segment: 1,
        offset: 0,
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    assert!(p.sources.is_empty());
    let (beats, _, end) = beats_of(&p, &cutoff, &mut Ctl::default());
    assert!(beats.is_empty());
    assert_eq!(end, ScanEnd::Completed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn damaged_boot_stops_the_walk_instead_of_merging_the_previous_run() {
    let dir = tmp_dir("damaged");
    let offs = two_runs(&dir);
    // Corrupt the Boot frame of segment 4 (it sits right after the SegmentStart).
    let path = seg_path(&dir, 4);
    let mut bytes = std::fs::read(&path).unwrap();
    let boot = offs_boot(&bytes[..]) as usize;
    bytes[boot] ^= 0xff; // first magic byte of the Boot frame
    assert!(
        !FrameReader::new(&bytes[..])
            .any(|i| matches!(i, Ok(Item::Frame(f)) if matches!(f.body, Body::Boot(_)))),
        "the Boot frame must be the damaged one"
    );
    std::fs::write(&path, &bytes).unwrap();
    let cutoff = Cutoff {
        segment: 6,
        offset: offs[2],
    };
    let p = plan(&dir, &cutoff, None).unwrap();
    assert_eq!(indexes(&p), vec![4, 5, 6]);
    assert_eq!(p.run_start_ns, None);
    assert!(p.truncated);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Offset of the Boot frame in a segment file.
fn offs_boot(bytes: &[u8]) -> u64 {
    for item in FrameReader::new(bytes) {
        if let Ok(Item::Frame(f)) = item {
            if matches!(f.body, Body::Boot(_)) {
                return f.offset;
            }
        }
    }
    panic!("no boot")
}

#[test]
fn items_carry_their_files_segment_even_when_the_segment_start_is_damaged() {
    let dir = tmp_dir("segments");
    segment(&dir, 1, Some(100), 0..2);
    segment(&dir, 2, None, 10..12);
    segment(&dir, 3, None, 20..22);
    let cutoff = Cutoff {
        segment: 3,
        offset: u64::MAX,
    };
    let plan = plan(&dir, &cutoff, None).unwrap();
    // The head of segment 2 is damaged after the plan was made.
    let p = seg_path(&dir, 2);
    let mut bytes = std::fs::read(&p).unwrap();
    bytes[0] ^= 0xFF;
    std::fs::write(&p, bytes).unwrap();
    assert_eq!(indexes(&plan), vec![1, 2, 3]);
    let mut seen: Vec<(u64, Option<u64>)> = Vec::new();
    let mut ctl = Ctl::default();
    scan(&plan, &cutoff, &mut ctl, &mut |item, segment| {
        if let Item::Frame(Frame {
            body: Body::Heartbeat(h),
            ..
        }) = item
        {
            seen.push((h.beat, segment));
        }
    })
    .unwrap();
    assert_eq!(
        seen,
        [
            (0, Some(1)),
            (1, Some(1)),
            (10, Some(2)),
            (11, Some(2)),
            (20, Some(3)),
            (21, Some(3))
        ]
    );
}
