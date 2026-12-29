use super::*;
use crate::body::{
    Body, Boot, Heartbeat, Notice, NoticeLevel, PrevSegment, Retire, RetireReason, SealInfo,
    SegmentEnd, Shutdown,
};
use crate::decoder::StreamDecoder;
use crate::encoder::FrameEncoder;
use crate::reader::FrameReader;
use crate::seal::{SealKey, Seed};
use crate::segment::{list_segments, segment_name};
use std::path::PathBuf;

const SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-logfmt-hist-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn boot(ts: u64, seal: Option<SealInfo>) -> Body {
    Body::Boot(Boot {
        timestamp_ns: ts,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal,
    })
}

fn start(ts: u64, segment: u64, prev: Option<([u8; 16], u64)>, prev_segment: u64) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: ts,
        segment,
        prev: prev.map(|(link, seq)| PrevSegment {
            segment: prev_segment,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })
}

/// Writes one segment through `enc`: SegmentStart, `extra` frames, one heartbeat, then a
/// SegmentEnd naming the next index when `next` is set.
fn write_segment(
    enc: &mut FrameEncoder,
    dir: &Path,
    index: u64,
    prev: Option<([u8; 16], u64)>,
    extra: &[Body],
    next: Option<u64>,
) {
    let mut out = Vec::new();
    let ts = index * 10;
    out.extend_from_slice(enc.encode(&start(ts, index, prev, index.wrapping_sub(1))));
    for b in extra {
        out.extend_from_slice(enc.encode(b));
    }
    out.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
        timestamp_ns: ts + 1,
        beat: index,
    })));
    if let Some(n) = next {
        out.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
            timestamp_ns: ts + 2,
            next_segment: n,
        })));
    }
    std::fs::write(dir.join(segment_name(index)), out).unwrap();
}

fn verify_dir(dir: &Path, seed: Option<&Seed>) -> HistoryReport {
    verify_dir_noting(dir, seed, &[], &[])
}

fn verify_dir_noting(
    dir: &Path,
    seed: Option<&Seed>,
    vanished: &[u64],
    appeared: &[u64],
) -> HistoryReport {
    let mut v = HistoryVerifier::new(seed.is_some());
    for &i in vanished {
        v.note_vanished(i);
    }
    for &i in appeared {
        v.note_appeared(i);
    }
    let mut dec = StreamDecoder::new();
    if let Some(s) = seed {
        dec = dec.with_seed(s);
    }
    for (index, path) in list_segments(dir).unwrap() {
        v.begin_file(&path, Some(index));
        let mut r = FrameReader::from_decoder(std::fs::File::open(&path).unwrap(), dec);
        for item in r.by_ref() {
            v.observe(&item.unwrap());
        }
        dec = r.into_decoder().next_file();
        v.end_file();
    }
    v.finish()
}

fn retire(ts: u64, segment: u64) -> Body {
    Body::Retire(Retire {
        timestamp_ns: ts,
        segment,
        bytes: 100,
        last_ts: ts - 1,
        reason: RetireReason::RetainBytes,
    })
}

fn notice(ts: u64) -> Body {
    Body::Notice(Notice {
        timestamp_ns: ts,
        level: NoticeLevel::Warning,
        category: "general".into(),
        severity: eyelid_common::Severity::Medium,
        message: "n".into(),
    })
}

#[test]
fn three_segments_verify_clean() {
    let d = tmpdir("clean");
    three_with(&d, &[], &[]);
    let r = verify_dir(&d, None);
    assert_eq!(r.anomalies, vec![]);
    assert_eq!(r.runs.len(), 1);
    assert_eq!(r.runs[0].anomalies, 0);
    assert_eq!(r.runs[0].sealing, RunSealing::Unsealed);
    // 3 starts, boot, 3 heartbeats, 2 ends
    assert_eq!(r.runs[0].frames, 9);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn deleted_middle_is_missing_even_with_a_retire() {
    let d = tmpdir("missing");
    three_with(&d, &[], &[]);
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MissingSegment { index: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();

    // A Retire appended at the tail does not explain a deleted middle segment.
    let d = tmpdir("retired-middle");
    three_with(&d, &[], &[retire(31, 2)]);
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MissingSegment { index: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// Segments 1..=3 of one run; `middle` and `third` follow the SegmentStart (and, in
/// segment 1, the Boot) of segments 2 and 3.
fn three_with(dir: &Path, middle: &[Body], third: &[Body]) {
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, dir, 1, None, &[boot(5, None)], Some(2));
    let prev = enc.state();
    write_segment(&mut enc, dir, 2, Some(prev), middle, Some(3));
    let prev = enc.state();
    write_segment(&mut enc, dir, 3, Some(prev), third, None);
}

#[test]
fn retired_oldest_segment_is_accounted_by_a_prologue_retire() {
    let d = tmpdir("retired-oldest");
    three_with(&d, &[], &[retire(31, 1)]);
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn vanished_segments_count_as_retired() {
    // The oldest file was retired between the listing and the open.
    let d = tmpdir("vanished-oldest");
    three_with(&d, &[], &[]);
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::UnaccountedStart { segment: 2 }]
    );
    let r = verify_dir_noting(&d, None, &[1], &[]);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();

    // One in the middle is no missing segment either.
    let d = tmpdir("vanished-middle");
    three_with(&d, &[], &[]);
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let r = verify_dir_noting(&d, None, &[2], &[]);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn appeared_segment_satisfies_the_trailing_segment_end() {
    let d = tmpdir("appeared");
    // Segment 3 ends cleanly naming 4, which the listing predates.
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
    let prev = enc.state();
    write_segment(&mut enc, &d, 2, Some(prev), &[], Some(3));
    let prev = enc.state();
    write_segment(&mut enc, &d, 3, Some(prev), &[], Some(4));
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MissingSegment { index: 4 }]
    );
    let r = verify_dir_noting(&d, None, &[], &[4]);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn retire_outside_the_prologue_counts_for_nothing() {
    let d = tmpdir("retire-late");
    three_with(&d, &[], &[notice(30), retire(31, 1)]);
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![
            HistoryAnomaly::BadRetire {
                segment: 3,
                retired: 1
            },
            HistoryAnomaly::UnaccountedStart { segment: 2 }
        ]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn retire_naming_a_present_or_later_segment_is_bad() {
    let d = tmpdir("retire-present");
    three_with(&d, &[], &[retire(31, 2)]);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::BadRetire {
            segment: 3,
            retired: 2
        }]
    );
    std::fs::remove_dir_all(&d).unwrap();

    let d = tmpdir("retire-future");
    three_with(&d, &[retire(21, 9)], &[]);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::BadRetire {
            segment: 2,
            retired: 9
        }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn retire_after_boot_in_the_prologue_counts() {
    let d = tmpdir("retire-after-boot");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
    let prev = enc.state();
    write_segment(&mut enc, &d, 2, Some(prev), &[], Some(3));
    let prev = enc.state();
    // A new run in segment 3 (after a clean SegmentEnd): Boot, then the Retires.
    write_segment(
        &mut enc,
        &d,
        3,
        Some(prev),
        &[boot(40, None), retire(41, 1)],
        None,
    );
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn deleted_newest_segments_are_missing() {
    let d = tmpdir("newest");
    three_with(&d, &[], &[]);
    std::fs::remove_file(d.join(segment_name(3))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MissingSegment { index: 3 }]
    );
    std::fs::remove_dir_all(&d).unwrap();

    // The skipped index is the one the SegmentEnd named.
    let d = tmpdir("newest-two");
    three_with(&d, &[], &[]);
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    std::fs::remove_file(d.join(segment_name(3))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MissingSegment { index: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn misplaced_boot_is_reported() {
    let d = tmpdir("misplaced");
    let mut enc = FrameEncoder::new(None);
    write_segment(
        &mut enc,
        &d,
        1,
        None,
        &[boot(5, None), notice(6), boot(7, None)],
        None,
    );
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::MisplacedBoot { segment: 1 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn frames_after_shutdown_or_segment_end_are_reported_once() {
    // Shutdown followed by the segment's heartbeat and one more frame: still one report.
    let d = tmpdir("after-end");
    let shutdown = Body::Shutdown(Shutdown {
        timestamp_ns: 9,
        boot_id: None,
    });
    let mut enc = FrameEncoder::new(None);
    write_segment(
        &mut enc,
        &d,
        1,
        None,
        &[boot(5, None), shutdown, notice(10)],
        None,
    );
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::FrameAfterEnd { segment: 1 }]
    );
    std::fs::remove_dir_all(&d).unwrap();

    // A frame after the SegmentEnd of a rotated segment.
    let d = tmpdir("after-segment-end");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
    let mut tail = enc.encode(&notice(13)).to_vec();
    tail.extend_from_slice(enc.encode(&notice(14)));
    let mut seg = std::fs::read(d.join(segment_name(1))).unwrap();
    seg.extend_from_slice(&tail);
    std::fs::write(d.join(segment_name(1)), seg).unwrap();
    let prev = enc.state();
    write_segment(&mut enc, &d, 2, Some(prev), &[], None);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::FrameAfterEnd { segment: 1 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn head_deletion_is_unaccounted() {
    // The oldest file lost its SegmentStart (and with it the Boot's place).
    let d = tmpdir("head-cut");
    let mut enc = FrameEncoder::new(None);
    let mut out = enc.encode(&start(10, 2, None, 1)).to_vec();
    let first = out.len();
    out.extend_from_slice(enc.encode(&boot(5, None)));
    out.extend_from_slice(enc.encode(&notice(11)));
    std::fs::write(d.join(segment_name(2)), &out[first..]).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![
            HistoryAnomaly::UnaccountedStart { segment: 2 },
            HistoryAnomaly::MisplacedBoot { segment: 2 }
        ]
    );
    std::fs::remove_dir_all(&d).unwrap();

    // A first file claiming index 2 but no predecessor, readable or not.
    let d = tmpdir("head-no-prev");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 2, None, &[boot(5, None)], None);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::UnaccountedStart { segment: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn empty_segment_then_prev_unreadable_is_an_unclean_stop() {
    let d = tmpdir("empty-seg");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
    std::fs::write(d.join(segment_name(2)), b"").unwrap();
    let mut enc = FrameEncoder::new(None);
    let mut out = enc
        .encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 30,
            segment: 3,
            prev: None,
            prev_unreadable: true,
        }))
        .to_vec();
    out.extend_from_slice(enc.encode(&boot(50, None)));
    std::fs::write(d.join(segment_name(3)), out).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::UncleanStop { segment: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();

    // Without the claim, the empty segment breaks the history.
    let d = tmpdir("empty-seg-unclaimed");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
    std::fs::write(d.join(segment_name(2)), b"").unwrap();
    let prev = enc.state();
    write_segment(&mut enc, &d, 3, Some(prev), &[boot(50, None)], None);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![
            HistoryAnomaly::HistoryBreak { segment: 3 },
            HistoryAnomaly::UncleanStop { segment: 2 }
        ]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

fn info_for(seed: &Seed, prev_segment: u64) -> SealInfo {
    SealInfo {
        run: 1,
        prev_segment,
        epoch_len_s: 900,
        epoch_start_ns: 0,
        fingerprint: seed.fingerprint(),
    }
}

#[test]
fn frames_forged_after_a_seal_without_seals_show_as_stripped() {
    let seed = Seed::from_hex(SEED_HEX).unwrap();
    let d = tmpdir("stripped");
    // Segment 1 is sealed; segment 2 continues its chain but without any seal.
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
    write_segment(
        &mut enc,
        &d,
        1,
        None,
        &[boot(5, Some(info_for(&seed, 0)))],
        Some(2),
    );
    let prev = enc.state();
    let mut forger = FrameEncoder::new(None);
    write_segment(&mut forger, &d, 2, Some(prev), &[], None);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.anomalies, vec![]);
    let run = &r.runs[0];
    assert_eq!(run.sealing, RunSealing::Sealed);
    assert_eq!(run.stripped_seals, 1);
    assert_eq!(run.fingerprint, Some(seed.fingerprint()));
    assert_eq!(run.epoch_len_s, Some(900));
    // Last seal: segment 1's SegmentEnd (ts 12); last frame: segment 2's heartbeat.
    assert_eq!(run.last_seal_ts, Some(12));
    assert_eq!(run.last_frame_ts, 21);
    assert_eq!(run.unsealed_tail, 2);
    std::fs::remove_dir_all(&d).unwrap();

    // A properly sealed run has none, and a run without seal info never counts.
    let d = tmpdir("not-stripped");
    sealed_segment(&d, &seed, 0);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].stripped_seals, 0);
    assert_eq!(r.runs[0].last_seal_ts, Some(11));
    std::fs::remove_dir_all(&d).unwrap();
    let d = tmpdir("never-sealed");
    three_with(&d, &[], &[]);
    let r = verify_dir(&d, None);
    assert_eq!(r.runs[0].stripped_seals, 0);
    assert_eq!(r.runs[0].fingerprint, None);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn wrong_seed_on_frames_without_boot_is_key_mismatch_not_invalid() {
    let seed = Seed::from_hex(SEED_HEX).unwrap();
    let other = Seed::from_hex(&"ab".repeat(32)).unwrap();
    // The file holds no Boot (the head was rotated away): seals carry no fingerprint.
    let d = tmpdir("pre-wrong");
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
    write_segment(&mut enc, &d, 1, None, &[], None);
    let r = verify_dir(&d, Some(&other));
    assert_eq!(r.runs[0].sealing, RunSealing::KeyMismatch);
    assert_eq!(r.runs[0].invalid_seals, 0);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
    std::fs::remove_dir_all(&d).unwrap();

    // Once one seal verified, a bad one stays Invalid.
    let d = tmpdir("pre-forged");
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
    write_segment(&mut enc, &d, 1, None, &[], Some(2));
    let prev = enc.state();
    let mut forger = FrameEncoder::new(Some(SealKey::from_seed(&other)));
    write_segment(&mut forger, &d, 2, Some(prev), &[], None);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
    assert_eq!(r.runs[0].invalid_seals, 1);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn segment_zero_is_not_a_rollback() {
    let seed = Seed::from_hex(SEED_HEX).unwrap();
    let d = tmpdir("stdout-seg");
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
    write_segment(
        &mut enc,
        &d,
        0,
        None,
        &[boot(5, Some(info_for(&seed, 0)))],
        None,
    );
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rotated_and_retired_history_of_three_runs_is_clean() {
    let d = tmpdir("three-runs");
    let mut enc = FrameEncoder::new(None);
    // Run 1: segments 1-2 (clean Shutdown ends it).
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
    let prev = enc.state();
    let shutdown = Body::Shutdown(Shutdown {
        timestamp_ns: 29,
        boot_id: None,
    });
    let mut out = Vec::new();
    out.extend_from_slice(enc.encode(&start(20, 2, Some(prev), 1)));
    out.extend_from_slice(enc.encode(&shutdown));
    std::fs::write(d.join(segment_name(2)), out).unwrap();
    // Run 2: segments 3-4; run 3: segments 5-6 (each with a Boot after SegmentStart).
    let mut next = 3;
    for run in 2..=3u64 {
        let prev = enc.state();
        write_segment(
            &mut enc,
            &d,
            next,
            Some(prev),
            &[boot(run * 100, None)],
            Some(next + 1),
        );
        let prev = enc.state();
        let extra: Vec<Body> = if run == 3 {
            vec![retire(1000, 1), retire(1001, 2)]
        } else {
            vec![]
        };
        let mut out = Vec::new();
        out.extend_from_slice(enc.encode(&start((next + 1) * 10, next + 1, Some(prev), next)));
        for b in &extra {
            out.extend_from_slice(enc.encode(b));
        }
        out.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
            timestamp_ns: 5000 + run,
            boot_id: None,
        })));
        std::fs::write(d.join(segment_name(next + 1)), out).unwrap();
        next += 2;
    }
    // Retention removed segments 1 and 2; the Retires live in segment 6's prologue.
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let r = verify_dir(&d, None);
    assert_eq!(r.anomalies, vec![]);
    // Runs 2 and 3 are intact; run 1 left with its retired segments.
    assert_eq!(
        r.runs.iter().map(|x| x.boot_ts).collect::<Vec<_>>(),
        [200, 300]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rewritten_prev_link_is_history_break() {
    let d = tmpdir("break");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
    let (mut link, seq) = enc.state();
    link[0] ^= 0xff;
    write_segment(&mut enc, &d, 2, Some((link, seq)), &[], Some(3));
    let prev = enc.state();
    write_segment(&mut enc, &d, 3, Some(prev), &[], None);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::HistoryBreak { segment: 2 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn duplicate_segment_is_reported() {
    let mut v = HistoryVerifier::new(false);
    let d = tmpdir("dup");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
    let p = d.join(segment_name(1));
    for _ in 0..2 {
        v.begin_file(&p, Some(1));
        for item in FrameReader::new(std::fs::File::open(&p).unwrap()) {
            v.observe(&item.unwrap());
        }
        v.end_file();
    }
    let r = v.finish();
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::DuplicateSegment { index: 1 }]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn unclean_stop_before_new_run() {
    let d = tmpdir("unclean");
    let mut enc = FrameEncoder::new(None);
    write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
    let prev = enc.state();
    write_segment(&mut enc, &d, 2, Some(prev), &[boot(50, None)], None);
    let r = verify_dir(&d, None);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::UncleanStop { segment: 1 }]
    );
    assert_eq!(r.runs.len(), 2);

    // A clean Shutdown first: no warning.
    let d2 = tmpdir("clean-stop");
    let mut enc = FrameEncoder::new(None);
    let shutdown = Body::Shutdown(Shutdown {
        timestamp_ns: 9,
        boot_id: None,
    });
    let mut out = Vec::new();
    out.extend_from_slice(enc.encode(&start(1, 1, None, 0)));
    out.extend_from_slice(enc.encode(&boot(5, None)));
    out.extend_from_slice(enc.encode(&shutdown));
    std::fs::write(d2.join(segment_name(1)), out).unwrap();
    let prev = enc.state();
    write_segment(&mut enc, &d2, 2, Some(prev), &[boot(50, None)], None);
    assert_eq!(verify_dir(&d2, None).anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();
    std::fs::remove_dir_all(&d2).unwrap();
}

fn sealed_segment(dir: &Path, seed: &Seed, prev_segment: u64) {
    let info = SealInfo {
        run: 1,
        prev_segment,
        epoch_len_s: 900,
        epoch_start_ns: 0,
        fingerprint: seed.fingerprint(),
    };
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(seed)));
    write_segment(&mut enc, dir, 1, None, &[boot(5, Some(info))], None);
}

#[test]
fn seed_checked_rollback_is_reported() {
    let seed = Seed::from_hex(SEED_HEX).unwrap();

    let d = tmpdir("rollback");
    sealed_segment(&d, &seed, 5);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
    assert_eq!(
        r.anomalies,
        vec![HistoryAnomaly::SegmentRollback {
            segment: 1,
            prev_segment: 5
        }]
    );
    // Without the seed the seals cannot vouch for the claim.
    let r = verify_dir(&d, None);
    assert_eq!(r.runs[0].sealing, RunSealing::NotChecked);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();

    let d = tmpdir("norollback");
    sealed_segment(&d, &seed, 0);
    let r = verify_dir(&d, Some(&seed));
    assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
    assert_eq!(r.runs[0].unsealed_tail, 0);
    assert_eq!(r.anomalies, vec![]);
    std::fs::remove_dir_all(&d).unwrap();

    // A different seed cannot check the seals.
    let other = Seed::from_hex(&"ab".repeat(32)).unwrap();
    let d = tmpdir("mismatch");
    sealed_segment(&d, &seed, 0);
    let r = verify_dir(&d, Some(&other));
    assert_eq!(r.runs[0].sealing, RunSealing::KeyMismatch);
    assert_eq!(r.runs[0].invalid_seals, 0);
    std::fs::remove_dir_all(&d).unwrap();
}
