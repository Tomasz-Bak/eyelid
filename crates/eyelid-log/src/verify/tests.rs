use super::*;
use eyelid_logfmt::body::{
    Boot, Heartbeat, Notice, NoticeLevel, PrevSegment, Retire, RetireReason, SealInfo, SegmentEnd,
    SegmentStart, Shutdown,
};
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::seal::SealKey;
use eyelid_logfmt::segment::segment_name;
use std::path::PathBuf;

const SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const OTHER_HEX: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-log-verify-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn seed(hex: &str) -> Seed {
    Seed::from_hex(hex).unwrap()
}

/// Writes segment `index` holding one run (`run`), sealed with the fixture seed when
/// `sealed`. Returns the encoder state for the next segment's `prev`.
fn write_run(
    dir: &Path,
    index: u64,
    prev: Option<([u8; 16], u64)>,
    run: u64,
    sealed: bool,
    retire: Option<u64>,
) -> ([u8; 16], u64) {
    write_run_full(dir, index, prev, run, SEED_HEX, sealed, sealed, retire)
}

/// Like [`write_run`], with the seed chosen and the key (`keyed`: seals written) separate
/// from the `Boot`'s seal declaration (`declared`).
#[allow(clippy::too_many_arguments)]
fn write_run_full(
    dir: &Path,
    index: u64,
    prev: Option<([u8; 16], u64)>,
    run: u64,
    seed_hex: &str,
    keyed: bool,
    declared: bool,
    retire: Option<u64>,
) -> ([u8; 16], u64) {
    let s = seed(seed_hex);
    let mut enc = FrameEncoder::new(keyed.then(|| SealKey::from_seed(&s)));
    let ts = index * 1000;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: ts,
        segment: index,
        prev: prev.map(|(link, seq)| PrevSegment {
            segment: index - 1,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })));
    bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
        timestamp_ns: ts + 1,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: Some("01234567-89ab-cdef-0123-456789abcdef".into()),
        boot_time_ns: None,
        seal: declared.then(|| SealInfo {
            run,
            prev_segment: index - 1,
            epoch_len_s: 900,
            epoch_start_ns: 0,
            fingerprint: s.fingerprint(),
        }),
    })));
    if let Some(segment) = retire {
        bytes.extend_from_slice(enc.encode(&Body::Retire(Retire {
            timestamp_ns: ts + 1,
            segment,
            bytes: 100,
            last_ts: 1,
            reason: RetireReason::RetainBytes,
        })));
    }
    for beat in 1..=2 {
        bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: ts + 1 + beat,
            beat,
        })));
    }
    bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
        timestamp_ns: ts + 10,
        boot_id: None,
    })));
    std::fs::write(dir.join(segment_name(index)), bytes).unwrap();
    enc.state()
}

/// Three consecutive runs, one per segment.
fn three_runs(dir: &Path, sealed: bool) {
    let p1 = write_run(dir, 1, None, 1, sealed, None);
    let p2 = write_run(dir, 2, Some(p1), 2, sealed, None);
    write_run(dir, 3, Some(p2), 3, sealed, None);
}

fn verify(dir: &Path, keys: &[&str], strict: bool) -> (i32, String) {
    let sources = input::expand(&[dir.display().to_string()]).unwrap();
    let mut out = Vec::new();
    let seeds: Vec<Seed> = keys.iter().map(|k| seed(k)).collect();
    let code = run(&sources, &seeds, strict, &mut out).unwrap();
    (code, String::from_utf8(out).unwrap())
}

#[test]
fn clean_sealed_log_verifies() {
    let d = tmpdir("clean");
    three_runs(&d, true);
    let (code, out) = verify(&d, &[SEED_HEX], true);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("run 1 "), "{out}");
    assert!(out.contains("boot_id 01234567 "), "{out}");
    assert!(
        out.contains("sealed yes last_sealed_seq 4 unsealed_tail 0 anomalies 0"),
        "{out}"
    );
    assert!(out.contains("result ok"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn without_key_seals_are_not_checked() {
    let d = tmpdir("nokey");
    three_runs(&d, true);
    let (code, out) = verify(&d, &[], false);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.starts_with("seals not checked (no --key-file)"),
        "{out}"
    );
    assert!(out.contains("sealed not-checked"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn flipped_payload_byte_fails() {
    let d = tmpdir("flip");
    three_runs(&d, true);
    let path = d.join(segment_name(2));
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&path, bytes).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    let seg = d.join(segment_name(2)).display().to_string();
    assert!(
        out.contains(&format!("\n{seg}:189 chain break at 189 (seq 2)\n")),
        "{out}"
    );
    assert!(
        out.contains(&format!("\n{seg}:189 seal invalid (epoch 65536)\n")),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn unsealed_run_passes_unless_strict() {
    let d = tmpdir("unsealed");
    three_runs(&d, false);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("sealed no"), "{out}");
    let (code, out) = verify(&d, &[SEED_HEX], true);
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn deleted_middle_segment_fails() {
    let d = tmpdir("gap");
    three_runs(&d, true);
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("segment 2 is missing"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn missing_run_between_continuous_segments_fails() {
    let d = tmpdir("rungap");
    let p1 = write_run(&d, 1, None, 1, true, None);
    write_run(&d, 2, Some(p1), 3, true, None);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("run counter gap: run 1 is followed by run 3"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn retired_oldest_run_is_not_a_run_gap_but_a_deleted_middle_one_is_missing() {
    // Retention removed the oldest segment; segment 2's prologue records it.
    let d = tmpdir("retired-oldest");
    let p1 = write_run(&d, 1, None, 1, true, None);
    let p2 = write_run(&d, 2, Some(p1), 2, true, Some(1));
    write_run(&d, 3, Some(p2), 3, true, None);
    std::fs::remove_file(d.join(segment_name(1))).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("run counter gap"), "{out}");
    assert!(!out.contains("is missing"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();

    // A gap between present segments is never retention, Retire or not.
    let d = tmpdir("retired-middle");
    let p1 = write_run(&d, 1, None, 1, true, None);
    let p2 = write_run(&d, 2, Some(p1), 2, true, None);
    write_run(&d, 3, Some(p2), 3, true, Some(2));
    std::fs::remove_file(d.join(segment_name(2))).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("segment 2 is missing"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn empty_segment_file_fails() {
    let d = tmpdir("empty");
    three_runs(&d, true);
    std::fs::write(d.join(segment_name(2)), b"").unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(&format!(
            "{}: empty segment",
            d.join(segment_name(2)).display()
        )),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn empty_segment_before_an_unreadable_start_is_only_an_unclean_stop() {
    let d = tmpdir("empty-unreadable");
    write_run(&d, 1, None, 1, true, None);
    std::fs::write(d.join(segment_name(2)), b"").unwrap();
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 3000,
        segment: 3,
        prev: None,
        prev_unreadable: true,
    })));
    bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
        timestamp_ns: 3001,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal: None,
    })));
    bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
        timestamp_ns: 3002,
        boot_id: None,
    })));
    std::fs::write(d.join(segment_name(3)), bytes).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("empty segment (warning)"), "{out}");
    assert!(out.contains("decoder_anomalies 0 "), "{out}");
    let (code, out) = verify(&d, &[SEED_HEX], true);
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn seed_order_does_not_matter_for_a_bootless_pre_run_after_a_rekey() {
    let d = tmpdir("rekey-retention");
    // Segment 1 (old seed, run 1) is retired; segment 2 continues that run without a
    // `Boot`; segment 3 starts a run under the new seed.
    let old = seed(SEED_HEX);
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&old)));
    enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1000,
        segment: 1,
        prev: None,
        prev_unreadable: false,
    }));
    enc.encode(&Body::Boot(Boot {
        timestamp_ns: 1001,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal: Some(SealInfo {
            run: 1,
            prev_segment: 0,
            epoch_len_s: 900,
            epoch_start_ns: 0,
            fingerprint: old.fingerprint(),
        }),
    }));
    let (link, seq) = enc.state();
    let mut bytes = Vec::new();
    bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 2000,
        segment: 2,
        prev: Some(PrevSegment {
            segment: 1,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })));
    bytes.extend_from_slice(enc.encode(&Body::Retire(Retire {
        timestamp_ns: 2000,
        segment: 1,
        bytes: 100,
        last_ts: 1,
        reason: RetireReason::RetainBytes,
    })));
    for beat in 1..=2 {
        bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 2000 + beat,
            beat,
        })));
    }
    bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
        timestamp_ns: 2010,
        boot_id: None,
    })));
    std::fs::write(d.join(segment_name(2)), bytes).unwrap();
    write_run_full(&d, 3, Some(enc.state()), 1, OTHER_HEX, true, true, None);
    for keys in [[SEED_HEX, OTHER_HEX], [OTHER_HEX, SEED_HEX]] {
        let (code, out) = verify(&d, &keys, false);
        assert_eq!(code, 0, "{keys:?}: {out}");
        assert!(!out.contains("seal invalid"), "{keys:?}: {out}");
        assert!(!out.contains("key-mismatch"), "{keys:?}: {out}");
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn unsealed_run_between_sealed_runs_does_not_hide_a_counter_gap() {
    let d = tmpdir("unsealed-between");
    let p1 = write_run(&d, 1, None, 1, true, None);
    let p2 = write_run(&d, 2, Some(p1), 2, false, None);
    write_run(&d, 3, Some(p2), 5, true, None);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("run counter gap: run 1 is followed by run 5"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rotation_during_the_scan_is_not_a_missing_segment() {
    let d = tmpdir("live-rotation");
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1000,
        segment: 1,
        prev: None,
        prev_unreadable: false,
    })));
    bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
        timestamp_ns: 1001,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal: None,
    })));
    bytes.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
        timestamp_ns: 1002,
        next_segment: 2,
    })));
    std::fs::write(d.join(segment_name(1)), bytes).unwrap();
    let sources = input::expand(&[d.display().to_string()]).unwrap();
    // The daemon rotates after the listing.
    let (link, seq) = enc.state();
    let next = enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 2000,
        segment: 2,
        prev: Some(PrevSegment {
            segment: 1,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    }));
    std::fs::write(d.join(segment_name(2)), next).unwrap();
    let mut out = Vec::new();
    let code = run(&sources, &[], false, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("is missing"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn wrong_seed_is_a_key_mismatch_failure() {
    let d = tmpdir("wrongseed");
    three_runs(&d, true);
    let (code, out) = verify(&d, &[OTHER_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("sealed key-mismatch"), "{out}");
    assert!(!out.contains("(warning)"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Runs 1 and 2 sealed with the old seed, run 1 again after a re-key.
fn rekeyed(dir: &Path) {
    let p1 = write_run_full(dir, 1, None, 1, SEED_HEX, true, true, None);
    let p2 = write_run_full(dir, 2, Some(p1), 2, SEED_HEX, true, true, None);
    write_run_full(dir, 3, Some(p2), 1, OTHER_HEX, true, true, None);
}

#[test]
fn two_key_files_verify_a_log_across_a_rekey() {
    let d = tmpdir("rekey");
    rekeyed(&d);
    // Either order: each run is checked with the seed matching its fingerprint.
    for keys in [[SEED_HEX, OTHER_HEX], [OTHER_HEX, SEED_HEX]] {
        let (code, out) = verify(&d, &keys, true);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("key-mismatch"), "{out}");
        assert!(!out.contains("run counter gap"), "{out}");
    }
    // With only the old seed the re-keyed run cannot be verified.
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("sealed key-mismatch"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn run_counter_going_back_with_the_same_key_is_a_gap() {
    // (After a re-key the counter restarts without a gap: see the re-key test above.)
    let d = tmpdir("same-key-counter");
    let p1 = write_run(&d, 1, None, 2, true, None);
    write_run(&d, 2, Some(p1), 1, true, None);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("run counter gap: run 2 is followed by run 1"),
        "{out}"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn stripped_seals_fail_without_strict() {
    let d = tmpdir("stripped");
    // Boot declares a sealed run, but every seal was removed (and the keyless chain redone).
    write_run_full(&d, 1, None, 1, SEED_HEX, false, true, None);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("stripped seals"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Two sealed runs of epoch length 60 s each; `long[i]` makes run `i` end with an
/// unsealed frame ten minutes after its last seal. Neither run ends with a `Shutdown` (a
/// sealed frame would end the unsealed tail), so run 1 also reports an unclean stop.
fn tail_runs(dir: &Path, long: [bool; 2]) {
    let s = seed(SEED_HEX);
    let mut prev: Option<([u8; 16], u64)> = None;
    for (i, long) in long.into_iter().enumerate() {
        let index = i as u64 + 1;
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
        let ts = index * 1_000_000_000_000;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: ts,
            segment: index,
            prev: prev.map(|(link, seq)| PrevSegment {
                segment: index - 1,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: ts + 1,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            taps_loaded: false,
            boot_id: None,
            boot_time_ns: None,
            seal: Some(SealInfo {
                run: index,
                prev_segment: index - 1,
                epoch_len_s: 60,
                epoch_start_ns: 0,
                fingerprint: s.fingerprint(),
            }),
        })));
        enc.ratchet_to((ts + 2) / 60_000_000_000);
        bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: ts + 2,
            beat: 1,
        })));
        if long {
            bytes.extend_from_slice(enc.encode(&Body::Notice(Notice {
                // Exactly 600 s after the heartbeat seal at `ts + 2`.
                timestamp_ns: ts + 2 + 600_000_000_000,
                level: NoticeLevel::Warning,
                category: "general".into(),
                severity: eyelid_common::Severity::Medium,
                message: "late".into(),
            })));
        }
        prev = Some(enc.state());
        std::fs::write(dir.join(segment_name(index)), bytes).unwrap();
    }
}

#[test]
fn long_unsealed_tail_is_an_error_except_in_the_newest_run() {
    let d = tmpdir("tail-short");
    tail_runs(&d, [false, false]);
    let (_, out) = verify(&d, &[SEED_HEX], false);
    assert!(!out.contains("unsealed tail spans"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();

    // The newest run may still be writing: a warning.
    let d = tmpdir("tail-newest");
    tail_runs(&d, [false, true]);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert!(
        out.contains("run 2: unsealed tail spans 10m 0s (warning)"),
        "{out}"
    );
    assert_eq!(code, 0, "{out}");
    std::fs::remove_dir_all(&d).unwrap();

    // An older run cannot be: an error.
    let d = tmpdir("tail-older");
    tail_runs(&d, [true, false]);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert!(out.contains("run 1: unsealed tail spans 10m 0s"), "{out}");
    assert!(
        !out.contains("run 1: unsealed tail spans 10m 0s (warning)"),
        "{out}"
    );
    assert_eq!(code, 1, "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn torn_tail_of_the_newest_file_is_a_live_write_warning() {
    let d = tmpdir("torn-newest");
    write_run(&d, 1, None, 1, true, None);
    let path = d.join(segment_name(1));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.truncate(bytes.len() - 20);
    std::fs::write(&path, bytes).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 0, "{out}");
    let torn = format!(
        "{}:335 truncated frame at 335: 62 bytes present",
        path.display()
    );
    assert!(out.contains(&format!("\n{torn} (warning)\n")), "{out}");
    let (code, _) = verify(&d, &[SEED_HEX], true);
    assert_eq!(code, 1);

    // The same damage in an older file followed by a clean run is the unclean-stop case
    // below; followed by nothing but a later file without a new run it is an error.
    let p = {
        let f = std::fs::File::open(&path).unwrap();
        eyelid_logfmt::segment::tail_link(&f).unwrap().unwrap()
    };
    let mut enc = FrameEncoder::new(None);
    let mut next = Vec::new();
    next.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 5000,
        segment: 2,
        prev: Some(PrevSegment {
            segment: 1,
            link: p.link,
            seq: p.seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })));
    std::fs::write(d.join(segment_name(2)), next).unwrap();
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(&format!("\n{torn}\n")), "{out}");
    assert!(!out.contains("(warning)"), "{out}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn torn_tail_before_new_run_is_only_a_warning() {
    let d = tmpdir("torn");
    write_run(&d, 1, None, 1, true, None);
    let path = d.join(segment_name(1));
    let mut bytes = std::fs::read(&path).unwrap();
    // Cut the final Shutdown frame in half: an unclean stop.
    bytes.truncate(bytes.len() - 20);
    std::fs::write(&path, bytes).unwrap();
    // The next run chains from the last whole frame; fake it by reusing the real tail.
    let tail = {
        let f = std::fs::File::open(&path).unwrap();
        eyelid_logfmt::segment::tail_link(&f).unwrap().unwrap()
    };
    write_run(&d, 2, Some((tail.link, tail.seq)), 2, true, None);
    let (code, out) = verify(&d, &[SEED_HEX], false);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(&format!(
            "\n{}:335 truncated frame at 335: 62 bytes present (warning)\n",
            path.display()
        )),
        "{out}"
    );
    let (code, _) = verify(&d, &[SEED_HEX], true);
    assert_eq!(code, 1);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn key_file_is_parsed_trimmed() {
    let d = tmpdir("keyfile");
    let good = d.join("k");
    std::fs::write(&good, format!("  {SEED_HEX}\n")).unwrap();
    assert_eq!(
        read_seed(good.to_str().unwrap()).unwrap().fingerprint(),
        seed(SEED_HEX).fingerprint()
    );
    std::fs::write(&good, "nothex").unwrap();
    assert!(read_seed(good.to_str().unwrap())
        .unwrap_err()
        .contains("64 hex"));
    let absent = d.join("absent");
    let absent = absent.to_str().unwrap();
    assert!(read_seed(absent)
        .unwrap_err()
        .starts_with(&format!("cannot read key file {absent}:")));
    std::fs::remove_dir_all(&d).unwrap();
}
