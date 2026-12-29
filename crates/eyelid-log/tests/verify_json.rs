//! End-to-end tests of `eyelid-log verify-json`, on lines produced by `eyelid-log alerts`.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use eyelid_common::Severity;
use eyelid_logfmt::body::{
    Body, Boot, Heartbeat, LogTamper, Notice, NoticeLevel, PrevSegment, SealInfo, SegmentStart,
    TamperOps,
};
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::seal::{SealKey, Seed};

mod common;
use common::{alert, tmp_dir, SEC};

const SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const OTHER_HEX: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

/// How the fixture log is sealed: the seed the writer signs with and the seed whose
/// fingerprint the `Boot` declares; `None` writes an unsealed run.
struct Sealing {
    signs_with: &'static str,
    declares: &'static str,
}

const SEALED: Sealing = Sealing {
    signs_with: SEED_HEX,
    declares: SEED_HEX,
};

/// Segment 1: `SegmentStart` (seq 0), `Boot` (1), alert r_low (2), alert r_uni (3, hostile
/// text), `LogTamper` (4), `Notice` (5), `Heartbeat` (6, the seal covering seq 2..=5), then
/// alert r_tail (7, not covered by any seal). All within the first seal epoch.
fn write_log(dir: &Path, sealing: Option<Sealing>) -> PathBuf {
    let path = dir.join("eyelidd-0000000001.elog");
    let (frames, _) = encode_log(sealing);
    std::fs::write(&path, frames.concat()).unwrap();
    path
}

/// The fixture's frames, one byte vector each, and the encoder after the last one.
fn encode_log(sealing: Option<Sealing>) -> (Vec<Vec<u8>>, FrameEncoder) {
    let key = sealing
        .as_ref()
        .map(|s| SealKey::from_seed(&Seed::from_hex(s.signs_with).unwrap()));
    let mut enc = FrameEncoder::new(key);
    let bodies = [
        Body::SegmentStart(SegmentStart {
            timestamp_ns: SEC,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }),
        Body::Boot(Boot {
            timestamp_ns: 2 * SEC,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            taps_loaded: false,
            boot_id: None,
            boot_time_ns: None,
            seal: sealing.as_ref().map(|s| SealInfo {
                run: 1,
                prev_segment: 0,
                epoch_len_s: 900,
                epoch_start_ns: 0,
                fingerprint: Seed::from_hex(s.declares).unwrap().fingerprint(),
            }),
        }),
        alert("r_low", Severity::Low, 10, "low one"),
        alert(
            "r_uni",
            Severity::High,
            11,
            "evil\u{202e}gpj \"q\" \\ \u{1f600}",
        ),
        Body::LogTamper(LogTamper {
            timestamp_ns: 12 * SEC,
            pid: 9,
            ops: TamperOps::DELETE,
            comm: None,
            path: "/var/log/eyelid/x".into(),
        }),
        Body::Notice(Notice {
            timestamp_ns: 13 * SEC,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: "dropped".into(),
        }),
        Body::Heartbeat(Heartbeat {
            timestamp_ns: 14 * SEC,
            beat: 1,
        }),
        alert("r_tail", Severity::Critical, 20, "tail"),
    ];
    let frames = bodies.iter().map(|b| enc.encode(b).to_vec()).collect();
    (frames, enc)
}

fn bin(sub: &str) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_eyelid-log"));
    c.arg(sub);
    c
}

/// The notification lines `alerts` exports for `log`, every kind that has a frame.
fn export_lines(log: &Path, extra: &[&str]) -> Vec<String> {
    let o = bin("alerts")
        .args(["--host", "box", "--kind", "alert", "--kind", "log_tamper"])
        .args(["--kind", "notice"])
        .args(extra)
        .arg(log)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let lines: Vec<String> = String::from_utf8(o.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 5, "{lines:?}");
    lines
}

struct Run {
    code: i32,
    out: Vec<String>,
    err: String,
}

impl Run {
    fn summary(&self) -> &str {
        self.out.last().unwrap()
    }
}

fn run_with(dir: &Path, lines: &[String], log: &Path, extra: &[&str]) -> Run {
    let json = dir.join("in.jsonl");
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(&json, text).unwrap();
    finish(
        bin("verify-json")
            .arg("--json")
            .arg(&json)
            .args(extra)
            .arg(log)
            .output()
            .unwrap(),
    )
}

fn finish(o: Output) -> Run {
    Run {
        code: o.status.code().unwrap(),
        out: String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect(),
        err: String::from_utf8(o.stderr).unwrap(),
    }
}

fn key_file(dir: &Path, hex: &str) -> String {
    let p = dir.join(format!("{}.key", &hex[..4]));
    std::fs::write(&p, format!("{hex}\n")).unwrap();
    p.to_str().unwrap().to_owned()
}

#[test]
fn every_frame_kind_verifies_against_an_unsealed_log() {
    let dir = tmp_dir("vj-ok");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 0, "{:?} {}", r.out, r.err);
    assert_eq!(
        r.out[..5],
        [
            "line 1: verified (seal unsealed)",
            "line 2: verified (seal unsealed)",
            "line 3: verified (seal unsealed)",
            "line 4: verified (seal unsealed)",
            "line 5: verified (seal not yet covered)",
        ]
    );
    assert!(
        r.summary().starts_with("lines 5 verified 5 mismatch 0 not_found 0 invalid 0 unverifiable 0 seal_failed 0 result ok"),
        "{}",
        r.summary()
    );
    assert!(r.summary().contains("host is not covered by the log"));
    assert!(r.err.is_empty(), "{}", r.err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sealed_log_is_checked_with_the_key_file() {
    let dir = tmp_dir("vj-sealed");
    let log = write_log(&dir, Some(SEALED));
    let lines = export_lines(&log, &[]);

    // Without a key the seal exists but cannot be checked.
    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.out[0], "line 1: verified (seal unchecked)");

    let key = key_file(&dir, SEED_HEX);
    let r = run_with(&dir, &lines, &log, &["--key-file", &key]);
    assert_eq!(r.code, 0, "{:?} {}", r.out, r.err);
    for (i, line) in r.out[..4].iter().enumerate() {
        assert_eq!(*line, format!("line {}: verified (seal valid)", i + 1));
    }
    assert_eq!(r.out[4], "line 5: verified (seal not yet covered)");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_forged_seal_fails_the_lines_it_covers() {
    let dir = tmp_dir("vj-badseal");
    // Declares the fixture seed but signs with another key.
    let log = write_log(
        &dir,
        Some(Sealing {
            signs_with: OTHER_HEX,
            declares: SEED_HEX,
        }),
    );
    let lines = export_lines(&log, &[]);
    let key = key_file(&dir, SEED_HEX);
    let r = run_with(&dir, &lines, &log, &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(r.out[0].starts_with("line 1: SEAL INVALID"), "{:?}", r.out);
    assert!(r.out[3].starts_with("line 4: SEAL INVALID"), "{:?}", r.out);
    assert_eq!(r.out[4], "line 5: verified (seal not yet covered)");
    assert!(
        r.summary().contains("seal_failed 4 result failed"),
        "{}",
        r.summary()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn edited_fields_are_mismatches_naming_the_path() {
    let dir = tmp_dir("vj-mismatch");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let link = lines[0]
        .split("\"link\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    assert!(lines[0].contains("\"seq\":2,"), "{}", lines[0]);

    let case = |from: &str, to: &str| {
        assert!(lines[0].contains(from), "{from} not in {}", lines[0]);
        let mut edited = lines.clone();
        edited[0] = lines[0].replacen(from, to, 1);
        run_with(&dir, &edited, &log, &[])
    };
    let expect = |r: &Run, line: &str| {
        assert_eq!(r.out[0], line, "{:?}", r.out);
        assert_eq!(r.code, 1);
        assert_eq!(&r.out[1][..], "line 2: verified (seal unsealed)");
    };

    expect(&case("low one", "low two"), "line 1: MISMATCH summary");
    expect(&case("\"low\"", "\"high\""), "line 1: MISMATCH severity");
    expect(
        &case("\"k\":\"v\"", "\"k\":\"w\""),
        "line 1: MISMATCH details.k",
    );
    expect(
        &case("\"k\":\"v\"", "\"k\":\"v\",\"x\":\"y\""),
        "line 1: MISMATCH details.x",
    );
    expect(&case("\"seq\":2", "\"seq\":3"), "line 1: MISMATCH src.seq");
    expect(
        &case("\"segment\":1", "\"segment\":2"),
        "line 1: MISMATCH src.segment",
    );
    expect(&case("\"pid\":7", "\"pid\":8"), "line 1: MISMATCH pid");
    expect(
        &case("\"type\":\"alert\"", "\"type\":\"notice\""),
        "line 1: MISMATCH type",
    );
    expect(
        &case(",\"src\":{", ",\"extra\":1,\"src\":{"),
        "line 1: MISMATCH extra",
    );
    // The link of another frame: that frame is a different notification.
    let other = lines[1]
        .split("\"link\":\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    expect(&case(&link, other), "line 1: MISMATCH rule");

    // A link in no frame of the log.
    let r = case(&link, &"0".repeat(32));
    assert_eq!(r.out[0], "line 1: not found");
    assert_eq!(r.code, 1);
    assert!(r.summary().contains("not_found 1"), "{}", r.summary());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_forwarded_notice_severity_and_category_are_checked_against_the_frame() {
    let dir = tmp_dir("vj-notice");
    let log = write_log(&dir, None);
    let lines: Vec<String> = export_lines(&log, &[])
        .into_iter()
        .filter(|l| l.contains("\"type\":\"notice\""))
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("\"severity\":\"medium\""), "{}", lines[0]);
    assert!(
        lines[0].contains("\"details\":{\"category\":\"general\"}"),
        "{}",
        lines[0]
    );
    let run = |from: &str, to: &str| {
        let edited = [lines[0].replacen(from, to, 1)];
        run_with(&dir, &edited, &log, &[])
    };
    assert_eq!(
        run("\"medium\"", "\"low\"").out[0],
        "line 1: MISMATCH severity"
    );
    assert_eq!(
        run("\"general\"", "\"seal\"").out[0],
        "line 1: MISMATCH details.category"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_link_of_a_non_notification_frame_is_a_mismatch() {
    use eyelid_logfmt::reader::{FrameReader, Item};
    let dir = tmp_dir("vj-nonnotif");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let boot = FrameReader::new(std::fs::File::open(&log).unwrap())
        .filter_map(|i| match i.unwrap() {
            Item::Frame(f) if f.seq == 1 => Some(f),
            _ => None,
        })
        .next()
        .unwrap();
    let old = lines[0].split("\"link\":\"").nth(1).unwrap()[..32].to_owned();
    let mut edited = lines.clone();
    edited[0] = lines[0].replacen(&old, &eyelid_logfmt::notification::hex(&boot.link), 1);
    let r = run_with(&dir, &edited, &log, &[]);
    assert!(
        r.out[0].starts_with("line 1: MISMATCH src.link"),
        "{:?}",
        r.out
    );
    assert_eq!(r.code, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn key_order_number_spelling_host_and_unknown_segment_do_not_matter() {
    let dir = tmp_dir("vj-equiv");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let mut edited = lines.clone();

    // Reordered members: `src` first, then the rest.
    let at = lines[0].find(",\"src\":").unwrap();
    let src = &lines[0][at + 7..lines[0].len() - 1];
    edited[0] = format!("{{\"src\":{src},{}}}", &lines[0][1..at]);
    // Numbers spelled differently but equal; another host; no segment.
    edited[1] = lines[1]
        .replacen("\"pid\":7", "\"pid\":7.0", 1)
        .replacen("\"v\":1", "\"v\":1e0", 1)
        .replacen("\"host\":\"box\"", "\"host\":\"elsewhere\"", 1)
        .replacen("\"segment\":1", "\"segment\":null", 1);
    // Whitespace around and between tokens.
    edited[2] = format!("  {}  ", lines[2].replacen(",\"pid\"", " , \"pid\"", 1));

    let r = run_with(&dir, &edited, &log, &[]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.out[0], "line 1: verified (seal unsealed)");
    assert_eq!(r.out[1], "line 2: verified (seal unsealed)");
    assert_eq!(r.out[2], "line 3: verified (seal unsealed)");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn terminal_safe_escaped_lines_verify() {
    let dir = tmp_dir("vj-safe");
    let log = write_log(&dir, None);
    let mut lines = export_lines(&log, &[]);
    assert!(lines[1].contains('\u{202e}'));
    let safe = eyelid_log::export::json_terminal_safe(&lines[1]).into_owned();
    assert!(
        safe.contains("\\u202e") && !safe.contains('\u{202e}'),
        "{safe}"
    );
    lines[1] = safe;
    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.out[1], "line 2: verified (seal unsealed)");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn anomaly_lines_are_unverifiable_and_fail_only_with_strict() {
    let dir = tmp_dir("vj-anomaly");
    let log = write_log(&dir, None);
    let torn = dir.join("torn.elog");
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&torn, &bytes[..bytes.len() - 7]).unwrap();
    let o = bin("alerts")
        .args(["--kind", "anomaly", "--host", "box"])
        .arg(&torn)
        .output()
        .unwrap();
    let anomaly = String::from_utf8(o.stdout).unwrap();
    assert!(anomaly.contains("\"type\":\"anomaly\"") && anomaly.contains("\"src\":null"));
    let mut lines = export_lines(&log, &[]);
    lines.insert(2, anomaly.trim_end().to_owned());

    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.out[2], "line 3: unverifiable (src is null)");
    assert!(r.summary().contains("verified 5") && r.summary().contains("unverifiable 1"));

    // Alone, so that nothing else (an unsealed log) fails under --strict.
    let r = run_with(&dir, &lines[2..3], &log, &["--strict"]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert_eq!(r.out[0], "line 1: unverifiable (src is null)");
    assert!(
        r.summary()
            .contains("unverifiable 1 seal_failed 0 result failed"),
        "{}",
        r.summary()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_lines_are_invalid_with_a_reason() {
    let dir = tmp_dir("vj-invalid");
    let log = write_log(&dir, None);
    let good = export_lines(&log, &[]);
    let v2 = good[0].replacen("\"v\":1", "\"v\":2", 1);
    let dup = good[0].replacen(
        "\"rule\":\"r_low\"",
        "\"rule\":\"r_low\",\"rule\":\"r_low\"",
        1,
    );
    let no_summary = good[0].replacen("\"summary\":\"low one\",", "", 1);
    let bad_link = good[0].replacen("\"link\":\"", "\"link\":\"A", 1);
    let bad_details = good[0].replacen("\"k\":\"v\"", "\"k\":1", 1);
    let lines: Vec<String> = [
        "{not json".to_owned(),
        String::new(),
        "[]".to_owned(),
        format!("{} trailing", good[0]),
        v2,
        dup,
        no_summary,
        bad_link,
        bad_details,
        good[1].clone(),
    ]
    .into();
    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 1);
    let want = [
        "line 1: invalid: not valid JSON",
        "line 2: invalid: empty line",
        "line 3: invalid: not a JSON object",
        "line 4: invalid: not valid JSON",
        "line 5: invalid: unsupported schema version 2 (expected 1)",
        "line 6: invalid: not valid JSON: duplicate",
        "line 7: invalid: missing field summary",
        "line 8: invalid: src.link is not 32 lowercase hex characters",
        "line 9: invalid: field details has a value that is not a string",
        "line 10: verified (seal unsealed)",
    ];
    for (got, want) in r.out.iter().zip(want) {
        assert!(got.starts_with(want), "{got:?} vs {want:?}");
    }
    assert!(
        r.summary()
            .contains("verified 1 mismatch 0 not_found 0 invalid 9"),
        "{}",
        r.summary()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn overlong_lines_are_invalid_and_do_not_derail_the_next_one() {
    let dir = tmp_dir("vj-long");
    let log = write_log(&dir, None);
    let good = export_lines(&log, &[]);
    let lines = vec!["x".repeat((1 << 20) + 5), good[0].clone()];
    let r = run_with(&dir, &lines, &log, &[]);
    assert!(r.out[0].starts_with("line 1: invalid: line longer than 1048576 bytes"));
    assert_eq!(r.out[1], "line 2: verified (seal unsealed)");
    assert_eq!(r.code, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn log_damage_is_warned_about_and_missing_frames_are_not_found() {
    let dir = tmp_dir("vj-torn");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&log, &bytes[..bytes.len() - 7]).unwrap();
    let r = run_with(&dir, &lines, &log, &[]);
    assert_eq!(r.code, 1);
    assert_eq!(r.out[0], "line 1: verified (seal unsealed)");
    assert_eq!(r.out[4], "line 5: not found");
    assert!(
        r.err.contains("integrity anomalies") && r.err.contains("run eyelid-log verify"),
        "{}",
        r.err
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lines_can_come_from_stdin() {
    let dir = tmp_dir("vj-stdin");
    let log = write_log(&dir, None);
    let lines = export_lines(&log, &[]);
    let mut child = bin("verify-json")
        .args(["--json", "-"])
        .arg(&log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for l in &lines {
        writeln!(stdin, "{l}").unwrap();
    }
    drop(stdin);
    let r = finish(child.wait_with_output().unwrap());
    assert_eq!(r.code, 0, "{:?} {}", r.out, r.err);
    assert!(r.summary().starts_with("lines 5 verified 5"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usage_and_input_errors() {
    let dir = tmp_dir("vj-usage");
    let log = write_log(&dir, None);
    let code = |args: &[&str]| {
        bin("verify-json")
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(code(&[]), Some(2), "--json is required");
    let log = log.to_str().unwrap();
    assert_eq!(code(&["--json", "-", "--key-file", "-", log]), Some(2));
    assert_eq!(code(&["--json", "-", "-"]), Some(2));
    assert_eq!(code(&["--json", "x.jsonl", "--pid", "1", log]), Some(2));
    assert_eq!(code(&["--json", "/nonexistent/in.jsonl", log]), Some(1));
    // Other subcommands do not take --json.
    let o = bin("verify").args(["--json", "x", log]).output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A segment-start body of segment `segment` continuing `prev` (`(segment, link, seq)`).
fn start(segment: u64, prev: Option<(u64, [u8; 16], u64)>) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: 30 * SEC,
        segment,
        prev: prev.map(|(segment, link, seq)| PrevSegment {
            segment,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })
}

fn heartbeat() -> Body {
    Body::Heartbeat(Heartbeat {
        timestamp_ns: 31 * SEC,
        beat: 2,
    })
}

fn write_segment(dir: &Path, index: u64, frames: &[Vec<u8>]) {
    std::fs::write(
        dir.join(format!("eyelidd-{index:010}.elog")),
        frames.concat(),
    )
    .unwrap();
}

/// The lines `alerts` exports for the log directory `dir`, filtered to `rule`.
fn lines_of(dir: &Path, rule: &str) -> Vec<String> {
    let o = bin("alerts")
        .args(["--host", "box", "--rule", rule])
        .arg(dir)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let lines: Vec<String> = String::from_utf8(o.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    lines
}

fn run_dir(dir: &Path, lines: &[String], extra: &[&str]) -> Run {
    run_with(dir, lines, dir, extra)
}

#[test]
fn an_edited_frame_with_its_old_link_is_not_covered_by_the_later_seal() {
    let dir = tmp_dir("vj-forge-edit");
    let (mut frames, _) = encode_log(Some(SEALED));
    // Rewrite the summary of r_low in place (same length), keeping the stored link.
    let at = frames[2].windows(7).position(|w| w == b"low one").unwrap();
    frames[2][at..at + 7].copy_from_slice(b"low two");
    write_segment(&dir, 1, &frames);
    let key = key_file(&dir, SEED_HEX);

    let lines = lines_of(&dir, "r_low");
    assert!(lines[0].contains("low two"));
    let r = run_dir(&dir, &lines, &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL CHAIN BROKEN"),
        "{:?}",
        r.out
    );
    assert!(
        r.summary().contains("seal_failed 1 result failed"),
        "{}",
        r.summary()
    );

    // The frames after the edit are linked again and keep their coverage.
    let lines = lines_of(&dir, "r_uni");
    let r = run_dir(&dir, &lines, &["--key-file", &key]);
    assert_eq!(r.code, 0, "{:?}", r.out);
    assert_eq!(r.out[0], "line 1: verified (seal valid)");

    // An edit between a frame and its seal breaks every frame waiting for it.
    let (mut frames, _) = encode_log(Some(SEALED));
    let at = frames[5].windows(7).position(|w| w == b"dropped").unwrap();
    frames[5][at..at + 7].copy_from_slice(b"droppeD");
    write_segment(&dir, 1, &frames);
    let lines = lines_of(&dir, "r_uni");
    let r = run_dir(&dir, &lines, &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL CHAIN BROKEN"),
        "{:?}",
        r.out
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_intact_copy_of_a_link_wins_over_an_edited_one() {
    let dir = tmp_dir("vj-forge-dup");
    let (mut forged, _) = encode_log(Some(SEALED));
    let at = forged[2].windows(7).position(|w| w == b"low one").unwrap();
    forged[2][at..at + 7].copy_from_slice(b"low two");
    let (intact, _) = encode_log(Some(SEALED));
    write_segment(&dir, 1, &forged);
    write_segment(&dir, 2, &intact);
    let key = key_file(&dir, SEED_HEX);

    // The edited text is not what the intact copy says, wherever the edited copy sits.
    let forged_line = {
        let single = tmp_dir("vj-forge-dup-single");
        write_segment(&single, 1, &forged);
        let l = lines_of(&single, "r_low");
        let _ = std::fs::remove_dir_all(&single);
        l
    };
    let r = run_dir(&dir, &forged_line, &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert_eq!(r.out[0], "line 1: MISMATCH summary");

    // The original text is vouched for by the intact copy.
    let genuine = {
        let single = tmp_dir("vj-forge-dup-genuine");
        write_segment(&single, 1, &intact);
        let l = lines_of(&single, "r_low");
        let _ = std::fs::remove_dir_all(&single);
        l
    };
    let r = run_dir(&dir, &genuine, &["--key-file", &key]);
    assert_eq!(r.out[0], "line 1: verified (seal valid)", "{:?}", r.out);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_frame_appended_to_a_crashed_segment_is_not_covered_by_the_next_segment() {
    let dir = tmp_dir("vj-forge-append");
    let (mut frames, mut enc) = encode_log(Some(SEALED));
    let (tail_link, tail_seq) = enc.state();
    // Next segment, as the daemon would write it after the crash.
    let next = vec![
        enc.encode(&start(2, Some((1, tail_link, tail_seq))))
            .to_vec(),
        enc.encode(&heartbeat()).to_vec(),
    ];
    write_segment(&dir, 2, &next);
    let key = key_file(&dir, SEED_HEX);

    // Without the forgery the tail frame is covered by the next segment's seal.
    write_segment(&dir, 1, &frames);
    let r = run_dir(&dir, &lines_of(&dir, "r_tail"), &["--key-file", &key]);
    assert_eq!(
        r.out[0], "line 1: verified (seal valid)",
        "{:?} {}",
        r.out, r.err
    );
    assert_eq!(r.code, 0);

    // A correctly linked frame appended after the tail: the chain it extends is not the one the
    // next segment continues.
    let (_, mut enc) = encode_log(Some(SEALED));
    frames.push(
        enc.encode(&alert("r_forged", Severity::Critical, 25, "forged"))
            .to_vec(),
    );
    write_segment(&dir, 1, &frames);
    let r = run_dir(&dir, &lines_of(&dir, "r_forged"), &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL NOT COVERED"),
        "{:?}",
        r.out
    );
    // The genuine tail frame loses its coverage too: its successor is not the next segment.
    let r = run_dir(&dir, &lines_of(&dir, "r_tail"), &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL NOT COVERED"),
        "{:?}",
        r.out
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_segment_that_does_not_continue_the_previous_one_covers_nothing_before_it() {
    let dir = tmp_dir("vj-forge-gap");
    let (frames, _) = encode_log(Some(SEALED));
    write_segment(&dir, 1, &frames);
    let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&Seed::from_hex(SEED_HEX).unwrap())));
    let next = vec![
        enc.encode(&start(2, None)).to_vec(),
        enc.encode(&heartbeat()).to_vec(),
    ];
    write_segment(&dir, 2, &next);
    let key = key_file(&dir, SEED_HEX);
    let r = run_dir(&dir, &lines_of(&dir, "r_tail"), &["--key-file", &key]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL NOT COVERED"),
        "{:?}",
        r.out
    );
    // Frames sealed inside their own segment are unaffected.
    let r = run_dir(&dir, &lines_of(&dir, "r_low"), &["--key-file", &key]);
    assert_eq!(r.out[0], "line 1: verified (seal valid)");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stripped_seal_in_a_sealed_run_fails() {
    let dir = tmp_dir("vj-forge-strip");
    let (frames, enc) = encode_log(Some(SEALED));
    let (tail_link, tail_seq) = enc.state();
    write_segment(&dir, 1, &frames);
    // The attacker continues the chain without a key: a forged alert and an unsealed heartbeat.
    let mut plain = FrameEncoder::new(None);
    let next = vec![
        plain
            .encode(&start(2, Some((1, tail_link, tail_seq))))
            .to_vec(),
        plain
            .encode(&alert("r_forged", Severity::Critical, 25, "forged"))
            .to_vec(),
        plain.encode(&heartbeat()).to_vec(),
    ];
    write_segment(&dir, 2, &next);
    let key = key_file(&dir, SEED_HEX);
    for rule in ["r_forged", "r_tail"] {
        let r = run_dir(&dir, &lines_of(&dir, rule), &["--key-file", &key]);
        assert_eq!(r.code, 1, "{rule}: {:?}", r.out);
        assert!(
            r.out[0].starts_with("line 1: SEAL STRIPPED"),
            "{rule}: {:?}",
            r.out
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn strict_and_key_files_tighten_what_counts_as_verified() {
    let dir = tmp_dir("vj-strict");
    let unsealed = write_log(&dir, None);
    let lines = export_lines(&unsealed, &[]);
    let r = run_with(&dir, &lines, &unsealed, &["--strict"]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert!(
        r.out[0].starts_with("line 1: SEAL UNSEALED (--strict)"),
        "{:?}",
        r.out
    );
    assert!(
        r.out[4].starts_with("line 5: SEAL NOT YET COVERED (--strict)"),
        "{:?}",
        r.out
    );

    let sealed_dir = tmp_dir("vj-strict-sealed");
    let sealed = write_log(&sealed_dir, Some(SEALED));
    let lines = export_lines(&sealed, &[]);
    let r = run_with(&sealed_dir, &lines, &sealed, &["--strict"]);
    assert_eq!(r.code, 1);
    assert!(
        r.out[0].starts_with("line 1: SEAL UNCHECKED (--strict)"),
        "{:?}",
        r.out
    );

    // A key file that does not verify the seals: unchecked is a failure even without --strict.
    let wrong = key_file(&sealed_dir, OTHER_HEX);
    let r = run_with(&sealed_dir, &lines, &sealed, &["--key-file", &wrong]);
    assert_eq!(r.code, 1, "{:?}", r.out);
    assert_eq!(
        r.out[0],
        "line 1: SEAL UNCHECKED (the seal does not verify with the given key files)"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sealed_dir);
}
