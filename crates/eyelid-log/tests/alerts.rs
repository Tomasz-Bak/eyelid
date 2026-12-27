//! End-to-end tests of `eyelid-log alerts`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use eyelid_common::Severity;
use eyelid_logfmt::body::{
    Body, Heartbeat, LogTamper, Notice, NoticeLevel, SegmentStart, TamperOps,
};
use eyelid_logfmt::decoder::Frame;
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::reader::{FrameReader, Item};

mod common;
use common::{alert, tmp_dir, SEC};

fn bodies() -> Vec<Body> {
    vec![
        Body::SegmentStart(SegmentStart {
            timestamp_ns: SEC,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }),
        alert("r_low", Severity::Low, 1000, "low one"),
        Body::Heartbeat(Heartbeat {
            timestamp_ns: 1500 * SEC,
            beat: 1,
        }),
        alert("r_high", Severity::High, 2000, "high one"),
        Body::LogTamper(LogTamper {
            timestamp_ns: 3000 * SEC,
            pid: 9,
            ops: TamperOps::DELETE,
            comm: None,
            path: "/var/log/eyelid/x".into(),
        }),
        Body::Notice(Notice {
            timestamp_ns: 3500 * SEC,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: "dropped".into(),
        }),
        alert("r_crit", Severity::Critical, 4000, "=crit"),
    ]
}

fn write_log(dir: &Path) -> PathBuf {
    let path = dir.join("eyelidd-0000000001.elog");
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    for b in bodies() {
        bytes.extend_from_slice(enc.encode(&b));
    }
    std::fs::write(&path, bytes).unwrap();
    path
}

/// The frame with sequence number `seq` of the log file.
fn frame_at(log: &Path, seq: u64) -> Frame {
    let file = std::fs::File::open(log).unwrap();
    FrameReader::new(file)
        .filter_map(|i| match i.unwrap() {
            Item::Frame(f) => Some(f),
            Item::Anomaly(_) => None,
        })
        .find(|f| f.seq == seq)
        .unwrap()
}

fn alerts(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eyelid-log"))
        .arg("alerts")
        .args(args)
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn rules(out: &str) -> Vec<String> {
    out.lines()
        .map(|l| {
            let at = l.find("\"rule\":\"").unwrap() + 8;
            l[at..l[at..].find('"').unwrap() + at].to_owned()
        })
        .collect()
}

#[test]
fn defaults_export_alerts_and_log_tamper_as_jsonl() {
    let dir = tmp_dir("default");
    let log = write_log(&dir);
    let out = stdout(&alerts(&["--host", "box", log.to_str().unwrap()]));
    assert_eq!(rules(&out), ["r_low", "r_high", "log_tamper", "r_crit"]);
    let link: String = frame_at(&log, 3)
        .link
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let want = format!(
        r#"{{"v":1,"type":"alert","rule":"r_high","severity":"high","time":"1970-01-01T00:33:20.000Z","timestamp_ns":2000000000000,"host":"box","pid":7,"comm":"sh","summary":"high one","details":{{"k":"v"}},"src":{{"segment":1,"seq":3,"link":"{link}"}}}}"#
    );
    assert_eq!(out.lines().nth(1).unwrap(), want);
    let line = out.lines().nth(1).unwrap();
    assert!(line.starts_with("{\"v\":1,\"type\":\"alert\""), "{line}");
    assert!(
        line.contains("\"src\":{\"segment\":1,\"seq\":3,\"link\":\""),
        "{line}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn filters_by_severity_rule_kind_and_time() {
    let dir = tmp_dir("filters");
    let log = write_log(&dir);
    let p = log.to_str().unwrap();
    let run = |args: &[&str]| {
        let mut a = args.to_vec();
        a.push(p);
        rules(&stdout(&alerts(&a)))
    };
    assert_eq!(
        run(&["--min-severity", "high"]),
        ["r_high", "log_tamper", "r_crit"]
    );
    assert_eq!(run(&["--min-severity", "critical"]), ["r_crit"]);
    assert_eq!(
        run(&["--rule", "r_low", "--rule", "r_crit"]),
        ["r_low", "r_crit"]
    );
    assert_eq!(run(&["--kind", "notice"]), ["daemon_notice"]);
    assert_eq!(
        run(&["--kind", "log_tamper", "--kind", "notice"]),
        ["log_tamper", "daemon_notice"]
    );
    assert_eq!(
        run(&["--since", "1500", "--until", "3000"]),
        ["r_high", "log_tamper"]
    );
    assert_eq!(run(&["--since", "1000", "--until", "1000"]), ["r_low"]);
    assert!(run(&["--kind", "anomaly"]).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn anomalies_are_exported_only_when_asked_for() {
    let dir = tmp_dir("anomaly");
    let log = write_log(&dir);
    let bytes = std::fs::read(&log).unwrap();
    std::fs::write(&log, &bytes[..bytes.len() - 7]).unwrap();
    let p = log.to_str().unwrap();
    let plain = alerts(&[p]);
    assert!(!stdout(&plain).contains("log_integrity"));
    let out = stdout(&alerts(&["--kind", "anomaly", p]));
    assert_eq!(rules(&out), ["log_integrity"]);
    assert!(out.contains("\"type\":\"anomaly\""));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn csv_output_and_output_file() {
    let dir = tmp_dir("file");
    let log = write_log(&dir);
    let p = log.to_str().unwrap();
    let target = dir.join("out.csv");
    let t = target.to_str().unwrap();
    let o = alerts(&["--format", "csv", "--host", "box", "-o", t, p]);
    assert!(o.status.success());
    assert!(o.stdout.is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(&format!("eyelid-log: exported 4 notifications to {t}")),
        "{err}"
    );
    let csv = std::fs::read_to_string(&target).unwrap();
    assert_eq!(csv.lines().count(), 5);
    assert!(csv.starts_with(
        "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link\n"
    ));
    let first = csv.lines().nth(1).unwrap();
    let link = eyelid_logfmt::notification::hex(&frame_at(&log, 1).link);
    assert!(
        first.ends_with(&format!(",\"1\",\"1\",\"{link}\"")),
        "{first}"
    );
    assert!(csv.contains(",\"'=crit\","), "formula guard: {csv}");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // An existing file is an error (exit 1) and stays untouched; --force replaces it.
    let o = alerts(&["-o", t, p]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), csv);
    let o = alerts(&["--force", "--host", "box", "-o", t, p]);
    assert!(o.status.success());
    assert_eq!(std::fs::read_to_string(&target).unwrap().lines().count(), 4);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usage_errors_exit_2_and_missing_logs_exit_1() {
    assert_eq!(alerts(&["--format", "xml"]).status.code(), Some(2));
    assert_eq!(alerts(&["--force", "x.elog"]).status.code(), Some(2));
    assert_eq!(alerts(&["/nonexistent/eyelid.elog"]).status.code(), Some(1));
}

#[test]
fn segment_comes_from_the_file_name_until_a_segment_start_says_otherwise() {
    let dir = tmp_dir("segments");
    let start = |segment| {
        Body::SegmentStart(SegmentStart {
            timestamp_ns: SEC,
            segment,
            prev: None,
            prev_unreadable: false,
        })
    };
    // A file whose head (the `SegmentStart`) is gone.
    let headless = |rule: &str| {
        let mut enc = FrameEncoder::new(None);
        let head = enc.encode(&start(1)).len();
        let mut enc = FrameEncoder::new(None);
        let mut all = enc.encode(&start(1)).to_vec();
        all.extend_from_slice(enc.encode(&alert(rule, Severity::High, 10, rule)));
        all.split_off(head)
    };
    // The first file has no `SegmentStart`: the name gives the segment. The second one
    // starts segment 9, whatever its file name says.
    let a = dir.join("eyelidd-0000000007.elog");
    let b = dir.join("eyelidd-0000000008.elog");
    std::fs::write(&a, headless("r_a")).unwrap();
    let mut enc = FrameEncoder::new(None);
    let mut bytes = enc.encode(&start(9)).to_vec();
    bytes.extend_from_slice(enc.encode(&alert("r_b", Severity::High, 11, "b")));
    std::fs::write(&b, bytes).unwrap();
    // A file without `SegmentStart` and without an index in its name must not inherit 9.
    let c = dir.join("plain.elog");
    std::fs::write(&c, headless("r_c")).unwrap();
    let out = stdout(&alerts(&[
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        c.to_str().unwrap(),
    ]));
    let segs: Vec<&str> = out
        .lines()
        .map(|l| {
            let at = l.find("\"src\":{\"segment\":").unwrap() + 17;
            &l[at..l[at..].find(',').unwrap() + at]
        })
        .collect();
    assert_eq!(segs, ["7", "9", "null"], "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}
