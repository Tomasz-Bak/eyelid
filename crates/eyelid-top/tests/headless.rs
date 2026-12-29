//! `--snapshot` and `--export-alerts` on a fixture log written with the log encoder.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use eyelid_common::{
    Alert, DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory, ProcessEvent, Severity,
    TelemetryRecord,
};
use eyelid_logfmt::body::{Body, Boot, SegmentStart};
use eyelid_logfmt::encoder::FrameEncoder;

const SEC: u64 = 1_000_000_000;
const T0: u64 = 1_700_000_000;

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-top-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn alert(t: u64, rule: &str, sev: Severity, key: Option<&str>) -> Body {
    Body::Alert(Alert {
        timestamp_ns: (T0 + t) * SEC,
        rule: rule.into(),
        severity: sev,
        pid: Some(7),
        comm: Some("sh".into()),
        summary: format!("{rule} fired"),
        details: key
            .map(|k| vec![("key".to_string(), k.to_string())])
            .unwrap_or_default(),
    })
}

fn usb(key: &str, model: &str) -> DeviceItem {
    DeviceItem::new(DeviceClass::Usb, key, vec![("model".into(), model.into())])
}

fn seg(n: u64, t: u64) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: (T0 + t) * SEC,
        segment: n,
        prev: None,
        prev_unreadable: false,
    })
}

/// Kernel boot ids of two system boots.
const BOOT_A: &str = "5d1e8a3c-0000-4000-8000-00000000000a";
const BOOT_B: &str = "5d1e8a3c-0000-4000-8000-00000000000b";

/// A daemon start at `t` during the system boot `boot_id`.
fn boot(t: u64, boot_id: &str) -> Body {
    Body::Boot(Boot {
        timestamp_ns: (T0 + t) * SEC,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: Some(boot_id.into()),
        boot_time_ns: None,
        seal: None,
    })
}

fn write(dir: &Path, n: u64, bodies: &[Body]) -> PathBuf {
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    for b in bodies {
        bytes.extend_from_slice(enc.encode(b));
    }
    let path = dir.join(format!("eyelidd-{n:010}.elog"));
    std::fs::write(&path, bytes).unwrap();
    path
}

/// Segment 1: a run of an earlier system boot. Segment 2: the current run with alerts, a USB
/// inventory and an added PCI device, then a process.
fn fixture(dir: &Path) -> PathBuf {
    write(
        dir,
        1,
        &[
            seg(1, 0),
            boot(0, BOOT_A),
            alert(1, "old_run_rule", Severity::Low, None),
        ],
    );
    let items = vec![usb("a:b:c", "Receiver")];
    write(
        dir,
        2,
        &[
            seg(2, 100),
            boot(100, BOOT_B),
            alert(101, "early_rule", Severity::Medium, None),
            Body::HwInventory(HwInventory {
                timestamp_ns: (T0 + 102) * SEC,
                class: DeviceClass::Usb,
                part: 1,
                parts: 1,
                digest: eyelid_hw::digest::class_digest(&items),
                items,
            }),
            alert(103, "usb_unknown", Severity::High, Some("a:b:c")),
            Body::DeviceEvent(DeviceEvent {
                timestamp_ns: (T0 + 104) * SEC,
                action: DeviceAction::Add,
                class: DeviceClass::Pci,
                devpath: "/devices/pci0000:00/0000:00:02.0".into(),
                item: Some(DeviceItem::new(
                    DeviceClass::Pci,
                    "0000:00:02.0",
                    vec![
                        // Unassigned ids: the name is short with any pci.ids.
                        ("vendor".into(), "fff0".into()),
                        ("device".into(), "0001".into()),
                        ("class".into(), "030000".into()),
                        ("driver".into(), "i915".into()),
                    ],
                )),
            }),
            Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
                pid: 7,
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
                timestamp_ns: (T0 + 105) * SEC,
            })),
            alert(106, "late_rule", Severity::Critical, None),
        ],
    )
}

fn top(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_eyelid-top"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn snapshot_of_each_tab_fills_the_requested_size() {
    let dir = tmp_dir("snap");
    let log = fixture(&dir);
    let log = log.to_str().unwrap();
    let none = dir.join("no-baseline.toml");
    let base = ["--baseline", none.to_str().unwrap()];

    let out = ok(&top(
        &[&base[..], &["--snapshot", "120x35:hardware", log]].concat()
    ));
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 35);
    assert!(lines.iter().all(|l| l.chars().count() <= 120));
    assert!(lines[0].contains("eyelid-top") && lines[0].contains("LIVE"));
    assert!(out.contains("1 Alerts") && out.contains("2 Hardware"));
    assert!(out.contains("missing"), "baseline file state: {out}");
    let usb = lines.iter().find(|l| l.starts_with("usb")).unwrap();
    assert!(usb.contains("verified"), "{usb}");
    // The PCI device is not in the selected (usb) class: it shows in the device events pane.
    let events = lines
        .iter()
        .position(|l| l.contains("TIME UTC") && l.contains("ACTION"))
        .unwrap_or_else(|| panic!("no device events pane: {out}"));
    assert!(
        lines[events + 1..]
            .iter()
            .any(|l| l.contains("0000:00:02.0") && l.contains("[fff0:0001] (i915)")),
        "{out}"
    );
    for tab in [
        "alerts",
        "hardware",
        "processes",
        "connections",
        "dns",
        "events",
    ] {
        let spec = format!("120x35:{tab}");
        let out = ok(&top(&[&base[..], &["--snapshot", &spec, log]].concat()));
        assert_eq!(out.lines().count(), 35, "{tab}");
        assert!(out.lines().all(|l| l.chars().count() <= 120), "{tab}");
    }

    let alerts = ok(&top(&[&base[..], &["--snapshot", "100x30", log]].concat()));
    for rule in ["early_rule", "usb_unknown", "late_rule"] {
        assert!(alerts.contains(rule), "{alerts}");
    }
    let procs = ok(&top(
        &[&base[..], &["--snapshot", "100x30:processes", log]].concat()
    ));
    assert!(procs.contains("worker"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_backfills_the_current_boot_only() {
    let dir = tmp_dir("hist");
    let log = fixture(&dir);
    let log = log.to_str().unwrap();
    // Replay nothing: the alerts exist only in the history.
    let with = ok(&top(&["--replay-mb", "0", "--snapshot", "100x30", log]));
    for rule in ["early_rule", "usb_unknown", "late_rule"] {
        assert!(with.contains(rule), "{with}");
    }
    assert!(
        !with.contains("old_run_rule"),
        "run of an earlier system boot: {with}"
    );
    let without = ok(&top(&[
        "--replay-mb",
        "0",
        "--no-history",
        "--snapshot",
        "100x30",
        log,
    ]));
    assert!(!without.contains("early_rule"), "{without}");
    // The hardware state comes from the history too.
    let hw = ok(&top(&[
        "--replay-mb",
        "0",
        "--snapshot",
        "120x35:hardware",
        log,
    ]));
    assert!(
        hw.lines()
            .any(|l| l.starts_with("usb") && l.contains("verified")),
        "{hw}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_alerts_writes_jsonl_and_csv_oldest_first() {
    let dir = tmp_dir("export");
    let log = fixture(&dir);
    let log = log.to_str().unwrap();
    let json = dir.join("a.jsonl");
    let o = top(&[
        "--replay-mb",
        "0",
        "--export-alerts",
        json.to_str().unwrap(),
        log,
    ]);
    ok(&o);
    assert!(String::from_utf8_lossy(&o.stderr).contains("eyelid-top: exported 3 alerts to"));
    let text = std::fs::read_to_string(&json).unwrap();
    let rules: Vec<&str> = text
        .lines()
        .map(|l| {
            let at = l.find("\"rule\":\"").unwrap() + 8;
            &l[at..at + l[at..].find('"').unwrap()]
        })
        .collect();
    assert_eq!(rules, ["early_rule", "usb_unknown", "late_rule"]);
    assert!(text
        .lines()
        .next()
        .unwrap()
        .starts_with("{\"v\":1,\"type\":\"alert\""));
    // Live and backfilled alerts alike say which segment frame they come from.
    for line in text.lines() {
        let v = eyelid_logfmt::json::parse(line).unwrap();
        let src = v.get("src").unwrap();
        assert!(
            src.get("segment").and_then(|s| s.as_u64()).is_some(),
            "{line}"
        );
        assert_eq!(
            src.get("link").and_then(|l| l.as_str()).map(str::len),
            Some(32)
        );
    }

    let csv = dir.join("a.csv");
    ok(&top(&["--export-alerts", csv.to_str().unwrap(), log]));
    let text = std::fs::read_to_string(&csv).unwrap();
    assert!(text.starts_with(
        "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link\n"
    ));
    assert_eq!(text.lines().count(), 4);
    let rules: Vec<&str> = text
        .lines()
        .skip(1)
        .map(|l| l.split(',').nth(4).unwrap().trim_matches('"'))
        .collect();
    assert_eq!(rules, ["early_rule", "usb_unknown", "late_rule"]);

    // `--format` wins over the extension.
    let forced = dir.join("b.csv");
    ok(&top(&[
        "--export-alerts",
        forced.to_str().unwrap(),
        "--format",
        "jsonl",
        log,
    ]));
    assert!(std::fs::read_to_string(&forced).unwrap().starts_with('{'));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_refuses_to_replace_without_force() {
    let dir = tmp_dir("force");
    let log = fixture(&dir);
    let log = log.to_str().unwrap();
    let f = dir.join("a.jsonl");
    std::fs::write(&f, "precious").unwrap();
    let o = top(&["--export-alerts", f.to_str().unwrap(), log]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("exists"));
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "precious");
    ok(&top(&[
        "--export-alerts",
        f.to_str().unwrap(),
        "--force",
        log,
    ]));
    assert!(std::fs::read_to_string(&f).unwrap().contains("early_rule"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn usage_errors_exit_2_and_help_prints_the_options() {
    assert_eq!(top(&["--snapshot", "bad"]).status.code(), Some(2));
    let help = ok(&top(&["--help"]));
    for opt in [
        "--history-mb",
        "--no-history",
        "--baseline",
        "--snapshot",
        "--export-alerts",
        "--force",
    ] {
        assert!(help.contains(opt), "{opt}");
    }
    assert_eq!(
        top(&["/nonexistent/x.elog", "--snapshot", "80x24"])
            .status
            .code(),
        Some(1)
    );
}

fn inventory(t: u64, items: Vec<DeviceItem>) -> Body {
    Body::HwInventory(HwInventory {
        timestamp_ns: (T0 + t) * SEC,
        class: DeviceClass::Usb,
        part: 1,
        parts: 1,
        digest: eyelid_hw::digest::class_digest(&items),
        items,
    })
}

#[test]
fn daemon_restarts_within_a_boot_keep_the_earlier_runs() {
    let dir = tmp_dir("restart");
    write(
        &dir,
        1,
        &[
            seg(1, 0),
            boot(0, BOOT_A),
            alert(1, "other_boot_rule", Severity::Low, None),
        ],
    );
    write(
        &dir,
        2,
        &[
            seg(2, 100),
            boot(100, BOOT_B),
            inventory(101, vec![usb("a:b:c", "Receiver"), usb("d:e:f", "Dongle")]),
            alert(102, "before_restart_rule", Severity::Medium, None),
        ],
    );
    // The daemon restarts (rules update, development): same kernel boot, new run, and its
    // start-up inventory no longer lists the dongle.
    let log = write(
        &dir,
        3,
        &[
            seg(3, 200),
            boot(200, BOOT_B),
            inventory(201, vec![usb("a:b:c", "Receiver")]),
            alert(202, "after_restart_rule", Severity::Medium, None),
        ],
    );
    let log = log.to_str().unwrap();
    let alerts = ok(&top(&["--replay-mb", "0", "--snapshot", "100x30", log]));
    for rule in ["before_restart_rule", "after_restart_rule"] {
        assert!(alerts.contains(rule), "{rule}: {alerts}");
    }
    assert!(!alerts.contains("other_boot_rule"), "{alerts}");
    assert!(!alerts.contains("history truncated"), "{alerts}");

    let none = dir.join("no-baseline.toml");
    let hw = ok(&top(&[
        "--baseline",
        none.to_str().unwrap(),
        "--replay-mb",
        "0",
        "--snapshot",
        "140x35:hardware",
        log,
    ]));
    let lines: Vec<&str> = hw.lines().collect();
    let events = lines
        .iter()
        .position(|l| l.contains("TIME UTC") && l.contains("ACTION"))
        .unwrap_or_else(|| panic!("{hw}"));
    // The device seen before the restart is listed as gone, not forgotten.
    assert!(
        lines[..events]
            .iter()
            .any(|l| l.contains("d:e:f") && l.contains("Dongle") && l.contains("REMOVED")),
        "{hw}"
    );
    let usb = lines.iter().find(|l| l.starts_with("usb")).unwrap();
    assert_eq!(
        usb.split_whitespace().take(6).collect::<Vec<_>>(),
        ["usb", "1", "-", "-", "-", "1"],
        "1 present, 1 gone: {usb}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_says_when_the_history_was_truncated() {
    let dir = tmp_dir("trunc");
    // One run over two segments: a byte budget of zero keeps only the newest.
    write(
        &dir,
        1,
        &[
            seg(1, 0),
            boot(0, BOOT_A),
            alert(1, "first_rule", Severity::Low, None),
        ],
    );
    let log = write(
        &dir,
        2,
        &[seg(2, 10), alert(11, "second_rule", Severity::Low, None)],
    );
    let out = dir.join("o.jsonl");
    let o = top(&[
        "--replay-mb",
        "0",
        "--history-mb",
        "0",
        "--export-alerts",
        out.to_str().unwrap(),
        log.to_str().unwrap(),
    ]);
    ok(&o);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("exported 1 alerts") && err.contains("history truncated;"),
        "{err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn headless_stdin_reads_to_the_end_of_a_slow_pipe() {
    use std::io::Write;
    use std::process::Stdio;
    let dir = tmp_dir("pipe");
    let log = fixture(&dir);
    let bytes = std::fs::read(&log).unwrap();
    let out = dir.join("o.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_eyelid-top"))
        .args(["--export-alerts", out.to_str().unwrap(), "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (first, rest) = bytes.split_at(bytes.len() / 2);
    stdin.write_all(first).unwrap();
    stdin.flush().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    stdin.write_all(rest).unwrap();
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let text = std::fs::read_to_string(&out).unwrap();
    assert_eq!(text.lines().count(), 3, "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
