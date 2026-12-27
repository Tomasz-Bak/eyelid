use super::*;
use eyelid_common::Alert;
use eyelid_logfmt::body::{Body, Heartbeat, Notice, NoticeLevel, SegmentStart};
use eyelid_logfmt::encoder::FrameEncoder;

fn args(a: &[&str]) -> Result<Cli, String> {
    parse_args(a.iter().map(|s| s.to_string()))
}

fn alert(sev: Severity, summary: &str) -> Body {
    Body::Alert(Alert {
        timestamp_ns: 1_000_000_000,
        rule: "hash_mismatch".into(),
        severity: sev,
        pid: Some(1),
        comm: Some("x".into()),
        summary: summary.into(),
        details: vec![("path".into(), "/p".into())],
    })
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-notify-main-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn cli_defaults_and_options() {
    let Ok(Cli::Run(c)) = args(&[]) else { panic!() };
    assert_eq!(c.log, "/var/log/eyelid/current.elog");
    assert_eq!(
        (c.config, c.min_severity, c.from_start),
        (None, Severity::Low, false)
    );
    let Ok(Cli::Run(c)) = args(&[
        "--log",
        "/l",
        "--config=/n.toml",
        "--min-severity",
        "high",
        "--from-start",
    ]) else {
        panic!()
    };
    assert_eq!(c.log, "/l");
    assert_eq!(c.config.as_deref(), Some("/n.toml"));
    assert_eq!((c.min_severity, c.from_start), (Severity::High, true));
    assert!(matches!(args(&["--check-config"]), Ok(Cli::CheckConfig(_))));
    assert_eq!(args(&["-V"]), Ok(Cli::Version));
    assert_eq!(
        args(&["--hook", "/h"]),
        Err("unknown argument '--hook'".into())
    );
    assert_eq!(
        args(&["--min-severity", "bad"]),
        Err("unknown severity 'bad' (expected low, medium, high or critical)".into())
    );
    assert_eq!(args(&["--log"]), Err("--log needs a value".into()));
    assert_eq!(args(&["--bogus"]), Err("unknown argument '--bogus'".into()));
}

#[test]
fn explicit_config_path_errors_when_missing_and_is_parsed_when_present() {
    // The default-path half (missing /etc/eyelid/notify.toml -> Ok(empty)) cannot be tested:
    // DEFAULT_CONFIG_PATH is a hard-coded absolute const that cannot be redirected to a temp
    // dir without production changes, and the host's real /etc must not influence the test.
    let d = tmp("cfg");
    let absent = d.join("absent.toml").display().to_string();
    let named = Config {
        log: String::new(),
        config: Some(absent.clone()),
        min_severity: Severity::Low,
        from_start: false,
    };
    let err = load_adapters(&named).unwrap_err();
    assert!(err.starts_with(&format!("cannot read {absent}: ")), "{err}");
    let good = d.join("notify.toml");
    std::fs::write(&good, "[adapter.a]\ncommand = \"/bin/true\"\n").unwrap();
    let named = Config {
        config: Some(good.display().to_string()),
        ..named
    };
    let loaded = load_adapters(&named).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].name, "a");
    assert_eq!(loaded[0].command, std::path::PathBuf::from("/bin/true"));
    let bad = d.join("bad.toml");
    std::fs::write(&bad, "[adapter.a]\n").unwrap();
    let named = Config {
        config: Some(bad.display().to_string()),
        ..named
    };
    assert!(load_adapters(&named)
        .unwrap_err()
        .contains("has no command"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn deliver_fans_out_by_severity_and_survives_a_failing_adapter() {
    let d = tmp("fanout");
    let write = |name: &str, body: &str| crate::adapter::tests::script(&d, name, body);
    let all = d.join("all.out");
    let high = d.join("high.out");
    let adapters = vec![
        Adapter {
            name: "broken".into(),
            command: write("broken.sh", "exit 1"),
            min_severity: Severity::Low,
            timeout: Duration::from_secs(10),
            pass_env: Vec::new(),
        },
        Adapter {
            name: "all".into(),
            command: write("all.sh", &format!("cat >> {}", all.display())),
            min_severity: Severity::Low,
            timeout: Duration::from_secs(10),
            pass_env: Vec::new(),
        },
        Adapter {
            name: "high".into(),
            command: write("high.sh", &format!("cat >> {}", high.display())),
            min_severity: Severity::High,
            timeout: Duration::from_secs(10),
            pass_env: Vec::new(),
        },
    ];
    let n = |sev, summary: &str| match notification_for(
        Item::Frame(eyelid_logfmt::decoder::Frame {
            offset: 0,
            seq: 1,
            body: alert(sev, summary),
            link: [0; 16],
            seal: eyelid_logfmt::decoder::SealCheck::NotApplicable,
        }),
        Some(1),
        "s",
        0,
        Severity::Low,
    ) {
        Some(n) => n,
        None => panic!("alert must map"),
    };
    deliver(&n(Severity::Low, "low one"), "h", &adapters);
    deliver(&n(Severity::Critical, "crit one"), "h", &adapters);
    let all = std::fs::read_to_string(&all).unwrap();
    assert_eq!(all.lines().count(), 2, "{all}");
    assert!(all.contains("\"summary\":\"low one\"") && all.contains("\"summary\":\"crit one\""));
    let high = std::fs::read_to_string(&high).unwrap();
    assert_eq!(high.lines().count(), 1, "{high}");
    assert!(high.contains("\"summary\":\"crit one\""));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn severity_filter_and_mapping() {
    let item = |b: Body| {
        Item::Frame(eyelid_logfmt::decoder::Frame {
            offset: 0,
            seq: 1,
            body: b,
            link: [0; 16],
            seal: eyelid_logfmt::decoder::SealCheck::NotApplicable,
        })
    };
    let hb = Body::Heartbeat(Heartbeat {
        timestamp_ns: 1,
        beat: 1,
    });
    assert!(notification_for(item(hb), Some(1), "s", 0, Severity::Low).is_none());
    let low = alert(Severity::Low, "l");
    assert!(notification_for(item(low.clone()), Some(1), "s", 0, Severity::Medium).is_none());
    let kept = notification_for(item(low), Some(1), "s", 0, Severity::Low).unwrap();
    assert_eq!(
        (kept.kind, kept.severity, kept.summary.as_str()),
        (eyelid_logfmt::notification::Kind::Alert, Severity::Low, "l")
    );
    let crit = alert(Severity::Critical, "c");
    let kept = notification_for(item(crit), Some(1), "s", 0, Severity::Critical).unwrap();
    assert_eq!(
        (kept.severity, kept.summary.as_str()),
        (Severity::Critical, "c")
    );
    // A notice carries its configured severity: a low one is filtered by min_severity medium.
    let notice = |category: &str, severity| {
        Body::Notice(Notice {
            timestamp_ns: 1,
            level: NoticeLevel::Warning,
            category: category.into(),
            severity,
            message: "m".into(),
        })
    };
    let kept = notification_for(
        item(notice("seal", Severity::High)),
        Some(1),
        "s",
        0,
        Severity::High,
    )
    .unwrap();
    assert_eq!(
        (kept.kind, kept.severity, kept.summary.as_str()),
        (
            eyelid_logfmt::notification::Kind::Notice,
            Severity::High,
            "m"
        )
    );
    assert_eq!(kept.details, [("category".to_owned(), "seal".to_owned())]);
    let routine = notice("dns_resolvers", Severity::Low);
    assert!(notification_for(item(routine.clone()), Some(1), "s", 0, Severity::Medium).is_none());
    assert!(notification_for(item(routine), Some(1), "s", 0, Severity::Low).is_some());
}

#[test]
fn follows_log_and_emits_notifications() {
    let d = tmp("e2e");
    let path = d.join("seg.elog");
    let mut enc = FrameEncoder::new(None);
    let mut bytes = Vec::new();
    for b in [
        Body::SegmentStart(SegmentStart {
            timestamp_ns: 1,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }),
        Body::Heartbeat(Heartbeat {
            timestamp_ns: 2,
            beat: 1,
        }),
        alert(Severity::Low, "quiet"),
        alert(Severity::Critical, "loud \"quote\""),
    ] {
        bytes.extend_from_slice(enc.encode(&b));
    }
    std::fs::write(&path, &bytes).unwrap();

    let mut src = LogSource::open_file(&path, u64::MAX).unwrap();
    let mut got = Vec::new();
    pump(&mut src, Severity::Medium, &mut |n| got.push(n)).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].summary, "loud \"quote\"");
    let json = got[0].to_json("h");
    assert!(json.starts_with("{\"v\":1,"), "{json}");
    assert!(json.contains("\"summary\":\"loud \\\"quote\\\"\""));
    // The frame came after the `SegmentStart` of segment 1 (seq 3 in the segment).
    let prov = got[0].src.unwrap();
    assert_eq!((prov.segment, prov.seq), (Some(1), 3));
    assert!(
        json.contains("\"src\":{\"segment\":1,\"seq\":3,\"link\":\""),
        "{json}"
    );

    // Frames appended later are picked up by the next poll.
    let more = enc.encode(&alert(Severity::High, "later")).to_vec();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    io::Write::write_all(&mut f, &more).unwrap();
    pump(&mut src, Severity::Medium, &mut |n| got.push(n)).unwrap();
    assert_eq!(
        got.iter().map(|n| n.summary.as_str()).collect::<Vec<_>>(),
        ["loud \"quote\"", "later"]
    );

    // Starting at EOF replays nothing.
    let mut tail = LogSource::open_file(&path, 0).unwrap();
    let mut none = Vec::new();
    pump(&mut tail, Severity::Low, &mut |n| none.push(n)).unwrap();
    assert!(none.is_empty());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn corrupt_data_raises_anomaly_notification() {
    let d = tmp("anom");
    let path = d.join("seg.elog");
    let mut enc = FrameEncoder::new(None);
    let mut bytes = enc
        .encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }))
        .to_vec();
    let mut bad = enc
        .encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 2,
            beat: 1,
        }))
        .to_vec();
    let mid = bad.len() / 2;
    bad[mid] ^= 0xFF;
    bytes.extend_from_slice(&bad);
    for beat in 2..5 {
        bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 3,
            beat,
        })));
    }
    std::fs::write(&path, &bytes).unwrap();
    let mut src = LogSource::open_file(&path, u64::MAX).unwrap();
    let mut got = Vec::new();
    pump(&mut src, Severity::Low, &mut |n| got.push(n)).unwrap();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(
        (got[0].rule.as_str(), got[0].severity),
        ("log_integrity", Severity::High)
    );
    let _ = std::fs::remove_dir_all(&d);
}
