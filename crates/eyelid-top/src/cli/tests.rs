use super::*;

fn args(a: &[&str]) -> Result<Cli, UsageError> {
    parse_args(a.iter().map(|s| s.to_string()))
}

fn opts(a: &[&str]) -> Options {
    match args(a) {
        Ok(Cli::Run(o)) => o,
        other => panic!("{a:?}: {other:?}"),
    }
}

#[test]
fn defaults() {
    let o = opts(&[]);
    assert_eq!(o.path, "/var/log/eyelid/current.elog");
    assert_eq!((o.replay_mb, o.history_mb, o.history), (16, 256, true));
    assert_eq!(o.baseline, "/etc/eyelid/hardware.toml");
    assert_eq!(o.mode, Mode::Interactive);
}

#[test]
fn path_replay_history_and_baseline() {
    assert_eq!(opts(&["/x.elog"]).path, "/x.elog");
    assert_eq!(opts(&["-"]).path, "-");
    assert_eq!(opts(&["--replay-mb", "0", "/x"]).replay_mb, 0);
    assert_eq!(opts(&["/x", "--replay-mb=5"]).replay_mb, 5);
    assert_eq!(opts(&["--replay-mb=1", "--replay-mb", "2"]).replay_mb, 2);
    assert_eq!(opts(&["--history-mb", "7"]).history_mb, 7);
    assert_eq!(opts(&["--history-mb=0"]).history_mb, 0);
    assert!(!opts(&["--no-history"]).history);
    assert_eq!(opts(&["--baseline", "/b.toml"]).baseline, "/b.toml");
    assert_eq!(opts(&["--baseline=/c.toml"]).baseline, "/c.toml");
}

#[test]
fn help_and_version_win_immediately() {
    assert_eq!(args(&["-h"]), Ok(Cli::Help));
    assert_eq!(args(&["--version"]), Ok(Cli::Version));
    assert_eq!(args(&["/x", "-V", "--bogus"]), Ok(Cli::Version));
}

#[test]
fn snapshot_spec() {
    let snap = |spec: &str| opts(&["--snapshot", spec]).mode;
    assert_eq!(
        snap("120x35"),
        Mode::Snapshot {
            cols: 120,
            rows: 35,
            tab: TabId::Alerts
        }
    );
    assert_eq!(
        snap("80x24:hardware"),
        Mode::Snapshot {
            cols: 80,
            rows: 24,
            tab: TabId::Hardware
        }
    );
    for (name, tab) in [
        ("alerts", TabId::Alerts),
        ("processes", TabId::Processes),
        ("connections", TabId::Connections),
        ("dns", TabId::Dns),
        ("events", TabId::Events),
    ] {
        assert!(
            matches!(snap(&format!("50x10:{name}")), Mode::Snapshot { tab: t, .. } if t == tab)
        );
    }
    for bad in [
        "",
        "120",
        "x",
        "0x10",
        "10x0",
        "10x1001",
        "ax1",
        "10x10:nope",
        "10x10:",
    ] {
        assert_eq!(args(&["--snapshot", bad]), Err(UsageError), "{bad:?}");
    }
}

#[test]
fn export_options() {
    assert_eq!(
        opts(&["--export-alerts", "a.csv"]).mode,
        Mode::Export {
            file: "a.csv".into(),
            format: None,
            force: false
        }
    );
    assert_eq!(
        opts(&["--export-alerts=a", "--format", "csv", "--force", "/x"]).mode,
        Mode::Export {
            file: "a".into(),
            format: Some(Format::Csv),
            force: true
        }
    );
}

#[test]
fn headless_modes_exclude_each_other_and_stray_flags() {
    for bad in [
        &["--snapshot", "10x10", "--export-alerts", "f"][..],
        &["--format", "csv"],
        &["--force"],
        &["--snapshot", "10x10", "--force"],
        &["--export-alerts", "f", "--format", "xml"],
    ] {
        assert_eq!(args(bad), Err(UsageError), "{bad:?}");
    }
}

#[test]
fn rejects_bad_input() {
    for bad in [
        &["--replay-mb"][..],
        &["--replay-mb", "abc"],
        &["--replay-mb", "-1"],
        &["--replay-mb="],
        &["--replay-mb=1.5"],
        &["--replay-mb=99999999999999999999999"],
        &["--history-mb"],
        &["--history-mb=x"],
        &["--baseline"],
        &["--snapshot"],
        &["--export-alerts"],
        &["--bogus"],
        &["--no-history=1"],
        &["-x"],
        &["/a", "/b"],
    ] {
        assert_eq!(args(bad), Err(UsageError), "{bad:?}");
    }
}
