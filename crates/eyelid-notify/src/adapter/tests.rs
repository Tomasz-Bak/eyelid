use super::*;
use crate::notification::Kind;

fn note(severity: Severity) -> Notification {
    Notification {
        kind: Kind::Alert,
        rule: "hash_mismatch".into(),
        severity,
        timestamp_ns: 0,
        pid: None,
        comm: None,
        summary: "s".into(),
        details: Vec::new(),
    }
}

fn adapter(command: PathBuf, timeout: Duration) -> Adapter {
    Adapter {
        name: "t".into(),
        command,
        min_severity: Severity::Low,
        timeout,
        pass_env: Vec::new(),
    }
}

/// Creates an executable `/bin/sh` script at `dir/name`.
///
/// A child process writes it: if this multi-threaded test process held the writable fd, a
/// sibling test forking an adapter at that moment would inherit it, and executing the script
/// would fail with ETXTBSY until that child execs.
pub(crate) fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
    let p = dir.join(name);
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(&p)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("#!/bin/sh\n{body}\n").as_bytes())
        .unwrap();
    assert!(
        child.wait().unwrap().success(),
        "could not create {}",
        p.display()
    );
    p
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-notify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn config_reads_tables_in_order_with_defaults() {
    let cfg = "# adapters\n[adapter.email]\ncommand = \"/usr/local/libexec/mail\"\nmin_severity = \"high\"\ntimeout_secs = 30\n\n[adapter.chat-ops]\ncommand = '/opt/chat' # trailing comment\npass_env = \"DBUS_SESSION_BUS_ADDRESS  WAYLAND_DISPLAY\"\n";
    let got = parse_config(cfg).unwrap();
    assert_eq!(
        got,
        [
            Adapter {
                name: "email".into(),
                command: "/usr/local/libexec/mail".into(),
                min_severity: Severity::High,
                timeout: Duration::from_secs(30),
                pass_env: Vec::new(),
            },
            Adapter {
                name: "chat-ops".into(),
                command: "/opt/chat".into(),
                min_severity: Severity::Low,
                timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
                pass_env: vec!["DBUS_SESSION_BUS_ADDRESS".into(), "WAYLAND_DISPLAY".into()],
            },
        ]
    );
    assert_eq!(parse_config("# nothing\n").unwrap(), []);
}

#[test]
fn config_errors_name_the_line() {
    let cases = [
        ("[notify]\n", "line 1: unknown section"),
        ("[adapter.]\n", "line 1: unknown section"),
        ("[adapter.a b]\n", "line 1: unknown section"),
        ("command = \"/x\"\n", "line 1: key 'command' outside"),
        (
            "[adapter.a]\ncommand = \"x\"\n",
            "line 2: command must be an absolute path",
        ),
        (
            "[adapter.a]\ncommand = \"/x\"\nto = \"me\"\n",
            "line 3: unknown key 'to'",
        ),
        (
            "[adapter.a]\nmin_severity = \"urgent\"\n",
            "line 2: unknown severity",
        ),
        ("[adapter.a]\ntimeout_secs = 0\n", "line 2: timeout_secs"),
        (
            "[adapter.a]\ncommand = \"/x\"\n[adapter.a]\n",
            "line 3: adapter 'a' defined twice",
        ),
        (
            "[adapter.a]\nmin_severity = \"high\"\n",
            "line 1: [adapter.a] has no command",
        ),
        ("[adapter.a]\ngarbage\n", "line 2: syntax error"),
        (
            "[adapter.a]\npass_env = \"PATH\"\n",
            "line 2: pass_env cannot copy 'PATH'",
        ),
        (
            "[adapter.a]\npass_env = \"EYELID_RULE\"\n",
            "line 2: pass_env cannot copy 'EYELID_RULE'",
        ),
        (
            "[adapter.a]\npass_env = \"dbus\"\n",
            "line 2: pass_env cannot copy 'dbus'",
        ),
    ];
    for (cfg, want) in cases {
        let err = parse_config(cfg).unwrap_err();
        assert!(err.starts_with(want), "{cfg:?}: {err}");
    }
}

#[test]
fn severity_floor_is_per_adapter() {
    let mut a = adapter("/x".into(), Duration::from_secs(1));
    a.min_severity = Severity::High;
    assert!(!a.accepts(&note(Severity::Medium)));
    assert!(a.accepts(&note(Severity::High)));
    assert!(a.accepts(&note(Severity::Critical)));
}

#[test]
fn receives_json_line_and_minimal_env() {
    let d = tmp("adapter");
    let out = d.join("out");
    let p = script(
        &d,
        "h.sh",
        &format!(
            // printf, not echo: dash's echo expands the backslash escapes under test.
            "cat > {o}; printf '%s\\n' \"$EYELID_RULE $EYELID_SEVERITY $EYELID_TYPE $EYELID_HOST [$EYELID_PID] [$EYELID_COMM] $EYELID_SUMMARY\" \"home=${{HOME-unset}}\" >> {o}",
            o = out.display()
        ),
    );
    let mut n = note(Severity::Critical);
    n.summary = "two\nlines\0".into();
    // HOME is set in the test process but not listed, so it must not leak through.
    let mut a = adapter(p, Duration::from_secs(10));
    let r = a.send(&n, "{\"x\":1}", "web1");
    assert!(matches!(r, Outcome::Ok), "{r:?}");
    assert_eq!(
        std::fs::read_to_string(&out).unwrap(),
        "{\"x\":1}\nhash_mismatch critical alert web1 [] [] two\\nlines\\u{0}\nhome=unset\n"
    );
    // Listed in pass_env, it is copied from eyelid-notify's own environment.
    if let Some(home) = std::env::var_os("HOME") {
        a.pass_env = vec!["HOME".into()];
        assert!(matches!(a.send(&n, "{}", "web1"), Outcome::Ok));
        let got = std::fs::read_to_string(&out).unwrap();
        assert!(
            got.ends_with(&format!("home={}\n", home.to_string_lossy())),
            "{got}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// The shipped `notify-mako` adapter maps severity to urgency and escapes Pango markup.
#[test]
fn mako_adapter_builds_the_notify_send_call() {
    let d = tmp("mako");
    let args = d.join("args");
    let fake = script(
        &d,
        "fake-notify-send",
        &format!(
            "for a in \"$@\"; do printf '%s|\\n' \"$a\"; done > {}",
            args.display()
        ),
    );
    let mako = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../init/adapters/notify-mako"
    );
    let run = |severity: &str, pid: &str| {
        let status = Command::new(mako)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("EYELID_NOTIFY_SEND", &fake)
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .env("EYELID_TYPE", "alert")
            .env("EYELID_RULE", "hash_mismatch")
            .env("EYELID_SEVERITY", severity)
            .env("EYELID_HOST", "web1")
            .env("EYELID_PID", pid)
            .env("EYELID_COMM", "<b>ls")
            .env("EYELID_SUMMARY", "binary /usr/bin/ls & co does not match")
            .stdin(Stdio::piped())
            .spawn()
            .and_then(|mut c| {
                c.stdin.take().unwrap().write_all(b"{}\n")?;
                c.wait()
            })
            .unwrap();
        assert!(status.success());
        std::fs::read_to_string(&args).unwrap()
    };
    assert_eq!(
        run("critical", "42"),
        "--app-name=eyelid|\n--urgency=critical|\n--category=eyelid.alert|\n--icon=dialog-warning|\n--|\n\
         eyelid: CRITICAL hash_mismatch|\n\
         binary /usr/bin/ls &amp; co does not match\npid 42 &lt;b&gt;ls\nhost web1|\n"
    );
    let medium = run("medium", "");
    assert!(medium.contains("--urgency=normal|"), "{medium}");
    assert!(medium.contains("does not match\nhost web1|"), "{medium}");
    assert!(run("low", "").contains("--urgency=low|"));
    assert!(run("high", "").contains("--urgency=critical|"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn past_timeout_is_killed() {
    let d = tmp("timeout");
    let a = adapter(
        script(&d, "h.sh", "exec sleep 30"),
        Duration::from_millis(200),
    );
    let t = Instant::now();
    let r = a.send(&note(Severity::Low), "{}", "h");
    assert!(matches!(r, Outcome::TimedOut), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(5));
    assert!(r.describe(&a).unwrap().contains("adapter t"));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn failure_and_spawn_error_are_reported() {
    let d = tmp("fail");
    let a = adapter(script(&d, "h.sh", "exit 3"), Duration::from_secs(10));
    assert!(
        matches!(a.send(&note(Severity::Low), "{}", "h"), Outcome::Failed(s) if s.code() == Some(3))
    );
    let missing = adapter(d.join("nope"), Duration::from_secs(1));
    assert!(matches!(
        missing.send(&note(Severity::Low), "{}", "h"),
        Outcome::SpawnFailed(_)
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn ignoring_large_stdin_does_not_hang() {
    let d = tmp("big");
    let a = adapter(script(&d, "h.sh", "exit 0"), Duration::from_secs(10));
    let r = a.send(&note(Severity::Low), &"x".repeat(1 << 20), "h");
    assert!(matches!(r, Outcome::Ok | Outcome::Failed(_)), "{r:?}");
    let _ = std::fs::remove_dir_all(&d);
}
