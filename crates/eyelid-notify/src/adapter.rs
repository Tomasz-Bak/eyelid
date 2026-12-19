//! Notification adapters: external programs (email, chat, pager, ...) that each receive every
//! notification at or above their severity as one JSON line on stdin.
//!
//! Adapters are configured in `notify.toml`, one table per adapter:
//!
//! ```toml
//! [adapter.email]
//! command = "/usr/local/libexec/eyelid/notify-email"  # absolute path, run directly
//! min_severity = "high"                               # optional, default "low"
//! timeout_secs = 30                                   # optional, default 10
//! pass_env = "DBUS_SESSION_BUS_ADDRESS"               # optional, space-separated names
//! ```

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use eyelid_common::conf::{strip_inline_comment, unquote};
use eyelid_common::Severity;

use crate::notification::{sanitize, Notification};

/// Default adapter configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/eyelid/notify.toml";

/// Default time limit of one adapter run.
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// How long to sleep between exit checks while waiting for an adapter.
const WAIT_POLL: Duration = Duration::from_millis(10);

/// One configured adapter program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    /// Name from the `[adapter.<name>]` table.
    pub name: String,
    /// Executable path; run directly, never through a shell, without arguments.
    pub command: PathBuf,
    /// Notifications below this severity are not sent to this adapter.
    pub min_severity: Severity,
    /// Wall-clock limit before the program is killed.
    pub timeout: Duration,
    /// Variables copied from eyelid-notify's own environment (when set there).
    pub pass_env: Vec<String>,
}

/// Result of one adapter run.
#[derive(Debug)]
pub enum Outcome {
    /// Exited with status 0.
    Ok,
    /// Exited non-zero or by signal.
    Failed(ExitStatus),
    /// Killed after exceeding the timeout.
    TimedOut,
    /// The program could not be started.
    SpawnFailed(io::Error),
}

impl Outcome {
    /// Human-readable failure text for stderr; `None` on success.
    pub fn describe(&self, a: &Adapter) -> Option<String> {
        let (name, p) = (&a.name, a.command.display());
        match self {
            Outcome::Ok => None,
            Outcome::Failed(s) => Some(format!("adapter {name} ({p}) failed: {s}")),
            Outcome::TimedOut => {
                Some(format!("adapter {name} ({p}) killed after {}s timeout", a.timeout.as_secs_f64()))
            }
            Outcome::SpawnFailed(e) => Some(format!("adapter {name} ({p}) could not be started: {e}")),
        }
    }
}

impl Adapter {
    /// True when `n` is at or above this adapter's severity floor.
    pub fn accepts(&self, n: &Notification) -> bool {
        n.severity >= self.min_severity
    }

    /// Runs the adapter with `json` plus a newline on stdin and a minimal environment:
    /// `PATH=/usr/bin:/bin`, `EYELID_TYPE`, `EYELID_RULE`, `EYELID_SEVERITY`, and for adapters that
    /// do not parse JSON `EYELID_HOST`, `EYELID_PID` (empty when unknown), `EYELID_COMM` and
    /// `EYELID_SUMMARY`, with control characters escaped.
    ///
    /// stdout and stderr are inherited. On timeout the program is sent SIGKILL and reaped.
    pub fn send(&self, n: &Notification, json: &str, host: &str) -> Outcome {
        let mut cmd = Command::new(&self.command);
        cmd.env_clear();
        for name in &self.pass_env {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let mut child = match cmd
            .env("PATH", "/usr/bin:/bin")
            .env("EYELID_TYPE", n.kind.as_str())
            .env("EYELID_RULE", sanitize(&n.rule))
            .env("EYELID_SEVERITY", n.severity.as_str())
            .env("EYELID_HOST", sanitize(host))
            .env("EYELID_PID", n.pid.map(|p| p.to_string()).unwrap_or_default())
            .env("EYELID_COMM", n.comm.as_deref().map(sanitize).unwrap_or_default())
            .env("EYELID_SUMMARY", sanitize(&n.summary))
            .stdin(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Outcome::SpawnFailed(e),
        };
        // A separate writer keeps a program that never reads stdin from blocking past the
        // timeout: killing it closes the pipe and the write fails.
        let writer = child.stdin.take().map(|mut stdin| {
            let mut line = Vec::with_capacity(json.len() + 1);
            line.extend_from_slice(json.as_bytes());
            line.push(b'\n');
            std::thread::spawn(move || {
                let _ = stdin.write_all(&line);
            })
        });
        let deadline = Instant::now() + self.timeout;
        let outcome = loop {
            match child.try_wait() {
                Ok(Some(s)) if s.success() => break Outcome::Ok,
                Ok(Some(s)) => break Outcome::Failed(s),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Outcome::TimedOut;
                }
                Ok(None) => std::thread::sleep(WAIT_POLL),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Outcome::SpawnFailed(e);
                }
            }
        };
        if let Some(w) = writer {
            let _ = w.join();
        }
        outcome
    }
}

/// Settings of one table while it is being read.
struct Pending {
    name: String,
    line: usize,
    command: Option<String>,
    min_severity: Severity,
    timeout_secs: u64,
    pass_env: Vec<String>,
}

impl Pending {
    fn finish(self) -> Result<Adapter, String> {
        let Some(command) = self.command else {
            return Err(format!("line {}: [adapter.{}] has no command", self.line, self.name));
        };
        Ok(Adapter {
            name: self.name,
            command: PathBuf::from(command),
            min_severity: self.min_severity,
            timeout: Duration::from_secs(self.timeout_secs),
            pass_env: self.pass_env,
        })
    }
}

/// True for a variable `pass_env` may copy: an upper-case shell name that is not `PATH` and
/// not one of the `EYELID_*` variables eyelid-notify sets itself.
fn passable_var(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_uppercase() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
        && s != "PATH"
        && !s.starts_with("EYELID_")
}

/// True for a usable adapter name: ASCII letters, digits, `_` and `-`.
fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Parses `notify.toml` in file order. Unknown sections or keys, keys outside a table,
/// duplicate names and bad values are errors: a typo must not silently drop an alert path.
pub fn parse_config(content: &str) -> Result<Vec<Adapter>, String> {
    let mut adapters = Vec::new();
    let mut names = HashSet::new();
    let mut cur: Option<Pending> = None;
    for (idx, raw) in content.lines().enumerate() {
        let line = idx + 1;
        let t = strip_inline_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            let section = t[1..t.len() - 1].trim();
            let Some(name) = section.strip_prefix("adapter.").filter(|n| valid_name(n)) else {
                return Err(format!(
                    "line {line}: unknown section [{section}] (expected [adapter.<name>], name of letters, digits, _ or -)"
                ));
            };
            if !names.insert(name.to_owned()) {
                return Err(format!("line {line}: adapter '{name}' defined twice"));
            }
            if let Some(p) = cur.take() {
                adapters.push(p.finish()?);
            }
            cur = Some(Pending {
                name: name.to_owned(),
                line,
                command: None,
                min_severity: Severity::Low,
                timeout_secs: DEFAULT_TIMEOUT_SECS,
                pass_env: Vec::new(),
            });
            continue;
        }
        let Some((key, val)) = t.split_once('=') else {
            return Err(format!("line {line}: syntax error: '{raw}'"));
        };
        let (key, val) = (key.trim(), unquote(val.trim()));
        let Some(p) = cur.as_mut() else {
            return Err(format!("line {line}: key '{key}' outside an [adapter.<name>] table"));
        };
        match key {
            "command" => {
                if !val.starts_with('/') {
                    return Err(format!("line {line}: command must be an absolute path, got '{val}'"));
                }
                p.command = Some(val.to_owned());
            }
            "min_severity" => p.min_severity = val.parse().map_err(|e| format!("line {line}: {e}"))?,
            "timeout_secs" => {
                p.timeout_secs = val
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or_else(|| format!("line {line}: timeout_secs must be 1..3600, got '{val}'"))?;
            }
            "pass_env" => {
                p.pass_env = val.split_whitespace().map(str::to_owned).collect();
                if let Some(bad) = p.pass_env.iter().find(|v| !passable_var(v)) {
                    return Err(format!(
                        "line {line}: pass_env cannot copy '{bad}' (upper-case names only; not PATH or EYELID_*)"
                    ));
                }
            }
            other => return Err(format!("line {line}: unknown key '{other}' in [adapter.{}]", p.name)),
        }
    }
    if let Some(p) = cur.take() {
        adapters.push(p.finish()?);
    }
    Ok(adapters)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification::Kind;
    use std::os::unix::fs::PermissionsExt;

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
        Adapter { name: "t".into(), command, min_severity: Severity::Low, timeout, pass_env: Vec::new() }
    }

    fn script(dir: &std::path::Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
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
            ("[adapter.a]\ncommand = \"x\"\n", "line 2: command must be an absolute path"),
            ("[adapter.a]\ncommand = \"/x\"\nto = \"me\"\n", "line 3: unknown key 'to'"),
            ("[adapter.a]\nmin_severity = \"urgent\"\n", "line 2: unknown severity"),
            ("[adapter.a]\ntimeout_secs = 0\n", "line 2: timeout_secs"),
            ("[adapter.a]\ncommand = \"/x\"\n[adapter.a]\n", "line 3: adapter 'a' defined twice"),
            ("[adapter.a]\nmin_severity = \"high\"\n", "line 1: [adapter.a] has no command"),
            ("[adapter.a]\ngarbage\n", "line 2: syntax error"),
            ("[adapter.a]\npass_env = \"PATH\"\n", "line 2: pass_env cannot copy 'PATH'"),
            ("[adapter.a]\npass_env = \"EYELID_RULE\"\n", "line 2: pass_env cannot copy 'EYELID_RULE'"),
            ("[adapter.a]\npass_env = \"dbus\"\n", "line 2: pass_env cannot copy 'dbus'"),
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
                "cat > {o}; echo \"$EYELID_RULE $EYELID_SEVERITY $EYELID_TYPE $EYELID_HOST [$EYELID_PID] [$EYELID_COMM] $EYELID_SUMMARY\" >> {o}; echo \"home=${{HOME-unset}}\" >> {o}",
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
            assert!(got.ends_with(&format!("home={}\n", home.to_string_lossy())), "{got}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The shipped `notify-mako` adapter maps severity to urgency and escapes Pango markup.
    #[test]
    fn mako_adapter_builds_the_notify_send_call() {
        let d = tmp("mako");
        let args = d.join("args");
        let fake = script(&d, "fake-notify-send", &format!("for a in \"$@\"; do printf '%s|\\n' \"$a\"; done > {}", args.display()));
        let mako = concat!(env!("CARGO_MANIFEST_DIR"), "/../../init/adapters/notify-mako");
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
        let a = adapter(script(&d, "h.sh", "exec sleep 30"), Duration::from_millis(200));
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
        assert!(matches!(a.send(&note(Severity::Low), "{}", "h"), Outcome::Failed(s) if s.code() == Some(3)));
        let missing = adapter(d.join("nope"), Duration::from_secs(1));
        assert!(matches!(missing.send(&note(Severity::Low), "{}", "h"), Outcome::SpawnFailed(_)));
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
}
