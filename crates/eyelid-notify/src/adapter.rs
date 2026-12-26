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

use eyelid_logfmt::notification::{sanitize, Notification};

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
            Outcome::TimedOut => Some(format!(
                "adapter {name} ({p}) killed after {}s timeout",
                a.timeout.as_secs_f64()
            )),
            Outcome::SpawnFailed(e) => {
                Some(format!("adapter {name} ({p}) could not be started: {e}"))
            }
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
            .env(
                "EYELID_PID",
                n.pid.map(|p| p.to_string()).unwrap_or_default(),
            )
            .env(
                "EYELID_COMM",
                n.comm.as_deref().map(sanitize).unwrap_or_default(),
            )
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
            return Err(format!(
                "line {}: [adapter.{}] has no command",
                self.line, self.name
            ));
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
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
        && s != "PATH"
        && !s.starts_with("EYELID_")
}

/// True for a usable adapter name: ASCII letters, digits, `_` and `-`.
fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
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
            return Err(format!(
                "line {line}: key '{key}' outside an [adapter.<name>] table"
            ));
        };
        match key {
            "command" => {
                if !val.starts_with('/') {
                    return Err(format!(
                        "line {line}: command must be an absolute path, got '{val}'"
                    ));
                }
                p.command = Some(val.to_owned());
            }
            "min_severity" => {
                p.min_severity = val.parse().map_err(|e| format!("line {line}: {e}"))?
            }
            "timeout_secs" => {
                p.timeout_secs = val
                    .parse::<u64>()
                    .ok()
                    .filter(|s| (1..=3600).contains(s))
                    .ok_or_else(|| {
                        format!("line {line}: timeout_secs must be 1..3600, got '{val}'")
                    })?;
            }
            "pass_env" => {
                p.pass_env = val.split_whitespace().map(str::to_owned).collect();
                if let Some(bad) = p.pass_env.iter().find(|v| !passable_var(v)) {
                    return Err(format!(
                        "line {line}: pass_env cannot copy '{bad}' (upper-case names only; not PATH or EYELID_*)"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "line {line}: unknown key '{other}' in [adapter.{}]",
                    p.name
                ))
            }
        }
    }
    if let Some(p) = cur.take() {
        adapters.push(p.finish()?);
    }
    Ok(adapters)
}

#[cfg(test)]
pub(crate) mod tests;
