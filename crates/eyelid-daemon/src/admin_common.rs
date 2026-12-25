//! Pieces shared by the audited root-only maintenance commands (`eyelidd manifest`,
//! `eyelidd hardware`): the locked, trust-checked open of the file being modified, the atomic
//! write, the invoking operator and the service reload.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use eyelid_common::util::{format_utc, now_epoch_ns};

use crate::config::{DaemonConfig, RulesConfig};
use crate::pkgdb::clean_command;

/// Result of asking the running daemon to reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// The reload command succeeded (name of the init system's tool).
    Reloaded(&'static str),
    /// The service is not running; the change applies at the next start.
    NotRunning,
    /// The reload command failed.
    Failed(String),
}

/// A file opened for modification: the exclusive lock on its directory is held until this is
/// dropped.
pub struct Locked {
    _lock: File,
    /// The file content, `None` when the file does not exist (only with `allow_missing`).
    pub content: Option<String>,
    /// Permission bits of the existing file.
    pub mode: u32,
}

/// Takes the exclusive lock on the directory of `path` (which the atomic rename leaves in
/// place) and reads the file, refusing anything but a regular file (never a symlink) owned by
/// `owner_uid` and not writable by group or others. The checks are made on the opened file, so
/// they cannot race a swap. `what` names the file in messages ("the manifest").
pub fn open_locked(
    path: &Path,
    owner_uid: u32,
    what: &str,
    allow_missing: bool,
) -> Result<Locked, String> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let lock = File::open(dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))?;
    // SAFETY: flock on a descriptor we own has no memory-safety preconditions.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!(
            "cannot lock {}: {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if allow_missing && e.kind() == io::ErrorKind::NotFound => {
            return Ok(Locked {
                _lock: lock,
                content: None,
                mode: 0,
            });
        }
        Err(e) => {
            return Err(match e.raw_os_error() {
                Some(libc::ELOOP) => format!("{what} is a symlink"),
                _ => format!("cannot read {what}: {e}"),
            });
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {what}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    if meta.uid() != owner_uid {
        return Err(format!(
            "{what} is owned by uid {}, expected {owner_uid}",
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "{what} is writable by group or others (mode {mode:04o})"
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    Ok(Locked {
        _lock: lock,
        content: Some(content),
        mode,
    })
}

fn tmp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        now_epoch_ns()
    ))
}

/// Creates `path` atomically with `mode`: O_EXCL temp file in the same directory,
/// fsync, rename, fsync of the directory.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = tmp_sibling(path);
    let result = (|| {
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // The umask may have narrowed the mode.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

/// Keeps the current file (with its mode) as `<path>.prev`, then replaces `path` with a 0644
/// file.
pub fn write_with_prev(path: &Path, current: &str, current_mode: u32, new: &str) -> io::Result<()> {
    let mut prev = path.as_os_str().to_owned();
    prev.push(".prev");
    atomic_write(Path::new(&prev), current.as_bytes(), current_mode)?;
    atomic_write(path, new.as_bytes(), 0o644)
}

// ---------------------------------------------------------------- environment

pub fn now_timestamp() -> String {
    let s = format_utc(now_epoch_ns());
    format!("{}Z", &s[..19])
}

pub fn is_user_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// The passwd name of `uid`, else `uid<N>`.
pub fn user_of_uid(uid: u32, passwd: &str) -> String {
    let uid_text = uid.to_string();
    passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            f.next()?;
            (f.next()? == uid_text && is_user_name(name)).then(|| name.to_string())
        })
        .next()
        .unwrap_or_else(|| format!("uid{uid}"))
}

/// The operator: the user that logged in (`loginuid`, which `sudo` and `su` cannot
/// change and the caller cannot forge through the environment), else a valid `$SUDO_USER`,
/// else the real uid's name.
pub fn resolve_user(
    loginuid: Option<u32>,
    sudo_user: Option<&str>,
    uid: u32,
    passwd: &str,
) -> String {
    if let Some(login) = loginuid {
        return user_of_uid(login, passwd);
    }
    if let Some(u) = sudo_user.filter(|u| is_user_name(u)) {
        return u.to_string();
    }
    user_of_uid(uid, passwd)
}

/// `/proc/self/loginuid` content, unless unset (4294967295).
pub fn parse_loginuid(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok().filter(|u| *u != u32::MAX)
}

pub fn invoking_user() -> String {
    let loginuid = fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|t| parse_loginuid(&t));
    let sudo = std::env::var("SUDO_USER").ok();
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    resolve_user(loginuid, sudo.as_deref(), uid, &passwd)
}

fn command_succeeds(program: &str, args: &[&str]) -> Result<bool, io::Error> {
    clean_command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
}

/// Reloads the running daemon through the init system.
pub fn system_reload() -> ReloadOutcome {
    let (tool, active, reload): (&'static str, &[&str], &[&str]) =
        if Path::new("/run/systemd/system").exists() {
            (
                "systemctl",
                &["is-active", "--quiet", "eyelidd"],
                &["reload", "eyelidd"],
            )
        } else {
            ("rc-service", &["eyelidd", "status"], &["eyelidd", "reload"])
        };
    match command_succeeds(tool, active) {
        Ok(true) => {}
        Ok(false) => return ReloadOutcome::NotRunning,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ReloadOutcome::NotRunning,
        Err(e) => return ReloadOutcome::Failed(format!("{tool}: {e}")),
    }
    match command_succeeds(tool, reload) {
        Ok(true) => ReloadOutcome::Reloaded(tool),
        Ok(false) => ReloadOutcome::Failed(format!("`{tool} {}` failed", reload.join(" "))),
        Err(e) => ReloadOutcome::Failed(format!("{tool}: {e}")),
    }
}

/// Daemon configuration file the write commands resolve their target files from.
const DEFAULT_CONFIG_PATH: &str = "/etc/eyelid/eyelid.toml";

/// `path` below the filesystem root `root` (`/` in production).
pub fn host_path(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// The rules the daemon loads: the file named by `[telemetry] rules` of the daemon config
/// (when that config exists), else `None`. Paths are resolved below `root`.
pub fn configured_rules(root: &Path) -> Result<Option<RulesConfig>, String> {
    let config_file = host_path(root, DEFAULT_CONFIG_PATH);
    let mut rules_path = None;
    match fs::read_to_string(&config_file) {
        Ok(text) => {
            let mut config = DaemonConfig::default();
            config
                .apply_toml_str(&text)
                .map_err(|e| format!("invalid {}: {e}", config_file.display()))?;
            rules_path = config.rules_path;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read {}: {e}", config_file.display())),
    }
    let Some(rules_path) = rules_path else {
        return Ok(None);
    };
    let file = host_path(root, &rules_path.to_string_lossy());
    let text = fs::read_to_string(&file)
        .map_err(|e| format!("cannot read rules file {}: {e}", file.display()))?;
    RulesConfig::parse(&text)
        .map(Some)
        .map_err(|e| format!("invalid rules file {}: {e}", file.display()))
}
