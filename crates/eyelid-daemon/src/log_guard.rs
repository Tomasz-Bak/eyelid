//! Orphaned-output check (ARCHITECTURE.md 10.4, control 1).
//!
//! The daemon writes its stream to stdout. When the supervisor redirects stdout to a log file,
//! someone with write access to the log directory can unlink, rename or replace that file; the
//! daemon keeps writing to the old inode and nothing notices. This module detects that from
//! inside the process:
//!
//! * the open file behind fd 1 has no links left (`st_nlink == 0`, or `/proc/self/fd/1` reads
//!   `... (deleted)`), or
//! * with `[daemon] log_path` configured, that path no longer exists or no longer names the file
//!   behind fd 1 (different `(dev, ino)`).
//!
//! It only compares; the daemon never opens `log_path`. The check is skipped unless fd 1 is a
//! regular file (a tty or pipe has no path to go stale). The logic is split into pure functions
//! ([`assess`]) and a state machine ([`LogGuard`]); only [`probe_stdout`] / [`probe_path`]
//! touch the system.

use std::fs::{File, Metadata};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Identity of a file: device and inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

impl std::fmt::Display for FileId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.dev, self.ino)
    }
}

/// What `fstat(1)` (plus the `/proc/self/fd/1` link text) says about stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdoutState {
    pub id: FileId,
    /// Hard link count of the open file; 0 means it was unlinked.
    pub nlink: u64,
    /// `/proc/self/fd/1` reads `... (deleted)`.
    pub deleted_link: bool,
}

/// Result of stat'ing the configured `log_path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathProbe {
    /// The path exists and resolves to this file.
    Present(FileId),
    /// `ENOENT` (or `ENOTDIR`): nothing is at the path.
    Missing,
    /// Any other error (e.g. permission denied): no verdict, the path check is skipped.
    Unknown,
}

/// A way in which stdout no longer reaches the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The file behind fd 1 was unlinked.
    Unlinked,
    /// `log_path` does not exist although fd 1 still writes to an open file.
    PathMissing { path: PathBuf },
    /// `log_path` names a different file than fd 1 (renamed away and replaced).
    PathReplaced { path: PathBuf, stdout: FileId, found: FileId },
}

impl Problem {
    /// Operator-facing description of the failed check.
    pub fn message(&self) -> String {
        const TAIL: &str = "records are going to a file that is no longer the log";
        match self {
            Self::Unlinked => format!(
                "log output check failed: the file behind stdout (fd 1) has been deleted \
                 (link count 0 / '(deleted)'); {TAIL}"
            ),
            Self::PathMissing { path } => format!(
                "log output check failed: configured log_path '{}' no longer exists but stdout \
                 (fd 1) still writes to an open file; {TAIL}",
                path.display()
            ),
            Self::PathReplaced { path, stdout, found } => format!(
                "log output check failed: configured log_path '{}' (dev:ino {found}) is no longer \
                 the file stdout (fd 1) writes to (dev:ino {stdout}); it was renamed or replaced; {TAIL}",
                path.display()
            ),
        }
    }
}

/// Pure verdict: `Some(problem)` when stdout no longer reaches the log, `None` when healthy.
///
/// The unlinked check comes first because it holds regardless of `log_path`.
pub fn assess(out: &StdoutState, log_path: Option<&Path>, probe: PathProbe) -> Option<Problem> {
    if out.nlink == 0 || out.deleted_link {
        return Some(Problem::Unlinked);
    }
    let path = log_path?;
    match probe {
        PathProbe::Missing => Some(Problem::PathMissing { path: path.to_path_buf() }),
        PathProbe::Present(found) if found != out.id => Some(Problem::PathReplaced {
            path: path.to_path_buf(),
            stdout: out.id,
            found,
        }),
        PathProbe::Present(_) | PathProbe::Unknown => None,
    }
}

/// Healthy/broken tracker that turns verdicts into at most one notice per transition.
#[derive(Debug, Default)]
pub struct LogGuard {
    broken: bool,
}

impl LogGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds one verdict. Returns the notice message on a healthy -> broken or broken ->
    /// healthy transition, `None` while the state is unchanged (no repeats).
    pub fn observe(&mut self, verdict: Option<Problem>, log_path: Option<&Path>) -> Option<String> {
        match (self.broken, verdict) {
            (false, Some(problem)) => {
                self.broken = true;
                Some(problem.message())
            }
            (true, None) => {
                self.broken = false;
                Some(match log_path {
                    Some(path) => format!(
                        "log output recovered: configured log_path '{}' is again the file stdout \
                         (fd 1) writes to",
                        path.display()
                    ),
                    None => "log output recovered: stdout (fd 1) reaches its log file again".to_string(),
                })
            }
            _ => None,
        }
    }
}

fn file_id(md: &Metadata) -> FileId {
    FileId { dev: md.dev(), ino: md.ino() }
}

/// Builds the stdout state from an `fstat` result; `None` unless it is a regular file.
pub fn stdout_state(md: &Metadata, deleted_link: bool) -> Option<StdoutState> {
    md.file_type().is_file().then(|| StdoutState {
        id: file_id(md),
        nlink: md.nlink(),
        deleted_link,
    })
}

/// Stats `path` (following symlinks, as the kernel resolved the open file).
pub fn probe_path(path: &Path) -> PathProbe {
    match std::fs::metadata(path) {
        Ok(md) => PathProbe::Present(file_id(&md)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => PathProbe::Missing,
        Err(_) => PathProbe::Unknown,
    }
}

/// `fstat(1)` plus the `/proc/self/fd/1` link text; `None` when fd 1 is not a regular file
/// (tty, pipe, socket, closed), in which case the check does not apply.
pub fn probe_stdout() -> Option<StdoutState> {
    // SAFETY: fd 1 is only borrowed for one fstat; ManuallyDrop keeps it from being closed.
    let stdout = ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDOUT_FILENO) });
    let md = stdout.metadata().ok()?;
    let deleted_link = std::fs::read_link("/proc/self/fd/1")
        .map(|target| target.to_string_lossy().ends_with(" (deleted)"))
        .unwrap_or(false);
    stdout_state(&md, deleted_link)
}

/// One full check against the real fd 1 and `log_path`; `None` when not applicable.
pub fn check(log_path: Option<&Path>) -> Option<Option<Problem>> {
    let out = probe_stdout()?;
    let probe = log_path.map_or(PathProbe::Unknown, probe_path);
    Some(assess(&out, log_path, probe))
}

/// `FS_APPEND_FL` (`chattr +a`) from `<linux/fs.h>`.
pub const FS_APPEND_FL: u32 = 0x20;

/// `FS_IOC_GETFLAGS` = `_IOR('f', 1, long)` from `<linux/fs.h>` (read direction `2` in the top
/// bits on the architectures the daemon targets: x86, arm, aarch64, riscv).
const FS_IOC_GETFLAGS: u32 = (2 << 30) | ((std::mem::size_of::<libc::c_long>() as u32) << 16) | ((b'f' as u32) << 8) | 1;

/// The stderr line printed by the daemon when the log is append-only but fd 1 lacks `O_APPEND`.
pub const APPEND_MODE_ERROR: &str =
    "eyelidd: error: log is append-only but stdout was not opened with O_APPEND; writes will fail";

/// Pure decision: the file carries the append-only inode flag (`fs_flags`, from
/// `FS_IOC_GETFLAGS`) while the open file description (`fd_flags`, from `fcntl(F_GETFL)`) was
/// opened without `O_APPEND`. The kernel then refuses every write with `EPERM`.
pub fn append_mode_mismatch(fs_flags: u32, fd_flags: i32) -> bool {
    fs_flags & FS_APPEND_FL != 0 && fd_flags & libc::O_APPEND == 0
}

/// Probes fd 1: `true` when it is a regular file with the append-only inode flag set but was not
/// opened with `O_APPEND`. `false` for anything else, including when a flag query fails (tty,
/// pipe, a filesystem without the ioctl): only a confirmed mismatch is reported.
pub fn stdout_append_mismatch() -> bool {
    if probe_stdout().is_none() {
        return false;
    }
    let mut fs_flags: libc::c_long = 0;
    // SAFETY: GETFLAGS stores one int-sized value through the pointer to a zeroed `c_long`
    // (at least 4 bytes); fd 1 is only borrowed for the call.
    let rc = unsafe {
        libc::ioctl(libc::STDOUT_FILENO, FS_IOC_GETFLAGS as libc::Ioctl, &mut fs_flags as *mut libc::c_long)
    };
    if rc != 0 {
        return false;
    }
    // SAFETY: F_GETFL takes no argument and has no memory effects.
    let fd_flags = unsafe { libc::fcntl(libc::STDOUT_FILENO, libc::F_GETFL) };
    fd_flags >= 0 && append_mode_mismatch(fs_flags as u32, fd_flags)
}
