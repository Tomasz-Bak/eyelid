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
//! ([`assess`]) and a state machine ([`LogGuard`]) so it is testable without a real fd; only
//! [`probe_stdout`] / [`probe_path`] touch the system.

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

    /// True while the last verdict was a problem.
    pub fn is_broken(&self) -> bool {
        self.broken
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{unique_temp_path, TempTestFile};

    fn out(dev: u64, ino: u64, nlink: u64) -> StdoutState {
        StdoutState { id: FileId { dev, ino }, nlink, deleted_link: false }
    }

    #[test]
    fn assess_healthy_cases() {
        let path = Path::new("/var/log/eyelid/eyelidd.ndjson");
        // Matching path.
        assert_eq!(assess(&out(1, 5, 1), Some(path), PathProbe::Present(FileId { dev: 1, ino: 5 })), None);
        // No log_path configured: only the unlinked check applies.
        assert_eq!(assess(&out(1, 5, 1), None, PathProbe::Missing), None);
        // Unreadable path: no verdict.
        assert_eq!(assess(&out(1, 5, 1), Some(path), PathProbe::Unknown), None);
    }

    #[test]
    fn assess_unlinked_by_nlink_or_deleted_link() {
        assert_eq!(assess(&out(1, 5, 0), None, PathProbe::Unknown), Some(Problem::Unlinked));
        let deleted = StdoutState { deleted_link: true, ..out(1, 5, 1) };
        assert_eq!(assess(&deleted, None, PathProbe::Unknown), Some(Problem::Unlinked));
        // Takes precedence over a path that happens to match.
        let path = Path::new("/l");
        assert_eq!(
            assess(&out(1, 5, 0), Some(path), PathProbe::Present(FileId { dev: 1, ino: 5 })),
            Some(Problem::Unlinked)
        );
    }

    #[test]
    fn assess_path_missing_and_replaced() {
        let path = Path::new("/var/log/eyelid/eyelidd.ndjson");
        assert_eq!(
            assess(&out(1, 5, 1), Some(path), PathProbe::Missing),
            Some(Problem::PathMissing { path: path.to_path_buf() })
        );
        let replaced = assess(&out(1, 5, 1), Some(path), PathProbe::Present(FileId { dev: 1, ino: 9 }));
        assert_eq!(
            replaced,
            Some(Problem::PathReplaced {
                path: path.to_path_buf(),
                stdout: FileId { dev: 1, ino: 5 },
                found: FileId { dev: 1, ino: 9 },
            })
        );
        // Same inode number on another device is a different file.
        assert!(assess(&out(1, 5, 1), Some(path), PathProbe::Present(FileId { dev: 2, ino: 5 })).is_some());
    }

    #[test]
    fn messages_name_the_failed_check() {
        let path = PathBuf::from("/var/log/eyelid/eyelidd.ndjson");
        let unlinked = Problem::Unlinked.message();
        assert!(unlinked.contains("deleted") && unlinked.contains("no longer the log"), "{unlinked}");
        let missing = Problem::PathMissing { path: path.clone() }.message();
        assert!(missing.contains("no longer exists") && missing.contains("/var/log/eyelid"), "{missing}");
        let replaced = Problem::PathReplaced {
            path,
            stdout: FileId { dev: 1, ino: 5 },
            found: FileId { dev: 1, ino: 9 },
        }
        .message();
        assert!(replaced.contains("renamed or replaced") && replaced.contains("1:5") && replaced.contains("1:9"), "{replaced}");
    }

    #[test]
    fn guard_notifies_once_per_transition() {
        let path = Path::new("/l");
        let broken = || Some(Problem::PathMissing { path: path.to_path_buf() });
        let mut guard = LogGuard::new();

        assert_eq!(guard.observe(None, Some(path)), None);
        assert!(!guard.is_broken());

        let first = guard.observe(broken(), Some(path)).expect("healthy -> broken notifies");
        assert!(first.contains("log output check failed"), "{first}");
        assert!(guard.is_broken());

        // Unchanged state, including a different problem kind: silent.
        assert_eq!(guard.observe(broken(), Some(path)), None);
        assert_eq!(guard.observe(Some(Problem::Unlinked), Some(path)), None);
        assert!(guard.is_broken());

        let recovered = guard.observe(None, Some(path)).expect("broken -> healthy notifies");
        assert!(recovered.contains("recovered") && recovered.contains("'/l'"), "{recovered}");
        assert!(!guard.is_broken());
        assert_eq!(guard.observe(None, Some(path)), None);

        // A second break notifies again.
        assert!(guard.observe(broken(), Some(path)).is_some());
    }

    #[test]
    fn unlinked_real_file_is_detected() {
        use std::io::Write;
        let tmp = TempTestFile::new("log_guard_unlink", b"x\n");
        let mut file = std::fs::OpenOptions::new().append(true).open(&tmp.path).unwrap();
        file.write_all(b"y\n").unwrap();

        let state = stdout_state(&file.metadata().unwrap(), false).expect("regular file");
        assert_eq!(state.nlink, 1);
        assert_eq!(assess(&state, Some(&tmp.path), probe_path(&tmp.path)), None);

        std::fs::remove_file(&tmp.path).unwrap();
        let state = stdout_state(&file.metadata().unwrap(), false).expect("regular file");
        assert_eq!(state.nlink, 0);
        assert_eq!(probe_path(&tmp.path), PathProbe::Missing);
        // Detected by nlink alone, with or without log_path.
        assert_eq!(assess(&state, None, PathProbe::Unknown), Some(Problem::Unlinked));
        assert_eq!(assess(&state, Some(&tmp.path), PathProbe::Missing), Some(Problem::Unlinked));
    }

    #[test]
    fn renamed_and_replaced_path_is_detected() {
        let tmp = TempTestFile::new("log_guard_rotate", b"a\n");
        let file = File::open(&tmp.path).unwrap();
        let state = stdout_state(&file.metadata().unwrap(), false).unwrap();

        // Rotate: move the open file away, create a fresh file at the path.
        let rotated = unique_temp_path("log_guard_rotated", ".tmp");
        std::fs::rename(&tmp.path, &rotated).unwrap();
        assert_eq!(
            assess(&state, Some(&tmp.path), probe_path(&tmp.path)),
            Some(Problem::PathMissing { path: tmp.path.clone() })
        );
        std::fs::write(&tmp.path, b"new\n").unwrap();
        match assess(&state, Some(&tmp.path), probe_path(&tmp.path)) {
            Some(Problem::PathReplaced { stdout, found, .. }) => assert_ne!(stdout, found),
            other => panic!("expected PathReplaced, got {other:?}"),
        }

        // Moving it back restores the match (the replacement is overwritten).
        std::fs::rename(&rotated, &tmp.path).unwrap();
        assert_eq!(assess(&state, Some(&tmp.path), probe_path(&tmp.path)), None);
    }

    #[test]
    fn non_regular_files_are_not_checked() {
        let dir = std::fs::metadata(std::env::temp_dir()).unwrap();
        assert_eq!(stdout_state(&dir, false), None);
    }
}

#[cfg(test)]
mod append_tests {
    use super::*;

    #[test]
    fn append_mismatch_decision() {
        let rdwr = libc::O_WRONLY;
        let append = libc::O_WRONLY | libc::O_APPEND;
        // Append-only inode, descriptor without O_APPEND: the loud case.
        assert!(append_mode_mismatch(FS_APPEND_FL, rdwr));
        assert!(append_mode_mismatch(FS_APPEND_FL | 0x10, 0));
        // Append-only inode with O_APPEND, or a normal inode either way: fine.
        assert!(!append_mode_mismatch(FS_APPEND_FL, append));
        assert!(!append_mode_mismatch(0, rdwr));
        assert!(!append_mode_mismatch(0x10, append));
    }

    #[test]
    fn ioctl_number_matches_linux_header() {
        if cfg!(all(target_pointer_width = "64", any(target_arch = "x86_64", target_arch = "aarch64"))) {
            assert_eq!(FS_IOC_GETFLAGS, 0x8008_6601);
        }
    }
}
