//! Orphaned-output check (ARCHITECTURE.md 10.4, control 1).
//!
//! The log keeper writes the current log segment through an open descriptor. Someone with write
//! access to the log directory can unlink, rename or replace that file; the keeper keeps writing
//! to the old inode and nothing notices. This module detects that from inside the process:
//!
//! * the open segment file has no links left (`st_nlink == 0`, or `/proc/self/fd/<n>` reads
//!   `... (deleted)`), or
//! * the segment's path no longer exists or no longer names the open file (different
//!   `(dev, ino)`).
//!
//! It only compares; nothing opens the path. The check is skipped unless the descriptor is a
//! regular file. The logic is split into pure functions ([`assess`]) and a state machine
//! ([`LogGuard`]); only [`check`] / [`probe_path`] touch the system.

use std::fs::{File, Metadata};
use std::os::fd::{AsRawFd, BorrowedFd};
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

/// What `fstat` (plus the `/proc/self/fd/<n>` link text) says about the open log segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdoutState {
    pub id: FileId,
    /// Hard link count of the open file; 0 means it was unlinked.
    pub nlink: u64,
    /// `/proc/self/fd/<n>` reads `... (deleted)`.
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

/// A way in which the open log segment no longer is the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// The open segment file was unlinked.
    Unlinked,
    /// The segment path does not exist although the open file is still written.
    PathMissing { path: PathBuf },
    /// The segment path names a different file than the open one (renamed away and replaced).
    PathReplaced {
        path: PathBuf,
        stdout: FileId,
        found: FileId,
    },
}

impl Problem {
    /// Operator-facing description of the failed check.
    pub fn message(&self) -> String {
        const TAIL: &str = "records are going to a file that is no longer the log";
        match self {
            Self::Unlinked => format!(
                "log output check failed: the open log segment has been deleted \
                 (link count 0 / '(deleted)'); {TAIL}"
            ),
            Self::PathMissing { path } => format!(
                "log output check failed: log segment '{}' no longer exists but the keeper \
                 still writes to an open file; {TAIL}",
                path.display()
            ),
            Self::PathReplaced {
                path,
                stdout,
                found,
            } => format!(
                "log output check failed: log segment '{}' (dev:ino {found}) is no longer \
                 the open log segment (dev:ino {stdout}); it was renamed or replaced; {TAIL}",
                path.display()
            ),
        }
    }
}

/// Pure verdict: `Some(problem)` when the open segment is no longer the log, `None` when healthy.
///
/// The unlinked check comes first because it holds regardless of `log_path`.
pub fn assess(out: &StdoutState, log_path: Option<&Path>, probe: PathProbe) -> Option<Problem> {
    if out.nlink == 0 || out.deleted_link {
        return Some(Problem::Unlinked);
    }
    let path = log_path?;
    match probe {
        PathProbe::Missing => Some(Problem::PathMissing {
            path: path.to_path_buf(),
        }),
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
                        "log output recovered: log segment '{}' is again the open log segment",
                        path.display()
                    ),
                    None => {
                        "log output recovered: the open log segment is the log again".to_string()
                    }
                })
            }
            _ => None,
        }
    }
}

fn file_id(md: &Metadata) -> FileId {
    FileId {
        dev: md.dev(),
        ino: md.ino(),
    }
}

/// Builds the segment state from an `fstat` result; `None` unless it is a regular file.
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
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            PathProbe::Missing
        }
        Err(_) => PathProbe::Unknown,
    }
}

/// One full check of the open segment `fd` against `path`: `fstat` the descriptor, read
/// `/proc/self/fd/<n>` for a `(deleted)` suffix, stat `path` and compare `(dev, ino)`.
/// `None` when `fd` is not a regular file (or cannot be inspected), so the check does not apply.
pub fn check(fd: BorrowedFd<'_>, path: &Path) -> Option<Option<Problem>> {
    let md = File::from(fd.try_clone_to_owned().ok()?).metadata().ok()?;
    let deleted_link = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map(|target| target.to_string_lossy().ends_with(" (deleted)"))
        .unwrap_or(false);
    let out = stdout_state(&md, deleted_link)?;
    Some(assess(&out, Some(path), probe_path(path)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;

    fn id(ino: u64) -> FileId {
        FileId { dev: 1, ino }
    }

    fn state(ino: u64, nlink: u64, deleted_link: bool) -> StdoutState {
        StdoutState {
            id: id(ino),
            nlink,
            deleted_link,
        }
    }

    #[test]
    fn assess_covers_unlinked_missing_replaced_and_healthy() {
        let p = Path::new("/log/seg");
        assert_eq!(
            assess(&state(5, 0, false), Some(p), PathProbe::Present(id(5))),
            Some(Problem::Unlinked)
        );
        assert_eq!(
            assess(&state(5, 1, true), Some(p), PathProbe::Present(id(5))),
            Some(Problem::Unlinked)
        );
        assert_eq!(
            assess(&state(5, 1, false), Some(p), PathProbe::Missing),
            Some(Problem::PathMissing {
                path: p.to_path_buf()
            })
        );
        assert_eq!(
            assess(&state(5, 1, false), Some(p), PathProbe::Present(id(6))),
            Some(Problem::PathReplaced {
                path: p.to_path_buf(),
                stdout: id(5),
                found: id(6)
            })
        );
        assert_eq!(
            assess(&state(5, 1, false), Some(p), PathProbe::Present(id(5))),
            None
        );
        assert_eq!(
            assess(&state(5, 1, false), Some(p), PathProbe::Unknown),
            None
        );
    }

    #[test]
    fn guard_notifies_once_per_transition() {
        let mut g = LogGuard::new();
        let p = Path::new("/log/seg");
        assert!(g.observe(None, Some(p)).is_none());
        assert_eq!(
            g.observe(Some(Problem::Unlinked), Some(p)),
            Some(Problem::Unlinked.message())
        );
        assert!(g.observe(Some(Problem::Unlinked), Some(p)).is_none());
        assert_eq!(
            g.observe(None, Some(p)).as_deref(),
            Some("log output recovered: log segment '/log/seg' is again the open log segment")
        );
        assert!(g.observe(None, Some(p)).is_none());
        // Without a known path the recovery text omits it.
        assert!(g.observe(Some(Problem::Unlinked), None).is_some());
        assert_eq!(
            g.observe(None, None).as_deref(),
            Some("log output recovered: the open log segment is the log again")
        );
    }

    #[test]
    fn check_follows_the_real_file() {
        let dir = std::env::temp_dir().join(format!("eyelid-log-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("seg");
        let file = File::create(&path).unwrap();
        assert_eq!(check(file.as_fd(), &path), Some(None));

        let moved = dir.join("seg.moved");
        std::fs::rename(&path, &moved).unwrap();
        assert!(matches!(
            check(file.as_fd(), &path),
            Some(Some(Problem::PathMissing { .. }))
        ));

        File::create(&path).unwrap();
        assert!(matches!(
            check(file.as_fd(), &path),
            Some(Some(Problem::PathReplaced { .. }))
        ));

        std::fs::remove_file(&path).unwrap();
        std::fs::remove_file(&moved).unwrap();
        assert_eq!(check(file.as_fd(), &path), Some(Some(Problem::Unlinked)));

        let dirfd = File::open(&dir).unwrap();
        assert_eq!(check(dirfd.as_fd(), &dir), None);
        std::fs::remove_dir(&dir).unwrap();
    }
}
