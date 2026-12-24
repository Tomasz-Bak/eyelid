//! Daemon PID file lifecycle management and advisory file locking (`flock`).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// File mode permissions for the PID lock file (rw-r--r--).
const PIDFILE_MODE: libc::mode_t = 0o644;

/// Managed PID file holding an exclusive `flock` lock for the daemon's lifecycle.
///
/// On Drop the file is emptied and unlocked but deliberately left in place (see `Drop`).
#[derive(Debug)]
pub struct PidFile {
    path: PathBuf,
    fd: libc::c_int,
}

impl PidFile {
    /// Creates or opens the PID file at `path`, acquires an exclusive non-blocking lock,
    /// and writes the current process ID.
    ///
    /// If another process holds the lock, returns an `std::io::ErrorKind::AlreadyExists` error.
    pub fn create<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();

        if let Some(parent) = path_buf.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let c_path = CString::new(path_buf.as_os_str().as_bytes())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;

        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
                PIDFILE_MODE,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Acquire exclusive non-blocking file lock
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "PID file '{}' is already locked: {}",
                    path_buf.display(),
                    err
                ),
            ));
        }

        // Truncate file and write current process ID
        if unsafe { libc::ftruncate(fd, 0) } != 0 {
            return Err(unlock_and_close(fd));
        }

        let pid_str = format!("{}\n", std::process::id());
        let pid_bytes = pid_str.as_bytes();
        let written = unsafe {
            libc::write(
                fd,
                pid_bytes.as_ptr() as *const libc::c_void,
                pid_bytes.len(),
            )
        };
        if written < 0 || (written as usize) != pid_bytes.len() {
            return Err(unlock_and_close(fd));
        }

        Ok(Self { path: path_buf, fd })
    }

    /// Returns the filesystem path to this PID file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the underlying file descriptor.
    pub fn fd(&self) -> libc::c_int {
        self.fd
    }
}

/// Releases `fd` after a failed setup step and returns the OS error that caused the failure
/// (captured before the cleanup syscalls can overwrite `errno`).
fn unlock_and_close(fd: libc::c_int) -> std::io::Error {
    let err = std::io::Error::last_os_error();
    unsafe {
        libc::flock(fd, libc::LOCK_UN);
        libc::close(fd);
    }
    err
}

impl Drop for PidFile {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                // Never unlink: the lock lives on the inode, so the path must keep pointing at
                // the same one. Truncate while still holding the lock so the file never
                // advertises a dead PID. Needs only the open fd, so it works after the
                // privilege drop.
                libc::ftruncate(self.fd, 0);
                libc::flock(self.fd, libc::LOCK_UN);
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    /// Unique scratch directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "eyelid-pidfile-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn create_writes_the_pid_and_makes_missing_parent_directories() {
        let s = Scratch::new();
        let path = s.0.join("run/nested/eyelidd.pid");
        let pidfile = PidFile::create(&path).unwrap();
        assert_eq!(pidfile.path(), path);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n", std::process::id())
        );
    }

    #[test]
    fn a_second_daemon_is_refused_and_leaves_the_pid_alone() {
        let s = Scratch::new();
        let path = s.0.join("eyelidd.pid");
        let first = PidFile::create(&path).unwrap();
        let err = PidFile::create(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(
            err.to_string().contains(&path.display().to_string()),
            "{err}"
        );
        assert!(err.to_string().contains("already locked"), "{err}");
        // The refused attempt neither truncated the file nor released the first lock.
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert!(PidFile::create(&path).is_err());
        drop(first);
    }

    #[test]
    fn drop_empties_but_keeps_the_file_and_frees_the_lock() {
        let s = Scratch::new();
        let path = s.0.join("eyelidd.pid");
        drop(PidFile::create(&path).unwrap());
        // Kept, so the lock keeps living on one inode; but it no longer advertises a pid.
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        let again = PidFile::create(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n", std::process::id())
        );
        drop(again);
    }

    #[test]
    fn a_stale_unlocked_file_is_taken_over_and_fully_overwritten() {
        let s = Scratch::new();
        let path = s.0.join("eyelidd.pid");
        // Left behind by a crashed daemon: no lock, a long dead pid and trailing garbage.
        std::fs::write(&path, "4194999\nstale stale stale stale stale\n").unwrap();
        let _pidfile = PidFile::create(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            format!("{}\n", std::process::id())
        );
    }

    #[test]
    fn the_descriptor_does_not_leak_into_children() {
        let s = Scratch::new();
        let pidfile = PidFile::create(s.0.join("eyelidd.pid")).unwrap();
        let flags = unsafe { libc::fcntl(pidfile.fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::FD_CLOEXEC, 0);
    }

    #[test]
    fn unusable_paths_are_errors() {
        let s = Scratch::new();
        // A path with an interior NUL cannot be passed to open(2).
        let err = PidFile::create(PathBuf::from("a\0b")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // The parent is a regular file.
        let blocker = s.0.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        assert!(PidFile::create(blocker.join("eyelidd.pid")).is_err());
        // The pid file itself is a directory.
        assert!(PidFile::create(&s.0).is_err());
    }
}
