//! Daemon PID file lifecycle management and advisory file locking (`flock`).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// Managed PID file holding an exclusive `flock` lock for the daemon's lifecycle.
///
/// On Drop the file is emptied and unlocked but deliberately left in place (see `Drop`).
/// File mode permissions for the PID lock file (rw-r--r--).
const PIDFILE_MODE: libc::mode_t = 0o644;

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
                format!("PID file '{}' is already locked: {}", path_buf.display(), err),
            ));
        }

        // Truncate file and write current process ID
        if unsafe { libc::ftruncate(fd, 0) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::flock(fd, libc::LOCK_UN);
                libc::close(fd);
            }
            return Err(err);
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
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::flock(fd, libc::LOCK_UN);
                libc::close(fd);
            }
            return Err(err);
        }

        Ok(Self {
            path: path_buf,
            fd,
        })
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

    #[test]
    fn test_pidfile_creation_locking_and_cleanup() {
        let _lock = crate::signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let pid_path = crate::test_support::unique_temp_path("test_pid", ".pid");

        // Ensure clean initial state
        let _ = std::fs::remove_file(&pid_path);

        // First instance succeeds
        let pidfile1 = PidFile::create(&pid_path).expect("failed to create first pidfile");
        assert!(pid_path.exists());
        assert_eq!(pidfile1.path(), pid_path);
        assert!(pidfile1.fd() > 2);

        // Read written PID
        let content = std::fs::read_to_string(&pid_path).expect("failed to read pidfile");
        assert_eq!(content.trim(), std::process::id().to_string());

        // Second instance on same path should fail with AlreadyExists
        let pidfile2_res = PidFile::create(&pid_path);
        assert!(pidfile2_res.is_err());
        assert_eq!(
            pidfile2_res.err().unwrap().kind(),
            std::io::ErrorKind::AlreadyExists
        );

        // Drop first instance
        drop(pidfile1);

        // The file is deliberately left in place, but no longer advertises the dead PID.
        assert!(pid_path.exists());
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap(), "");

        // Re-creation succeeds and writes the new PID.
        let pidfile3 = PidFile::create(&pid_path).expect("failed to recreate pidfile after drop");
        assert_eq!(std::fs::read_to_string(&pid_path).unwrap().trim(), std::process::id().to_string());
        drop(pidfile3);
        assert!(pid_path.exists());
        let _ = std::fs::remove_file(&pid_path);
    }

    #[test]
    fn test_pidfile_path_keeps_the_same_inode_across_restarts() {
        use std::os::unix::fs::MetadataExt;
        let _lock = crate::signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let pid_path = crate::test_support::unique_temp_path("test_inode", ".pid");

        let first = PidFile::create(&pid_path).expect("create pidfile");
        let ino = std::fs::metadata(&pid_path).unwrap().ino();
        drop(first);

        // flock locks the inode, so unlinking on drop would let a second daemon lock a new
        // inode while another still holds the old one. The path must keep the same inode.
        let second = PidFile::create(&pid_path).expect("recreate pidfile");
        assert_eq!(std::fs::metadata(&pid_path).unwrap().ino(), ino);
        drop(second);
        let _ = std::fs::remove_file(&pid_path);
    }

    #[test]
    fn test_pidfile_nul_path_rejected() {
        let res = PidFile::create("eyelid\0x.pid");
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_pidfile_unwritable_dir_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        assert!(unsafe { libc::geteuid() } != 0, "must run non-root (stages.sh unit enforces)");

        let dir = crate::test_support::unique_temp_path("test_unwritable", "");
        std::fs::create_dir(&dir).expect("create unwritable test dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
            .expect("set mode 0o500");

        let res = PidFile::create(dir.join("t.pid"));
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restore mode 0o700");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_pidfile_creates_nested_parents() {
        let base_dir = crate::test_support::unique_temp_path("test_nested", "");
        let pid_path = base_dir.join("a").join("b").join("c").join("t.pid");

        let pidfile = PidFile::create(&pid_path).expect("create pidfile with nested parents");
        assert!(pid_path.exists());
        drop(pidfile);

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn test_pidfile_fd_strictly_positive() {
        let _lock = crate::signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let pid_path = crate::test_support::unique_temp_path("test_fd", ".pid");
        let pidfile = PidFile::create(&pid_path).expect("create pidfile");
        assert!(pidfile.fd() > 2);
        drop(pidfile);
        let _ = std::fs::remove_file(&pid_path);
    }

    #[test]
    fn test_pidfile_create_fd_zero() {
        let _lock = crate::signals::TEST_SIGNAL_LOCK.lock().unwrap();
        struct StdinRestorer(libc::c_int);
        impl Drop for StdinRestorer {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::dup2(self.0, 0);
                        libc::close(self.0);
                    }
                }
            }
        }

        let saved = unsafe { libc::dup(0) };
        assert!(saved > 0, "failed to duplicate stdin fd");
        let _restorer = StdinRestorer(saved);

        unsafe { libc::close(0) };

        let pid_path = crate::test_support::unique_temp_path("test_fd0", ".pid");
        let res = PidFile::create(&pid_path);
        let pidfile = res.expect("PidFile::create should succeed when fd == 0");
        assert_eq!(pidfile.fd(), 0);
        drop(pidfile);
        let _ = std::fs::remove_file(&pid_path);
    }
}
