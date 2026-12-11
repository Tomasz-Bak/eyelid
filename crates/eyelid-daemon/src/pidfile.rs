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
                format!("PID file '{}' is already locked: {}", path_buf.display(), err),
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
