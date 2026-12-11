//! Executable-identity helper: a small privileged process that resolves what binary a PID is
//! really running.
//!
//! After `eyelidd` drops privileges it can no longer read `/proc/<pid>/exe` of other users'
//! processes. A helper process forked *before* the drop keeps exactly `CAP_SYS_PTRACE` and
//! `CAP_DAC_READ_SEARCH` and answers one question over a `SOCK_SEQPACKET` socketpair: given a
//! PID (and the comm the exec event reported), what is the BLAKE3 digest and absolute path of
//! the open executable? It hashes the already-open file, so relative paths, `fexecve`, memfd,
//! mount namespaces and mode-0111 binaries all resolve, and the digest belongs to the file that
//! actually ran, not whatever the path names later.
//!
//! - [`wire`]: fixed-layout request/response messages.
//! - [`serve`]: the helper side (runs in the forked child).
//! - [`client`]: the daemon side (runs in the tap thread).

pub mod client;
pub mod serve;
pub mod wire;

pub use client::{HelperClient, Resolution, ResolvedExe};

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// `send(2)` on a datagram socket, retrying when interrupted by a signal.
pub(crate) fn send_retry(fd: RawFd, data: &[u8]) -> io::Result<()> {
    loop {
        let sent = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// `recv(2)` on a datagram socket, retrying when interrupted by a signal. Returns the datagram
/// length; 0 means the peer closed the socket.
pub(crate) fn recv_retry(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Creates the connected `SOCK_SEQPACKET` pair used between daemon and helper.
/// Returns `(daemon_end, helper_end)`; both are close-on-exec.
pub fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: socketpair succeeded, so both descriptors are valid and owned by us.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}
