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
//! - [`origin`]: whether the executed file is the host's own or a container's.
//! - [`serve`]: the helper side (runs in the forked child).
//! - [`client`]: the daemon side (runs in the tap thread).

pub mod client;
pub mod origin;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;

    #[test]
    fn socketpair_preserves_datagram_boundaries_both_ways() {
        let (a, b) = socketpair().unwrap();
        send_retry(a.as_raw_fd(), b"one").unwrap();
        send_retry(a.as_raw_fd(), b"second").unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(recv_retry(b.as_raw_fd(), &mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], b"one");
        assert_eq!(recv_retry(b.as_raw_fd(), &mut buf).unwrap(), 6);
        assert_eq!(&buf[..6], b"second");
        send_retry(b.as_raw_fd(), b"reply").unwrap();
        assert_eq!(recv_retry(a.as_raw_fd(), &mut buf).unwrap(), 5);
        assert_eq!(&buf[..5], b"reply");
    }

    #[test]
    fn recv_returns_zero_after_peer_closes() {
        let (a, b) = socketpair().unwrap();
        drop(a);
        let mut buf = [0u8; 8];
        assert_eq!(recv_retry(b.as_raw_fd(), &mut buf).unwrap(), 0);
    }

    #[test]
    fn send_to_closed_peer_is_an_error_not_a_signal() {
        let (a, b) = socketpair().unwrap();
        drop(b);
        let err = send_retry(a.as_raw_fd(), b"x").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn socketpair_is_close_on_exec() {
        let (a, b) = socketpair().unwrap();
        for fd in [a.as_raw_fd(), b.as_raw_fd()] {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            assert!(flags & libc::FD_CLOEXEC != 0);
        }
    }
}
