//! Daemon side of the exe helper protocol.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use super::wire::{Request, Response, Status, MAX_RESPONSE_LEN};

/// Longest the tap thread waits for one reply. Generous: a cold multi-hundred-MB binary can
/// take a second or more to hash. Any timeout marks the helper disconnected, because a late
/// reply would otherwise be paired with the next request.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// A resolved executable: digest of the open file and its absolute path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExe {
    pub hash: [u8; 32],
    pub path: String,
}

/// Result of asking the helper about a PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Resolved(ResolvedExe),
    /// The helper is healthy but could not answer for this PID (exited, re-exec'd, unreadable).
    Unavailable,
    /// The helper died, timed out or broke the protocol. Permanent for this client.
    Disconnected,
}

pub struct HelperClient {
    fd: OwnedFd,
    disconnected: bool,
}

impl HelperClient {
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        let tv = libc::timeval {
            tv_sec: REPLY_TIMEOUT.as_secs() as libc::time_t,
            tv_usec: 0,
        };
        for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&tv as *const libc::timeval).cast(),
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { fd, disconnected: false })
    }

    pub fn is_connected(&self) -> bool {
        !self.disconnected
    }

    /// Blocks (up to the reply timeout) until the helper reports it finished its setup. An
    /// early exit of the helper (e.g. it could not acquire its capabilities) surfaces as an
    /// error here, so the daemon fails at startup instead of degrading on the first exec.
    pub fn wait_ready(&mut self) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        let mut buf = [0u8; 2];
        let n = loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                break n;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                self.disconnected = true;
                return Err(err);
            }
        };
        if n == 1 && buf[0] == super::serve::READY {
            return Ok(());
        }
        self.disconnected = true;
        if n == 0 {
            Err(io::Error::new(io::ErrorKind::UnexpectedEof, "exe helper exited during startup"))
        } else {
            Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected exe helper startup message"))
        }
    }

    /// Asks the helper for the executable of `pid`, which exec'd with command name `comm`.
    pub fn resolve(&mut self, pid: u32, comm: &str) -> Resolution {
        if self.disconnected {
            return Resolution::Disconnected;
        }
        match self.round_trip(&Request::new(pid, comm)) {
            Ok(resp) if resp.status == Status::Ok => {
                Resolution::Resolved(ResolvedExe { hash: resp.hash, path: resp.path })
            }
            Ok(_) => Resolution::Unavailable,
            Err(_) => {
                self.disconnected = true;
                Resolution::Disconnected
            }
        }
    }

    fn round_trip(&self, req: &Request) -> io::Result<Response> {
        let fd = self.fd.as_raw_fd();
        let out = req.encode();
        loop {
            let sent = unsafe { libc::send(fd, out.as_ptr().cast(), out.len(), libc::MSG_NOSIGNAL) };
            if sent >= 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        // One spare byte so an oversized datagram is seen as invalid, not silently truncated.
        let mut buf = [0u8; MAX_RESPONSE_LEN + 1];
        let n = loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                break n as usize;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "exe helper closed the socket"));
        }
        Response::decode(&buf[..n])
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed exe helper response"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helper::{serve, socketpair};
    use std::fs;

    fn self_comm() -> String {
        fs::read_to_string("/proc/self/comm").unwrap().trim_end().to_string()
    }

    #[test]
    fn test_resolve_through_real_serve_loop() {
        let (daemon, helper) = socketpair().unwrap();
        let t = std::thread::spawn(move || serve::serve(helper, 8));
        let mut client = HelperClient::new(daemon).unwrap();

        let exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        match client.resolve(std::process::id(), &self_comm()) {
            Resolution::Resolved(r) => {
                assert_eq!(r.path, exe.to_string_lossy());
                assert_eq!(r.hash, *blake3::hash(&fs::read(&exe).unwrap()).as_bytes());
            }
            other => panic!("expected Resolved, got {other:?}"),
        }
        // Healthy helper, unanswerable PID: Unavailable, and the client stays connected.
        assert_eq!(client.resolve(u32::MAX, "x"), Resolution::Unavailable);
        assert_eq!(client.resolve(std::process::id(), "wrong-comm"), Resolution::Unavailable);
        assert!(client.is_connected());

        drop(client);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn test_peer_close_disconnects_permanently() {
        let (daemon, helper) = socketpair().unwrap();
        drop(helper);
        let mut client = HelperClient::new(daemon).unwrap();
        assert_eq!(client.resolve(1, "init"), Resolution::Disconnected);
        assert!(!client.is_connected());
        assert_eq!(client.resolve(1, "init"), Resolution::Disconnected);
    }

    #[test]
    fn test_garbage_reply_disconnects() {
        let (daemon, helper) = socketpair().unwrap();
        let t = std::thread::spawn(move || {
            let fd = helper.as_raw_fd();
            let mut buf = [0u8; 64];
            unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            let junk = [0xffu8; 7];
            unsafe { libc::send(fd, junk.as_ptr().cast(), junk.len(), 0) };
            helper
        });
        let mut client = HelperClient::new(daemon).unwrap();
        assert_eq!(client.resolve(1, "init"), Resolution::Disconnected);
        drop(t.join().unwrap());
    }

    #[test]
    fn test_wait_ready_accepts_announcement() {
        let (daemon, helper) = socketpair().unwrap();
        serve::announce_ready(&helper).unwrap();
        let mut client = HelperClient::new(daemon).unwrap();
        client.wait_ready().unwrap();
        assert!(client.is_connected());
    }

    #[test]
    fn test_wait_ready_fails_when_helper_exits_early() {
        let (daemon, helper) = socketpair().unwrap();
        drop(helper);
        let mut client = HelperClient::new(daemon).unwrap();
        let err = client.wait_ready().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(!client.is_connected());
    }

    #[test]
    fn test_wait_ready_rejects_wrong_message() {
        let (daemon, helper) = socketpair().unwrap();
        let junk = [0x00u8];
        unsafe { libc::send(helper.as_raw_fd(), junk.as_ptr().cast(), 1, 0) };
        let mut client = HelperClient::new(daemon).unwrap();
        assert_eq!(client.wait_ready().unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
}
