//! Daemon side of the exe helper protocol.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::Duration;

use super::wire::{Request, Response, Status, MAX_RESPONSE_LEN};
use super::{recv_retry, send_retry};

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
        Ok(Self {
            fd,
            disconnected: false,
        })
    }

    /// Blocks (up to the reply timeout) until the helper reports it finished its setup. An
    /// early exit of the helper (e.g. it could not acquire its capabilities) surfaces as an
    /// error here, so the daemon fails at startup instead of degrading on the first exec.
    pub fn wait_ready(&mut self) -> io::Result<()> {
        let mut buf = [0u8; 2];
        let n =
            recv_retry(self.fd.as_raw_fd(), &mut buf).inspect_err(|_| self.disconnected = true)?;
        if n == 1 && buf[0] == super::serve::READY {
            return Ok(());
        }
        self.disconnected = true;
        if n == 0 {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "exe helper exited during startup",
            ))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected exe helper startup message",
            ))
        }
    }

    /// Asks the helper for the executable of `pid`, which exec'd with command name `comm`.
    pub fn resolve(&mut self, pid: u32, comm: &str) -> Resolution {
        if self.disconnected {
            return Resolution::Disconnected;
        }
        match self.round_trip(&Request::new(pid, comm)) {
            Ok(resp) if resp.status == Status::Ok => Resolution::Resolved(ResolvedExe {
                hash: resp.hash,
                path: resp.path,
            }),
            Ok(_) => Resolution::Unavailable,
            Err(_) => {
                self.disconnected = true;
                Resolution::Disconnected
            }
        }
    }

    fn round_trip(&self, req: &Request) -> io::Result<Response> {
        let fd = self.fd.as_raw_fd();
        send_retry(fd, &req.encode())?;
        // One spare byte so an oversized datagram is seen as invalid, not silently truncated.
        let mut buf = [0u8; MAX_RESPONSE_LEN + 1];
        let n = recv_retry(fd, &mut buf)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "exe helper closed the socket",
            ));
        }
        Response::decode(&buf[..n]).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed exe helper response")
        })
    }
}
