//! Daemon side of the exe helper protocol.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use eyelid_hw::sysfs::PrivReader;

use super::wire::{
    AttrResponse, AttrStatus, Message, Origin, Request, Response, Status, MAX_ATTR_RESPONSE_LEN,
    MAX_RESPONSE_LEN,
};
use super::{recv_retry, send_retry};

/// Longest the tap thread waits for one reply. Generous: a cold multi-hundred-MB binary can
/// take a second or more to hash. Any timeout marks the helper disconnected, because a late
/// reply would otherwise be paired with the next request. Attribute reads share this budget.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// Longest the device thread waits for one attribute reply. Sysfs reads are quick, and the
/// caller feeds a watchdog, so this is much shorter than [`REPLY_TIMEOUT`].
const ATTR_REPLY_TIMEOUT: Duration = Duration::from_secs(2);

/// A resolved executable: digest of the open file, its absolute path and where the file comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedExe {
    pub hash: [u8; 32],
    pub path: String,
    pub origin: Origin,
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

/// Daemon end of the helper sockets. Cloning shares the connections (the tap thread resolves
/// executables, the device thread reads sysfs attributes).
///
/// Resolves and attribute reads use separate `SOCK_SEQPACKET` channels to the same helper
/// process, each with its own lock and disconnected flag: an attribute timeout never disables
/// hashing and attribute reads never wait behind a slow hash. Within a channel, a lock held
/// across each request/reply pair keeps replies from being mixed up.
#[derive(Clone)]
pub struct HelperClient {
    resolve: Arc<Mutex<Link>>,
    attr: Arc<Mutex<Link>>,
}

struct Link {
    fd: OwnedFd,
    disconnected: bool,
}

impl Link {
    fn new(fd: OwnedFd, timeout: Duration) -> io::Result<Arc<Mutex<Self>>> {
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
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
        Ok(Arc::new(Mutex::new(Self {
            fd,
            disconnected: false,
        })))
    }
}

fn lock(link: &Mutex<Link>) -> MutexGuard<'_, Link> {
    // The state is a socket and a flag; a panicking holder leaves nothing inconsistent
    // that the protocol checks would not catch.
    link.lock().unwrap_or_else(|e| e.into_inner())
}

impl HelperClient {
    /// `resolve_fd` and `attr_fd` are the daemon ends of the two helper channels.
    pub fn new(resolve_fd: OwnedFd, attr_fd: OwnedFd) -> io::Result<Self> {
        Self::with_timeouts(resolve_fd, attr_fd, REPLY_TIMEOUT, ATTR_REPLY_TIMEOUT)
    }

    pub(crate) fn with_timeouts(
        resolve_fd: OwnedFd,
        attr_fd: OwnedFd,
        resolve_timeout: Duration,
        attr_timeout: Duration,
    ) -> io::Result<Self> {
        Ok(Self {
            resolve: Link::new(resolve_fd, resolve_timeout)?,
            attr: Link::new(attr_fd, attr_timeout)?,
        })
    }

    /// Blocks (up to the reply timeout) until the helper reports it finished its setup. An
    /// early exit of the helper (e.g. it could not acquire its capabilities) surfaces as an
    /// error here, so the daemon fails at startup instead of degrading on the first exec.
    pub fn wait_ready(&self) -> io::Result<()> {
        let mut link = lock(&self.resolve);
        let mut buf = [0u8; 2];
        let n =
            recv_retry(link.fd.as_raw_fd(), &mut buf).inspect_err(|_| link.disconnected = true)?;
        if n == 1 && buf[0] == super::serve::READY {
            return Ok(());
        }
        link.disconnected = true;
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
    pub fn resolve(&self, pid: u32, comm: &str) -> Resolution {
        let mut link = lock(&self.resolve);
        if link.disconnected {
            return Resolution::Disconnected;
        }
        let msg = Message::Resolve(Request::new(pid, comm));
        match round_trip(&link, &msg, MAX_RESPONSE_LEN, Response::decode) {
            Ok(resp) if resp.status == Status::Ok => Resolution::Resolved(ResolvedExe {
                hash: resp.hash,
                path: resp.path,
                origin: resp.origin,
            }),
            Ok(_) => Resolution::Unavailable,
            Err(_) => {
                link.disconnected = true;
                Resolution::Disconnected
            }
        }
    }

    /// Whether executables can still be resolved: the resolve channel has not failed.
    /// Never waits: a resolve in progress (a slow hash) counts as connected.
    pub fn is_connected(&self) -> bool {
        match self.resolve.try_lock() {
            Ok(link) => !link.disconnected,
            Err(std::sync::TryLockError::Poisoned(p)) => !p.into_inner().disconnected,
            Err(std::sync::TryLockError::WouldBlock) => true,
        }
    }

    /// The path of the executable of `pid` (which runs with command name `comm`), without
    /// hashing it. Rides the attribute channel, so it never delays or disconnects hashing;
    /// `None` when the process is gone, was replaced, or the helper is unavailable.
    pub fn exe_path(&self, pid: u32, comm: &str) -> Option<String> {
        let wire = Message::ExePath(Request::new(pid, comm)).encode()?;
        let mut link = lock(&self.attr);
        if link.disconnected {
            return None;
        }
        match round_trip_raw(&link, &wire, MAX_ATTR_RESPONSE_LEN, AttrResponse::decode) {
            Ok(AttrResponse {
                status: AttrStatus::Ok,
                data,
            }) => String::from_utf8(data).ok(),
            Ok(_) => None,
            Err(_) => {
                link.disconnected = true;
                None
            }
        }
    }

    /// Reads a root-only sysfs attribute (at most 4096 bytes) through the helper. `None` when
    /// the helper denied the path (not on its allowlist), could not read it, or is gone. A
    /// denial or read error leaves the channel usable; a timeout or malformed reply disables
    /// attribute reads for every clone, but never [`resolve`](Self::resolve).
    pub fn read_sys_attr(&self, path: &Path) -> Option<Vec<u8>> {
        let msg = Message::ReadSysAttr(path.as_os_str().as_bytes().to_vec());
        // Unrepresentable (empty, over-long, NUL): nothing to ask, nothing broken.
        let wire = msg.encode()?;
        let mut link = lock(&self.attr);
        if link.disconnected {
            return None;
        }
        match round_trip_raw(&link, &wire, MAX_ATTR_RESPONSE_LEN, AttrResponse::decode) {
            Ok(AttrResponse {
                status: AttrStatus::Ok,
                data,
            }) => Some(data),
            Ok(_) => None,
            Err(_) => {
                link.disconnected = true;
                None
            }
        }
    }
}

impl PrivReader for HelperClient {
    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        self.read_sys_attr(path)
    }
}

fn round_trip<T>(
    link: &Link,
    msg: &Message,
    max_reply: usize,
    decode: fn(&[u8]) -> Option<T>,
) -> io::Result<T> {
    let wire = msg
        .encode()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "unencodable request"))?;
    round_trip_raw(link, &wire, max_reply, decode)
}

fn round_trip_raw<T>(
    link: &Link,
    wire: &[u8],
    max_reply: usize,
    decode: fn(&[u8]) -> Option<T>,
) -> io::Result<T> {
    let fd = link.fd.as_raw_fd();
    send_retry(fd, wire)?;
    // One spare byte so an oversized datagram is seen as invalid, not silently truncated.
    let mut buf = vec![0u8; max_reply + 1];
    let n = recv_retry(fd, &mut buf)?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "exe helper closed the socket",
        ));
    }
    decode(&buf[..n])
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed exe helper response"))
}

#[cfg(test)]
mod tests;
