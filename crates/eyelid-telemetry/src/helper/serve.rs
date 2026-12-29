//! Helper side: runs in the forked, privileged child and answers [`Request`]s until the
//! daemon closes its end of the socket.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

use super::wire::{
    AttrResponse, AttrStatus, Message, Request, Response, Status, COMM_LEN, MAX_ATTR_DATA_LEN,
    MAX_MESSAGE_LEN,
};
use super::{recv_retry, send_retry};
use crate::hasher::Blake3Hasher;

/// Resolves requests against `/proc`, caching digests by inode.
pub struct Resolver {
    hasher: Blake3Hasher,
}

impl Resolver {
    pub fn new(hash_cache_capacity: usize) -> Self {
        Self {
            hasher: Blake3Hasher::new(hash_cache_capacity),
        }
    }

    /// Opens `/proc/<pid>/exe`, then verifies the PID still runs the process that produced the
    /// event (comm unchanged), and returns the digest and path of the open file.
    ///
    /// The identity check runs after the open: if the PID was reused or the process exec'd
    /// again in between, the comm no longer matches and the answer is discarded.
    pub fn resolve(&mut self, req: &Request) -> Response {
        let exe = format!("/proc/{}/exe", req.pid);
        let file: File = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&exe)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Response::failed(Status::Gone),
            Err(_) => return Response::failed(Status::Unreadable),
        };

        let Ok(comm) = fs::read(format!("/proc/{}/comm", req.pid)) else {
            return Response::failed(Status::Gone);
        };
        if !comm_matches(&req.comm, &comm) {
            return Response::failed(Status::Mismatch);
        }

        // Path of the file we actually hold, not of whatever the PID points at later.
        let path = match fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
            Ok(p) => String::from_utf8_lossy(p.as_os_str().as_bytes()).into_owned(),
            Err(_) => return Response::failed(Status::Unreadable),
        };
        let origin = super::origin::classify(req.pid, &file, &path);
        match self.hasher.hash_open_file(file) {
            Ok(hash) => Response {
                status: Status::Ok,
                hash,
                path,
                origin,
            },
            Err(_) => Response::failed(Status::Unreadable),
        }
    }
}

impl Resolver {
    /// The path `/proc/<pid>/exe` points at, for a process still running with the requested
    /// comm. Nothing is opened or hashed.
    pub fn exe_path(req: &Request) -> AttrResponse {
        let Ok(path) = fs::read_link(format!("/proc/{}/exe", req.pid)) else {
            return AttrResponse::failed(AttrStatus::Error);
        };
        let Ok(comm) = fs::read(format!("/proc/{}/comm", req.pid)) else {
            return AttrResponse::failed(AttrStatus::Error);
        };
        let data = path.as_os_str().as_bytes();
        if !comm_matches(&req.comm, &comm) || data.len() > MAX_ATTR_DATA_LEN {
            return AttrResponse::failed(AttrStatus::Error);
        }
        AttrResponse {
            status: AttrStatus::Ok,
            data: data.to_vec(),
        }
    }
}

/// Compares the requested comm with the contents of `/proc/<pid>/comm` (name plus newline).
fn comm_matches(requested: &[u8; COMM_LEN], proc_comm: &[u8]) -> bool {
    let want = requested.split(|&b| b == 0).next().unwrap_or(&[]);
    let got = proc_comm.strip_suffix(b"\n").unwrap_or(proc_comm);
    want == got
}

/// Canonical form of an untrusted attribute path: the parent directory canonicalized (so
/// `/sys/class/dmi/id` and `/sys/class/block/sda/device` resolve to their `/sys/devices/...`
/// homes, following symlinks such as `device -> ../../../0:0:0:0`) with the final component
/// appended verbatim. The path must be absolute and contain no `..` segment.
pub(crate) fn canonical_attr_path(path: &[u8]) -> Result<PathBuf, AttrStatus> {
    let path = Path::new(std::ffi::OsStr::from_bytes(path));
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(AttrStatus::Denied);
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(AttrStatus::Denied);
    };
    // Nonexistent or unreadable parent: nothing to leak, but also nothing to allow.
    let parent = fs::canonicalize(parent).map_err(|_| AttrStatus::Error)?;
    Ok(parent.join(name))
}

/// Reads a privileged sysfs attribute for [`Message::ReadSysAttr`].
///
/// `allowed` must accept the [`canonical_attr_path`]. The final component is opened with
/// `O_NOFOLLOW`, so a symlink planted as the attribute is refused, and the opened object must
/// be a regular file.
pub(crate) fn read_attr(path: &[u8], allowed: fn(&Path) -> bool) -> AttrResponse {
    let canonical = match canonical_attr_path(path) {
        Ok(p) => p,
        Err(status) => return AttrResponse::failed(status),
    };
    if !allowed(&canonical) {
        return AttrResponse::failed(AttrStatus::Denied);
    }
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&canonical)
    {
        Ok(f) => f,
        // `O_NOFOLLOW` on a symlink final component.
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return AttrResponse::failed(AttrStatus::Denied)
        }
        Err(_) => return AttrResponse::failed(AttrStatus::Error),
    };
    match file.metadata() {
        Ok(m) if m.is_file() => {}
        _ => return AttrResponse::failed(AttrStatus::Error),
    }
    let mut data = Vec::new();
    match file.take(MAX_ATTR_DATA_LEN as u64).read_to_end(&mut data) {
        Ok(_) => AttrResponse {
            status: AttrStatus::Ok,
            data,
        },
        Err(_) => AttrResponse::failed(AttrStatus::Error),
    }
}

/// Byte the helper sends once its setup (confinement) succeeded, before it serves requests.
pub(crate) const READY: u8 = 0x52;

/// Tells the daemon the helper finished its setup and is about to serve.
pub fn announce_ready(sock: &OwnedFd) -> io::Result<()> {
    send_retry(sock.as_raw_fd(), &[READY])
}

/// Serves requests until the resolve socket is closed by the peer (returns `Ok`) or an I/O
/// error occurs. `resolve_sock` carries [`Message::Resolve`]; `attr_sock` carries
/// [`Message::ReadSysAttr`] on its own channel so a stuck attribute reader on the daemon side
/// never delays hashing. Closing only the attribute socket just stops serving it.
pub fn serve(
    resolve_sock: OwnedFd,
    attr_sock: OwnedFd,
    hash_cache_capacity: usize,
) -> io::Result<()> {
    serve_with(
        resolve_sock,
        attr_sock,
        hash_cache_capacity,
        eyelid_hw::sysfs::is_privileged_attr,
    )
}

/// [`serve`] with the attribute allowlist as a parameter, so tests can use a temp directory
/// instead of `/sys`. Production always passes `is_privileged_attr`.
pub(crate) fn serve_with(
    resolve_sock: OwnedFd,
    attr_sock: OwnedFd,
    hash_cache_capacity: usize,
    allowed: fn(&Path) -> bool,
) -> io::Result<()> {
    let mut resolver = Resolver::new(hash_cache_capacity);
    let resolve_fd = resolve_sock.as_raw_fd();
    let mut attr_fd = Some(attr_sock.as_raw_fd());
    let mut buf = [0u8; MAX_MESSAGE_LEN + 1];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: resolve_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                // A negative fd is ignored by poll.
                fd: attr_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        // Hashing first: it is the latency-sensitive path.
        for (i, fd) in [Some(resolve_fd), attr_fd].into_iter().enumerate() {
            let Some(fd) = fd else { continue };
            if fds[i].revents == 0 {
                continue;
            }
            let n = recv_retry(fd, &mut buf)?;
            if n == 0 {
                if i == 0 {
                    return Ok(());
                }
                attr_fd = None;
                continue;
            }
            let out = match Message::decode(&buf[..n]) {
                Some(Message::Resolve(req)) if i == 0 => resolver.resolve(&req).encode(),
                Some(Message::ReadSysAttr(path)) if i == 1 => read_attr(&path, allowed).encode(),
                Some(Message::ExePath(req)) if i == 1 => Resolver::exe_path(&req).encode(),
                // Unknown, malformed or sent on the wrong channel: a failure the client
                // rejects as malformed (attribute channel) or treats as unavailable (resolve).
                _ => Response::failed(Status::Unreadable).encode(),
            };
            if let Err(err) = send_retry(fd, &out) {
                match err.kind() {
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => {
                        if i == 0 {
                            return Ok(());
                        }
                        attr_fd = None;
                    }
                    _ => return Err(err),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
