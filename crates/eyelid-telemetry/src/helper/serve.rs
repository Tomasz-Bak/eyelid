//! Helper side: runs in the forked, privileged child and answers [`Request`]s until the
//! daemon closes its end of the socket.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;

use super::wire::{Request, Response, Status, COMM_LEN, REQUEST_LEN};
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
        match self.hasher.hash_open_file(file) {
            Ok(hash) => Response {
                status: Status::Ok,
                hash,
                path,
            },
            Err(_) => Response::failed(Status::Unreadable),
        }
    }
}

/// Compares the requested comm with the contents of `/proc/<pid>/comm` (name plus newline).
fn comm_matches(requested: &[u8; COMM_LEN], proc_comm: &[u8]) -> bool {
    let want = requested.split(|&b| b == 0).next().unwrap_or(&[]);
    let got = proc_comm.strip_suffix(b"\n").unwrap_or(proc_comm);
    want == got
}

/// Byte the helper sends once its setup (confinement) succeeded, before it serves requests.
pub(crate) const READY: u8 = 0x52;

/// Tells the daemon the helper finished its setup and is about to serve.
pub fn announce_ready(sock: &OwnedFd) -> io::Result<()> {
    send_retry(sock.as_raw_fd(), &[READY])
}

/// Serves requests on `sock` until the peer closes it (returns `Ok`) or an I/O error occurs.
pub fn serve(sock: OwnedFd, hash_cache_capacity: usize) -> io::Result<()> {
    let mut resolver = Resolver::new(hash_cache_capacity);
    let fd = sock.as_raw_fd();
    let mut buf = [0u8; REQUEST_LEN + 1];
    loop {
        let n = recv_retry(fd, &mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let response = match Request::decode(&buf[..n]) {
            Some(req) => resolver.resolve(&req),
            None => Response::failed(Status::Unreadable),
        };
        let out = response.encode();
        if let Err(err) = send_retry(fd, &out) {
            return match err.kind() {
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset => Ok(()),
                _ => Err(err),
            };
        }
    }
}
