//! Helper side: runs in the forked, privileged child and answers [`Request`]s until the
//! daemon closes its end of the socket.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;

use super::wire::{Request, Response, Status, COMM_LEN, REQUEST_LEN};
use crate::hasher::Blake3Hasher;

/// Resolves requests against `/proc`, caching digests by inode.
pub struct Resolver {
    hasher: Blake3Hasher,
}

impl Resolver {
    pub fn new(hash_cache_capacity: usize) -> Self {
        Self { hasher: Blake3Hasher::new(hash_cache_capacity) }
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

        let comm = match fs::read(format!("/proc/{}/comm", req.pid)) {
            Ok(c) => c,
            Err(_) => return Response::failed(Status::Gone),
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
            Ok(hash) => Response { status: Status::Ok, hash, path },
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
    let msg = [READY];
    let sent = unsafe { libc::send(sock.as_raw_fd(), msg.as_ptr().cast(), msg.len(), libc::MSG_NOSIGNAL) };
    if sent == msg.len() as isize {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Serves requests on `sock` until the peer closes it (returns `Ok`) or an I/O error occurs.
pub fn serve(sock: OwnedFd, hash_cache_capacity: usize) -> io::Result<()> {
    let mut resolver = Resolver::new(hash_cache_capacity);
    let fd = sock.as_raw_fd();
    let mut buf = [0u8; REQUEST_LEN + 1];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n == 0 {
            return Ok(());
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let response = match Request::decode(&buf[..n as usize]) {
            Some(req) => resolver.resolve(&req),
            None => Response::failed(Status::Unreadable),
        };
        let out = response.encode();
        let sent = unsafe { libc::send(fd, out.as_ptr().cast(), out.len(), libc::MSG_NOSIGNAL) };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::BrokenPipe || err.kind() == io::ErrorKind::ConnectionReset {
                return Ok(());
            }
            return Err(err);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn self_comm() -> String {
        fs::read_to_string("/proc/self/comm").unwrap().trim_end().to_string()
    }

    #[test]
    fn test_resolve_own_process_matches_file_digest_and_path() {
        let mut resolver = Resolver::new(8);
        let resp = resolver.resolve(&Request::new(std::process::id(), &self_comm()));
        assert_eq!(resp.status, Status::Ok);

        let exe = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(resp.path, exe.to_string_lossy());
        let expected = blake3::hash(&fs::read(&exe).unwrap());
        assert_eq!(resp.hash, *expected.as_bytes());
    }

    #[test]
    fn test_resolve_comm_mismatch_is_rejected() {
        let mut resolver = Resolver::new(8);
        let resp = resolver.resolve(&Request::new(std::process::id(), "definitely-not-me"));
        assert_eq!(resp.status, Status::Mismatch);
        assert_eq!(resp.hash, [0; 32]);
        assert!(resp.path.is_empty());
    }

    #[test]
    fn test_resolve_missing_pid_is_gone() {
        let mut resolver = Resolver::new(8);
        let resp = resolver.resolve(&Request::new(u32::MAX, "x"));
        assert_eq!(resp.status, Status::Gone);
    }

    #[test]
    fn test_comm_matches_ignores_nul_padding_and_newline() {
        let req = Request::new(1, "sh");
        assert!(comm_matches(&req.comm, b"sh\n"));
        assert!(comm_matches(&req.comm, b"sh"));
        assert!(!comm_matches(&req.comm, b"sh2\n"));
        assert!(!comm_matches(&req.comm, b"s\n"));
        assert!(!comm_matches(&Request::new(1, "").comm, b"sh\n"));
    }

    #[test]
    fn test_serve_answers_and_exits_on_eof() {
        let (daemon, helper) = super::super::socketpair().unwrap();
        let t = std::thread::spawn(move || serve(helper, 8));

        let comm = self_comm();
        let req = Request::new(std::process::id(), &comm).encode();
        let fd = daemon.as_raw_fd();
        assert_eq!(unsafe { libc::send(fd, req.as_ptr().cast(), req.len(), 0) }, req.len() as isize);
        let mut buf = [0u8; super::super::wire::MAX_RESPONSE_LEN];
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0);
        assert_eq!(Response::decode(&buf[..n as usize]).unwrap().status, Status::Ok);

        // A malformed request still gets a reply, keeping request/response in lockstep.
        let junk = [1u8, 2, 3];
        unsafe { libc::send(fd, junk.as_ptr().cast(), junk.len(), 0) };
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n > 0);
        assert_eq!(Response::decode(&buf[..n as usize]).unwrap().status, Status::Unreadable);

        drop(daemon);
        t.join().unwrap().unwrap();
    }
}
