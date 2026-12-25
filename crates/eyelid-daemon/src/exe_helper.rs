//! Forks and confines the executable-identity helper (see [`eyelid_telemetry::helper`]).
//!
//! The helper is forked from `Coordinator::new`, while the daemon is still root and still
//! single-threaded, so `fork` is safe. The child immediately:
//!
//! 1. points stdin/stdout at `/dev/null` and closes every other descriptor (the pidfile
//!    `flock`, the DNS socket and the BPF fds must not outlive the daemon in the child);
//! 2. arranges to die with the daemon (`PR_SET_PDEATHSIG`) and resets signal dispositions;
//! 3. drops to the daemon's `--user`/`--group` while keeping exactly `CAP_SYS_PTRACE` and
//!    `CAP_DAC_READ_SEARCH`, clears the bounding and ambient sets, sets `NO_NEW_PRIVS` and
//!    marks itself non-dumpable so the same-uid daemon cannot ptrace it or read its memory;
//! 4. verifies the result from `/proc/self/status` and enters the serve loop.
//!
//! It stays a separate process, never a privileged thread: the DNS observer parses untrusted
//! packets in the daemon's address space.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use eyelid_telemetry::helper::{self, serve, HelperClient};

use crate::privileges;

const CAP_DAC_READ_SEARCH: u32 = 2;
const CAP_SYS_PTRACE: u32 = 19;
/// The only capabilities the helper keeps: read any file and inspect any process's `exe` link.
const HELPER_CAPS: u64 = (1 << CAP_DAC_READ_SEARCH) | (1 << CAP_SYS_PTRACE);

/// Handle to the forked helper process, used to reap it at shutdown.
pub struct HelperProcess {
    pid: libc::pid_t,
}

impl HelperProcess {
    /// Kills and reaps the helper. Call after the client socket is closed (the helper then
    /// exits on its own); the kill only makes shutdown deterministic.
    pub fn reap(self) {
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid, &mut status, 0);
        }
    }
}

/// Forks the helper. Must be called as root, before any thread is spawned.
pub fn spawn(
    user: &str,
    group: &str,
    hash_cache_capacity: usize,
) -> io::Result<(HelperClient, HelperProcess)> {
    if !privileges::is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the exe helper must be forked while still root",
        ));
    }
    // Name lookups are not async-signal-safe: resolve before forking.
    let (uid, gid) = privileges::resolve_target(user, group)?;
    // Two channels to the one helper: executable resolution and sysfs attribute reads, so a
    // stuck attribute read can never delay or disable hashing.
    let (daemon_end, helper_end) = helper::socketpair()?;
    let (daemon_attr_end, helper_attr_end) = helper::socketpair()?;
    let parent = unsafe { libc::getpid() };

    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop((daemon_end, daemon_attr_end));
            let code = match child_main(
                helper_end,
                helper_attr_end,
                parent,
                uid,
                gid,
                hash_cache_capacity,
            ) {
                Ok(()) => 0,
                Err(e) => {
                    eyelid_common::error!("eyelidd: exe helper failed: {e}");
                    1
                }
            };
            // No destructors or stdio flushing: this is a forked copy of the daemon.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop((helper_end, helper_attr_end));
            let process = HelperProcess { pid };
            let started = HelperClient::new(daemon_end, daemon_attr_end)
                .and_then(|client| client.wait_ready().map(|()| client));
            match started {
                Ok(client) => Ok((client, process)),
                Err(e) => {
                    process.reap();
                    Err(io::Error::new(
                        e.kind(),
                        format!(
                            "exe helper failed to start: {e} (it needs CAP_SYS_PTRACE and CAP_DAC_READ_SEARCH in the host namespace; see its message above)"
                        ),
                    ))
                }
            }
        }
    }
}

fn child_main(
    sock: OwnedFd,
    attr_sock: OwnedFd,
    parent: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
    cache: usize,
) -> io::Result<()> {
    let sock = at_least_fd3(sock)?;
    let attr_sock = at_least_fd3(attr_sock)?;
    redirect_stdio_to_null()?;
    close_fds_except(&[sock.as_raw_fd(), attr_sock.as_raw_fd()]);

    // The daemon may already have died between fork and prctl.
    if !privileges::arm_parent_death(parent)? {
        return Ok(());
    }
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    privileges::confine_with_caps(uid, gid, HELPER_CAPS)?;
    // The credential change cleared the death signal.
    if !privileges::arm_parent_death(parent)? {
        return Ok(());
    }
    serve::announce_ready(&sock)?;
    serve::serve(sock, attr_sock, cache)
}

/// Moves `fd` out of the stdio range so redirecting 0/1 cannot clobber it.
pub(crate) fn at_least_fd3(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    let dup = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if dup < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

pub(crate) fn redirect_stdio_to_null() -> io::Result<()> {
    unsafe {
        let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null < 0 {
            return Err(io::Error::last_os_error());
        }
        for target in [0, 1] {
            if libc::dup2(null, target) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        if null > 2 {
            libc::close(null);
        }
    }
    Ok(())
}

/// Closes every descriptor above stderr except those in `keep`.
pub(crate) fn close_fds_except(keep: &[libc::c_int]) {
    let mut keep: Vec<u32> = keep.iter().map(|&fd| fd as u32).collect();
    keep.sort_unstable();
    keep.dedup();
    // The gaps between the kept descriptors: [3, k0), (k0, k1), ..., (kn, MAX].
    let mut ok = true;
    let mut next = 3u32;
    for &k in &keep {
        if k > next {
            ok &= unsafe { libc::syscall(libc::SYS_close_range, next, k - 1, 0u32) } == 0;
        }
        next = k + 1;
    }
    ok &= unsafe { libc::syscall(libc::SYS_close_range, next, u32::MAX, 0u32) } == 0;
    if !ok {
        // Kernels before 5.9 lack close_range.
        let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(256, 65_536) as libc::c_int;
        for fd in 3..max {
            if !keep.contains(&(fd as u32)) {
                unsafe { libc::close(fd) };
            }
        }
    }
}
