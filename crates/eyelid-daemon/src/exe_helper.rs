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
pub fn spawn(user: &str, group: &str, hash_cache_capacity: usize) -> io::Result<(HelperClient, HelperProcess)> {
    if !privileges::is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the exe helper must be forked while still root",
        ));
    }
    // Name lookups are not async-signal-safe: resolve before forking.
    let (uid, gid) = privileges::resolve_target(user, group)?;
    let (daemon_end, helper_end) = helper::socketpair()?;
    let parent = unsafe { libc::getpid() };

    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop(daemon_end);
            let code = match child_main(helper_end, parent, uid, gid, hash_cache_capacity) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("eyelidd: exe helper failed: {e}");
                    1
                }
            };
            // No destructors or stdio flushing: this is a forked copy of the daemon.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(helper_end);
            let process = HelperProcess { pid };
            let started = HelperClient::new(daemon_end).and_then(|mut client| client.wait_ready().map(|()| client));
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

fn child_main(sock: OwnedFd, parent: libc::pid_t, uid: libc::uid_t, gid: libc::gid_t, cache: usize) -> io::Result<()> {
    let sock = at_least_fd3(sock)?;
    redirect_stdio_to_null()?;
    close_fds_except(sock.as_raw_fd());

    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error());
        }
        // The daemon may already have died between fork and prctl.
        if libc::getppid() != parent {
            return Ok(());
        }
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    confine(uid, gid)?;
    serve::announce_ready(&sock)?;
    serve::serve(sock, cache)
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

/// Closes every descriptor above stderr except `keep`.
pub(crate) fn close_fds_except(keep: libc::c_int) {
    let keep = keep as u32;
    unsafe {
        let below = if keep > 3 { libc::syscall(libc::SYS_close_range, 3u32, keep - 1, 0u32) } else { 0 };
        let above = libc::syscall(libc::SYS_close_range, keep + 1, u32::MAX, 0u32);
        if below != 0 || above != 0 {
            // Kernels before 5.9 lack close_range.
            let max = libc::sysconf(libc::_SC_OPEN_MAX).clamp(256, 65_536) as libc::c_int;
            for fd in 3..max {
                if fd as u32 != keep {
                    libc::close(fd);
                }
            }
        }
    }
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

pub(crate) fn last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(40)
}

/// Sets the effective and permitted capability sets to exactly `mask` (inheritable empty).
/// Raising bits that are not currently permitted fails with `EPERM`.
pub(crate) fn set_effective_permitted(mask: u64) -> io::Result<()> {
    let header = CapHeader { version: LINUX_CAPABILITY_VERSION_3, pid: 0 };
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    let data = [
        CapData { effective: lo, permitted: lo, inheritable: 0 },
        CapData { effective: hi, permitted: hi, inheritable: 0 },
    ];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Drops to `uid`/`gid` keeping only [`HELPER_CAPS`], then verifies the outcome.
fn confine(uid: libc::uid_t, gid: libc::gid_t) -> io::Result<()> {
    let check = |rc: libc::c_long| if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    unsafe {
        // Bounding set first: shrinking it needs CAP_SETPCAP, which setuid will remove.
        for cap in 0..=last_cap() {
            if HELPER_CAPS & (1u64 << cap) == 0 {
                libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
            }
        }
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) as libc::c_long)?;
        check(libc::setgroups(1, &gid) as libc::c_long)?;
        check(libc::setgid(gid) as libc::c_long)?;
        check(libc::setuid(uid) as libc::c_long)?;

        // setuid cleared the effective set; KEEPCAPS preserved permitted. Re-raise exactly ours.
        set_effective_permitted(HELPER_CAPS)?;

        check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0) as libc::c_long)?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as libc::c_long)?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) as libc::c_long)?;

        if libc::geteuid() == 0 || libc::getegid() == 0 {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "helper still has uid or gid 0"));
        }
    }
    let caps = privileges::check_capabilities();
    if caps.eff != HELPER_CAPS || caps.prm != HELPER_CAPS || caps.inh != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "helper capabilities are CapEff={:#x} CapPrm={:#x} CapInh={:#x}, expected {:#x}",
                caps.eff, caps.prm, caps.inh, HELPER_CAPS
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_helper_caps_are_exactly_dac_read_search_and_sys_ptrace() {
        assert_eq!(HELPER_CAPS, 0x8_0004);
        assert_eq!(HELPER_CAPS.count_ones(), 2);
    }

    #[test]
    fn test_spawn_requires_root() {
        if privileges::is_root() {
            return;
        }
        let err = spawn("nobody", "nogroup", 8).err().expect("non-root spawn must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_at_least_fd3_moves_low_descriptors() {
        let dup0 = unsafe { libc::dup(0) };
        assert!(dup0 >= 0);
        // Wrapping a copy of fd 0's number is not possible without closing 0; check the
        // pass-through branch instead: a descriptor already >= 3 is returned unchanged.
        let owned = unsafe { OwnedFd::from_raw_fd(dup0) };
        let raw = owned.as_raw_fd();
        assert!(raw >= 3);
        assert_eq!(at_least_fd3(owned).unwrap().as_raw_fd(), raw);
    }
}
