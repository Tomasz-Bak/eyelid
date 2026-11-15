//! The resolver guard: a forked process that keeps `/etc/resolv.conf` pointing at the daemon.
//!
//! Rewriting a root-owned file needs privilege the daemon gives up after startup, so, like the
//! exe helper, this is a separate process forked from `Coordinator::new` while the daemon is
//! still root and single-threaded. It keeps uid 0 (so it owns the files it must replace) but
//! drops every capability, sets `NO_NEW_PRIVS` and becomes non-dumpable.
//!
//! - It watches the file's directory with inotify (writers replace the file by rename, so the
//!   file itself cannot be watched) and re-checks periodically in case events were missed.
//! - Findings travel to the daemon as JSON datagrams ([`Report`]) over a `SOCK_SEQPACKET` pair.
//! - It does not exit with the daemon's signals. When the daemon's end of the socket closes,
//!   cleanly or by crash, it restores the nameservers it replaced and only then exits, so a
//!   dead daemon never leaves the host without DNS. (`SIGKILL` of the guard itself cannot be
//!   covered.)

use std::ffi::OsStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eyelid_telemetry::helper;

use crate::exe_helper::{at_least_fd3, close_fds_except, last_cap, redirect_stdio_to_null, set_effective_permitted};
use crate::privileges;
use crate::resolv::{Action, ContestTracker, GuardCore, Report};

/// First (and only non-report) message: setup finished, the guard is about to serve.
const READY: u8 = 0x52;
/// How long `spawn` waits for the guard to finish its setup.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// Quiet time after a directory event before the file is re-read, so a writer's burst of
/// operations (truncate, write, rename) is seen as one change.
const DEBOUNCE: Duration = Duration::from_millis(100);
/// Longest a continuous stream of events may postpone a check.
const MAX_DEFER: Duration = Duration::from_millis(500);
/// Periodic re-check, covering missed or overflowed inotify events.
const RECHECK: Duration = Duration::from_secs(5);
/// How long `finish` waits for the guard to restore the file and exit before killing it.
const FINISH_TIMEOUT: Duration = Duration::from_secs(5);

/// Daemon side of the guard connection.
pub struct GuardClient {
    fd: OwnedFd,
}

impl GuardClient {
    /// Returns every report that has arrived, without blocking. `Err` means the guard is gone.
    pub fn poll(&mut self) -> io::Result<Vec<Report>> {
        let mut reports = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = unsafe {
                libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT)
            };
            if n > 0 {
                if let Some(report) = Report::from_json(&buf[..n as usize]) {
                    reports.push(report);
                }
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "resolver guard exited"));
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock => return Ok(reports),
                io::ErrorKind::Interrupted => continue,
                _ => return Err(err),
            }
        }
    }

    fn wait_ready(&self) -> io::Result<()> {
        let tv = libc::timeval { tv_sec: READY_TIMEOUT.as_secs() as libc::time_t, tv_usec: 0 };
        let rc = unsafe {
            libc::setsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 2];
        let n = loop {
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n >= 0 {
                break n;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        };
        match n {
            1 if buf[0] == READY => Ok(()),
            0 => Err(io::Error::new(io::ErrorKind::UnexpectedEof, "resolver guard exited during startup")),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected resolver guard startup message")),
        }
    }
}

/// Handle used to wait for the guard at shutdown. Dropping it waits too, so no exit path
/// leaves the guard mid-restore; drop the [`GuardClient`] first.
pub struct GuardProcess {
    /// 0 once the guard has been reaped.
    pid: libc::pid_t,
}

impl GuardProcess {
    /// Waits for the guard to notice the closed socket, restore `resolv.conf` and exit. The
    /// caller must drop its [`GuardClient`] first. Kills it if it takes too long.
    pub fn finish(mut self) {
        self.wait();
    }

    fn wait(&mut self) {
        if self.pid <= 0 {
            return;
        }
        let pid = std::mem::replace(&mut self.pid, 0);
        let deadline = Instant::now() + FINISH_TIMEOUT;
        loop {
            let mut status = 0;
            let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if rc != 0 {
                return; // exited (rc == pid) or no such child (rc == -1)
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, &mut status, 0);
                }
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for GuardProcess {
    fn drop(&mut self) {
        self.wait();
    }
}

/// Forks the guard for `path`, enforcing `nameserver <ours>`. Must be called as root, before any
/// thread exists. Fails if the guard cannot confine itself or does not report ready.
pub fn spawn(path: PathBuf, ours: String) -> io::Result<(GuardClient, GuardProcess)> {
    if !privileges::is_root() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the resolver guard must be forked while still root",
        ));
    }
    let (daemon_end, guard_end) = helper::socketpair()?;

    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop(daemon_end);
            let code = match child_main(guard_end, GuardCore::new(path, ours)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("eyelidd: resolver guard failed: {e}");
                    1
                }
            };
            // No destructors or stdio flushing: this is a forked copy of the daemon.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(guard_end);
            let process = GuardProcess { pid };
            let client = GuardClient { fd: daemon_end };
            match client.wait_ready() {
                Ok(()) => Ok((client, process)),
                Err(e) => {
                    drop(client);
                    process.finish();
                    Err(io::Error::new(e.kind(), format!("resolver guard failed to start: {e}")))
                }
            }
        }
    }
}

fn send(sock: &OwnedFd, report: &Report) {
    let json = report.to_json();
    // Best effort: a vanished daemon is noticed through the socket on the next poll.
    unsafe { libc::send(sock.as_raw_fd(), json.as_ptr().cast(), json.len(), libc::MSG_NOSIGNAL) };
}

/// Drops every capability and privilege-gaining path. The process stays uid 0, so it can still
/// replace the root-owned files it owns, but holds no capability to override permissions.
fn confine() -> io::Result<()> {
    unsafe {
        for cap in 0..=last_cap() {
            libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
        }
    }
    set_effective_permitted(0)?;
    let check = |rc: libc::c_int| if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    unsafe {
        check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0))?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
    }
    let caps = privileges::check_capabilities();
    if caps.eff != 0 || caps.prm != 0 || caps.inh != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("guard capabilities are CapEff={:#x} CapPrm={:#x}, expected none", caps.eff, caps.prm),
        ));
    }
    Ok(())
}

/// inotify instance watching one directory for changes to one file name.
struct DirWatch {
    fd: OwnedFd,
    name: Vec<u8>,
}

impl DirWatch {
    fn new(file: &Path) -> io::Result<Self> {
        let dir = file.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let name = file
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "resolv.conf path has no file name"))?;
        let raw = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let c_dir = std::ffi::CString::new(dir.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mask = libc::IN_CLOSE_WRITE
            | libc::IN_MODIFY
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_TO
            | libc::IN_MOVED_FROM
            | libc::IN_ATTRIB;
        if unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c_dir.as_ptr(), mask) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, name: name.as_bytes().to_vec() })
    }

    /// Drains pending events; true if any concerned our file (or the queue overflowed).
    fn drain_relevant(&self) -> bool {
        let mut relevant = false;
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                return relevant;
            }
            relevant |= event_names_match(&buf[..n as usize], &self.name);
        }
    }
}

/// True if any inotify event in `buf` names `name`, or the kernel queue overflowed.
fn event_names_match(buf: &[u8], name: &[u8]) -> bool {
    let header = std::mem::size_of::<libc::inotify_event>();
    let mut off = 0;
    while off + header <= buf.len() {
        let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap_or([0; 4]));
        let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap_or([0; 4])) as usize;
        if mask & libc::IN_Q_OVERFLOW != 0 {
            return true;
        }
        let end = (off + header + len).min(buf.len());
        let raw = &buf[(off + header).min(end)..end];
        let event_name = raw.split(|&b| b == 0).next().unwrap_or(&[]);
        if OsStr::from_bytes(event_name) == OsStr::from_bytes(name) {
            return true;
        }
        off += header + len;
    }
    false
}

fn child_main(sock: OwnedFd, mut core: GuardCore) -> io::Result<()> {
    let sock = at_least_fd3(sock)?;
    redirect_stdio_to_null()?;
    close_fds_except(sock.as_raw_fd());
    unsafe {
        // Only the closed socket ends the guard (after it restores the file); a Ctrl-C or
        // service stop aimed at the daemon's process group must not skip the restore.
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGPIPE] {
            libc::signal(sig, libc::SIG_IGN);
        }
    }
    let watch = DirWatch::new(core.path())?;
    confine()?;

    let ready = [READY];
    if unsafe { libc::send(sock.as_raw_fd(), ready.as_ptr().cast(), 1, libc::MSG_NOSIGNAL) } != 1 {
        return Err(io::Error::last_os_error());
    }

    let mut contest = ContestTracker::default();
    let mut run_check = |core: &mut GuardCore| {
        if let Some(report) = core.check() {
            if matches!(report.action, Action::Enforced | Action::Reverted) && contest.record(Instant::now()) {
                send(
                    &sock,
                    &Report::new(
                        Action::Contested,
                        report.found.clone(),
                        Vec::new(),
                        Some("another program keeps rewriting resolv.conf".to_string()),
                    ),
                );
            }
            send(&sock, &report);
        }
    };

    run_check(&mut core);
    let mut pending_since: Option<Instant> = None;
    loop {
        let wait = match pending_since {
            Some(since) => DEBOUNCE.min(MAX_DEFER.saturating_sub(since.elapsed())),
            None => RECHECK,
        };
        let mut fds = [
            libc::pollfd { fd: watch.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: sock.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, wait.as_millis() as libc::c_int) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }

        if fds[1].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if fds[1].revents & libc::POLLIN != 0 {
            // The daemon never writes after startup; readable means EOF (or noise to discard).
            let mut scratch = [0u8; 64];
            let n = unsafe { libc::recv(sock.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len(), libc::MSG_DONTWAIT) };
            if n == 0 {
                break;
            }
        }

        let mut due = rc == 0;
        if fds[0].revents & libc::POLLIN != 0 && watch.drain_relevant() {
            pending_since.get_or_insert_with(Instant::now);
            due = pending_since.is_some_and(|s| s.elapsed() >= MAX_DEFER);
        }
        if due {
            pending_since = None;
            run_check(&mut core);
        }
    }

    // The daemon is gone: put the nameservers back so the host keeps working without us.
    if let Some(report) = core.restore() {
        send(&sock, &report);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(mask: u32, name: &str) -> Vec<u8> {
        let padded = (name.len() + 1).div_ceil(4) * 4;
        let mut v = Vec::new();
        v.extend_from_slice(&1i32.to_ne_bytes()); // wd
        v.extend_from_slice(&mask.to_ne_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes()); // cookie
        v.extend_from_slice(&(padded as u32).to_ne_bytes());
        v.extend_from_slice(name.as_bytes());
        v.resize(v.len() + (padded - name.len()), 0);
        v
    }

    #[test]
    fn test_event_names_match_filters_by_file_name() {
        let mut buf = event(libc::IN_MODIFY, "hosts");
        buf.extend(event(libc::IN_CREATE, ".resolv.conf.dhcpcd.123"));
        assert!(!event_names_match(&buf, b"resolv.conf"));

        buf.extend(event(libc::IN_MOVED_TO, "resolv.conf"));
        assert!(event_names_match(&buf, b"resolv.conf"));
        assert!(event_names_match(&event(libc::IN_CLOSE_WRITE, "resolv.conf"), b"resolv.conf"));
    }

    #[test]
    fn test_event_names_match_treats_overflow_as_relevant_and_survives_truncation() {
        let overflow = event(libc::IN_Q_OVERFLOW, "");
        assert!(event_names_match(&overflow, b"resolv.conf"));
        let good = event(libc::IN_MODIFY, "resolv.conf");
        assert!(!event_names_match(&good[..good.len() - 5], b"resolv.conf"), "truncated name must not match");
        assert!(!event_names_match(&good[..7], b"resolv.conf"), "partial header is ignored");
        assert!(!event_names_match(&[], b"resolv.conf"));
    }

    #[test]
    fn test_spawn_requires_root() {
        if privileges::is_root() {
            return;
        }
        let err = spawn(PathBuf::from("/tmp/resolv.conf.test"), "127.0.0.1".into()).err().expect("non-root spawn must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_dir_watch_sees_atomic_replacement_and_ignores_other_files() {
        let dir = crate::test_support::unique_temp_path("guard_watch", "");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("resolv.conf");
        std::fs::write(&file, "nameserver 1.1.1.1\n").unwrap();
        let watch = DirWatch::new(&file).unwrap();

        std::fs::write(dir.join("hosts"), "x").unwrap();
        assert!(!watch.drain_relevant(), "other files in the directory are not ours");

        let tmp = dir.join(".resolv.conf.tmp");
        std::fs::write(&tmp, "nameserver 8.8.8.8\n").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        assert!(watch.drain_relevant(), "rename over the file is a change");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
