//! Terminal backend: raw mode, window size, signals, polling. The only module with `unsafe`.

use std::fs::File;
use std::io::{self, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, Once};
use std::thread::ThreadId;

static QUIT: AtomicBool = AtomicBool::new(false);
static RESIZED: AtomicBool = AtomicBool::new(false);
static RESTORED: AtomicBool = AtomicBool::new(false);
static SAVED: Mutex<Option<(RawFd, libc::termios)>> = Mutex::new(None);
static HOOK: Once = Once::new();
/// Read and write ends of the signal self-pipe; -1 until [`Terminal::open`] creates it.
static SIG_PIPE_R: AtomicI32 = AtomicI32::new(-1);
static SIG_PIPE_W: AtomicI32 = AtomicI32::new(-1);

extern "C" fn sig_handler(sig: libc::c_int) {
    match sig {
        libc::SIGINT | libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT => {
            QUIT.store(true, Ordering::SeqCst);
        }
        libc::SIGWINCH => {
            RESIZED.store(true, Ordering::SeqCst);
        }
        _ => return,
    }
    // Wake a poll that started after the flag check but before the signal arrived.
    // Only async-signal-safe calls here; errno is preserved for the interrupted code.
    let w = SIG_PIPE_W.load(Ordering::Relaxed);
    if w >= 0 {
        let byte = 1u8;
        unsafe {
            let saved = *libc::__errno_location();
            libc::write(w, &byte as *const u8 as *const libc::c_void, 1);
            *libc::__errno_location() = saved;
        }
    }
}

/// Creates the signal self-pipe once (non-blocking, close-on-exec).
fn ensure_signal_pipe() -> io::Result<()> {
    if SIG_PIPE_R.load(Ordering::SeqCst) >= 0 {
        return Ok(());
    }
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    SIG_PIPE_W.store(fds[1], Ordering::SeqCst);
    SIG_PIPE_R.store(fds[0], Ordering::SeqCst);
    Ok(())
}

fn drain_signal_pipe() {
    let r = SIG_PIPE_R.load(Ordering::SeqCst);
    if r < 0 {
        return;
    }
    let mut buf = [0u8; 64];
    while unsafe { libc::read(r, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) } > 0 {}
}

pub struct Terminal {
    tty: File,
}

/// Terminal escape sequence to switch to alternate screen, hide cursor, clear screen, and home cursor.
const ENTER_SCREEN: &[u8] = b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H";

/// Terminal escape sequence to reset attributes, show cursor, and switch back to main screen.
const LEAVE_SCREEN: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";

/// Fallback terminal dimension (columns, rows) when window size query fails or reports zero.
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// Timeout in milliseconds to poll for tty write availability when a write would block.
const WRITE_POLL_MS: i32 = 100;

fn write_all_fd(fd: RawFd, bytes: &[u8]) -> io::Result<()> {
    let mut written = 0;
    while written < bytes.len() {
        let rc = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr() as *const libc::c_void,
                bytes.len() - written,
            )
        };
        if rc > 0 {
            written += rc as usize;
        } else if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "zero bytes written to fd",
            ));
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, WRITE_POLL_MS) };
                if prc < 0 {
                    let perr = io::Error::last_os_error();
                    if perr.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(perr);
                }
                continue;
            }
            return Err(err);
        }
    }
    Ok(())
}

/// Signals the terminal layer handles.
const HANDLED_SIGNALS: [libc::c_int; 5] = [
    libc::SIGINT,
    libc::SIGTERM,
    libc::SIGHUP,
    libc::SIGQUIT,
    libc::SIGWINCH,
];

/// Dispositions replaced by [`install_handlers`], put back by [`restore_handlers`].
static PREV_ACTIONS: Mutex<Vec<(libc::c_int, libc::sigaction)>> = Mutex::new(Vec::new());
/// The thread that owns the terminal (the one that called [`Terminal::open`]).
static OWNER: Mutex<Option<ThreadId>> = Mutex::new(None);

/// Installs [`sig_handler`] for `sigs`, remembering the previous dispositions. On failure the
/// already installed ones are put back.
fn install_handlers(sigs: &[libc::c_int]) -> io::Result<()> {
    let Ok(mut prev) = PREV_ACTIONS.lock() else {
        return Err(io::Error::other("signal state poisoned"));
    };
    for &sig in sigs {
        let old = unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sig_handler as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(sig, &sa, &mut old) != 0 {
                let err = io::Error::last_os_error();
                for (s, o) in prev.drain(..) {
                    libc::sigaction(s, &o, std::ptr::null_mut());
                }
                return Err(err);
            }
            old
        };
        prev.push((sig, old));
    }
    Ok(())
}

/// Puts back the dispositions saved by [`install_handlers`]. Idempotent; never blocks.
fn restore_handlers() {
    let mut prev = match PREV_ACTIONS.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    for (s, o) in prev.drain(..) {
        unsafe { libc::sigaction(s, &o, std::ptr::null_mut()) };
    }
}

/// Whether a panic on `current` must restore the terminal. A panic on another thread (e.g.
/// a worker job caught by `catch_unwind`) leaves the UI alive, so it must not; with
/// `panic = "abort"` any panic ends the process and the terminal must be restored first.
fn restore_on_panic(owner: Option<ThreadId>, current: ThreadId, abort: bool) -> bool {
    abort || owner == Some(current)
}

impl Terminal {
    /// Opens `/dev/tty`, installs the signal handlers, enters raw mode and the alternate
    /// screen. Everything is undone by [`restore_terminal`] (also on drop and from a panic
    /// hook); on error nothing is left changed.
    pub fn open() -> io::Result<Terminal> {
        let dev_tty = std::ffi::CString::new("/dev/tty")
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let fd = unsafe {
            libc::open(
                dev_tty.as_ptr(),
                libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fail = |err: io::Error| {
            unsafe { libc::close(fd) };
            Err(err)
        };

        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            return fail(io::Error::last_os_error());
        }
        if let Err(err) = ensure_signal_pipe() {
            return fail(err);
        }
        drain_signal_pipe();
        QUIT.store(false, Ordering::SeqCst);
        RESIZED.store(false, Ordering::SeqCst);

        // Handlers first: a SIGTERM/SIGHUP between raw mode and the first poll must only set
        // the quit flag, never kill the process with the tty still raw.
        if let Err(err) = install_handlers(&HANDLED_SIGNALS) {
            return fail(err);
        }

        let mut raw = orig;
        raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
        // VMIN 1 with O_NONBLOCK: no pending input is EAGAIN, so a read of 0 can only mean
        // hangup (`read_input`). VMIN 0 would make every empty read return 0.
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            let err = io::Error::last_os_error();
            restore_handlers();
            return fail(err);
        }

        // Raw mode is on: from here `restore_terminal` undoes everything. The saved state is
        // recorded only now, so a failed tcsetattr can never leave a stale fd behind.
        if let Ok(mut saved) = SAVED.lock() {
            *saved = Some((fd, orig));
        }
        if let Ok(mut owner) = OWNER.lock() {
            *owner = Some(std::thread::current().id());
        }
        RESTORED.store(false, Ordering::SeqCst);
        HOOK.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let owner = OWNER.try_lock().ok().and_then(|o| *o);
                if restore_on_panic(owner, std::thread::current().id(), cfg!(panic = "abort")) {
                    restore_terminal();
                }
                prev(info);
            }));
        });
        if let Err(err) = write_all_fd(fd, ENTER_SCREEN) {
            restore_terminal();
            return fail(err);
        }

        let tty = unsafe { File::from_raw_fd(fd) };
        Ok(Terminal { tty })
    }

    pub fn fd(&self) -> RawFd {
        self.tty.as_raw_fd()
    }

    pub fn size(&self) -> (u16, u16) {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(self.fd(), libc::TIOCGWINSZ, &mut ws) };
        if rc != 0 || ws.ws_col == 0 || ws.ws_row == 0 {
            DEFAULT_SIZE
        } else {
            (ws.ws_col, ws.ws_row)
        }
    }

    /// Appends pending input to `buf`. A hung-up terminal (read returns 0, or `EIO` as on a
    /// closed pty) is reported as [`io::ErrorKind::UnexpectedEof`]; callers should quit.
    pub fn read_input(&mut self, buf: &mut Vec<u8>) -> io::Result<()> {
        let mut chunk = [0u8; 1024];
        loop {
            let rc = unsafe {
                libc::read(
                    self.fd(),
                    chunk.as_mut_ptr() as *mut libc::c_void,
                    chunk.len(),
                )
            };
            if rc > 0 {
                buf.extend_from_slice(&chunk[..rc as usize]);
            } else if rc == 0 {
                // The tty is non-blocking: "no data" is EAGAIN, so 0 means hangup.
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "terminal hung up",
                ));
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                if err.raw_os_error() == Some(libc::EIO) {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "terminal hung up",
                    ));
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn write_frame(&mut self, frame: &str) -> io::Result<()> {
        write_all_fd(self.fd(), frame.as_bytes())?;
        self.tty.flush()?;
        Ok(())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Leaves the alternate screen and restores the saved terminal modes. Idempotent; safe to
/// call from a panic hook (never blocks on the state lock).
pub fn restore_terminal() {
    if RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    let saved = match SAVED.try_lock() {
        Ok(guard) => *guard,
        Err(std::sync::TryLockError::Poisoned(p)) => *p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some((fd, saved)) = saved {
        let _ = write_all_fd(fd, LEAVE_SCREEN);
        unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &saved) };
    }
    // Back to the default dispositions, so SIGINT/SIGTERM stop the process again.
    restore_handlers();
}

pub fn quit_requested() -> bool {
    QUIT.load(Ordering::SeqCst)
}

pub fn take_resized() -> bool {
    RESIZED.swap(false, Ordering::SeqCst)
}

/// Which of the polled descriptors are readable after [`Terminal::wait`].
#[derive(Debug, Default)]
pub struct Ready {
    /// The terminal has input.
    pub tty: bool,
    /// One flag per extra descriptor, in the order given.
    pub extra: Vec<bool>,
}

impl Terminal {
    /// Waits until the terminal or one of `extra` is readable, a signal arrives, or
    /// `timeout_ms` passes (negative = forever). A signal wake-up reports nothing readable;
    /// check [`quit_requested`] / [`take_resized`] afterwards. Hangup and error conditions
    /// count as readable so the next read reports them.
    pub fn wait(&self, extra: &[RawFd], timeout_ms: i32) -> io::Result<Ready> {
        let mut fds = Vec::with_capacity(extra.len() + 2);
        let mk = |fd: RawFd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        fds.push(mk(self.fd()));
        fds.push(mk(SIG_PIPE_R.load(Ordering::SeqCst)));
        fds.extend(extra.iter().map(|&fd| mk(fd)));
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                return Ok(Ready {
                    tty: false,
                    extra: vec![false; extra.len()],
                });
            }
            return Err(err);
        }
        if fds[1].revents != 0 {
            drain_signal_pipe();
        }
        Ok(Ready {
            tty: is_ready(&fds[0]),
            extra: fds[2..].iter().map(is_ready).collect(),
        })
    }
}

/// Waits until one of `fds` is readable (or hung up) or `timeout_ms` passes (negative =
/// forever); returns one flag per descriptor. A signal interruption reports none ready.
pub fn wait_readable(fds: &[RawFd], timeout_ms: i32) -> io::Result<Vec<bool>> {
    let mut p: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let rc = unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            return Ok(vec![false; fds.len()]);
        }
        return Err(err);
    }
    Ok(p.iter().map(is_ready).collect())
}

fn is_ready(p: &libc::pollfd) -> bool {
    p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0
}

/// True when `fd` refers to a terminal.
pub fn isatty(fd: RawFd) -> bool {
    unsafe { libc::isatty(fd) == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_restores_only_on_the_owning_thread_or_when_aborting() {
        let me = std::thread::current().id();
        let other = std::thread::spawn(|| std::thread::current().id())
            .join()
            .unwrap();
        assert!(restore_on_panic(Some(me), me, false));
        assert!(!restore_on_panic(Some(me), other, false));
        assert!(!restore_on_panic(None, me, false));
        assert!(restore_on_panic(Some(me), other, true));
    }

    fn disposition(sig: libc::c_int) -> usize {
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        unsafe { libc::sigaction(sig, std::ptr::null(), &mut old) };
        old.sa_sigaction
    }

    #[test]
    fn handlers_are_installed_and_put_back() {
        // SIGUSR2 is not used elsewhere in this test binary.
        let before = disposition(libc::SIGUSR2);
        install_handlers(&[libc::SIGUSR2]).unwrap();
        assert_eq!(
            disposition(libc::SIGUSR2),
            sig_handler as *const () as usize
        );
        restore_handlers();
        assert_eq!(disposition(libc::SIGUSR2), before);
        restore_handlers(); // idempotent
        assert_eq!(disposition(libc::SIGUSR2), before);
    }

    #[test]
    fn isatty_is_false_for_a_pipe() {
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        assert!(!isatty(fds[0]));
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn signal_handler_sets_flags_and_wakes_the_pipe() {
        ensure_signal_pipe().unwrap();
        drain_signal_pipe();
        take_resized();
        sig_handler(libc::SIGWINCH);
        assert!(take_resized());
        assert!(!take_resized());
        let mut pfd = libc::pollfd {
            fd: SIG_PIPE_R.load(Ordering::SeqCst),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 1);
        drain_signal_pipe();
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);
    }
}
