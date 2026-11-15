use std::fs::File;
use std::io::{self, Write};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

static QUIT: AtomicBool = AtomicBool::new(false);
static RESIZED: AtomicBool = AtomicBool::new(false);
static RESTORED: AtomicBool = AtomicBool::new(false);
static SAVED: OnceLock<(RawFd, libc::termios)> = OnceLock::new();

extern "C" fn sig_handler(sig: libc::c_int) {
    match sig {
        libc::SIGINT | libc::SIGTERM | libc::SIGHUP | libc::SIGQUIT => {
            QUIT.store(true, Ordering::SeqCst);
        }
        libc::SIGWINCH => {
            RESIZED.store(true, Ordering::SeqCst);
        }
        _ => {}
    }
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
            return Err(io::Error::new(io::ErrorKind::WriteZero, "zero bytes written to fd"));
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

impl Terminal {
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

        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        let _ = SAVED.set((fd, orig));
        RESTORED.store(false, Ordering::SeqCst);

        let mut raw = orig;
        raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
        raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;

        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(err);
        }

        if let Err(err) = write_all_fd(fd, ENTER_SCREEN) {
            unsafe {
                libc::tcsetattr(fd, libc::TCSAFLUSH, &orig);
                libc::close(fd);
            }
            return Err(err);
        }
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_terminal();
            prev(info);
        }));

        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = sig_handler as *const () as usize;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);

            for &sig in &[libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGWINCH] {
                if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                    let err = io::Error::last_os_error();
                    libc::tcsetattr(fd, libc::TCSAFLUSH, &orig);
                    libc::close(fd);
                    return Err(err);
                }
            }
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
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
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

pub fn restore_terminal() {
    if RESTORED.swap(true, Ordering::SeqCst) {
        return;
    }
    if let Some(&(fd, ref saved)) = SAVED.get() {
        unsafe {
            let _ = write_all_fd(fd, LEAVE_SCREEN);
            libc::tcsetattr(fd, libc::TCSAFLUSH, saved);
        }
    }
}

pub fn quit_requested() -> bool {
    QUIT.load(Ordering::SeqCst)
}

pub fn take_resized() -> bool {
    RESIZED.swap(false, Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_size_falls_back_on_non_tty() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2: {}", io::Error::last_os_error());
        let rd = fds[0];
        let wr = fds[1];
        unsafe { libc::close(wr) };

        let term = Terminal {
            tty: unsafe { File::from_raw_fd(rd) },
        };
        assert_eq!(term.size(), DEFAULT_SIZE);
    }

    #[test]
    fn test_write_all_fd_handles_wouldblock() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2: {}", io::Error::last_os_error());
        let rd = fds[0];
        let wr = fds[1];

        let buf = vec![0x42u8; 256 * 1024];
        let buf_clone = buf.clone();

        let (tx, rx) = std::sync::mpsc::channel();

        let reader = std::thread::spawn(move || {
            rx.recv().expect("channel handshake");
            let mut received = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = unsafe {
                    libc::read(
                        rd,
                        chunk.as_mut_ptr() as *mut libc::c_void,
                        chunk.len(),
                    )
                };
                if n > 0 {
                    received.extend_from_slice(&chunk[..n as usize]);
                } else if n == 0 {
                    break;
                } else {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock {
                        let mut pfd = libc::pollfd {
                            fd: rd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        unsafe { libc::poll(&mut pfd, 1, 100) };
                        continue;
                    }
                    panic!("read error: {err}");
                }
            }
            unsafe { libc::close(rd) };
            received
        });

        // Pre-fill the pipe buffer until WouldBlock to guarantee write_all_fd encounters WouldBlock
        let mut pre_fill = Vec::new();
        let chunk = [0xAAu8; 4096];
        loop {
            let rc = unsafe {
                libc::write(
                    wr,
                    chunk.as_ptr() as *const libc::c_void,
                    chunk.len(),
                )
            };
            if rc > 0 {
                pre_fill.extend_from_slice(&chunk[..rc as usize]);
            } else {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    break;
                }
                panic!("pre-fill failed: {err}");
            }
        }
        tx.send(()).expect("send handshake");

        let res = write_all_fd(wr, &buf);
        assert!(res.is_ok(), "write_all_fd failed: {:?}", res);
        unsafe { libc::close(wr) };

        let received = reader.join().expect("reader join");
        assert_eq!(received.len(), pre_fill.len() + buf_clone.len());
        assert_eq!(&received[..pre_fill.len()], pre_fill.as_slice());
        assert_eq!(&received[pre_fill.len()..], buf_clone.as_slice());
    }

    #[test]
    fn test_read_input_drains_until_wouldblock() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2: {}", io::Error::last_os_error());
        let rd = fds[0];
        let wr = fds[1];

        let written = unsafe {
            libc::write(wr, b"abc".as_ptr() as *const libc::c_void, 3)
        };
        assert_eq!(written, 3);

        let mut term = Terminal {
            tty: unsafe { File::from_raw_fd(rd) },
        };
        let mut inbuf = Vec::new();
        let res = term.read_input(&mut inbuf);
        assert!(res.is_ok(), "read_input failed: {:?}", res);
        assert_eq!(inbuf, b"abc");

        unsafe { libc::close(wr) };
    }
}
