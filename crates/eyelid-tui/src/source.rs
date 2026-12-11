use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

pub const DEFAULT_LOG_PATH: &str = "/var/log/eyelid/eyelidd.ndjson";
pub const READ_CHUNK_MAX: usize = 4 << 20;
const READ_BUF_BYTES: usize = 64 * 1024;

pub struct LogSource {
    inner: SourceInner,
    label: String,
    lines: LineSplitter,
    ended: bool,
}

/// Reassembles newline-terminated lines from arbitrarily split byte chunks.
struct LineSplitter {
    partial: Vec<u8>,
    /// Discard bytes up to the next newline (the start was cut off, or a line was too long).
    skip_to_newline: bool,
}

impl LineSplitter {
    fn new(skip_to_newline: bool) -> Self {
        Self {
            partial: Vec::new(),
            skip_to_newline,
        }
    }

    fn reset(&mut self) {
        self.partial.clear();
        self.skip_to_newline = false;
    }

    /// Delivers a line without its trailing `\r`.
    fn deliver(line: &[u8], on_line: &mut dyn FnMut(&str)) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        on_line(&String::from_utf8_lossy(line));
    }

    fn feed(&mut self, chunk: &[u8], on_line: &mut dyn FnMut(&str)) {
        self.partial.extend_from_slice(chunk);
        let mut start = 0;
        while let Some(pos) = self.partial[start..].iter().position(|&b| b == b'\n') {
            if self.skip_to_newline {
                self.skip_to_newline = false;
            } else {
                Self::deliver(&self.partial[start..start + pos], on_line);
            }
            start += pos + 1;
        }
        self.partial.drain(..start);
        if self.partial.len() > MAX_LINE_BYTES {
            self.partial.clear();
            self.skip_to_newline = true;
        }
    }

    /// Delivers the unterminated final line at end of input.
    fn finish(&mut self, on_line: &mut dyn FnMut(&str)) {
        if !self.partial.is_empty() && !self.skip_to_newline {
            Self::deliver(&self.partial, on_line);
        }
        self.partial.clear();
    }
}

enum SourceInner {
    File(FileSource),
    Fd { fd: RawFd, orig_flags: libc::c_int },
}

struct FileSource {
    file: File,
    path: PathBuf,
    dev: u64,
    ino: u64,
    offset: u64,
}

fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

impl FileSource {
    /// Reads at most `limit` bytes into `lines`, stopping early at EOF; returns the bytes read.
    fn pump(
        &mut self,
        lines: &mut LineSplitter,
        limit: usize,
        on_line: &mut dyn FnMut(&str),
    ) -> io::Result<usize> {
        let mut buf = [0u8; READ_BUF_BYTES];
        let mut total = 0;
        while total < limit {
            let to_read = (limit - total).min(buf.len());
            let n = match self.file.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            self.offset += n as u64;
            total += n;
            lines.feed(&buf[..n], on_line);
        }
        Ok(total)
    }
}

impl LogSource {
    pub fn open_file(path: &Path, replay_max: u64) -> io::Result<LogSource> {
        let mut file = open_log(path)?;

        let meta = file.metadata()?;
        let dev = meta.dev();
        let ino = meta.ino();
        let len = meta.len();

        let (offset, skip_to_newline) = if replay_max == 0 {
            file.seek(SeekFrom::Start(len))?;
            (len, false)
        } else if len > replay_max {
            let off = len - replay_max;
            file.seek(SeekFrom::Start(off))?;
            (off, true)
        } else {
            file.seek(SeekFrom::Start(0))?;
            (0, false)
        };

        Ok(LogSource {
            inner: SourceInner::File(FileSource {
                file,
                path: path.to_path_buf(),
                dev,
                ino,
                offset,
            }),
            label: path.display().to_string(),
            lines: LineSplitter::new(skip_to_newline),
            ended: false,
        })
    }

    /// Wraps an already-open descriptor, switching it to non-blocking mode.
    ///
    /// The caller must keep `fd` open until the returned source is dropped: `Drop` restores the
    /// original flags with `fcntl` on that descriptor number, and doing so after the number has
    /// been closed (and possibly reused) would change flags on an unrelated descriptor.
    pub fn from_fd(fd: RawFd, label: &str) -> io::Result<LogSource> {
        let orig_flags = unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            flags
        };

        Ok(LogSource {
            inner: SourceInner::Fd { fd, orig_flags },
            label: label.to_string(),
            lines: LineSplitter::new(false),
            ended: false,
        })
    }

    pub fn stdin() -> io::Result<LogSource> {
        Self::from_fd(0, "stdin")
    }

    pub fn poll_fd(&self) -> Option<RawFd> {
        match &self.inner {
            SourceInner::Fd { fd, .. } => {
                if self.ended {
                    None
                } else {
                    Some(*fd)
                }
            }
            SourceInner::File(_) => None,
        }
    }

    pub fn is_ended(&self) -> bool {
        self.ended
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn read_lines(
        &mut self,
        max_bytes: usize,
        on_line: &mut dyn FnMut(&str),
    ) -> io::Result<usize> {
        match &mut self.inner {
            SourceInner::File(file_source) => {
                let mut total_consumed = 0;
                // 1. Rotation check
                match std::fs::metadata(&file_source.path) {
                    Ok(meta) => {
                        let new_dev = meta.dev();
                        let new_ino = meta.ino();
                        if new_dev != file_source.dev || new_ino != file_source.ino {
                            // Drain the old fd to EOF through normal line splitting
                            total_consumed = file_source.pump(&mut self.lines, usize::MAX, on_line)?;
                            let new_file = open_log(&file_source.path)?;
                            file_source.file = new_file;
                            file_source.dev = new_dev;
                            file_source.ino = new_ino;
                            file_source.offset = 0;
                            self.lines.reset();
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        // Keep reading the old fd
                    }
                    Err(e) => return Err(e),
                }

                // 2. Truncation check
                let cur_len = file_source.file.metadata()?.len();
                if cur_len < file_source.offset {
                    file_source.file.seek(SeekFrom::Start(0))?;
                    file_source.offset = 0;
                    self.lines.reset();
                }

                // 3. Read what is left of the budget
                total_consumed += file_source.pump(
                    &mut self.lines,
                    max_bytes.saturating_sub(total_consumed),
                    on_line,
                )?;
                Ok(total_consumed)
            }
            SourceInner::Fd { fd, .. } => {
                if self.ended {
                    return Ok(0);
                }

                let mut total_consumed = 0;
                let mut buf = [0u8; READ_BUF_BYTES];
                while total_consumed < max_bytes {
                    let to_read = (max_bytes - total_consumed).min(buf.len());
                    let n = unsafe { libc::read(*fd, buf.as_mut_ptr() as *mut libc::c_void, to_read) };
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if err.kind() == io::ErrorKind::WouldBlock {
                            break;
                        }
                        return Err(err);
                    } else if n == 0 {
                        self.ended = true;
                        self.lines.finish(on_line);
                        break;
                    }
                    total_consumed += n as usize;
                    self.lines.feed(&buf[..n as usize], on_line);
                }

                Ok(total_consumed)
            }
        }
    }
}

impl Drop for LogSource {
    fn drop(&mut self) {
        if let SourceInner::Fd { fd, orig_flags } = self.inner {
            unsafe {
                libc::fcntl(fd, libc::F_SETFL, orig_flags);
            }
        }
    }
}

/// Maximum buffered partial line length before discarding to prevent unbounded memory growth.
const MAX_LINE_BYTES: usize = 1 << 20;
