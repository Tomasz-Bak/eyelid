//! Live log following: a `LogSource` reads frames from a growing segment file (rotating with
//! the `current.elog` symlink) or from stdin, and yields decoded items.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

use crate::body::Body;
use crate::decoder::{Anomaly, Step, StreamDecoder};
use crate::reader::Item;
use crate::segment::{parse_segment_name, segment_name};
use crate::{CURRENT_LINK, DEFAULT_LOG_DIR};

/// Default log to follow: the current-segment symlink of the daemon's log directory.
pub fn default_log_path() -> String {
    format!("{DEFAULT_LOG_DIR}/{CURRENT_LINK}")
}

/// Upper bound on bytes consumed by one `read_items` call.
pub const READ_CHUNK_MAX: usize = 4 << 20;
const READ_BUF_BYTES: usize = 64 * 1024;

/// A followed log: frames and anomalies decoded from a growing file or a pipe.
pub struct LogSource {
    inner: SourceInner,
    label: String,
    frames: FrameSplitter,
    ended: bool,
}

/// Reassembles frames from arbitrarily split byte chunks.
///
/// The decoder bounds the buffer: a header declaring more than `MAX_PAYLOAD` is rejected, and
/// an unanchored scan drops bad regions in `MAX_FRAME` pieces.
struct FrameSplitter {
    buf: Vec<u8>,
    dec: StreamDecoder,
    /// `next_segment` of the last `SegmentEnd` seen and not yet followed.
    next_segment: Option<u64>,
    /// Set after a seek to exact EOF: the first frame is legitimately mid-segment, so a
    /// `MissingSegmentStart` anomaly for it is dropped.
    expect_mid_segment: bool,
}

impl FrameSplitter {
    fn new(dec: StreamDecoder) -> Self {
        Self {
            buf: Vec::new(),
            dec,
            next_segment: None,
            expect_mid_segment: false,
        }
    }

    /// Forgets buffered bytes and decoder state: a new file starts at offset 0.
    fn reset(&mut self) {
        self.buf.clear();
        self.dec.reset();
        self.next_segment = None;
        self.expect_mid_segment = false;
    }

    fn drain(&mut self, at_eof: bool, on: &mut dyn FnMut(Item)) {
        let mut start = 0;
        loop {
            match self.dec.next(&self.buf[start..], at_eof) {
                Step::NeedMore => break,
                Step::Frame { frame, consumed } => {
                    start += consumed;
                    self.expect_mid_segment = false;
                    if let Body::SegmentEnd(end) = &frame.body {
                        self.next_segment = Some(end.next_segment);
                    }
                    on(Item::Frame(frame));
                }
                Step::Anomaly { anomaly, consumed } => {
                    start += consumed;
                    let first = std::mem::take(&mut self.expect_mid_segment);
                    if first && matches!(anomaly, Anomaly::MissingSegmentStart { .. }) {
                        continue;
                    }
                    on(Item::Anomaly(anomaly));
                }
            }
        }
        self.buf.drain(..start);
    }

    fn feed(&mut self, chunk: &[u8], on: &mut dyn FnMut(Item)) {
        self.buf.extend_from_slice(chunk);
        self.drain(false, on);
    }

    /// Reports a torn final frame at end of input.
    fn finish(&mut self, on: &mut dyn FnMut(Item)) {
        self.drain(true, on);
        self.buf.clear();
    }
}

enum SourceInner {
    File(FileSource),
    Fd { fd: RawFd, orig_flags: libc::c_int },
}

struct FileSource {
    file: File,
    path: PathBuf,
    /// Identity of the open file.
    file_id: (u64, u64),
    /// Identity of `path` when last looked at.
    path_id: (u64, u64),
    /// Segment index of the open file, when it is a named segment.
    index: Option<u64>,
    offset: u64,
}

fn open_log(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC)
        .open(path)
}

fn identity(meta: &std::fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Segment index of the file `path` resolves to.
fn resolved_index(path: &Path) -> Option<u64> {
    std::fs::canonicalize(path)
        .ok()?
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(parse_segment_name)
}

impl FileSource {
    /// Reads at most `limit` bytes into `frames`, stopping early at EOF; returns the bytes read.
    fn pump(
        &mut self,
        frames: &mut FrameSplitter,
        limit: usize,
        on: &mut dyn FnMut(Item),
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
            frames.feed(&buf[..n], on);
        }
        Ok(total)
    }

    /// Directory holding the segment `path` currently resolves to.
    fn segment_dir(&self) -> Option<PathBuf> {
        let resolved = std::fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        resolved.parent().map(Path::to_path_buf)
    }

    /// Switches to whatever `path` now resolves to, when that is a different file than the open
    /// one and not older than segment `next`; used when segment `next` was retired before it
    /// could be followed. `Ok(false)` when there is nothing to switch to.
    fn follow_link(&mut self, next: u64) -> io::Result<bool> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let id = identity(&meta);
        if id == self.file_id {
            return Ok(false);
        }
        let resolved = std::fs::canonicalize(&self.path)?;
        let index = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(parse_segment_name);
        if matches!(index, Some(i) if i < next) {
            return Ok(false);
        }
        let file = match open_log(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        self.file_id = identity(&file.metadata()?);
        self.path_id = id;
        self.file = file;
        self.index = index;
        self.offset = 0;
        Ok(true)
    }

    /// Switches to segment `next` next to the current one; `Ok(false)` while it does not exist.
    fn follow_segment(&mut self, next: u64) -> io::Result<bool> {
        let Some(dir) = self.segment_dir() else {
            return Ok(false);
        };
        let file = match open_log(&dir.join(segment_name(next))) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        self.file_id = identity(&file.metadata()?);
        self.file = file;
        self.index = Some(next);
        self.offset = 0;
        Ok(true)
    }
}

impl LogSource {
    pub fn open_file(path: &Path, replay_max: u64) -> io::Result<LogSource> {
        let mut file = open_log(path)?;

        let meta = file.metadata()?;
        let id = identity(&meta);
        let len = meta.len();

        // Exact EOF is a frame boundary: no resynchronisation scan is needed.
        let at_eof_boundary = replay_max == 0;
        let (offset, dec) = if at_eof_boundary {
            file.seek(SeekFrom::Start(len))?;
            (len, StreamDecoder::new())
        } else if len > replay_max {
            let off = len - replay_max;
            file.seek(SeekFrom::Start(off))?;
            (off, StreamDecoder::new_unanchored())
        } else {
            file.seek(SeekFrom::Start(0))?;
            (0, StreamDecoder::new())
        };

        let mut frames = FrameSplitter::new(dec);
        frames.expect_mid_segment = at_eof_boundary;
        Ok(LogSource {
            inner: SourceInner::File(FileSource {
                file,
                path: path.to_path_buf(),
                file_id: id,
                path_id: id,
                index: resolved_index(path),
                offset,
            }),
            label: path.display().to_string(),
            frames,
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
            frames: FrameSplitter::new(StreamDecoder::new()),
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

    pub fn read_items(&mut self, max_bytes: usize, on: &mut dyn FnMut(Item)) -> io::Result<usize> {
        match &mut self.inner {
            SourceInner::File(fs) => {
                let frames = &mut self.frames;
                let mut total = 0;
                // 1. Rotation check. A pending `SegmentEnd` takes precedence: the next segment is
                // followed below, whatever the path points to. Otherwise a path that now names a
                // different file than the one open is a new run (or a replaced file).
                if frames.next_segment.is_none() {
                    match std::fs::metadata(&fs.path) {
                        Ok(meta) => {
                            let id = identity(&meta);
                            if id != fs.path_id {
                                if id == fs.file_id {
                                    fs.path_id = id;
                                } else {
                                    // Drain the old fd to EOF first.
                                    total = fs.pump(frames, usize::MAX, on)?;
                                    if frames.next_segment.is_none() {
                                        let target = resolved_index(&fs.path);
                                        // Segments between the open one and the link target are not
                                        // skipped: follow `old + 1` first (`path_id` stays stale so
                                        // the next call carries on towards the link).
                                        let skipped = match (fs.index, target) {
                                            (Some(old), Some(t)) if t > old + 1 => Some(old + 1),
                                            _ => None,
                                        };
                                        let followed = match skipped {
                                            Some(n) => fs.follow_segment(n)?,
                                            None => false,
                                        };
                                        if followed {
                                            frames.reset();
                                        } else {
                                            fs.path_id = id;
                                            let new_file = open_log(&fs.path)?;
                                            fs.file_id = identity(&new_file.metadata()?);
                                            fs.file = new_file;
                                            fs.index = target;
                                            fs.offset = 0;
                                            frames.reset();
                                        }
                                    } else {
                                        fs.path_id = id;
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            // Keep reading the old fd
                        }
                        Err(e) => return Err(e),
                    }
                }

                // 2. Truncation check
                let cur_len = fs.file.metadata()?.len();
                if cur_len < fs.offset {
                    fs.file.seek(SeekFrom::Start(0))?;
                    fs.offset = 0;
                    frames.reset();
                }

                // 3. Read what is left of the budget
                total += fs.pump(frames, max_bytes.saturating_sub(total), on)?;

                // 4. Follow a finished segment into the next one, once it exists.
                while let Some(next) = frames.next_segment {
                    if !fs.follow_segment(next)? && !fs.follow_link(next)? {
                        break;
                    }
                    frames.reset();
                    total += fs.pump(frames, max_bytes.saturating_sub(total), on)?;
                }
                Ok(total)
            }
            SourceInner::Fd { fd, .. } => {
                if self.ended {
                    return Ok(0);
                }

                let mut total_consumed = 0;
                let mut buf = [0u8; READ_BUF_BYTES];
                while total_consumed < max_bytes {
                    let to_read = (max_bytes - total_consumed).min(buf.len());
                    let n =
                        unsafe { libc::read(*fd, buf.as_mut_ptr() as *mut libc::c_void, to_read) };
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
                        self.frames.finish(on);
                        break;
                    }
                    total_consumed += n as usize;
                    self.frames.feed(&buf[..n as usize], on);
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

#[cfg(test)]
mod tests;
