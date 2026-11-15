use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};

pub const DEFAULT_LOG_PATH: &str = "/var/log/eyelid/eyelidd.ndjson";
pub const READ_CHUNK_MAX: usize = 4 << 20;

pub struct LogSource {
    inner: SourceInner,
    label: String,
    partial: Vec<u8>,
    skip_to_newline: bool,
    ended: bool,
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

impl LogSource {
    pub fn open_file(path: &Path, replay_max: u64) -> io::Result<LogSource> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)?;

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
            partial: Vec::new(),
            skip_to_newline,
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
            partial: Vec::new(),
            skip_to_newline: false,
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

    fn feed_partial(
        partial: &mut Vec<u8>,
        skip_to_newline: &mut bool,
        chunk: &[u8],
        on_line: &mut dyn FnMut(&str),
    ) {
        partial.extend_from_slice(chunk);
        let mut start = 0;
        while let Some(pos) = partial[start..].iter().position(|&b| b == b'\n') {
            let line_bytes = &partial[start..start + pos];
            if *skip_to_newline {
                *skip_to_newline = false;
            } else {
                let line_to_deliver = if line_bytes.ends_with(b"\r") {
                    &line_bytes[..line_bytes.len() - 1]
                } else {
                    line_bytes
                };
                let s = String::from_utf8_lossy(line_to_deliver);
                on_line(&s);
            }
            start += pos + 1;
        }
        partial.drain(..start);
        if partial.len() > MAX_LINE_BYTES {
            partial.clear();
            *skip_to_newline = true;
        }
    }

    pub fn read_lines(
        &mut self,
        max_bytes: usize,
        on_line: &mut dyn FnMut(&str),
    ) -> io::Result<usize> {
        let mut total_consumed = 0;
        let mut buf = [0u8; 64 * 1024];

        match &mut self.inner {
            SourceInner::File(file_source) => {
                // 1. Rotation check
                match std::fs::metadata(&file_source.path) {
                    Ok(meta) => {
                        let new_dev = meta.dev();
                        let new_ino = meta.ino();
                        if new_dev != file_source.dev || new_ino != file_source.ino {
                            // Drain the old fd to EOF through normal line splitting
                            loop {
                                let n = match file_source.file.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => n,
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(e) => return Err(e),
                                };
                                file_source.offset += n as u64;
                                total_consumed += n;
                                Self::feed_partial(
                                    &mut self.partial,
                                    &mut self.skip_to_newline,
                                    &buf[..n],
                                    on_line,
                                );
                            }

                            // Reopen the path at offset 0
                            let new_file = OpenOptions::new()
                                .read(true)
                                .custom_flags(libc::O_CLOEXEC)
                                .open(&file_source.path)?;
                            file_source.file = new_file;
                            file_source.dev = new_dev;
                            file_source.ino = new_ino;
                            file_source.offset = 0;
                            self.partial.clear();
                            self.skip_to_newline = false;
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
                    self.partial.clear();
                    self.skip_to_newline = false;
                }

                // 3. Read loop
                while total_consumed < max_bytes {
                    let to_read = (max_bytes - total_consumed).min(buf.len());
                    let n = match file_source.file.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    };
                    file_source.offset += n as u64;
                    total_consumed += n;
                    Self::feed_partial(
                        &mut self.partial,
                        &mut self.skip_to_newline,
                        &buf[..n],
                        on_line,
                    );
                }

                Ok(total_consumed)
            }
            SourceInner::Fd { fd, .. } => {
                if self.ended {
                    return Ok(0);
                }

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
                        if !self.partial.is_empty() {
                            if !self.skip_to_newline {
                                let line_to_deliver = if self.partial.ends_with(b"\r") {
                                    &self.partial[..self.partial.len() - 1]
                                } else {
                                    &self.partial[..]
                                };
                                let s = String::from_utf8_lossy(line_to_deliver);
                                on_line(&s);
                            }
                            self.partial.clear();
                        }
                        break;
                    } else {
                        let bytes_read = n as usize;
                        total_consumed += bytes_read;
                        Self::feed_partial(
                            &mut self.partial,
                            &mut self.skip_to_newline,
                            &buf[..bytes_read],
                            on_line,
                        );
                    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    struct TempTestFile {
        path: PathBuf,
    }

    impl TempTestFile {
        fn new(name: &str, content: &[u8]) -> Self {
            let unique = format!(
                "eyelid_tui_test_{}_{}_{}.ndjson",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            let mut file = File::create(&path).expect("create temp file");
            file.write_all(content).expect("write temp file content");
            file.flush().expect("flush temp file");
            Self { path }
        }
    }

    impl Drop for TempTestFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn test_partial_line_held_until_newline() {
        let temp = TempTestFile::new("partial", b"abc");
        let mut source = LogSource::open_file(&temp.path, 1024).expect("open file");
        let mut lines = Vec::new();
        let n1 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, 3);
        assert!(lines.is_empty());

        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp.path)
            .expect("open append");
        f.write_all(b"def\n").expect("write def");
        f.flush().expect("flush");
        drop(f);

        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 4);
        assert_eq!(lines, vec!["abcdef"]);
    }

    #[test]
    fn test_copytruncate_rereads_from_start() {
        let temp = TempTestFile::new("copytruncate", b"line-1\n");
        let mut source = LogSource::open_file(&temp.path, 1024).expect("open file");
        let mut lines = Vec::new();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(lines, vec!["line-1"]);

        let mut f = File::create(&temp.path).expect("truncate file");
        f.write_all(b"x\n").expect("write x");
        f.flush().expect("flush");
        drop(f);

        lines.clear();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(lines, vec!["x"]);
    }

    #[test]
    fn test_rename_rotation_drains_old_then_follows_new() {
        let temp = TempTestFile::new("rotation", b"a\n");
        let mut source = LogSource::open_file(&temp.path, 1024).expect("open file");
        let mut lines = Vec::new();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(lines, vec!["a"]);

        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp.path)
            .expect("open append");
        f.write_all(b"b\n").expect("write b");
        f.flush().expect("flush");
        drop(f);

        let rotated_path = temp.path.with_extension("1");
        std::fs::rename(&temp.path, &rotated_path).expect("rename");

        let mut f_new = File::create(&temp.path).expect("create new");
        f_new.write_all(b"c\n").expect("write c");
        f_new.flush().expect("flush");
        drop(f_new);

        lines.clear();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(lines, vec!["b", "c"]);

        let _ = std::fs::remove_file(&rotated_path);
    }

    #[test]
    fn test_replay_limit_skips_to_next_full_line() {
        let temp = TempTestFile::new("replay_limit", b"line-0001\nline-0002\nline-0003\n");
        let mut source = LogSource::open_file(&temp.path, 15).expect("open file");
        let mut lines = Vec::new();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(lines, vec!["line-0003"]);
    }

    #[test]
    fn test_replay_zero_starts_at_end() {
        let temp = TempTestFile::new("replay_zero", b"line-0001\nline-0002\nline-0003\n");
        let mut source = LogSource::open_file(&temp.path, 0).expect("open file");
        let mut lines = Vec::new();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert!(lines.is_empty());

        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp.path)
            .expect("open append");
        f.write_all(b"line-0004\n").expect("write 4");
        f.flush().expect("flush");
        drop(f);

        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(lines, vec!["line-0004"]);
    }

    #[test]
    fn test_oversized_partial_line_discarded() {
        let temp = TempTestFile::new("oversized", &vec![b'x'; MAX_LINE_BYTES + 10]);
        let mut source =
            LogSource::open_file(&temp.path, (MAX_LINE_BYTES + 1024) as u64).expect("open file");
        let mut lines = Vec::new();
        let n1 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, MAX_LINE_BYTES + 10);
        assert!(lines.is_empty());

        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp.path)
            .expect("open append");
        f.write_all(b"\nvalid\n").expect("write valid");
        f.flush().expect("flush");
        drop(f);

        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 7);
        assert_eq!(lines, vec!["valid"]);
    }

    #[test]
    fn test_from_fd_pipe_reads_until_eof() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0, "pipe2 failed: {}", io::Error::last_os_error());
        let rd = fds[0];
        let wr = fds[1];

        let mut source = LogSource::from_fd(rd, "pipe").expect("from_fd");

        let written = unsafe {
            libc::write(wr, b"a\nb".as_ptr() as *const libc::c_void, 3)
        };
        assert_eq!(written, 3);

        let mut lines = Vec::new();
        let n1 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, 3);
        assert_eq!(lines, vec!["a"]);
        lines.clear();

        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 0);
        assert!(lines.is_empty());
        assert!(!source.is_ended());
        assert_eq!(source.poll_fd(), Some(rd));

        unsafe { libc::close(wr) };
        let n3 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 3");
        assert_eq!(n3, 0);
        assert_eq!(lines, vec!["b"]);
        assert!(source.is_ended());
        assert_eq!(source.poll_fd(), None);

        drop(source);
        let flags = unsafe { libc::fcntl(rd, libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(flags & libc::O_NONBLOCK, 0);
        unsafe { libc::close(rd) };
    }

    #[test]
    fn test_followed_file_deleted_then_recreated() {
        let temp = TempTestFile::new("del_recreate", b"line1\n");
        let mut source = LogSource::open_file(&temp.path, 1024).expect("open file");
        let mut lines = Vec::new();
        let n1 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, 6);
        assert_eq!(lines, vec!["line1"]);
        lines.clear();

        std::fs::remove_file(&temp.path).expect("remove file");
        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 0);
        assert!(lines.is_empty());

        {
            let mut f = File::create(&temp.path).expect("recreate file");
            f.write_all(b"line2\n").expect("write line2");
            f.flush().expect("flush");
        }

        let n3 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 3");
        assert_eq!(n3, 6);
        assert_eq!(lines, vec!["line2"]);
    }

    #[test]
    fn test_replay_exact_file_len_does_not_skip_first_line() {
        let content = b"first_line\nsecond_line\n";
        let temp = TempTestFile::new("replay_exact", content);
        let mut source =
            LogSource::open_file(&temp.path, content.len() as u64).expect("open file");
        let mut lines = Vec::new();
        source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read lines");
        assert_eq!(lines, vec!["first_line", "second_line"]);
    }

    #[test]
    fn test_from_fd_handles_flags_greater_than_zero() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        let source = LogSource::from_fd(fds[0], "flags_gt_zero");
        assert!(source.is_ok(), "from_fd must succeed when flags > 0");
        drop(source);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn test_from_fd_preserves_existing_nonblocking_flag() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        let _source = LogSource::from_fd(fds[0], "nonblock_preserve").expect("from_fd");
        let flags = unsafe { libc::fcntl(fds[0], libc::F_GETFL) };
        assert!(flags >= 0);
        assert_ne!(flags & libc::O_NONBLOCK, 0, "O_NONBLOCK must remain set");
        drop(_source);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn test_source_label_accessor() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        let source = LogSource::from_fd(fds[0], "custom_label_test").expect("from_fd");
        assert_eq!(source.label(), "custom_label_test");
        drop(source);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn test_feed_partial_strips_carriage_return() {
        let mut partial = Vec::new();
        let mut skip = false;
        let mut lines = Vec::new();
        LogSource::feed_partial(
            &mut partial,
            &mut skip,
            b"hello\r\nworld\n",
            &mut |l| lines.push(l.to_string()),
        );
        assert_eq!(lines, vec!["hello", "world"]);
        assert!(!lines[0].ends_with('\r'));
    }

    #[test]
    fn test_feed_partial_exact_max_line_bytes_not_discarded() {
        let mut partial = Vec::new();
        let mut skip = false;
        let chunk = vec![b'a'; MAX_LINE_BYTES];
        let mut delivered = Vec::new();
        LogSource::feed_partial(
            &mut partial,
            &mut skip,
            &chunk,
            &mut |l| delivered.push(l.to_string()),
        );
        assert_eq!(partial.len(), MAX_LINE_BYTES);
        assert!(!skip);

        LogSource::feed_partial(
            &mut partial,
            &mut skip,
            b"\n",
            &mut |l| delivered.push(l.to_string()),
        );
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].len(), MAX_LINE_BYTES);
        assert!(!skip);
    }

    #[test]
    fn test_rotation_drain_returns_total_bytes_consumed() {
        let temp = TempTestFile::new("rot_consumed", b"first\n");
        let mut source = LogSource::open_file(&temp.path, 1024).expect("open file");
        let mut lines = Vec::new();
        let n1 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, 6);
        assert_eq!(lines, vec!["first"]);

        let mut f = OpenOptions::new()
            .append(true)
            .open(&temp.path)
            .expect("open append");
        f.write_all(b"old_rest\n").expect("write old");
        f.flush().expect("flush");
        drop(f);

        let rotated_path = temp.path.with_extension("1");
        std::fs::rename(&temp.path, &rotated_path).expect("rename");

        let mut f_new = File::create(&temp.path).expect("create new");
        f_new.write_all(b"new_line\n").expect("write new");
        f_new.flush().expect("flush");
        drop(f_new);

        lines.clear();
        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 9 + 9);
        assert_eq!(lines, vec!["old_rest", "new_line"]);

        let _ = std::fs::remove_file(&rotated_path);
    }

    #[test]
    fn test_read_lines_metadata_error_not_suppressed() {
        assert!(unsafe { libc::geteuid() } != 0, "must run non-root (stages.sh unit enforces)");
        use std::os::unix::fs::PermissionsExt;
        let dir = TempTestFile::new("perm_dir", b"");
        let _ = std::fs::remove_file(&dir.path);
        std::fs::create_dir(&dir.path).expect("create dir");

        let log_file = dir.path.join("app.log");
        std::fs::write(&log_file, b"initial\n").expect("write initial");

        let mut source = LogSource::open_file(&log_file, 1024).expect("open file");
        let mut lines = Vec::new();
        let n = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n, 8);

        std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let res = source.read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()));

        let _ = std::fs::set_permissions(&dir.path, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_file(&log_file);
        let _ = std::fs::remove_dir(&dir.path);

        assert!(
            res.is_err(),
            "expected error from metadata when directory has mode 000"
        );
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_read_lines_respects_max_bytes_limit() {
        let total_size = 128 * 1024;
        let data = vec![b'x'; total_size];
        let temp = TempTestFile::new("max_bytes_file", &data);
        let mut source = LogSource::open_file(&temp.path, total_size as u64).expect("open file");
        let mut lines = Vec::new();
        let limit = 80 * 1024;
        let n = source
            .read_lines(limit, &mut |l| lines.push(l.to_string()))
            .expect("read lines");
        assert_eq!(n, limit);
    }

    #[test]
    fn test_fd_read_lines_max_bytes_does_not_mark_ended() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        let written = unsafe {
            libc::write(
                fds[1],
                b"01234567890123456789\n".as_ptr() as *const libc::c_void,
                21,
            )
        };
        assert_eq!(written, 21);

        let mut source = LogSource::from_fd(fds[0], "pipe_cap").expect("from_fd");
        let mut lines = Vec::new();
        let n1 = source
            .read_lines(10, &mut |l| lines.push(l.to_string()))
            .expect("read 1");
        assert_eq!(n1, 10);
        assert!(
            !source.is_ended(),
            "source must not be marked ended when max_bytes reached"
        );

        let n2 = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read 2");
        assert_eq!(n2, 11);
        assert_eq!(lines, vec!["01234567890123456789"]);

        drop(source);
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    #[test]
    fn test_fd_read_lines_respects_max_bytes_limit() {
        use std::os::unix::io::AsRawFd;
        let total_size = 128 * 1024;
        let data = vec![b'a'; total_size];
        let temp = TempTestFile::new("fd_max_bytes", &data);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(&temp.path)
            .expect("open");
        let fd = file.as_raw_fd();
        let mut source = LogSource::from_fd(fd, "fd_limit").expect("from_fd");
        let mut lines = Vec::new();
        let limit = 80 * 1024;
        let n = source
            .read_lines(limit, &mut |l| lines.push(l.to_string()))
            .expect("read");
        assert_eq!(n, limit);
        drop(source);
        drop(file);
    }

    #[test]
    fn test_fd_eof_partial_strips_carriage_return() {
        let mut fds = [0 as libc::c_int; 2];
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
        assert_eq!(rc, 0);
        let written = unsafe {
            libc::write(
                fds[1],
                b"eof_partial\r".as_ptr() as *const libc::c_void,
                12,
            )
        };
        assert_eq!(written, 12);
        unsafe { libc::close(fds[1]) };

        let mut source = LogSource::from_fd(fds[0], "pipe_eof_cr").expect("from_fd");
        let mut lines = Vec::new();
        let n = source
            .read_lines(READ_CHUNK_MAX, &mut |l| lines.push(l.to_string()))
            .expect("read");
        assert_eq!(n, 12);
        assert_eq!(lines, vec!["eof_partial"]);
        assert!(!lines[0].ends_with('\r'));

        drop(source);
        unsafe { libc::close(fds[0]) };
    }
}
