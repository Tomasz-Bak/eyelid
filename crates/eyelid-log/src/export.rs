//! Alert export: JSON lines or CSV writers for [`Notification`]s and a safely created output
//! file.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use eyelid_common::util::{escape_untrusted, format_utc};
use eyelid_logfmt::notification::{hex, unique_detail_keys, Notification};

/// Output format of an export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jsonl,
    Csv,
}

impl Format {
    /// `jsonl` or `csv`.
    pub fn parse(s: &str) -> Option<Format> {
        match s {
            "jsonl" => Some(Format::Jsonl),
            "csv" => Some(Format::Csv),
            _ => None,
        }
    }

    /// File name extension, without the dot.
    pub fn extension(self) -> &'static str {
        match self {
            Format::Jsonl => "jsonl",
            Format::Csv => "csv",
        }
    }
}

const CSV_HEADER: &str =
    "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link";

/// Writes notifications in one [`Format`].
pub struct ExportWriter<W: Write> {
    out: W,
    format: Format,
    host: String,
    count: u64,
    terminal_safe: bool,
}

impl<W: Write> ExportWriter<W> {
    /// A writer for `format`; CSV writes its header row right away.
    pub fn new(mut out: W, format: Format, host: &str) -> io::Result<Self> {
        if format == Format::Csv {
            out.write_all(CSV_HEADER.as_bytes())?;
            out.write_all(b"\n")?;
        }
        Ok(Self {
            out,
            format,
            host: host.to_owned(),
            count: 0,
            terminal_safe: false,
        })
    }

    /// For output a terminal displays: JSON lines are passed through [`json_terminal_safe`].
    pub fn terminal_safe(mut self, on: bool) -> Self {
        self.terminal_safe = on;
        self
    }

    /// Appends one notification.
    pub fn write(&mut self, n: &Notification) -> io::Result<()> {
        let line = match self.format {
            Format::Jsonl if self.terminal_safe => {
                json_terminal_safe(&n.to_json(&self.host)).into_owned()
            }
            Format::Jsonl => n.to_json(&self.host),
            Format::Csv => csv_row(n, &self.host),
        };
        self.out.write_all(line.as_bytes())?;
        self.out.write_all(b"\n")?;
        self.count += 1;
        Ok(())
    }

    /// Notifications written so far.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The underlying writer, after a flush.
    pub fn finish(mut self) -> io::Result<W> {
        self.out.flush()?;
        Ok(self.out)
    }
}

/// One CSV field: untrusted text escaped, a leading spreadsheet formula character defused
/// with `'`, quoted with `"` doubled.
fn csv_field(out: &mut String, text: &str) {
    let text = escape_untrusted(text);
    out.push('"');
    if text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        out.push('\'');
    }
    for c in text.chars() {
        if c == '"' {
            out.push('"');
        }
        out.push(c);
    }
    out.push('"');
}

fn csv_row(n: &Notification, host: &str) -> String {
    let details = unique_detail_keys(&n.details)
        .iter()
        .map(|(k, v)| format!("{}={}", escape_untrusted(k), escape_untrusted(v)))
        .collect::<Vec<_>>()
        .join("; ");
    let pid = n.pid.map(|p| p.to_string()).unwrap_or_default();
    let (segment, seq, link) = match &n.src {
        Some(p) => (
            p.segment.map(|s| s.to_string()).unwrap_or_default(),
            p.seq.to_string(),
            hex(&p.link),
        ),
        None => Default::default(),
    };
    let fields = [
        format_utc(n.timestamp_ns),
        n.timestamp_ns.to_string(),
        n.kind.as_str().to_owned(),
        n.severity.as_str().to_owned(),
        n.rule.clone(),
        host.to_owned(),
        pid,
        n.comm.clone().unwrap_or_default(),
        n.summary.clone(),
        details,
        segment,
        seq,
        link,
    ];
    let mut row = String::with_capacity(160);
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            row.push(',');
        }
        csv_field(&mut row, f);
    }
    row
}

/// `json` with every character that could act on a terminal (C1 controls, bidirectional
/// overrides, zero-width and other format characters) written as `\uXXXX`: the same JSON
/// value, safe to print on a terminal. ASCII controls are already escaped by `to_json`.
pub fn json_terminal_safe(json: &str) -> std::borrow::Cow<'_, str> {
    use eyelid_common::util::is_deceptive_char;
    let risky = |c: char| u32::from(c) >= 0x80 && is_deceptive_char(c);
    if !json.chars().any(risky) {
        return std::borrow::Cow::Borrowed(json);
    }
    let mut out = String::with_capacity(json.len() + 12);
    for c in json.chars() {
        if risky(c) {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// The machine's host name; `-` when it cannot be read.
pub fn host_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_owned())
}

/// An export output file: mode 0600, never following a symlink at the target.
///
/// Without `force` the target is created exclusively and must not exist. With `force` the data
/// goes to a temporary file next to the target that [`commit`](Self::commit) renames over it.
/// Dropped without a commit, nothing is left behind.
pub struct ExportFile {
    out: Option<BufWriter<File>>,
    /// The file being written (the target itself, or the temporary).
    written: PathBuf,
    /// The target a commit renames onto, with `force`.
    target: Option<PathBuf>,
    committed: bool,
}

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn open_new(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

impl ExportFile {
    pub fn create(path: &Path, force: bool) -> io::Result<ExportFile> {
        if !force {
            let file = open_new(path)?;
            return Ok(ExportFile {
                out: Some(BufWriter::new(file)),
                written: path.to_path_buf(),
                target: None,
                committed: false,
            });
        }
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "export path has no file name")
        })?;
        let dir = dir_of(path);
        for _ in 0..16 {
            let mut tmp_name = OsString::from(".");
            tmp_name.push(name);
            tmp_name.push(format!(
                ".{}.{}.tmp",
                std::process::id(),
                TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let tmp = dir.join(tmp_name);
            match open_new(&tmp) {
                Ok(file) => {
                    return Ok(ExportFile {
                        out: Some(BufWriter::new(file)),
                        written: tmp,
                        target: Some(path.to_path_buf()),
                        committed: false,
                    })
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "cannot create a temporary export file",
        ))
    }

    /// Flushes and fsyncs the file, moves it into place (with `force`) and fsyncs the directory.
    pub fn commit(mut self) -> io::Result<()> {
        let file = self
            .out
            .take()
            .expect("export file is open until commit")
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        drop(file);
        let final_path = match &self.target {
            Some(target) => {
                std::fs::rename(&self.written, target)?;
                target.as_path()
            }
            None => self.written.as_path(),
        };
        self.committed = true;
        File::open(dir_of(final_path))?.sync_all()
    }
}

fn dir_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

impl Write for ExportFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.out
            .as_mut()
            .expect("export file is open until commit")
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out
            .as_mut()
            .expect("export file is open until commit")
            .flush()
    }
}

impl Drop for ExportFile {
    fn drop(&mut self) {
        if !self.committed {
            self.out.take();
            let _ = std::fs::remove_file(&self.written);
        }
    }
}

#[cfg(test)]
mod tests;
