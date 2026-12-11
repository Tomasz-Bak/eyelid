//! Log tamper tap (ARCHITECTURE.md 10.4): a `fanotify` watch on the log file's inode.
//!
//! The log is made append-only by the init script, but a process with the right privileges can
//! still close it after writing, `chattr` it, rename it or unlink it. The kernel can say who did:
//! a `fanotify` group (class `NOTIF`, report mode `FID`, so no event descriptors are opened) with
//! one inode mark on `[daemon] log_path` for `FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_MOVE_SELF |
//! FAN_DELETE_SELF` delivers the pid of the acting process. `FAN_MODIFY` is deliberately absent:
//! the daemon's own writes would fire on every record.
//!
//! `fanotify_init` needs `CAP_SYS_ADMIN`, so [`LogTap::open`] runs from `Coordinator::new` while
//! the daemon is still root; the descriptor survives the privilege drop like the BPF and packet
//! fds, and [`LogTap::run`] then reads it on a dedicated thread. The tap is best-effort: when it
//! cannot be set up, startup continues and one `eyelidd: log tap disabled: <reason>` line says why.
//!
//! The pieces that decide anything are pure and need no kernel: the event buffer
//! parser ([`parse_events`]), the mask-to-operation mapping ([`ops_for_mask`]), the coalescer
//! ([`Coalescer`]) and the line builder ([`tamper_line`]).

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::OutputFormat;
use crate::coordinator::stream::json_string;

/// Poll timeout, so a shutdown request is noticed within this long.
pub const POLL_TIMEOUT_MS: i32 = 200;

/// The same `(pid, ops)` inside this window is reported once.
pub const COALESCE_WINDOW: Duration = Duration::from_secs(1);

/// Hard cap on emitted lines per [`COALESCE_WINDOW`]; the excess is dropped and counted.
pub const MAX_LINES_PER_WINDOW: u32 = 20;

/// Longest `comm` kept, in bytes (the kernel's is 15; the cap only guards a odd `/proc`).
const COMM_CAP: usize = 64;

/// Events the tap subscribes to.
const MARK_MASK: u64 = libc::FAN_CLOSE_WRITE | libc::FAN_ATTRIB | libc::FAN_MOVE_SELF | libc::FAN_DELETE_SELF;

/// Operation names, in the order they are listed in `ops`, with the mask bit each one stands for.
const OP_BITS: [(&str, u64); 4] = [
    ("close_write", libc::FAN_CLOSE_WRITE),
    ("attrib", libc::FAN_ATTRIB),
    ("move_self", libc::FAN_MOVE_SELF),
    ("delete_self", libc::FAN_DELETE_SELF),
];

/// Size of `struct fanotify_event_metadata`: `event_len u32, vers u8, reserved u8,
/// metadata_len u16, mask u64, fd i32, pid i32`.
const METADATA_LEN: usize = 24;

/// One validated `fanotify_event_metadata` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawEvent {
    pub mask: u64,
    /// Event descriptor, or `FAN_NOFD` (-1) in `FID` mode.
    pub fd: i32,
    pub pid: i32,
}

/// Parses the events in one `read(2)` buffer. Stops at the first record that fails validation
/// (too short for the metadata, wrong `vers`, `metadata_len` below the header, `event_len`
/// below `metadata_len` or past the end of the buffer), keeping what was parsed before it: after
/// a bad length there is no way to find the next record. Never panics.
pub fn parse_events(buf: &[u8]) -> Vec<RawEvent> {
    let mut events = Vec::new();
    let mut rest = buf;
    while rest.len() >= METADATA_LEN {
        let event_len = u32::from_ne_bytes(rest[0..4].try_into().expect("4 bytes")) as usize;
        let vers = rest[4];
        let metadata_len = u16::from_ne_bytes(rest[6..8].try_into().expect("2 bytes")) as usize;
        if vers != libc::FANOTIFY_METADATA_VERSION
            || metadata_len < METADATA_LEN
            || event_len < metadata_len
            || event_len > rest.len()
        {
            break;
        }
        events.push(RawEvent {
            mask: u64::from_ne_bytes(rest[8..16].try_into().expect("8 bytes")),
            fd: i32::from_ne_bytes(rest[16..20].try_into().expect("4 bytes")),
            pid: i32::from_ne_bytes(rest[20..24].try_into().expect("4 bytes")),
        });
        rest = &rest[event_len..];
    }
    events
}

/// Operation names for an event mask. A queue overflow is `["overflow"]` alone; otherwise the
/// subscribed bits that are set, in a fixed order. Empty when the mask has none of them.
pub fn ops_for_mask(mask: u64) -> Vec<&'static str> {
    if mask & libc::FAN_Q_OVERFLOW != 0 {
        return vec!["overflow"];
    }
    OP_BITS.iter().filter(|(_, bit)| mask & bit != 0).map(|(name, _)| *name).collect()
}

/// Reduces the bytes of `/proc/<pid>/comm` to a display name: capped at [`COMM_CAP`] bytes,
/// lossily decoded, trimmed. `None` when nothing is left.
pub fn sanitize_comm(raw: &[u8]) -> Option<String> {
    let capped = &raw[..raw.len().min(COMM_CAP)];
    let comm = String::from_utf8_lossy(capped);
    let comm = comm.trim();
    (!comm.is_empty()).then(|| comm.to_owned())
}

/// Best-effort `/proc/<pid>/comm`; `None` when the process is gone or unreadable.
fn read_comm(pid: u32) -> Option<String> {
    sanitize_comm(&std::fs::read(format!("/proc/{pid}/comm")).ok()?)
}

/// De-duplicates and rate-limits tamper reports.
#[derive(Debug, Default)]
pub struct Coalescer {
    /// Reported `(pid, ops)` pairs with the time of the report, newest within the window only.
    recent: Vec<(u32, Vec<&'static str>, Instant)>,
    window_start: Option<Instant>,
    in_window: u32,
    /// Events swallowed because the same `(pid, ops)` was reported within [`COALESCE_WINDOW`].
    pub coalesced: u64,
    /// Events dropped by the [`MAX_LINES_PER_WINDOW`] cap.
    pub dropped: u64,
}

impl Coalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when this event should be reported. A repeat of a `(pid, ops)` reported less than
    /// [`COALESCE_WINDOW`] ago is swallowed (the original report keeps its time, so a steady
    /// stream yields one line per window); past [`MAX_LINES_PER_WINDOW`] reports in a window the
    /// rest are dropped and counted, and are not remembered, so a later one can still be reported.
    pub fn admit(&mut self, now: Instant, pid: u32, ops: &[&'static str]) -> bool {
        self.recent.retain(|(_, _, t)| now.saturating_duration_since(*t) < COALESCE_WINDOW);
        if self.recent.iter().any(|(p, o, _)| *p == pid && o.as_slice() == ops) {
            self.coalesced += 1;
            return false;
        }
        match self.window_start {
            Some(start) if now.saturating_duration_since(start) < COALESCE_WINDOW => {}
            _ => {
                self.window_start = Some(now);
                self.in_window = 0;
            }
        }
        if self.in_window >= MAX_LINES_PER_WINDOW {
            self.dropped += 1;
            return false;
        }
        self.in_window += 1;
        self.recent.push((pid, ops.to_vec(), now));
        true
    }
}

/// An event that passed filtering and coalescing, ready to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tamper {
    pub pid: u32,
    pub comm: Option<String>,
    pub ops: Vec<&'static str>,
}

/// Filter and coalescer in front of the output; the part of the run loop that decides.
#[derive(Debug)]
pub struct Pipeline {
    own_pid: u32,
    pub coalescer: Coalescer,
    /// Tamper reports handed out.
    pub emitted: u64,
}

impl Pipeline {
    pub fn new(own_pid: u32) -> Self {
        Self { own_pid, coalescer: Coalescer::new(), emitted: 0 }
    }

    /// Turns one raw event into a report, or `None` when it is the daemon's own, carries none
    /// of the subscribed operations, or is coalesced or rate-limited. `comm_of` is only called
    /// for an event that will be reported, so a flood costs no `/proc` reads.
    pub fn admit(
        &mut self,
        ev: &RawEvent,
        now: Instant,
        comm_of: impl FnOnce(u32) -> Option<String>,
    ) -> Option<Tamper> {
        let ops = ops_for_mask(ev.mask);
        let overflow = ev.mask & libc::FAN_Q_OVERFLOW != 0;
        let pid = if overflow { 0 } else { u32::try_from(ev.pid).unwrap_or(0) };
        if ops.is_empty() || (!overflow && pid == self.own_pid) {
            return None;
        }
        if !self.coalescer.admit(now, pid, &ops) {
            return None;
        }
        self.emitted += 1;
        let comm = if overflow || pid == 0 { None } else { comm_of(pid) };
        Some(Tamper { pid, comm, ops })
    }
}

/// Replaces control characters (terminal escapes in a hostile `comm`) for human-readable output.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// One-line human description: `pid <n> <comm or ?>: <ops joined by ,>`.
pub fn describe(t: &Tamper) -> String {
    format!(
        "pid {} {}: {}",
        t.pid,
        printable(t.comm.as_deref().unwrap_or("?")),
        t.ops.join(",")
    )
}

/// Formats the `log_tamper` stream line. In NDJSON:
/// `{"event_type":"log_tamper","timestamp_ns":..,"pid":..,"comm":"..","ops":["close_write",..],"path":".."}`
/// with `comm` omitted when unreadable. ANSI mode prints `[TAMPER] pid <n> <comm>: <ops>`.
pub fn tamper_line(format: OutputFormat, timestamp_ns: u64, t: &Tamper, path: &Path) -> String {
    match format {
        OutputFormat::Ansi => format!("\x1b[1;31m[TAMPER]\x1b[0m   {}", describe(t)),
        OutputFormat::Ndjson => {
            let mut line = format!(
                r#"{{"event_type":"log_tamper","timestamp_ns":{timestamp_ns},"pid":{}"#,
                t.pid
            );
            if let Some(comm) = &t.comm {
                line.push_str(&format!(r#","comm":{}"#, json_string(comm)));
            }
            let ops = serde_json::Value::from(t.ops.clone()).to_string();
            line.push_str(&format!(r#","ops":{ops},"path":{}}}"#, json_string(&path.to_string_lossy())));
            line
        }
    }
}

/// Counters reported when the tap thread ends.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TapStats {
    pub emitted: u64,
    pub coalesced: u64,
    pub dropped: u64,
}

/// Errors that mean "not available here" rather than a bug: the tap is then disabled quietly.
fn is_unavailable(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::EPERM
                | libc::EACCES
                | libc::ENOENT
                | libc::ENOTDIR
                | libc::ENOSYS
                | libc::EINVAL
                | libc::EOPNOTSUPP
                | libc::ENODEV
                | libc::EXDEV
        )
    )
}

/// An open `fanotify` group with the log inode marked.
#[derive(Debug)]
pub struct LogTap {
    fd: OwnedFd,
    path: PathBuf,
}

impl LogTap {
    /// Sets up the tap on `log_path` while still root. `Ok(None)` (after printing one
    /// `eyelidd: log tap disabled: <reason>` line) when the path is not configured, the caller is
    /// not permitted (`EPERM`), the log does not exist yet, or the kernel or filesystem lacks
    /// support (`ENOSYS`, `EINVAL`, ...). `Err` only for other, unexpected failures; the caller
    /// treats those as "disabled" too, since the tap must never prevent startup.
    pub fn open(log_path: Option<&Path>) -> io::Result<Option<LogTap>> {
        let Some(path) = log_path else {
            eprintln!("eyelidd: log tap disabled: [daemon] log_path is not configured");
            return Ok(None);
        };
        match Self::open_unchecked(path) {
            Ok(tap) => {
                eprintln!("eyelidd: log tap watching '{}'", path.display());
                Ok(Some(tap))
            }
            Err(err) if is_unavailable(&err) => {
                let reason = match err.raw_os_error() {
                    Some(libc::EPERM | libc::EACCES) => {
                        "not permitted (fanotify needs CAP_SYS_ADMIN; start eyelidd as root)".to_owned()
                    }
                    Some(libc::ENOENT | libc::ENOTDIR) => {
                        format!("log file '{}' does not exist yet", path.display())
                    }
                    _ => format!("not supported by this kernel or filesystem: {err}"),
                };
                eprintln!("eyelidd: log tap disabled: {reason}");
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// `fanotify_init` plus the inode mark, with raw errors.
    fn open_unchecked(path: &Path) -> io::Result<LogTap> {
        let cpath = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "log_path contains a NUL byte"))?;
        // SAFETY: plain syscall wrapper; the returned descriptor is owned right below.
        let raw = unsafe {
            libc::fanotify_init(
                libc::FAN_CLOEXEC | libc::FAN_NONBLOCK | libc::FAN_REPORT_FID | libc::FAN_CLASS_NOTIF,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `cpath` is a valid NUL-terminated string that outlives the call. The inode is
        // marked (no FAN_MARK_MOUNT / FAN_MARK_FILESYSTEM), following a symlink to its target.
        let rc = unsafe {
            libc::fanotify_mark(fd.as_raw_fd(), libc::FAN_MARK_ADD, MARK_MASK, libc::AT_FDCWD, cpath.as_ptr())
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LogTap { fd, path: path.to_owned() })
    }

    /// Waits up to `timeout_ms` for events and returns the parsed batch (empty on timeout, a
    /// signal or a spurious wakeup). Any event descriptor the kernel passed is closed.
    pub fn poll(&self, timeout_ms: i32) -> io::Result<Vec<RawEvent>> {
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid `pollfd` on the stack.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted { Ok(Vec::new()) } else { Err(err) };
        }
        if rc == 0 {
            return Ok(Vec::new());
        }
        let mut buf = [0u8; 8192];
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) {
                Ok(Vec::new())
            } else {
                Err(err)
            };
        }
        let events = parse_events(&buf[..n as usize]);
        for ev in &events {
            if ev.fd >= 0 {
                // SAFETY: the kernel opened this descriptor for us in the validated event.
                unsafe { libc::close(ev.fd) };
            }
        }
        Ok(events)
    }

    /// Reads events until `shutdown` is set, handing each `log_tamper` line to `emit` and a
    /// `Warning: log tamper: ...` line to stderr. A read error ends the loop (the daemon keeps
    /// running without the tap). Returns the counters, also printed to stderr.
    pub fn run(
        &self,
        shutdown: &AtomicBool,
        own_pid: u32,
        format: OutputFormat,
        mut emit: impl FnMut(&str),
    ) -> TapStats {
        let mut pipeline = Pipeline::new(own_pid);
        let mut handle = |events: Vec<RawEvent>, pipeline: &mut Pipeline| {
            for ev in &events {
                if let Some(t) = pipeline.admit(ev, Instant::now(), read_comm) {
                    let line = tamper_line(format, eyelid_common::util::now_epoch_ns(), &t, &self.path);
                    eprintln!("Warning: log tamper: {} (log '{}')", describe(&t), self.path.display());
                    emit(&line);
                }
            }
        };
        while !shutdown.load(Ordering::Relaxed) {
            match self.poll(POLL_TIMEOUT_MS) {
                Ok(events) => handle(events, &mut pipeline),
                Err(err) => {
                    eprintln!("Error: log tap stopped: {err}");
                    break;
                }
            }
        }
        if let Ok(events) = self.poll(0) {
            handle(events, &mut pipeline);
        }
        let stats = TapStats {
            emitted: pipeline.emitted,
            coalesced: pipeline.coalescer.coalesced,
            dropped: pipeline.coalescer.dropped,
        };
        eprintln!(
            "eyelidd: log tap stopped: {} tamper lines emitted, {} coalesced, {} dropped by the rate limit",
            stats.emitted, stats.coalesced, stats.dropped
        );
        stats
    }
}
