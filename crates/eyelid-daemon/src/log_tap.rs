//! Log tamper tap (ARCHITECTURE.md 10.4): a `fanotify` watch on the log directory.
//!
//! The log segments are made append-only by the keeper, but a process with the right privileges
//! can still close one after writing, `chattr` it, rename it, unlink it, or plant, replace or
//! remove files next to it. The kernel can say who did: a `fanotify` group (class `NOTIF`, report
//! mode `DFID_NAME`, so no event descriptors are opened and every directory-entry event names the
//! entry) with one inode mark on the log directory delivers the pid of the acting process.
//!
//! Mark mask, flag by flag (`fanotify_mark(2)`):
//!
//! * `FAN_CLOSE_WRITE`, `FAN_ATTRIB`: events on the children, reported with the child's name;
//! * `FAN_CREATE`, `FAN_DELETE`, `FAN_MOVED_FROM`, `FAN_MOVED_TO`: directory-entry events, which
//!   need an `FID` report mode (`DFID_NAME` includes it) and name the entry;
//! * `FAN_DELETE_SELF`, `FAN_MOVE_SELF`: the directory itself going away;
//! * `FAN_EVENT_ON_CHILD`: without it a directory mark only sees events on the directory inode
//!   itself, not on the files inside it;
//! * `FAN_ONDIR`: events whose subject is a directory (a sub-directory entry, and the watched
//!   directory's own `ATTRIB`/`DELETE_SELF`/`MOVE_SELF`) are dropped without it.
//!
//! `FAN_MODIFY` is deliberately absent: the keeper's own appends would fire on every record, and
//! `FAN_CLOSE_WRITE` from the keeper itself is filtered by pid (`skip_pids`).
//!
//! `fanotify_init` needs `CAP_SYS_ADMIN`, so [`LogTap::open`] runs from `Coordinator::new` while
//! the daemon is still root; the descriptor survives the privilege drop like the BPF and packet
//! fds, and [`LogTap::run`] then reads it on a dedicated thread. The tap is best-effort: callers
//! use [`unavailable_reason`] to tell "not available here" from a real error.
//!
//! The pieces that decide anything are pure and need no kernel: the event buffer parser
//! ([`parse_events`]), the mask-to-operation mapping ([`ops_for_mask`]) and the coalescer
//! ([`Coalescer`]).

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use eyelid_logfmt::body::TamperOps;

/// Poll timeout, so a shutdown request is noticed within this long.
pub const POLL_TIMEOUT_MS: i32 = 200;

/// The same `(pid, ops, path)` inside this window is reported once.
pub const COALESCE_WINDOW: Duration = Duration::from_secs(1);

/// Hard cap on emitted reports per [`COALESCE_WINDOW`]; the excess is dropped and counted.
pub const MAX_LINES_PER_WINDOW: u32 = 20;

/// Longest `comm` kept, in bytes (the kernel's is 15; the cap only guards a odd `/proc`).
const COMM_CAP: usize = 64;

/// Longest entry name kept (`NAME_MAX`).
const NAME_CAP: usize = 255;

/// Events the tap subscribes to (see the module docs for each flag).
const MARK_MASK: u64 = libc::FAN_CLOSE_WRITE
    | libc::FAN_ATTRIB
    | libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_MOVED_FROM
    | libc::FAN_MOVED_TO
    | libc::FAN_DELETE_SELF
    | libc::FAN_MOVE_SELF
    | libc::FAN_EVENT_ON_CHILD
    | libc::FAN_ONDIR;

/// Tamper operation for each mask bit.
const OP_BITS: [(TamperOps, u64); 7] = [
    (TamperOps::CLOSE_WRITE, libc::FAN_CLOSE_WRITE),
    (TamperOps::ATTRIB, libc::FAN_ATTRIB),
    (TamperOps::CREATE, libc::FAN_CREATE),
    (TamperOps::DELETE, libc::FAN_DELETE),
    (TamperOps::MOVED_FROM, libc::FAN_MOVED_FROM),
    (TamperOps::MOVED_TO, libc::FAN_MOVED_TO),
    (TamperOps::DIR_GONE, libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF),
];

/// Size of `struct fanotify_event_metadata`: `event_len u32, vers u8, reserved u8,
/// metadata_len u16, mask u64, fd i32, pid i32`.
const METADATA_LEN: usize = 24;

/// Size of `struct fanotify_event_info_header`: `info_type u8, pad u8, len u16`.
const INFO_HEADER_LEN: usize = 4;

/// `FAN_EVENT_INFO_TYPE_DFID_NAME`: directory file handle followed by the entry name.
const INFO_TYPE_DFID_NAME: u8 = 2;

/// Size of `__kernel_fsid_t`.
const FSID_LEN: usize = 8;

/// One validated `fanotify_event_metadata` record with its entry name, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEvent {
    pub mask: u64,
    /// Event descriptor, or `FAN_NOFD` (-1) in `FID` mode.
    pub fd: i32,
    pub pid: i32,
    /// Name of the affected directory entry from a `DFID_NAME` info record.
    pub name: Option<String>,
}

/// Extracts the entry name from the info records after the metadata (`info` is the rest of the
/// event record). Every length is validated against the record; any inconsistency ends the walk
/// and yields what was found so far. Never panics.
fn parse_info_name(mut info: &[u8]) -> Option<String> {
    while info.len() >= INFO_HEADER_LEN {
        let info_type = info[0];
        let len = u16::from_ne_bytes([info[2], info[3]]) as usize;
        if len < INFO_HEADER_LEN || len > info.len() {
            return None;
        }
        if info_type == INFO_TYPE_DFID_NAME {
            let body = &info[INFO_HEADER_LEN..len];
            // fsid, then `struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[] }`.
            let handle = body.get(FSID_LEN..)?;
            let handle_bytes = u32::from_ne_bytes(handle.get(0..4)?.try_into().ok()?) as usize;
            let name_at = 8usize.checked_add(handle_bytes)?;
            let raw = handle.get(name_at..)?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len()).min(NAME_CAP);
            let name = String::from_utf8_lossy(&raw[..end]).into_owned();
            // A directory's own events carry "." (or nothing): the subject is the directory.
            return (!name.is_empty() && name != ".").then_some(name);
        }
        info = &info[len..];
    }
    None
}

/// Parses the events in one `read(2)` buffer. Stops at the first record that fails validation
/// (too short for the metadata, wrong `vers`, `metadata_len` below the header, `event_len`
/// below `metadata_len` or past the end of the buffer), keeping what was parsed before it: after
/// a bad length there is no way to find the next record. A malformed info record only loses that
/// event's name. Never panics.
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
            name: parse_info_name(&rest[metadata_len..event_len]),
        });
        rest = &rest[event_len..];
    }
    events
}

/// Tamper operations for an event mask. A queue overflow is `OVERFLOW` alone; otherwise the
/// subscribed bits that are set. Empty when the mask has none of them.
pub fn ops_for_mask(mask: u64) -> TamperOps {
    if mask & libc::FAN_Q_OVERFLOW != 0 {
        return TamperOps::OVERFLOW;
    }
    OP_BITS
        .iter()
        .filter(|(_, bits)| mask & bits != 0)
        .fold(TamperOps::empty(), |acc, (op, _)| acc.union(*op))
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
    /// Reported `(pid, ops, path)` keys with the time of the report, newest within the window only.
    recent: Vec<(u32, TamperOps, String, Instant)>,
    window_start: Option<Instant>,
    in_window: u32,
    /// Events swallowed because the same key was reported within [`COALESCE_WINDOW`].
    pub coalesced: u64,
    /// Events dropped by the [`MAX_LINES_PER_WINDOW`] cap.
    pub dropped: u64,
}

impl Coalescer {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when this event should be reported. A repeat of a `(pid, ops, path)` reported less
    /// than [`COALESCE_WINDOW`] ago is swallowed (the original report keeps its time, so a steady
    /// stream yields one report per window); past [`MAX_LINES_PER_WINDOW`] reports in a window
    /// the rest are dropped and counted, and are not remembered, so a later one can still be
    /// reported.
    pub fn admit(&mut self, now: Instant, pid: u32, ops: TamperOps, path: &str) -> bool {
        self.recent.retain(|(_, _, _, t)| now.saturating_duration_since(*t) < COALESCE_WINDOW);
        if self.recent.iter().any(|(p, o, q, _)| *p == pid && *o == ops && q == path) {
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
        self.recent.push((pid, ops, path.to_owned(), now));
        true
    }
}

/// An event that passed filtering and coalescing, ready to be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tamper {
    pub pid: u32,
    pub comm: Option<String>,
    pub ops: TamperOps,
    /// The log directory joined with the affected entry's name, or the directory itself.
    pub path: String,
}

/// Filter and coalescer in front of the output; the part of the run loop that decides.
#[derive(Debug)]
pub struct Pipeline {
    skip_pids: Vec<u32>,
    dir: PathBuf,
    pub coalescer: Coalescer,
    /// Tamper reports handed out.
    pub emitted: u64,
}

impl Pipeline {
    pub fn new(skip_pids: &[u32], dir: &Path) -> Self {
        Self { skip_pids: skip_pids.to_vec(), dir: dir.to_owned(), coalescer: Coalescer::new(), emitted: 0 }
    }

    /// Turns one raw event into a report, or `None` when it comes from a skipped pid, carries
    /// none of the subscribed operations, or is coalesced or rate-limited. `comm_of` is only
    /// called for an event that will be reported, so a flood costs no `/proc` reads.
    pub fn admit(
        &mut self,
        ev: &RawEvent,
        now: Instant,
        comm_of: impl FnOnce(u32) -> Option<String>,
    ) -> Option<Tamper> {
        let ops = ops_for_mask(ev.mask);
        let overflow = ev.mask & libc::FAN_Q_OVERFLOW != 0;
        let pid = if overflow { 0 } else { u32::try_from(ev.pid).unwrap_or(0) };
        if ops.is_empty() || (!overflow && self.skip_pids.contains(&pid)) {
            return None;
        }
        let path = match (&ev.name, overflow) {
            (Some(name), false) => self.dir.join(name),
            _ => self.dir.clone(),
        };
        let path = path.to_string_lossy().into_owned();
        if !self.coalescer.admit(now, pid, ops, &path) {
            return None;
        }
        self.emitted += 1;
        let comm = if overflow || pid == 0 { None } else { comm_of(pid) };
        Some(Tamper { pid, comm, ops, path })
    }
}

/// Replaces control characters (terminal escapes in a hostile `comm` or file name) for
/// human-readable output.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// One-line human description: `pid <n> <comm or ?>: <ops joined by ,>`.
pub fn describe(t: &Tamper) -> String {
    format!(
        "pid {} {}: {}",
        t.pid,
        printable(t.comm.as_deref().unwrap_or("?")),
        t.ops.names().collect::<Vec<_>>().join(",")
    )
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

/// Operator-facing reason when `err` from [`LogTap::open`] means the tap is merely unavailable
/// here (not permitted, directory missing, kernel or filesystem without support, `EINVAL` on a
/// kernel without `FAN_REPORT_DFID_NAME`); `None` for an unexpected failure.
pub fn unavailable_reason(err: &io::Error, dir: &Path) -> Option<String> {
    if !is_unavailable(err) {
        return None;
    }
    Some(match err.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => {
            "not permitted (fanotify needs CAP_SYS_ADMIN; start eyelidd as root)".to_owned()
        }
        Some(libc::ENOENT | libc::ENOTDIR) => format!("log directory '{}' does not exist", dir.display()),
        _ => format!("not supported by this kernel or filesystem: {err}"),
    })
}

/// An open `fanotify` group with the log directory marked.
#[derive(Debug)]
pub struct LogTap {
    fd: OwnedFd,
    dir: PathBuf,
}

impl LogTap {
    /// `fanotify_init` plus the directory mark, with raw errors (see [`unavailable_reason`]).
    /// The mark goes on the inode `dirfd` refers to, so the tap watches exactly the directory
    /// the keeper works in even if the path is swapped meanwhile; `dir` only names it in
    /// reports. Needs `CAP_SYS_ADMIN`.
    pub fn open(dir: &Path, dirfd: BorrowedFd<'_>) -> io::Result<LogTap> {
        // SAFETY: plain syscall wrapper; the returned descriptor is owned right below.
        let raw = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF | libc::FAN_REPORT_DFID_NAME | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: with a NULL pathname `dirfd` itself is the object to mark: the directory inode
        // (no FAN_MARK_MOUNT / FAN_MARK_FILESYSTEM). The descriptor is borrowed for the call.
        let rc = unsafe {
            libc::fanotify_mark(fd.as_raw_fd(), libc::FAN_MARK_ADD, MARK_MASK, dirfd.as_raw_fd(), std::ptr::null())
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(LogTap { fd, dir: dir.to_owned() })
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

    /// Reads events until `shutdown` is set, handing each report to `emit` (with its
    /// `now_epoch_ns` timestamp) and a `Warning: log tamper: ...` line to stderr. Events from
    /// `skip_pids` (the keeper's own writes) are ignored. A read error ends the loop (the daemon
    /// keeps running without the tap). Returns the counters, also printed to stderr.
    pub fn run(
        &self,
        shutdown: &AtomicBool,
        skip_pids: &[u32],
        mut emit: impl FnMut(u64, &Tamper),
    ) -> TapStats {
        let mut pipeline = Pipeline::new(skip_pids, &self.dir);
        let mut handle = |events: Vec<RawEvent>, pipeline: &mut Pipeline| {
            for ev in &events {
                if let Some(t) = pipeline.admit(ev, Instant::now(), read_comm) {
                    eprintln!(
                        "Warning: log tamper: {} (path '{}')",
                        describe(&t),
                        printable(&t.path)
                    );
                    emit(eyelid_common::util::now_epoch_ns(), &t);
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
            "eyelidd: log tap stopped: {} tamper reports emitted, {} coalesced, {} dropped by the rate limit",
            stats.emitted, stats.coalesced, stats.dropped
        );
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds one event record: metadata, then `info` bytes.
    fn record(mask: u64, pid: i32, info: &[u8]) -> Vec<u8> {
        let len = (METADATA_LEN + info.len()) as u32;
        let mut r = Vec::new();
        r.extend_from_slice(&len.to_ne_bytes());
        r.push(libc::FANOTIFY_METADATA_VERSION);
        r.push(0);
        r.extend_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
        r.extend_from_slice(&mask.to_ne_bytes());
        r.extend_from_slice(&(-1i32).to_ne_bytes());
        r.extend_from_slice(&pid.to_ne_bytes());
        r.extend_from_slice(info);
        r
    }

    /// A `DFID_NAME` info record with a `handle_bytes`-long handle and `name` NUL-padded to 4.
    fn dfid_name(handle_bytes: u32, name: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; FSID_LEN];
        body.extend_from_slice(&handle_bytes.to_ne_bytes());
        body.extend_from_slice(&1i32.to_ne_bytes());
        body.extend(std::iter::repeat(0xAB).take(handle_bytes as usize));
        body.extend_from_slice(name);
        body.push(0);
        while (INFO_HEADER_LEN + body.len()) % 4 != 0 {
            body.push(0);
        }
        let mut r = vec![INFO_TYPE_DFID_NAME, 0];
        r.extend_from_slice(&((INFO_HEADER_LEN + body.len()) as u16).to_ne_bytes());
        r.extend_from_slice(&body);
        r
    }

    #[test]
    fn dfid_name_record_yields_the_name() {
        let mut buf = record(libc::FAN_CREATE, 42, &dfid_name(12, b"eyelidd-0000000001.elog"));
        buf.extend(record(libc::FAN_ATTRIB, 43, &[]));
        let events = parse_events(&buf);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].pid, 42);
        assert_eq!(events[0].mask, libc::FAN_CREATE);
        assert_eq!(events[0].name.as_deref(), Some("eyelidd-0000000001.elog"));
        assert_eq!(events[1].name, None);
    }

    #[test]
    fn dot_name_means_the_directory_itself() {
        let events = parse_events(&record(libc::FAN_DELETE_SELF, 1, &dfid_name(8, b".")));
        assert_eq!(events[0].name, None);
    }

    #[test]
    fn name_is_capped_and_lossy() {
        let long = vec![b'a'; 400];
        let events = parse_events(&record(libc::FAN_CREATE, 1, &dfid_name(8, &long)));
        assert_eq!(events[0].name.as_ref().map(String::len), Some(NAME_CAP));
        let events = parse_events(&record(libc::FAN_CREATE, 1, &dfid_name(8, &[b'x', 0xFF])));
        assert_eq!(events[0].name.as_deref(), Some("x\u{FFFD}"));
    }

    #[test]
    fn malformed_info_records_lose_only_the_name() {
        // handle_bytes pointing far past the record.
        let mut bad = dfid_name(8, b"f");
        bad[INFO_HEADER_LEN + FSID_LEN..INFO_HEADER_LEN + FSID_LEN + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
        // info length larger than what is left of the event.
        let mut oversized = dfid_name(8, b"f");
        oversized[2..4].copy_from_slice(&0x4000u16.to_ne_bytes());
        // truncated: header only, and shorter than the fsid.
        let header_only = vec![INFO_TYPE_DFID_NAME, 0, 4, 0];
        let short = vec![INFO_TYPE_DFID_NAME, 0, 8, 0, 1, 2, 3, 4];
        // info length below the header size.
        let tiny_len = vec![INFO_TYPE_DFID_NAME, 0, 2, 0];

        let mut buf = Vec::new();
        for info in [&bad, &oversized, &header_only, &short, &tiny_len] {
            buf.extend(record(libc::FAN_CREATE, 7, info));
        }
        buf.extend(record(libc::FAN_DELETE, 8, &dfid_name(0, b"ok")));
        let events = parse_events(&buf);
        assert_eq!(events.len(), 6);
        assert!(events[..5].iter().all(|e| e.name.is_none() && e.pid == 7));
        assert_eq!(events[5].name.as_deref(), Some("ok"));
    }

    #[test]
    fn unknown_info_types_are_skipped() {
        let mut info = vec![99, 0, 8, 0, 0, 0, 0, 0];
        info.extend(dfid_name(4, b"n"));
        let events = parse_events(&record(libc::FAN_CREATE, 1, &info));
        assert_eq!(events[0].name.as_deref(), Some("n"));
    }

    #[test]
    fn bad_metadata_stops_parsing() {
        let good = record(libc::FAN_ATTRIB, 5, &[]);
        let mut buf = good.clone();
        let mut bad = good.clone();
        bad[0..4].copy_from_slice(&1000u32.to_ne_bytes());
        buf.extend(&bad);
        buf.extend(&good);
        assert_eq!(parse_events(&buf).len(), 1);

        let mut wrong_vers = good.clone();
        wrong_vers[4] = 99;
        assert!(parse_events(&wrong_vers).is_empty());
        assert!(parse_events(&good[..METADATA_LEN - 1]).is_empty());
        assert!(parse_events(&[]).is_empty());
    }

    #[test]
    fn ops_for_mask_maps_each_bit() {
        assert_eq!(ops_for_mask(libc::FAN_CLOSE_WRITE), TamperOps::CLOSE_WRITE);
        assert_eq!(ops_for_mask(libc::FAN_MOVED_FROM | libc::FAN_ONDIR), TamperOps::MOVED_FROM);
        assert_eq!(ops_for_mask(libc::FAN_DELETE_SELF), TamperOps::DIR_GONE);
        assert_eq!(ops_for_mask(libc::FAN_MOVE_SELF), TamperOps::DIR_GONE);
        assert_eq!(
            ops_for_mask(libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_TO),
            TamperOps::CREATE | TamperOps::DELETE | TamperOps::MOVED_TO
        );
        assert_eq!(ops_for_mask(libc::FAN_Q_OVERFLOW | libc::FAN_ATTRIB), TamperOps::OVERFLOW);
        assert!(ops_for_mask(libc::FAN_OPEN).is_empty());
    }

    #[test]
    fn coalescer_keys_on_pid_ops_and_path() {
        let t0 = Instant::now();
        let mut c = Coalescer::new();
        assert!(c.admit(t0, 1, TamperOps::ATTRIB, "/d/a"));
        assert!(!c.admit(t0, 1, TamperOps::ATTRIB, "/d/a"));
        assert!(c.admit(t0, 1, TamperOps::ATTRIB, "/d/b"));
        assert!(c.admit(t0, 2, TamperOps::ATTRIB, "/d/a"));
        assert!(c.admit(t0, 1, TamperOps::DELETE, "/d/a"));
        assert_eq!(c.coalesced, 1);
        assert!(c.admit(t0 + COALESCE_WINDOW, 1, TamperOps::ATTRIB, "/d/a"));
    }

    #[test]
    fn coalescer_rate_limits_per_window() {
        let t0 = Instant::now();
        let mut c = Coalescer::new();
        for i in 0..MAX_LINES_PER_WINDOW {
            assert!(c.admit(t0, i, TamperOps::CREATE, "/d/x"));
        }
        assert!(!c.admit(t0, 999, TamperOps::CREATE, "/d/x"));
        assert_eq!(c.dropped, 1);
        assert!(c.admit(t0 + COALESCE_WINDOW, 999, TamperOps::CREATE, "/d/x"));
    }

    #[test]
    fn pipeline_skips_pids_and_builds_paths() {
        let mut p = Pipeline::new(&[10], Path::new("/var/log/eyelid"));
        let t0 = Instant::now();
        let ev = |pid, name: Option<&str>, mask| RawEvent { mask, fd: -1, pid, name: name.map(str::to_owned) };

        assert!(p.admit(&ev(10, Some("a"), libc::FAN_CREATE), t0, |_| None).is_none());
        let t = p.admit(&ev(11, Some("a.elog"), libc::FAN_DELETE), t0, |_| Some("rm".into())).unwrap();
        assert_eq!(t.path, "/var/log/eyelid/a.elog");
        assert_eq!(t.comm.as_deref(), Some("rm"));
        assert_eq!(t.ops, TamperOps::DELETE);
        assert_eq!(describe(&t), "pid 11 rm: delete");

        let t = p.admit(&ev(11, None, libc::FAN_DELETE_SELF), t0, |_| None).unwrap();
        assert_eq!(t.path, "/var/log/eyelid");
        assert!(p.admit(&ev(12, None, libc::FAN_OPEN), t0, |_| None).is_none());

        // An overflow is reported even though no pid is known, and ignores the skip list.
        let t = p.admit(&ev(0, None, libc::FAN_Q_OVERFLOW), t0, |_| panic!("no comm for overflow")).unwrap();
        assert_eq!((t.pid, t.ops), (0, TamperOps::OVERFLOW));
    }

    #[test]
    fn describe_joins_ops_and_sanitizes_comm() {
        let t = Tamper {
            pid: 3,
            comm: Some("a\x1b[0mb".into()),
            ops: TamperOps::CLOSE_WRITE | TamperOps::ATTRIB,
            path: "/d".into(),
        };
        assert_eq!(describe(&t), "pid 3 a?[0mb: close_write,attrib");
    }

    #[test]
    fn sanitize_comm_trims_and_caps() {
        assert_eq!(sanitize_comm(b"bash\n").as_deref(), Some("bash"));
        assert_eq!(sanitize_comm(b"\n"), None);
        assert_eq!(sanitize_comm(&vec![b'x'; 200]).map(|s| s.len()), Some(COMM_CAP));
    }
}
