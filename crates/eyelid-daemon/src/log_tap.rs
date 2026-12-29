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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use eyelid_logfmt::body::TamperOps;
use eyelid_telemetry::lineage::Lineage;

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
    (
        TamperOps::DIR_GONE,
        libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF,
    ),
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
    /// Identity of the directory the entry is in, from the same record: the `fsid`, then the
    /// file handle's type and bytes (see [`dir_key`] for the marked directory's).
    pub dir: Option<Vec<u8>>,
}

/// Extracts the directory identity and the entry name from the info records after the metadata
/// (`info` is the rest of the event record). Every length is validated against the record; any
/// inconsistency ends the walk and yields what was found so far. Never panics.
fn parse_info(mut info: &[u8]) -> (Option<Vec<u8>>, Option<String>) {
    while info.len() >= INFO_HEADER_LEN {
        let info_type = info[0];
        let len = u16::from_ne_bytes([info[2], info[3]]) as usize;
        if len < INFO_HEADER_LEN || len > info.len() {
            return (None, None);
        }
        if info_type == INFO_TYPE_DFID_NAME {
            let body = &info[INFO_HEADER_LEN..len];
            return parse_dfid_name(body).unwrap_or((None, None));
        }
        info = &info[len..];
    }
    (None, None)
}

/// The body of a `DFID_NAME` record: fsid, then
/// `struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[] }`, then the name.
fn parse_dfid_name(body: &[u8]) -> Option<(Option<Vec<u8>>, Option<String>)> {
    let handle = body.get(FSID_LEN..)?;
    let handle_bytes = u32::from_ne_bytes(handle.get(0..4)?.try_into().ok()?) as usize;
    let name_at = 8usize.checked_add(handle_bytes)?;
    let raw = handle.get(name_at..)?;
    let mut key = body[..FSID_LEN].to_vec();
    key.extend_from_slice(handle.get(4..name_at)?);
    let end = raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(raw.len())
        .min(NAME_CAP);
    let name = String::from_utf8_lossy(&raw[..end]).into_owned();
    // A directory's own events carry "." (or nothing): the subject is the directory.
    Some((Some(key), (!name.is_empty() && name != ".").then_some(name)))
}

/// Identity of the directory `dirfd` refers to in the layout of [`RawEvent::dir`]: the
/// filesystem id, then the file handle type and bytes.
pub(crate) fn dir_key(dirfd: BorrowedFd<'_>) -> io::Result<Vec<u8>> {
    // SAFETY: `st` is writable for one `statfs`; the descriptor is borrowed.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(dirfd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut key = Vec::new();
    // SAFETY: `fsid_t` is two plain `i32`s; the kernel reports it in the same bytes.
    key.extend_from_slice(unsafe {
        std::slice::from_raw_parts((&st.f_fsid as *const libc::fsid_t).cast::<u8>(), FSID_LEN)
    });
    // `struct file_handle` with room for the largest handle the kernel produces (128 bytes).
    let mut buf = [0u8; 8 + 128];
    buf[..4].copy_from_slice(&128u32.to_ne_bytes());
    let mut mount_id: libc::c_int = 0;
    let handle = |flags: libc::c_int, buf: &mut [u8; 8 + 128], mount_id: &mut libc::c_int| {
        // SAFETY: `buf` holds a `file_handle` header followed by 128 writable bytes; an empty
        // path with AT_EMPTY_PATH names `dirfd` itself.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_name_to_handle_at,
                dirfd.as_raw_fd(),
                c"".as_ptr(),
                buf.as_mut_ptr(),
                mount_id as *mut libc::c_int,
                libc::AT_EMPTY_PATH | flags,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // fanotify reports identifying (not necessarily decodable) handles: ask for the same kind
    // (overlayfs only gives those); kernels before 6.5 reject the flag, and there both agree.
    match handle(libc::AT_HANDLE_FID, &mut buf, &mut mount_id) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
            handle(0, &mut buf, &mut mount_id)?;
        }
        r => r?,
    }
    let n = u32::from_ne_bytes(buf[..4].try_into().expect("4 bytes")) as usize;
    key.extend_from_slice(&buf[4..8 + n.min(128)]);
    Ok(key)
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
        let (dir, name) = parse_info(&rest[metadata_len..event_len]);
        events.push(RawEvent {
            mask: u64::from_ne_bytes(rest[8..16].try_into().expect("8 bytes")),
            fd: i32::from_ne_bytes(rest[16..20].try_into().expect("4 bytes")),
            pid: i32::from_ne_bytes(rest[20..24].try_into().expect("4 bytes")),
            name,
            dir,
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

/// The actor's name: `/proc` while the process lives, else the comm of its last exec in
/// `lineage` (kept for [`eyelid_telemetry::lineage::EXITED_KEEP_NS`] after its exit).
pub fn actor_comm(
    pid: u32,
    proc_comm: impl FnOnce(u32) -> Option<String>,
    lineage: Option<&Lineage>,
    now_ns: u64,
) -> Option<String> {
    proc_comm(pid).or_else(|| sanitize_comm(lineage?.get(pid, now_ns)?.comm.as_bytes()))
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
        self.recent
            .retain(|(_, _, _, t)| now.saturating_duration_since(*t) < COALESCE_WINDOW);
        if self
            .recent
            .iter()
            .any(|(p, o, q, _)| *p == pid && *o == ops && q == path)
        {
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
        Self {
            skip_pids: skip_pids.to_vec(),
            dir: dir.to_owned(),
            coalescer: Coalescer::new(),
            emitted: 0,
        }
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
        let pid = if overflow {
            0
        } else {
            u32::try_from(ev.pid).unwrap_or(0)
        };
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
        let comm = if overflow || pid == 0 {
            None
        } else {
            comm_of(pid)
        };
        Some(Tamper {
            pid,
            comm,
            ops,
            path,
        })
    }
}

/// Replaces control characters (terminal escapes in a hostile `comm` or file name) for
/// human-readable output.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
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
        Some(libc::ENOENT | libc::ENOTDIR) => {
            format!("log directory '{}' does not exist", dir.display())
        }
        _ => format!("not supported by this kernel or filesystem: {err}"),
    })
}

/// An open `fanotify` group (class `NOTIF`, report mode `DFID_NAME`) that directory marks can be
/// added to; shared by the log tap and the resolver tap.
#[derive(Debug)]
pub(crate) struct Group {
    fd: OwnedFd,
}

impl Group {
    /// `fanotify_init`, with raw errors (see [`unavailable_reason`]). Needs `CAP_SYS_ADMIN`.
    pub(crate) fn init() -> io::Result<Group> {
        // SAFETY: plain syscall wrapper; the returned descriptor is owned right below.
        let raw = unsafe {
            libc::fanotify_init(
                libc::FAN_CLASS_NOTIF
                    | libc::FAN_REPORT_DFID_NAME
                    | libc::FAN_CLOEXEC
                    | libc::FAN_NONBLOCK,
                (libc::O_RDONLY | libc::O_CLOEXEC) as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a fresh descriptor nothing else owns.
        Ok(Group {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    /// Marks the directory inode `dirfd` refers to (no mount or filesystem mark), so the group
    /// watches exactly that inode even if its path is swapped meanwhile.
    pub(crate) fn mark_dir(&self, dirfd: BorrowedFd<'_>, mask: u64) -> io::Result<()> {
        // SAFETY: with a NULL pathname `dirfd` itself is the object to mark. The descriptor is
        // borrowed for the call.
        let rc = unsafe {
            libc::fanotify_mark(
                self.fd.as_raw_fd(),
                libc::FAN_MARK_ADD,
                mask,
                dirfd.as_raw_fd(),
                std::ptr::null(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Waits up to `timeout_ms` for events and returns the parsed batch (empty on timeout, a
    /// signal or a spurious wakeup). Any event descriptor the kernel passed is closed.
    pub(crate) fn poll(&self, timeout_ms: i32) -> io::Result<Vec<RawEvent>> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid `pollfd` on the stack.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(Vec::new())
            } else {
                Err(err)
            };
        }
        if rc == 0 {
            return Ok(Vec::new());
        }
        let mut buf = [0u8; 8192];
        // SAFETY: `buf` is writable for its whole length.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            return if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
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
}

/// An open `fanotify` group with the log directory marked.
#[derive(Debug)]
pub struct LogTap {
    group: Group,
    dir: PathBuf,
}

impl LogTap {
    /// `fanotify_init` plus the directory mark, with raw errors (see [`unavailable_reason`]).
    /// The mark goes on the inode `dirfd` refers to, so the tap watches exactly the directory
    /// the keeper works in even if the path is swapped meanwhile; `dir` only names it in
    /// reports. Needs `CAP_SYS_ADMIN`.
    pub fn open(dir: &Path, dirfd: BorrowedFd<'_>) -> io::Result<LogTap> {
        let group = Group::init()?;
        group.mark_dir(dirfd, MARK_MASK)?;
        Ok(LogTap {
            group,
            dir: dir.to_owned(),
        })
    }

    /// See [`Group::poll`].
    pub fn poll(&self, timeout_ms: i32) -> io::Result<Vec<RawEvent>> {
        self.group.poll(timeout_ms)
    }

    /// Reads events until `shutdown` is set, handing each report to `emit` (with its
    /// `now_epoch_ns` timestamp) and a `Warning: log tamper: ...` line to stderr. Events from
    /// `skip_pids` (the keeper's own writes) are ignored. A read error ends the loop (the daemon
    /// keeps running without the tap). `liveness` advances on every pass, at most
    /// [`POLL_TIMEOUT_MS`] apart (the poll has a timeout and nothing else here blocks but the
    /// emit callback). Returns the counters, also printed to stderr.
    pub fn run(
        &self,
        shutdown: &AtomicBool,
        liveness: &AtomicU64,
        skip_pids: &[u32],
        lineage: Option<&Lineage>,
        mut emit: impl FnMut(u64, &Tamper),
    ) -> TapStats {
        let mut pipeline = Pipeline::new(skip_pids, &self.dir);
        let comm_of =
            |pid| actor_comm(pid, read_comm, lineage, eyelid_common::util::now_epoch_ns());
        let mut handle = |events: Vec<RawEvent>, pipeline: &mut Pipeline| {
            for ev in &events {
                if let Some(t) = pipeline.admit(ev, Instant::now(), comm_of) {
                    eyelid_common::warn!(
                        "Warning: log tamper: {} (path '{}')",
                        describe(&t),
                        printable(&t.path)
                    );
                    emit(eyelid_common::util::now_epoch_ns(), &t);
                }
            }
        };
        while !shutdown.load(Ordering::Relaxed) {
            liveness.fetch_add(1, Ordering::Relaxed);
            match self.poll(POLL_TIMEOUT_MS) {
                Ok(events) => handle(events, &mut pipeline),
                Err(err) => {
                    eyelid_common::error!("Error: log tap stopped: {err}");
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
        eyelid_common::info!(
            "eyelidd: log tap stopped: {} tamper reports emitted, {} coalesced, {} dropped by the rate limit",
            stats.emitted, stats.coalesced, stats.dropped
        );
        stats
    }
}

#[cfg(test)]
mod tests;
