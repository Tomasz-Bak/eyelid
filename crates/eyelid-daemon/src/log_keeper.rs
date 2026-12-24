//! The log keeper: a forked process that owns the log directory's segment lifecycle
//! (plan section 6.3a).
//!
//! Setting and clearing the append-only inode flag needs `CAP_LINUX_IMMUTABLE`. The daemon
//! parses untrusted DNS packets and must never hold that capability, so a tiny forked process
//! holds it instead and answers one question over a `SOCK_SEQPACKET` socketpair: "open the next
//! segment". It
//!
//! 1. checks the request against the rotation policy itself (the daemon's claim is not trusted);
//! 2. creates `eyelidd-<index>.elog` relative to the directory fd it inherited, with `O_APPEND`
//!    and (as root) `+a`;
//! 3. swaps the `current.elog` symlink;
//! 4. retires old segments according to the retention policy;
//! 5. answers with the new segment's fd (`SCM_RIGHTS`), what it retired, and notices.
//!
//! Like the exe helper it is forked while the daemon is still root and single-threaded, dies
//! with the daemon (`PR_SET_PDEATHSIG`, EOF on the socket) and never returns into daemon code.
//!
//! # Wire protocol (version 1, little-endian, one datagram per message)
//!
//! Request: `[u8 version][u8 reason]`. Response header:
//! `[u8 version][u8 status]` with status 0 (Opened), 1 (Refused) or 2 (Failed), then
//!
//! * Opened: `[u64 segment][u8 has_prev][u64 prev_segment][16 link][u64 prev_seq]
//!   [u8 prev_truncated][u8 prev_unreadable][u16 n_retired]{n x [u64 segment][u64 bytes]
//!   [u64 last_ts][u8 reason][u64 ts]}[u16 n_notices]{[u16 len][utf8]}`, plus the segment fd in
//!   an `SCM_RIGHTS` control message;
//! * Refused: `[u16 len][utf8 reason]`;
//! * Failed: `[i32 errno]`.
//!
//! `prev_unreadable` means the newest existing segment held no valid frame, so there is no
//! chain tail to link to (`has_prev` is 0 then and `prev_segment` names the unreadable
//! segment). The client exposes it as [`Opened::prev_unreadable`] and also reports a notice.

use std::ffi::CString;
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eyelid_logfmt::body::{PrevSegment, Retire, RetireReason};
use eyelid_logfmt::segment::{parse_segment_name, segment_name, tail_link, TailLink};
use eyelid_logfmt::CURRENT_LINK;

use crate::exe_helper::{at_least_fd3, redirect_stdio_to_null};
use crate::privileges;

const VERSION: u8 = 1;
/// How long a client waits for the keeper's answer.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest datagram either side accepts (the worst-case response is about 10.4 KiB).
const MAX_DATAGRAM: usize = 16 * 1024;
const MAX_RETIRED: usize = 64;
const MAX_NOTICES: usize = 16;
const MAX_NOTICE_LEN: usize = 512;
/// Stray directory entries reported individually on `Start`.
const MAX_STRAY_NOTICES: usize = 8;
const TMP_LINK: &str = ".current.elog.tmp";

const FS_APPEND_FL: libc::c_int = 0x20;
// `_IOR('f', 1, long)` and `_IOW('f', 2, long)`.
const FS_IOC_GETFLAGS: libc::c_ulong = ioc(2, b'f', 1, std::mem::size_of::<libc::c_long>());
const FS_IOC_SETFLAGS: libc::c_ulong = ioc(1, b'f', 2, std::mem::size_of::<libc::c_long>());

const fn ioc(dir: libc::c_ulong, ty: u8, nr: libc::c_ulong, size: usize) -> libc::c_ulong {
    (dir << 30) | ((size as libc::c_ulong) << 16) | ((ty as libc::c_ulong) << 8) | nr
}

const CAP_LINUX_IMMUTABLE_MASK: u64 = 1 << privileges::CAP_LINUX_IMMUTABLE;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_FOWNER: u32 = 3;
/// A root keeper that does not change user stays root, so it needs the file-ownership and
/// permission overrides a root-owned log directory demands, besides the inode-flag capability.
const ROOT_KEEPER_CAPS: u64 =
    CAP_LINUX_IMMUTABLE_MASK | (1 << CAP_DAC_OVERRIDE) | (1 << CAP_FOWNER);

// ---- public contract -----------------------------------------------------------------------

/// Why the daemon asks for a new segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenReason {
    Start,
    Size,
    Age,
}

impl OpenReason {
    fn to_wire(self) -> u8 {
        match self {
            OpenReason::Start => 0,
            OpenReason::Size => 1,
            OpenReason::Age => 2,
        }
    }

    fn from_wire(v: u8) -> Option<OpenReason> {
        match v {
            0 => Some(OpenReason::Start),
            1 => Some(OpenReason::Size),
            2 => Some(OpenReason::Age),
            _ => None,
        }
    }
}

/// Rotation and retention settings the keeper enforces.
#[derive(Debug, Clone)]
pub struct Policy {
    pub segment_max_bytes: u64,
    pub segment_max_age: Duration,
    pub retain_bytes: u64,
    pub retain_age: Option<Duration>,
    pub retain_min_age: Duration,
    pub append_only: bool,
}

/// A freshly opened segment.
#[derive(Debug)]
pub struct Opened {
    pub file: File,
    pub segment: u64,
    /// Chain tail of the previous run's newest segment; only `Some` for [`OpenReason::Start`]
    /// and only when that segment held a valid frame (otherwise a notice says so).
    pub prev: Option<PrevSegment>,
    /// [`OpenReason::Start`] found an existing newest segment holding no valid frame, so
    /// there is no chain tail to link to (`prev` is `None`).
    pub prev_unreadable: bool,
    /// Segments deleted by retention during this open; `timestamp_ns` is the deletion time.
    pub retired: Vec<Retire>,
    pub notices: Vec<String>,
}

#[derive(Debug)]
pub enum KeeperError {
    /// The keeper declined the request (policy).
    Refused(String),
    /// The keeper tried and failed.
    Failed(io::Error),
    /// No answer within five seconds; the answer is consumed by the next `open`.
    Timeout,
    /// The keeper process is gone.
    Lost,
}

impl fmt::Display for KeeperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeeperError::Refused(r) => write!(f, "log keeper refused: {r}"),
            KeeperError::Failed(e) => write!(f, "log keeper failed: {e}"),
            KeeperError::Timeout => f.write_str("log keeper timed out"),
            KeeperError::Lost => f.write_str("log keeper lost"),
        }
    }
}

impl std::error::Error for KeeperError {}

/// Daemon-side handle to the keeper.
pub struct KeeperClient {
    sock: OwnedFd,
    /// A request was sent whose answer has not been read (after a timeout). The next `open`
    /// consumes that answer instead of sending a second request.
    outstanding: bool,
    lost: bool,
}

/// The forked keeper process.
pub struct KeeperProcess {
    pid: libc::pid_t,
}

impl KeeperProcess {
    pub fn pid(&self) -> u32 {
        self.pid as u32
    }

    /// Kills and reaps the keeper. Drop the client first (the keeper then exits by itself);
    /// the kill only makes shutdown deterministic.
    pub fn reap(self) {
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            let mut status = 0;
            libc::waitpid(self.pid, &mut status, 0);
        }
    }
}

impl KeeperClient {
    /// Asks the keeper for the next segment.
    pub fn open(&mut self, reason: OpenReason) -> Result<Opened, KeeperError> {
        if self.lost {
            return Err(KeeperError::Lost);
        }
        // A reply left over from a timed-out request has had its five seconds already.
        let timeout = if self.outstanding {
            Duration::ZERO
        } else {
            match send_datagram(self.sock.as_raw_fd(), &[VERSION, reason.to_wire()], None) {
                Ok(()) => self.outstanding = true,
                Err(e) => return Err(self.classify(e)),
            }
            REPLY_TIMEOUT
        };
        self.receive(timeout)
    }

    /// Consumes the reply to a request that timed out, waiting up to the reply timeout for it;
    /// `None` when no request is outstanding or the keeper still has not answered. Never sends
    /// a request.
    pub fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
        if self.lost || !self.outstanding {
            return None;
        }
        match self.receive(REPLY_TIMEOUT) {
            Err(KeeperError::Timeout) => None,
            other => Some(other),
        }
    }

    /// Waits up to `timeout` for the reply to the request in flight.
    fn receive(&mut self, timeout: Duration) -> Result<Opened, KeeperError> {
        let (data, fd) = match recv_datagram(self.sock.as_raw_fd(), Some(timeout)) {
            Ok(v) => v,
            Err(RecvError::Timeout) => return Err(KeeperError::Timeout),
            Err(RecvError::Io(e)) => return Err(self.classify(e)),
        };
        self.outstanding = false;
        let response = decode_response(&data).map_err(KeeperError::Failed)?;
        match response {
            Response::Refused(reason) => Err(KeeperError::Refused(reason)),
            Response::Failed(errno) => {
                Err(KeeperError::Failed(io::Error::from_raw_os_error(errno)))
            }
            Response::Opened(wire) => {
                let Some(fd) = fd else {
                    return Err(KeeperError::Failed(invalid(
                        "opened response without a descriptor",
                    )));
                };
                let mut notices = wire.notices;
                if wire.prev_unreadable {
                    notices.push(format!(
                        "previous segment {} holds no valid frame; the chain starts fresh",
                        wire.prev_segment
                    ));
                }
                Ok(Opened {
                    file: File::from(fd),
                    segment: wire.segment,
                    prev: wire.prev,
                    prev_unreadable: wire.prev_unreadable,
                    retired: wire.retired,
                    notices,
                })
            }
        }
    }

    fn classify(&mut self, e: io::Error) -> KeeperError {
        match e.kind() {
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => {
                self.lost = true;
                KeeperError::Lost
            }
            _ => KeeperError::Failed(e),
        }
    }
}

/// Forks the keeper. Must be called as root before any thread exists (a non-root dev run forks
/// without confining). `dir` is the log directory opened with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`; `dir_path` is only used in messages.
pub fn spawn(
    dir: OwnedFd,
    dir_path: &Path,
    policy: Policy,
    user: Option<&str>,
    group: Option<&str>,
) -> io::Result<(KeeperClient, KeeperProcess)> {
    // Name lookups are not async-signal-safe: resolve before forking.
    let confine = if privileges::is_root() {
        match user {
            Some(user) => Some(Some(privileges::resolve_target(
                user,
                group.unwrap_or(user),
            )?)),
            None => Some(None),
        }
    } else {
        None
    };
    let (daemon_end, keeper_end) = eyelid_telemetry::helper::socketpair()?;
    let parent = unsafe { libc::getpid() };

    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            drop(daemon_end);
            let code = match child_main(keeper_end, dir, parent, confine, policy) {
                Ok(()) => 0,
                Err(e) => {
                    eyelid_common::error!("eyelidd: log keeper failed: {e}");
                    1
                }
            };
            // No destructors or stdio flushing: this is a forked copy of the daemon.
            unsafe { libc::_exit(code) }
        }
        pid => {
            drop(keeper_end);
            drop(dir);
            let _ = dir_path;
            Ok((
                KeeperClient {
                    sock: daemon_end,
                    outstanding: false,
                    lost: false,
                },
                KeeperProcess { pid },
            ))
        }
    }
}

// ---- policy (pure) -------------------------------------------------------------------------

/// Decides whether the keeper may open a new segment now.
fn rotation_allowed(
    reason: OpenReason,
    started: bool,
    current_size: u64,
    current_age: Duration,
    policy: &Policy,
) -> Result<(), String> {
    match reason {
        OpenReason::Start if started => Err("start already accepted".into()),
        OpenReason::Start => Ok(()),
        _ if !started => Err("no current segment; start first".into()),
        OpenReason::Size if current_size >= policy.segment_max_bytes => Ok(()),
        OpenReason::Size => Err(format!(
            "segment is {current_size} bytes, below the {} byte limit",
            policy.segment_max_bytes
        )),
        OpenReason::Age if current_age >= policy.segment_max_age => Ok(()),
        OpenReason::Age => Err(format!(
            "segment is {}s old, below the {}s limit",
            current_age.as_secs(),
            policy.segment_max_age.as_secs()
        )),
    }
}

/// One existing segment as retention sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SegmentInfo {
    pub index: u64,
    /// Size from `fstat`.
    pub bytes: u64,
    /// File modification time; stands in for the last frame's timestamp when the segment
    /// holds no valid frame.
    pub mtime_ns: u64,
}

/// A segment retention decided to delete.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Planned {
    pub index: u64,
    pub bytes: u64,
    pub last_ts: u64,
    pub reason: RetireReason,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Oldest first.
    pub retire: Vec<Planned>,
    /// A segment was due for retirement but is younger than `retain_min_age`.
    pub over_budget: bool,
}

/// Retention candidates: every segment whose index is not in `exclude` (the segment being
/// created, the keeper's just-closed segment and the newest existing one), ascending.
pub(crate) fn retention_candidates(segments: &[SegmentInfo], exclude: &[u64]) -> Vec<SegmentInfo> {
    segments
        .iter()
        .filter(|s| !exclude.contains(&s.index))
        .copied()
        .collect()
}

/// Chooses segments to delete, oldest first. `candidates` is ascending and already excludes
/// everything that must stay; `total_bytes` is the size of the whole directory's segments.
/// `last_ts` yields a candidate's last frame time and is only called for candidates that are
/// examined, i.e. up to and including the first one that is kept.
pub(crate) fn retention_plan(
    candidates: &[SegmentInfo],
    total_bytes: u64,
    policy: &Policy,
    now_ns: u64,
    last_ts: &mut dyn FnMut(&SegmentInfo) -> u64,
) -> Plan {
    let mut plan = Plan {
        retire: Vec::new(),
        over_budget: false,
    };
    let mut total = total_bytes;
    let min_age = policy.retain_min_age.as_nanos().min(u64::MAX as u128) as u64;
    for seg in candidates {
        if plan.retire.len() >= MAX_RETIRED {
            break;
        }
        let over_bytes = total > policy.retain_bytes;
        if !over_bytes && policy.retain_age.is_none() {
            break;
        }
        let ts = last_ts(seg);
        let age = now_ns.saturating_sub(ts);
        let reason = if over_bytes {
            RetireReason::RetainBytes
        } else if policy
            .retain_age
            .is_some_and(|a| age > a.as_nanos().min(u64::MAX as u128) as u64)
        {
            RetireReason::RetainAge
        } else {
            break;
        };
        if age < min_age {
            plan.over_budget = true;
            break;
        }
        plan.retire.push(Planned {
            index: seg.index,
            bytes: seg.bytes,
            last_ts: ts,
            reason,
        });
        total = total.saturating_sub(seg.bytes);
    }
    plan
}

// ---- wire format ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
struct WireOpened {
    segment: u64,
    prev: Option<PrevSegment>,
    /// Segment index the unreadable flag refers to (meaningful when `prev_unreadable`).
    prev_segment: u64,
    prev_unreadable: bool,
    retired: Vec<Retire>,
    notices: Vec<String>,
}

#[derive(Debug, PartialEq)]
enum Response {
    Opened(WireOpened),
    Refused(String),
    Failed(i32),
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn truncate_str(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let s = truncate_str(s, MAX_NOTICE_LEN);
    out.extend_from_slice(&(s.len() as u16).to_le_bytes());
    out.extend_from_slice(s.as_bytes());
}

fn encode_response(r: &Response) -> Vec<u8> {
    let mut out = vec![VERSION];
    match r {
        Response::Opened(w) => {
            out.push(0);
            out.extend_from_slice(&w.segment.to_le_bytes());
            let (has, p) = match &w.prev {
                Some(p) => (1u8, p.clone()),
                None => (
                    0,
                    PrevSegment {
                        segment: w.prev_segment,
                        link: [0; 16],
                        seq: 0,
                        truncated: false,
                    },
                ),
            };
            out.push(has);
            out.extend_from_slice(&p.segment.to_le_bytes());
            out.extend_from_slice(&p.link);
            out.extend_from_slice(&p.seq.to_le_bytes());
            out.push(p.truncated as u8);
            out.push(w.prev_unreadable as u8);
            let retired = &w.retired[..w.retired.len().min(MAX_RETIRED)];
            out.extend_from_slice(&(retired.len() as u16).to_le_bytes());
            for t in retired {
                out.extend_from_slice(&t.segment.to_le_bytes());
                out.extend_from_slice(&t.bytes.to_le_bytes());
                out.extend_from_slice(&t.last_ts.to_le_bytes());
                out.push(t.reason as u8);
                out.extend_from_slice(&t.timestamp_ns.to_le_bytes());
            }
            let notices = &w.notices[..w.notices.len().min(MAX_NOTICES)];
            out.extend_from_slice(&(notices.len() as u16).to_le_bytes());
            for n in notices {
                put_str(&mut out, n);
            }
        }
        Response::Refused(reason) => {
            out.push(1);
            put_str(&mut out, reason);
        }
        Response::Failed(errno) => {
            out.push(2);
            out.extend_from_slice(&errno.to_le_bytes());
        }
    }
    out
}

struct Cursor<'a> {
    buf: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(invalid("truncated datagram"));
        }
        let (head, rest) = self.buf.split_at(n);
        self.buf = rest;
        Ok(head)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn flag(&mut self) -> io::Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid("flag byte out of range")),
        }
    }

    fn string(&mut self) -> io::Result<String> {
        let len = self.u16()? as usize;
        if len > MAX_NOTICE_LEN {
            return Err(invalid("string too long"));
        }
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| invalid("string is not utf-8"))
    }
}

fn decode_response(data: &[u8]) -> io::Result<Response> {
    let mut c = Cursor { buf: data };
    if c.u8()? != VERSION {
        return Err(invalid("unsupported keeper protocol version"));
    }
    let response = match c.u8()? {
        0 => {
            let segment = c.u64()?;
            let has_prev = c.flag()?;
            let prev_segment = c.u64()?;
            let link: [u8; 16] = c.take(16)?.try_into().unwrap();
            let seq = c.u64()?;
            let truncated = c.flag()?;
            let prev_unreadable = c.flag()?;
            let n_retired = c.u16()? as usize;
            if n_retired > MAX_RETIRED {
                return Err(invalid("too many retired segments"));
            }
            let mut retired = Vec::with_capacity(n_retired);
            for _ in 0..n_retired {
                let segment = c.u64()?;
                let bytes = c.u64()?;
                let last_ts = c.u64()?;
                let reason = match c.u8()? {
                    0 => RetireReason::RetainBytes,
                    1 => RetireReason::RetainAge,
                    _ => return Err(invalid("unknown retire reason")),
                };
                let timestamp_ns = c.u64()?;
                retired.push(Retire {
                    timestamp_ns,
                    segment,
                    bytes,
                    last_ts,
                    reason,
                });
            }
            let n_notices = c.u16()? as usize;
            if n_notices > MAX_NOTICES {
                return Err(invalid("too many notices"));
            }
            let mut notices = Vec::with_capacity(n_notices);
            for _ in 0..n_notices {
                notices.push(c.string()?);
            }
            if has_prev && prev_unreadable {
                return Err(invalid("prev both present and unreadable"));
            }
            Response::Opened(WireOpened {
                segment,
                prev: has_prev.then_some(PrevSegment {
                    segment: prev_segment,
                    link,
                    seq,
                    truncated,
                }),
                prev_segment,
                prev_unreadable,
                retired,
                notices,
            })
        }
        1 => Response::Refused(c.string()?),
        2 => Response::Failed(i32::from_le_bytes(c.take(4)?.try_into().unwrap())),
        _ => return Err(invalid("unknown response status")),
    };
    if !c.buf.is_empty() {
        return Err(invalid("trailing bytes in datagram"));
    }
    Ok(response)
}

fn decode_request(data: &[u8]) -> Result<OpenReason, String> {
    match data {
        [VERSION, reason] => {
            OpenReason::from_wire(*reason).ok_or_else(|| "unknown open reason".to_string())
        }
        [_, _] => Err("unsupported keeper protocol version".into()),
        _ => Err("malformed request".into()),
    }
}

// ---- socket I/O ----------------------------------------------------------------------------

enum RecvError {
    Timeout,
    Io(io::Error),
}

fn send_datagram(sock: RawFd, data: &[u8], fd: Option<RawFd>) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut control = [0u64; 8];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if let Some(fd) = fd {
        // SAFETY: the control buffer is 64 aligned bytes, larger than CMSG_SPACE(4).
        unsafe {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as _;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(4) as _;
            std::ptr::copy_nonoverlapping(
                &fd as *const libc::c_int as *const u8,
                libc::CMSG_DATA(cmsg),
                4,
            );
        }
    }
    loop {
        let rc = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
        if rc >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Receives one datagram and at most one descriptor; extra descriptors are closed.
fn recv_datagram(
    sock: RawFd,
    timeout: Option<Duration>,
) -> Result<(Vec<u8>, Option<OwnedFd>), RecvError> {
    if let Some(timeout) = timeout {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: sock,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe {
                libc::poll(
                    &mut pfd,
                    1,
                    left.as_millis().min(i32::MAX as u128) as libc::c_int,
                )
            };
            if rc > 0 {
                break;
            }
            if rc == 0 {
                return Err(RecvError::Timeout);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(RecvError::Io(e));
            }
        }
    }
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u64; 16];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    let n = loop {
        let rc = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc as usize;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(RecvError::Io(e));
        }
    };

    // Take ownership of every received descriptor first so none leaks.
    let mut fds: Vec<OwnedFd> = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let bytes = ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                for i in 0..bytes / 4 {
                    let raw = std::ptr::read_unaligned(
                        (libc::CMSG_DATA(cmsg) as *const libc::c_int).add(i),
                    );
                    fds.push(OwnedFd::from_raw_fd(raw));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if n == 0 {
        return Err(RecvError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)));
    }
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(RecvError::Io(invalid("oversized datagram")));
    }
    buf.truncate(n);
    let mut fds = fds.into_iter();
    Ok((buf, fds.next()))
}

// ---- keeper process ------------------------------------------------------------------------

fn child_main(
    sock: OwnedFd,
    dir: OwnedFd,
    parent: libc::pid_t,
    confine: Option<Option<(libc::uid_t, libc::gid_t)>>,
    policy: Policy,
) -> io::Result<()> {
    let sock = at_least_fd3(sock)?;
    let dir = at_least_fd3(dir)?;
    redirect_stdio_to_null()?;
    close_fds_except_two(sock.as_raw_fd(), dir.as_raw_fd());

    // The daemon may already have died between fork and prctl.
    if !privileges::arm_parent_death(parent)? {
        return Ok(());
    }
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    match confine {
        Some(Some((uid, gid))) => {
            privileges::confine_with_caps(uid, gid, CAP_LINUX_IMMUTABLE_MASK)?
        }
        Some(None) => confine_caps_only(ROOT_KEEPER_CAPS)?,
        // Started with file capabilities: keep at most the inode-flag capability.
        None => privileges::reduce_capabilities(CAP_LINUX_IMMUTABLE_MASK)?,
    }
    // Credential changes clear the death signal: arm it again.
    if !privileges::arm_parent_death(parent)? {
        return Ok(());
    }
    serve(
        sock,
        Keeper {
            dir,
            policy,
            started: false,
            current: None,
        },
    )
}

/// `confine_with_caps` refuses to stay uid 0, so a root keeper without `--user` shrinks only
/// its capability sets.
fn confine_caps_only(mask: u64) -> io::Result<()> {
    unsafe {
        for cap in 0..64u32 {
            if mask & (1u64 << cap) == 0 {
                // EINVAL past the last capability is expected.
                libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
            }
        }
    }
    privileges::set_effective_permitted(mask)?;
    unsafe {
        let check = |rc: libc::c_int| {
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        check(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        ))?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0))?;
    }
    Ok(())
}

/// Closes every descriptor above stderr except `a` and `b`.
fn close_fds_except_two(a: libc::c_int, b: libc::c_int) {
    let (lo, hi) = if a < b {
        (a as u32, b as u32)
    } else {
        (b as u32, a as u32)
    };
    let ranges = [
        (3u32, lo.wrapping_sub(1)),
        (lo + 1, hi.wrapping_sub(1)),
        (hi + 1, u32::MAX),
    ];
    let mut failed = false;
    for (first, last) in ranges {
        // Empty ranges (adjacent or low fds) need no call; `lo` and `hi` are at least 3.
        if first <= last && first >= 3 {
            let rc = unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
            failed |= rc != 0;
        }
    }
    if failed {
        // Kernels before 5.9 lack close_range.
        let max = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) }.clamp(256, 65_536) as libc::c_int;
        for fd in 3..max {
            if fd != a && fd != b {
                unsafe { libc::close(fd) };
            }
        }
    }
}

enum Fault {
    Refused(String),
    Failed(io::Error),
}

impl From<io::Error> for Fault {
    fn from(e: io::Error) -> Fault {
        Fault::Failed(e)
    }
}

struct Keeper {
    dir: OwnedFd,
    policy: Policy,
    started: bool,
    /// The keeper's own descriptor of the current segment, its creation time and its index.
    current: Option<(File, Instant, u64)>,
}

fn serve(sock: OwnedFd, mut keeper: Keeper) -> io::Result<()> {
    loop {
        let (data, fd) = match recv_datagram(sock.as_raw_fd(), None) {
            Ok(v) => v,
            Err(RecvError::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(());
            }
            Err(RecvError::Io(e)) => return Err(e),
            Err(RecvError::Timeout) => continue,
        };
        drop(fd);
        let (response, send_fd) = match decode_request(&data) {
            Err(msg) => (Response::Refused(msg), None),
            Ok(reason) => match keeper.open(reason) {
                Ok(wire) => (
                    Response::Opened(wire),
                    keeper.current.as_ref().map(|(f, _, _)| f.as_raw_fd()),
                ),
                Err(Fault::Refused(msg)) => (Response::Refused(msg), None),
                Err(Fault::Failed(e)) => (
                    Response::Failed(e.raw_os_error().unwrap_or(libc::EIO)),
                    None,
                ),
            },
        };
        match send_datagram(sock.as_raw_fd(), &encode_response(&response), send_fd) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(())
            }
            Err(e) => return Err(e),
        }
    }
}

/// Bounded notice list: the last slot becomes a "suppressed" marker.
struct Notices(Vec<String>);

impl Notices {
    fn push(&mut self, s: String) {
        if self.0.len() + 1 < MAX_NOTICES {
            self.0.push(s);
        } else if self.0.len() + 1 == MAX_NOTICES {
            self.0.push("further log keeper notices suppressed".into());
        }
    }
}

struct Scan {
    /// Regular segment files, ascending.
    segments: Vec<SegmentInfo>,
    /// Highest index of any entry named like a segment (even a non-regular one).
    max_index: u64,
    strays: Vec<String>,
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn sanitize(name: &[u8]) -> String {
    let s: String = String::from_utf8_lossy(name)
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    truncate_str(&s, 200).to_string()
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| invalid("name contains NUL"))
}

fn dir_entries(dirfd: RawFd) -> io::Result<Vec<Vec<u8>>> {
    unsafe {
        let dup = libc::fcntl(dirfd, libc::F_DUPFD_CLOEXEC, 3);
        if dup < 0 {
            return Err(io::Error::last_os_error());
        }
        let dirp = libc::fdopendir(dup);
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            libc::close(dup);
            return Err(e);
        }
        libc::rewinddir(dirp);
        let mut names = Vec::new();
        let result = loop {
            *libc::__errno_location() = 0;
            let ent = libc::readdir(dirp);
            if ent.is_null() {
                let errno = *libc::__errno_location();
                break if errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(errno))
                };
            }
            let name = std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
            if name != b"." && name != b".." {
                names.push(name.to_vec());
            }
        };
        libc::closedir(dirp);
        result.map(|()| names)
    }
}

fn openat(dirfd: RawFd, name: &str, flags: libc::c_int, mode: libc::c_uint) -> io::Result<File> {
    let c = cstr(name)?;
    let fd = unsafe { libc::openat(dirfd, c.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Flushes directory entries (creations, unlinks, renames) of `dirfd` to disk.
fn sync_dir(dirfd: RawFd) -> io::Result<()> {
    if unsafe { libc::fsync(dirfd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn unlinkat(dirfd: RawFd, name: &str) -> io::Result<()> {
    let c = cstr(name)?;
    if unsafe { libc::unlinkat(dirfd, c.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn get_flags(file: &File) -> io::Result<libc::c_int> {
    let mut flags: libc::c_int = 0;
    if unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_GETFLAGS as _,
            &mut flags as *mut libc::c_int,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(flags)
}

fn set_flags(file: &File, flags: libc::c_int) -> io::Result<()> {
    if unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_SETFLAGS as _,
            &flags as *const libc::c_int,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn mtime_ns(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let secs = meta.mtime().max(0) as u64;
    secs.saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec().clamp(0, 999_999_999) as u64)
}

fn scan_dir(dirfd: RawFd) -> io::Result<Scan> {
    let mut names: Vec<Vec<u8>> = dir_entries(dirfd)?;
    names.sort();
    let mut scan = Scan {
        segments: Vec::new(),
        max_index: 0,
        strays: Vec::new(),
    };
    for raw in names {
        let name = match std::str::from_utf8(&raw) {
            Ok(n) => n,
            Err(_) => {
                scan.strays.push(sanitize(&raw));
                continue;
            }
        };
        if name == CURRENT_LINK || name == TMP_LINK {
            continue;
        }
        let Some(index) = parse_segment_name(name) else {
            scan.strays.push(sanitize(&raw));
            continue;
        };
        scan.max_index = scan.max_index.max(index);
        let file = match openat(
            dirfd,
            name,
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        ) {
            Ok(f) => f,
            Err(_) => {
                scan.strays.push(sanitize(&raw));
                continue;
            }
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            scan.strays.push(sanitize(&raw));
            continue;
        }
        scan.segments.push(SegmentInfo {
            index,
            bytes: meta.len(),
            mtime_ns: mtime_ns(&meta),
        });
    }
    scan.segments.sort_by_key(|s| s.index);
    Ok(scan)
}

/// Chain tail of segment `index`, read on demand.
fn read_tail(dirfd: RawFd, index: u64) -> io::Result<Option<TailLink>> {
    let file = openat(
        dirfd,
        &segment_name(index),
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    tail_link(&file)
}

impl Keeper {
    fn open(&mut self, reason: OpenReason) -> Result<WireOpened, Fault> {
        let (size, age) = match &self.current {
            Some((file, created, _)) => (file.metadata()?.len(), created.elapsed()),
            None => (0, Duration::ZERO),
        };
        rotation_allowed(reason, self.started, size, age, &self.policy).map_err(Fault::Refused)?;

        let dirfd = self.dir.as_raw_fd();
        let mut notices = Notices(Vec::new());
        let scan = scan_dir(dirfd)?;
        if reason == OpenReason::Start {
            for name in scan.strays.iter().take(MAX_STRAY_NOTICES) {
                notices.push(format!("unexpected file in log dir: {name}"));
            }
            if scan.strays.len() > MAX_STRAY_NOTICES {
                notices.push(format!(
                    "unexpected file in log dir: {} more not listed",
                    scan.strays.len() - MAX_STRAY_NOTICES
                ));
            }
        }

        let (mut prev, mut prev_segment, mut prev_unreadable) = (None, 0, false);
        if reason == OpenReason::Start {
            if let Some(info) = scan.segments.last() {
                prev_segment = info.index;
                match read_tail(dirfd, info.index)? {
                    Some(t) => {
                        prev = Some(PrevSegment {
                            segment: info.index,
                            link: t.link,
                            seq: t.seq,
                            truncated: t.truncated,
                        })
                    }
                    None => prev_unreadable = true,
                }
            }
        }

        let next = scan
            .max_index
            .checked_add(1)
            .ok_or_else(|| Fault::Failed(invalid("segment index overflow")))?;
        let name = segment_name(next);
        let file = openat(
            dirfd,
            &name,
            libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o640,
        )?;
        let mut flagged = false;
        if self.policy.append_only {
            let result = get_flags(&file).and_then(|f| set_flags(&file, f | FS_APPEND_FL));
            match result {
                Ok(()) => flagged = true,
                Err(e) => notices.push(format!(
                    "segment {next} created without the append-only flag: {e}"
                )),
            }
        }
        if let Err(e) = swap_current(dirfd, &name) {
            if flagged {
                let _ = get_flags(&file).and_then(|f| set_flags(&file, f & !FS_APPEND_FL));
            }
            let _ = unlinkat(dirfd, &name);
            return Err(e.into());
        }
        // The new entry (and the current link) must be durable before frames go into it.
        if let Err(e) = sync_dir(dirfd) {
            notices.push(format!(
                "directory sync after creating segment {next} failed: {e}"
            ));
        }

        // Retention runs after the open, so the newest data is never at risk.
        let now = now_ns();
        let mut exclude = vec![next];
        if let Some((_, _, index)) = &self.current {
            exclude.push(*index);
        }
        if let Some(newest) = scan.segments.last() {
            exclude.push(newest.index);
        }
        let candidates = retention_candidates(&scan.segments, &exclude);
        let total: u64 = scan.segments.iter().map(|s| s.bytes).sum();
        let plan = retention_plan(
            &candidates,
            total,
            &self.policy,
            now,
            &mut |s| match read_tail(dirfd, s.index) {
                Ok(Some(t)) => t.last_ts,
                _ => s.mtime_ns,
            },
        );
        let mut retired = Vec::new();
        for p in &plan.retire {
            match retire_segment(dirfd, p.index) {
                Ok(()) => retired.push(Retire {
                    timestamp_ns: now_ns(),
                    segment: p.index,
                    bytes: p.bytes,
                    last_ts: p.last_ts,
                    reason: p.reason,
                }),
                Err(e) => {
                    notices.push(format!("could not retire segment {}: {e}", p.index));
                    break;
                }
            }
        }
        if !retired.is_empty() {
            if let Err(e) = sync_dir(dirfd) {
                notices.push(format!("directory sync after retention failed: {e}"));
            }
        }
        if plan.over_budget {
            notices.push(format!(
                "log over its {} byte budget, but the oldest segment is younger than the minimum retention",
                self.policy.retain_bytes
            ));
        }

        self.started = true;
        self.current = Some((file, Instant::now(), next));
        Ok(WireOpened {
            segment: next,
            prev,
            prev_segment,
            prev_unreadable,
            retired,
            notices: notices.0,
        })
    }
}

/// Points `current.elog` at `name`: symlink to a temp name, then rename over the link.
fn swap_current(dirfd: RawFd, name: &str) -> io::Result<()> {
    let target = cstr(name)?;
    let tmp = cstr(TMP_LINK)?;
    let link = cstr(CURRENT_LINK)?;
    unsafe {
        libc::unlinkat(dirfd, tmp.as_ptr(), 0);
        if libc::symlinkat(target.as_ptr(), dirfd, tmp.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::renameat(dirfd, tmp.as_ptr(), dirfd, link.as_ptr()) != 0 {
            let e = io::Error::last_os_error();
            libc::unlinkat(dirfd, tmp.as_ptr(), 0);
            return Err(e);
        }
    }
    Ok(())
}

/// Clears the append-only flag (when the filesystem has one) and deletes the segment.
fn retire_segment(dirfd: RawFd, index: u64) -> io::Result<()> {
    let name = segment_name(index);
    let file = openat(
        dirfd,
        &name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    )?;
    match get_flags(&file) {
        Ok(flags) if flags & FS_APPEND_FL != 0 => set_flags(&file, flags & !FS_APPEND_FL)?,
        Ok(_) => {}
        // Filesystems without inode flags have nothing to clear.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOTTY | libc::EOPNOTSUPP | libc::EINVAL)
            ) => {}
        Err(e) => return Err(e),
    }
    unlinkat(dirfd, &name)
}

#[cfg(test)]
mod tests;
