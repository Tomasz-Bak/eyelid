//! Decoded frame bodies and their payload codec (plan sections 3.4 and 5.1).
//!
//! `timestamp_ns` lives in the frame header, not in the payload: `decode_payload` takes it as
//! an argument and puts it back into the body. The seal trailer is a frame-level property and
//! is not part of [`Body`]; `encode_payload` never writes it, `decode_payload` returns it.

use std::net::IpAddr;

use eyelid_common::alert::{
    ALERT_MAX_DETAILS, ALERT_MAX_KEY, ALERT_MAX_RULE, ALERT_MAX_TEXT,
};
use eyelid_common::{
    Alert, DnsAction, DnsEvent, EncryptedDnsBasis, EncryptedDnsEvent, EncryptedDnsKind, ProcessEvent,
    ProcessExitEvent, Severity, SocketEvent, TelemetryRecord,
};

use crate::codec::{Dec, DecodeError, Enc};
use crate::frame::{decode_seal_trailer, SealTrailer};
use crate::kind::FrameKind;

/// Most DNS answers the encoder writes; more are dropped so a payload stays below
/// `MAX_PAYLOAD` even with two strings at `MAX_STR`.
pub const MAX_ANSWERS: usize = 1500;

/// One decoded frame body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Record(TelemetryRecord),
    Boot(Boot),
    Shutdown(Shutdown),
    Heartbeat(Heartbeat),
    Notice(Notice),
    Reload(Reload),
    LogTamper(LogTamper),
    SegmentStart(SegmentStart),
    SegmentEnd(SegmentEnd),
    Retire(Retire),
    Alert(Alert),
}

impl Body {
    /// The frame kind this body is written as.
    pub fn kind(&self) -> FrameKind {
        match self {
            Self::Record(r) => FrameKind::from_event_type(r.event_type()),
            Self::Boot(_) => FrameKind::Boot,
            Self::Shutdown(_) => FrameKind::Shutdown,
            Self::Heartbeat(_) => FrameKind::Heartbeat,
            Self::Notice(_) => FrameKind::Notice,
            Self::Reload(_) => FrameKind::Reload,
            Self::LogTamper(_) => FrameKind::LogTamper,
            Self::SegmentStart(_) => FrameKind::SegmentStart,
            Self::SegmentEnd(_) => FrameKind::SegmentEnd,
            Self::Retire(_) => FrameKind::Retire,
            Self::Alert(_) => FrameKind::Alert,
        }
    }

    /// The timestamp written to the frame header.
    pub fn timestamp_ns(&self) -> u64 {
        match self {
            Self::Record(r) => r.timestamp_ns(),
            Self::Boot(b) => b.timestamp_ns,
            Self::Shutdown(b) => b.timestamp_ns,
            Self::Heartbeat(b) => b.timestamp_ns,
            Self::Notice(b) => b.timestamp_ns,
            Self::Reload(b) => b.timestamp_ns,
            Self::LogTamper(b) => b.timestamp_ns,
            Self::SegmentStart(b) => b.timestamp_ns,
            Self::SegmentEnd(b) => b.timestamp_ns,
            Self::Retire(b) => b.timestamp_ns,
            Self::Alert(b) => b.timestamp_ns,
        }
    }
}

/// True for the kinds whose payload ends in a seal trailer.
pub const fn has_seal_trailer(kind: FrameKind) -> bool {
    matches!(
        kind,
        FrameKind::Heartbeat | FrameKind::Shutdown | FrameKind::SegmentEnd
    )
}

/// Daemon start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boot {
    pub timestamp_ns: u64,
    pub daemon_pid: u32,
    pub version: String,
    pub bpf: bool,
    pub observe: bool,
    /// Kernel boot UUID, hyphenated lowercase.
    pub boot_id: Option<String>,
    pub boot_time_ns: Option<u64>,
    pub seal: Option<SealInfo>,
}

/// Shortest and longest seal epoch (seconds) a `Boot` may announce.
pub const MIN_EPOCH_LEN_S: u32 = 60;
pub const MAX_EPOCH_LEN_S: u32 = 86_400;

/// Seal parameters of a run, carried by `Boot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealInfo {
    /// Run counter from the seal state.
    pub run: u64,
    /// Last segment index the seal state recorded before this run (0 when none).
    pub prev_segment: u64,
    pub epoch_len_s: u32,
    pub epoch_start_ns: u64,
    pub fingerprint: [u8; 16],
}

/// Clean daemon stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shutdown {
    pub timestamp_ns: u64,
    pub boot_id: Option<String>,
}

/// Liveness marker; carries a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub timestamp_ns: u64,
    /// Starts at 1 per run.
    pub beat: u64,
}

/// Severity of a [`Notice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeLevel {
    Warning = 1,
}

/// A daemon message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub timestamp_ns: u64,
    pub level: NoticeLevel,
    pub message: String,
}

/// A rule reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reload {
    pub timestamp_ns: u64,
    pub target: String,
    pub rules: u32,
    pub elapsed_ms: u32,
    pub path: String,
}

/// Something touched the log directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTamper {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub ops: TamperOps,
    pub comm: Option<String>,
    pub path: String,
}

/// Bit set of directory operations seen by the tamper tap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TamperOps(u8);

impl TamperOps {
    /// A file in the log directory was closed after writing.
    pub const CLOSE_WRITE: TamperOps = TamperOps(1 << 0);
    /// Attributes changed, including `chattr`.
    pub const ATTRIB: TamperOps = TamperOps(1 << 1);
    /// A directory entry was created.
    pub const CREATE: TamperOps = TamperOps(1 << 2);
    /// A directory entry was deleted.
    pub const DELETE: TamperOps = TamperOps(1 << 3);
    /// An entry was renamed out of the directory.
    pub const MOVED_FROM: TamperOps = TamperOps(1 << 4);
    /// An entry was renamed into the directory.
    pub const MOVED_TO: TamperOps = TamperOps(1 << 5);
    /// The directory itself was moved or deleted.
    pub const DIR_GONE: TamperOps = TamperOps(1 << 6);
    /// The kernel event queue overflowed.
    pub const OVERFLOW: TamperOps = TamperOps(1 << 7);

    const NAMES: [(TamperOps, &'static str); 8] = [
        (Self::CLOSE_WRITE, "close_write"),
        (Self::ATTRIB, "attrib"),
        (Self::CREATE, "create"),
        (Self::DELETE, "delete"),
        (Self::MOVED_FROM, "moved_from"),
        (Self::MOVED_TO, "moved_to"),
        (Self::DIR_GONE, "dir_gone"),
        (Self::OVERFLOW, "overflow"),
    ];

    /// The empty set. Not valid in a frame.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Builds a set from its raw bits.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    /// The raw bits.
    pub const fn bits(&self) -> u8 {
        self.0
    }

    /// True when no op is set.
    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// True when every op of `other` is set.
    pub const fn contains(&self, other: TamperOps) -> bool {
        self.0 & other.0 == other.0
    }

    /// Adds the ops of `other`.
    pub fn insert(&mut self, other: TamperOps) {
        self.0 |= other.0;
    }

    /// Union of two sets.
    pub const fn union(self, other: TamperOps) -> Self {
        Self(self.0 | other.0)
    }

    /// Names of the set ops in bit order (`close_write`, `attrib`, ...).
    pub fn names(&self) -> impl Iterator<Item = &'static str> + Clone {
        let bits = self.0;
        Self::NAMES
            .into_iter()
            .filter(move |(op, _)| bits & op.0 != 0)
            .map(|(_, n)| n)
    }
}

impl std::ops::BitOr for TamperOps {
    type Output = TamperOps;

    fn bitor(self, rhs: TamperOps) -> TamperOps {
        self.union(rhs)
    }
}

/// First frame of every segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentStart {
    pub timestamp_ns: u64,
    pub segment: u64,
    pub prev: Option<PrevSegment>,
    /// A previous segment exists but has no valid frame; the chain restarts from zeros.
    pub prev_unreadable: bool,
}

/// The previous segment's last whole frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevSegment {
    /// Index of the previous segment.
    pub segment: u64,
    /// Chain link of its last whole frame.
    pub link: [u8; 16],
    /// Seq of its last whole frame.
    pub seq: u64,
    /// It ended in a torn frame.
    pub truncated: bool,
}

/// Last frame of a rotated segment; carries a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentEnd {
    pub timestamp_ns: u64,
    pub next_segment: u64,
}

/// A segment the keeper deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retire {
    pub timestamp_ns: u64,
    pub segment: u64,
    pub bytes: u64,
    pub last_ts: u64,
    pub reason: RetireReason,
}

/// Why a segment was retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetireReason {
    RetainBytes = 0,
    RetainAge = 1,
}

// ---- flag bits -------------------------------------------------------------------------

const EXEC_HASH: u8 = 1 << 0;
const EXEC_PATH: u8 = 1 << 1;
const EXEC_SNAPSHOT: u8 = 1 << 2;
const EXEC_FLAGS: u8 = EXEC_HASH | EXEC_PATH | EXEC_SNAPSHOT;

const EXIT_DURATION: u8 = 1 << 0;

const SOCK_DOMAIN: u8 = 1 << 0;

const DNS_PID: u8 = 1 << 0;
const DNS_COMM: u8 = 1 << 1;
const DNS_RCODE: u8 = 1 << 2;
const DNS_TRUNCATED: u8 = 1 << 3;
const DNS_UNSOLICITED: u8 = 1 << 4;
const DNS_FLAGS: u8 = DNS_PID | DNS_COMM | DNS_RCODE | DNS_TRUNCATED | DNS_UNSOLICITED;

const ENC_COMM: u8 = 1 << 0;
const ENC_DOMAIN: u8 = 1 << 1;
const ENC_FLAGS: u8 = ENC_COMM | ENC_DOMAIN;

const BOOT_BPF: u8 = 1 << 0;
const BOOT_OBSERVE: u8 = 1 << 1;
const BOOT_ID: u8 = 1 << 2;
const BOOT_TIME: u8 = 1 << 3;
const BOOT_SEAL: u8 = 1 << 4;
const BOOT_FLAGS: u8 = BOOT_BPF | BOOT_OBSERVE | BOOT_ID | BOOT_TIME | BOOT_SEAL;

const SHUTDOWN_BOOT_ID: u8 = 1 << 0;

const TAMPER_COMM: u8 = 1 << 0;

const ALERT_PID: u8 = 1 << 0;
const ALERT_COMM: u8 = 1 << 1;
const ALERT_FLAGS: u8 = ALERT_PID | ALERT_COMM;

const SEG_PREV: u8 = 1 << 0;
const SEG_PREV_TRUNCATED: u8 = 1 << 1;
const SEG_PREV_UNREADABLE: u8 = 1 << 2;
const SEG_FLAGS: u8 = SEG_PREV | SEG_PREV_TRUNCATED | SEG_PREV_UNREADABLE;

fn flag(cond: bool, bit: u8) -> u8 {
    if cond {
        bit
    } else {
        0
    }
}

fn check_flags(flags: u8, defined: u8) -> Result<(), DecodeError> {
    if flags & !defined != 0 {
        Err(DecodeError::BadFlags)
    } else {
        Ok(())
    }
}

/// Reads a string of at most `max` bytes.
fn get_str_max(d: &mut Dec<'_>, max: usize, what: &'static str) -> Result<String, DecodeError> {
    let s = d.get_str()?;
    if s.len() > max {
        return Err(DecodeError::Invalid(what));
    }
    Ok(s)
}

/// Reads a string when `flags` has `bit`.
fn opt_str(d: &mut Dec<'_>, flags: u8, bit: u8) -> Result<Option<String>, DecodeError> {
    if flags & bit != 0 {
        Ok(Some(d.get_str()?))
    } else {
        Ok(None)
    }
}

// ---- boot id -----------------------------------------------------------------------------

/// Parses a hyphenated UUID (either case) into 16 bytes.
fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    let mut n = 0;
    let mut i = 0;
    while i < 36 {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b[i] != b'-' {
                return None;
            }
            i += 1;
            continue;
        }
        let hi = (b[i] as char).to_digit(16)?;
        let lo = (*b.get(i + 1)? as char).to_digit(16)?;
        out[n] = (hi * 16 + lo) as u8;
        n += 1;
        i += 2;
    }
    Some(out)
}

/// Formats 16 bytes as a hyphenated lowercase UUID.
fn format_uuid(b: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(36);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 15) as usize] as char);
    }
    s
}

// ---- encode ------------------------------------------------------------------------------

/// Appends the payload fields of `body` (section 3.4). The seal trailer of `Heartbeat`,
/// `Shutdown` and `SegmentEnd` is NOT written; the caller appends it. Infallible: strings are
/// truncated and answers capped so the payload stays below `MAX_PAYLOAD`.
pub fn encode_payload(body: &Body, out: &mut Vec<u8>) {
    let mut e = Enc::new(out);
    match body {
        Body::Record(r) => encode_record(r, &mut e),
        Body::Boot(b) => {
            let boot_id = b.boot_id.as_deref().and_then(parse_uuid);
            e.put_u32(b.daemon_pid);
            e.put_str(&b.version);
            e.put_u8(
                flag(b.bpf, BOOT_BPF)
                    | flag(b.observe, BOOT_OBSERVE)
                    | flag(boot_id.is_some(), BOOT_ID)
                    | flag(b.boot_time_ns.is_some(), BOOT_TIME)
                    | flag(b.seal.is_some(), BOOT_SEAL),
            );
            if let Some(id) = &boot_id {
                e.put_bytes(id);
            }
            if let Some(t) = b.boot_time_ns {
                e.put_u64(t);
            }
            if let Some(s) = &b.seal {
                e.put_u64(s.run);
                e.put_u64(s.prev_segment);
                e.put_u32(s.epoch_len_s);
                e.put_u64(s.epoch_start_ns);
                e.put_bytes(&s.fingerprint);
            }
        }
        Body::Shutdown(s) => {
            let boot_id = s.boot_id.as_deref().and_then(parse_uuid);
            e.put_u8(flag(boot_id.is_some(), SHUTDOWN_BOOT_ID));
            if let Some(id) = &boot_id {
                e.put_bytes(id);
            }
        }
        Body::Heartbeat(h) => e.put_u64(h.beat),
        Body::Notice(n) => {
            e.put_u8(n.level as u8);
            e.put_str(&n.message);
        }
        Body::Reload(r) => {
            e.put_str(&r.target);
            e.put_u32(r.rules);
            e.put_u32(r.elapsed_ms);
            e.put_str(&r.path);
        }
        Body::LogTamper(t) => {
            e.put_u32(t.pid);
            e.put_u8(t.ops.bits());
            e.put_u8(flag(t.comm.is_some(), TAMPER_COMM));
            if let Some(c) = &t.comm {
                e.put_str(c);
            }
            e.put_str(&t.path);
        }
        Body::SegmentStart(s) => {
            e.put_u64(s.segment);
            e.put_u8(
                flag(s.prev.is_some(), SEG_PREV)
                    | flag(
                        s.prev.as_ref().is_some_and(|p| p.truncated),
                        SEG_PREV_TRUNCATED,
                    )
                    | flag(s.prev_unreadable, SEG_PREV_UNREADABLE),
            );
            if let Some(p) = &s.prev {
                e.put_u64(p.segment);
                e.put_bytes(&p.link);
                e.put_u64(p.seq);
            }
        }
        Body::SegmentEnd(s) => e.put_u64(s.next_segment),
        Body::Retire(r) => {
            e.put_u64(r.segment);
            e.put_u64(r.bytes);
            e.put_u64(r.last_ts);
            e.put_u8(r.reason as u8);
        }
        Body::Alert(a) => {
            e.put_str_max(&a.rule, ALERT_MAX_RULE);
            e.put_u8(a.severity as u8);
            e.put_u8(flag(a.pid.is_some(), ALERT_PID) | flag(a.comm.is_some(), ALERT_COMM));
            if let Some(pid) = a.pid {
                e.put_u32(pid);
            }
            if let Some(c) = &a.comm {
                e.put_str_max(c, ALERT_MAX_TEXT);
            }
            e.put_str_max(&a.summary, ALERT_MAX_TEXT);
            let details = &a.details[..a.details.len().min(ALERT_MAX_DETAILS)];
            e.put_u8(details.len() as u8);
            for (k, v) in details {
                e.put_str_max(k, ALERT_MAX_KEY);
                e.put_str_max(v, ALERT_MAX_TEXT);
            }
        }
    }
}

fn encode_record(r: &TelemetryRecord, e: &mut Enc<'_>) {
    match r {
        TelemetryRecord::ProcessExec(p) => {
            e.put_u32(p.pid);
            e.put_u32(p.ppid);
            e.put_u32(p.uid);
            e.put_u32(p.gid);
            e.put_u8(
                flag(p.exe_hash.is_some(), EXEC_HASH)
                    | flag(p.exe_path.is_some(), EXEC_PATH)
                    | flag(p.snapshot, EXEC_SNAPSHOT),
            );
            e.put_str(&p.comm);
            e.put_str(&p.filename);
            if let Some(h) = &p.exe_hash {
                e.put_bytes(h);
            }
            if let Some(path) = &p.exe_path {
                e.put_str(path);
            }
        }
        TelemetryRecord::ProcessExit(x) => {
            e.put_u32(x.pid);
            e.put_i32(x.exit_code);
            e.put_u8(flag(x.duration_ms.is_some(), EXIT_DURATION));
            if let Some(d) = x.duration_ms {
                e.put_u64(d);
            }
        }
        TelemetryRecord::SocketState(s) => {
            e.put_u32(s.pid);
            e.put_u8(s.protocol);
            e.put_u8(s.family);
            e.put_u8(s.old_state);
            e.put_u8(s.new_state);
            e.put_ip(&s.saddr);
            e.put_u16(s.sport);
            e.put_ip(&s.daddr);
            e.put_u16(s.dport);
            e.put_u8(flag(s.remote_domain.is_some(), SOCK_DOMAIN));
            if let Some(d) = &s.remote_domain {
                e.put_str(d);
            }
        }
        TelemetryRecord::DnsQuery(d) => {
            e.put_sockaddr(&d.client_addr);
            e.put_sockaddr(&d.server_addr);
            e.put_u8(
                flag(d.client_pid.is_some(), DNS_PID)
                    | flag(d.client_comm.is_some(), DNS_COMM)
                    | flag(d.rcode.is_some(), DNS_RCODE)
                    | flag(d.truncated, DNS_TRUNCATED)
                    | flag(d.unsolicited, DNS_UNSOLICITED),
            );
            if let Some(pid) = d.client_pid {
                e.put_u32(pid);
            }
            if let Some(c) = &d.client_comm {
                e.put_str(c);
            }
            e.put_str(&d.domain);
            e.put_u16(d.qtype);
            e.put_u8(match d.action {
                DnsAction::Observed => 0,
                DnsAction::Malformed => 1,
            });
            if let Some(rc) = d.rcode {
                e.put_u8(rc);
            }
            e.put_u64(d.latency_us);
            let answers = &d.answers[..d.answers.len().min(MAX_ANSWERS)];
            e.put_u16(answers.len() as u16);
            for a in answers {
                e.put_ip(a);
            }
        }
        TelemetryRecord::EncryptedDns(x) => {
            e.put_u32(x.pid);
            e.put_u8(match x.kind {
                EncryptedDnsKind::Dot => 0,
                EncryptedDnsKind::Doq => 1,
                EncryptedDnsKind::Doh => 2,
            });
            e.put_u8(x.protocol);
            e.put_ip(&x.daddr);
            e.put_u16(x.dport);
            e.put_u8(match x.basis {
                EncryptedDnsBasis::Port => 0,
                EncryptedDnsBasis::KnownAddress => 1,
                EncryptedDnsBasis::KnownHostname => 2,
            });
            e.put_u8(
                flag(x.comm.is_some(), ENC_COMM) | flag(x.remote_domain.is_some(), ENC_DOMAIN),
            );
            if let Some(c) = &x.comm {
                e.put_str(c);
            }
            if let Some(d) = &x.remote_domain {
                e.put_str(d);
            }
        }
    }
}

// ---- decode ------------------------------------------------------------------------------

/// Decodes a whole payload. `ts` is the header timestamp. For `Heartbeat`, `Shutdown` and
/// `SegmentEnd` the trailing seal trailer is parsed and returned; other kinds return `None`.
/// Bytes after the last field are `DecodeError::Trailing`. Never panics.
pub fn decode_payload(
    kind: FrameKind,
    ts: u64,
    payload: &[u8],
) -> Result<(Body, Option<SealTrailer>), DecodeError> {
    let mut d = Dec::new(payload);
    let body = match kind {
        FrameKind::ProcessExec
        | FrameKind::ProcessExit
        | FrameKind::SocketState
        | FrameKind::DnsQuery
        | FrameKind::EncryptedDns => Body::Record(decode_record(kind, ts, &mut d)?),
        FrameKind::Boot => {
            let daemon_pid = d.get_u32()?;
            let version = d.get_str()?;
            let flags = d.get_u8()?;
            check_flags(flags, BOOT_FLAGS)?;
            let boot_id = if flags & BOOT_ID != 0 {
                Some(format_uuid(&d.get_array()?))
            } else {
                None
            };
            let boot_time_ns = if flags & BOOT_TIME != 0 {
                Some(d.get_u64()?)
            } else {
                None
            };
            let seal = if flags & BOOT_SEAL != 0 {
                let run = d.get_u64()?;
                let prev_segment = d.get_u64()?;
                let epoch_len_s = d.get_u32()?;
                // The verifier's epoch caps scale with the epoch length: a forged tiny one
                // would let it derive millions of keys, so such a Boot is undecodable (the
                // frame is reported `Undecodable` and the run has no seal parameters).
                if !(MIN_EPOCH_LEN_S..=MAX_EPOCH_LEN_S).contains(&epoch_len_s) {
                    return Err(DecodeError::Invalid("seal epoch length"));
                }
                Some(SealInfo {
                    run,
                    prev_segment,
                    epoch_len_s,
                    epoch_start_ns: d.get_u64()?,
                    fingerprint: d.get_array()?,
                })
            } else {
                None
            };
            Body::Boot(Boot {
                timestamp_ns: ts,
                daemon_pid,
                version,
                bpf: flags & BOOT_BPF != 0,
                observe: flags & BOOT_OBSERVE != 0,
                boot_id,
                boot_time_ns,
                seal,
            })
        }
        FrameKind::Shutdown => {
            let flags = d.get_u8()?;
            check_flags(flags, SHUTDOWN_BOOT_ID)?;
            let boot_id = if flags & SHUTDOWN_BOOT_ID != 0 {
                Some(format_uuid(&d.get_array()?))
            } else {
                None
            };
            Body::Shutdown(Shutdown {
                timestamp_ns: ts,
                boot_id,
            })
        }
        FrameKind::Heartbeat => Body::Heartbeat(Heartbeat {
            timestamp_ns: ts,
            beat: d.get_u64()?,
        }),
        FrameKind::Notice => {
            let level = match d.get_u8()? {
                1 => NoticeLevel::Warning,
                _ => {
                    return Err(DecodeError::BadEnum {
                        field: "notice level",
                    })
                }
            };
            Body::Notice(Notice {
                timestamp_ns: ts,
                level,
                message: d.get_str()?,
            })
        }
        FrameKind::Reload => Body::Reload(Reload {
            timestamp_ns: ts,
            target: d.get_str()?,
            rules: d.get_u32()?,
            elapsed_ms: d.get_u32()?,
            path: d.get_str()?,
        }),
        FrameKind::LogTamper => {
            let pid = d.get_u32()?;
            let ops = TamperOps::from_bits(d.get_u8()?);
            if ops.is_empty() {
                return Err(DecodeError::Invalid("tamper ops"));
            }
            let flags = d.get_u8()?;
            check_flags(flags, TAMPER_COMM)?;
            let comm = opt_str(&mut d, flags, TAMPER_COMM)?;
            Body::LogTamper(LogTamper {
                timestamp_ns: ts,
                pid,
                ops,
                comm,
                path: d.get_str()?,
            })
        }
        FrameKind::SegmentStart => {
            let segment = d.get_u64()?;
            let flags = d.get_u8()?;
            check_flags(flags, SEG_FLAGS)?;
            let prev = if flags & SEG_PREV != 0 {
                Some(PrevSegment {
                    segment: d.get_u64()?,
                    link: d.get_array()?,
                    seq: d.get_u64()?,
                    truncated: flags & SEG_PREV_TRUNCATED != 0,
                })
            } else if flags & SEG_PREV_TRUNCATED != 0 {
                return Err(DecodeError::BadFlags);
            } else {
                None
            };
            Body::SegmentStart(SegmentStart {
                timestamp_ns: ts,
                segment,
                prev,
                prev_unreadable: flags & SEG_PREV_UNREADABLE != 0,
            })
        }
        FrameKind::SegmentEnd => Body::SegmentEnd(SegmentEnd {
            timestamp_ns: ts,
            next_segment: d.get_u64()?,
        }),
        FrameKind::Retire => {
            let segment = d.get_u64()?;
            let bytes = d.get_u64()?;
            let last_ts = d.get_u64()?;
            let reason = match d.get_u8()? {
                0 => RetireReason::RetainBytes,
                1 => RetireReason::RetainAge,
                _ => {
                    return Err(DecodeError::BadEnum {
                        field: "retire reason",
                    })
                }
            };
            Body::Retire(Retire {
                timestamp_ns: ts,
                segment,
                bytes,
                last_ts,
                reason,
            })
        }
        FrameKind::Alert => {
            let rule = get_str_max(&mut d, ALERT_MAX_RULE, "alert rule")?;
            if rule.is_empty() {
                return Err(DecodeError::Invalid("alert rule"));
            }
            let severity = Severity::from_u8(d.get_u8()?).ok_or(DecodeError::BadEnum {
                field: "alert severity",
            })?;
            let flags = d.get_u8()?;
            check_flags(flags, ALERT_FLAGS)?;
            let pid = if flags & ALERT_PID != 0 {
                Some(d.get_u32()?)
            } else {
                None
            };
            let comm = if flags & ALERT_COMM != 0 {
                Some(get_str_max(&mut d, ALERT_MAX_TEXT, "alert comm")?)
            } else {
                None
            };
            let summary = get_str_max(&mut d, ALERT_MAX_TEXT, "alert summary")?;
            let count = d.get_u8()? as usize;
            if count > ALERT_MAX_DETAILS {
                return Err(DecodeError::Invalid("alert detail count"));
            }
            let mut details = Vec::with_capacity(count);
            for _ in 0..count {
                let k = get_str_max(&mut d, ALERT_MAX_KEY, "alert detail key")?;
                let v = get_str_max(&mut d, ALERT_MAX_TEXT, "alert detail value")?;
                details.push((k, v));
            }
            Body::Alert(Alert {
                timestamp_ns: ts,
                rule,
                severity,
                pid,
                comm,
                summary,
                details,
            })
        }
    };
    let seal = if has_seal_trailer(kind) {
        Some(decode_seal_trailer(&mut d)?)
    } else {
        None
    };
    d.finish()?;
    Ok((body, seal))
}

fn decode_record(
    kind: FrameKind,
    ts: u64,
    d: &mut Dec<'_>,
) -> Result<TelemetryRecord, DecodeError> {
    Ok(match kind {
        FrameKind::ProcessExec => {
            let pid = d.get_u32()?;
            let ppid = d.get_u32()?;
            let uid = d.get_u32()?;
            let gid = d.get_u32()?;
            let flags = d.get_u8()?;
            check_flags(flags, EXEC_FLAGS)?;
            let comm = d.get_str()?;
            let filename = d.get_str()?;
            let exe_hash = if flags & EXEC_HASH != 0 {
                Some(d.get_array::<32>()?)
            } else {
                None
            };
            let exe_path = opt_str(d, flags, EXEC_PATH)?;
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid,
                ppid,
                uid,
                gid,
                comm,
                filename,
                exe_hash,
                exe_path,
                snapshot: flags & EXEC_SNAPSHOT != 0,
                timestamp_ns: ts,
            })
        }
        FrameKind::ProcessExit => {
            let pid = d.get_u32()?;
            let exit_code = d.get_i32()?;
            let flags = d.get_u8()?;
            check_flags(flags, EXIT_DURATION)?;
            let duration_ms = if flags & EXIT_DURATION != 0 {
                Some(d.get_u64()?)
            } else {
                None
            };
            TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid,
                exit_code,
                duration_ms,
                timestamp_ns: ts,
            })
        }
        FrameKind::SocketState => {
            let pid = d.get_u32()?;
            let protocol = d.get_u8()?;
            let family = d.get_u8()?;
            let old_state = d.get_u8()?;
            let new_state = d.get_u8()?;
            let saddr = d.get_ip()?;
            let sport = d.get_u16()?;
            let daddr = d.get_ip()?;
            let dport = d.get_u16()?;
            let flags = d.get_u8()?;
            check_flags(flags, SOCK_DOMAIN)?;
            let remote_domain = opt_str(d, flags, SOCK_DOMAIN)?;
            TelemetryRecord::SocketState(SocketEvent {
                pid,
                protocol,
                family,
                saddr,
                daddr,
                sport,
                dport,
                old_state,
                new_state,
                timestamp_ns: ts,
                remote_domain,
            })
        }
        FrameKind::DnsQuery => {
            let client_addr = d.get_sockaddr()?;
            let server_addr = d.get_sockaddr()?;
            let flags = d.get_u8()?;
            check_flags(flags, DNS_FLAGS)?;
            let client_pid = if flags & DNS_PID != 0 {
                Some(d.get_u32()?)
            } else {
                None
            };
            let client_comm = opt_str(d, flags, DNS_COMM)?;
            let domain = d.get_str()?;
            let qtype = d.get_u16()?;
            let action = match d.get_u8()? {
                0 => DnsAction::Observed,
                1 => DnsAction::Malformed,
                _ => {
                    return Err(DecodeError::BadEnum {
                        field: "dns action",
                    })
                }
            };
            let rcode = if flags & DNS_RCODE != 0 {
                Some(d.get_u8()?)
            } else {
                None
            };
            let latency_us = d.get_u64()?;
            let count = d.get_u16()? as usize;
            // Each answer takes at least 5 bytes; never reserve more than the input can hold.
            let mut answers: Vec<IpAddr> = Vec::with_capacity(count.min(d.remaining() / 5));
            for _ in 0..count {
                answers.push(d.get_ip()?);
            }
            TelemetryRecord::DnsQuery(DnsEvent {
                client_addr,
                server_addr,
                client_pid,
                client_comm,
                domain,
                qtype,
                action,
                rcode,
                latency_us,
                timestamp_ns: ts,
                answers,
                truncated: flags & DNS_TRUNCATED != 0,
                unsolicited: flags & DNS_UNSOLICITED != 0,
            })
        }
        FrameKind::EncryptedDns => {
            let pid = d.get_u32()?;
            let kind = match d.get_u8()? {
                0 => EncryptedDnsKind::Dot,
                1 => EncryptedDnsKind::Doq,
                2 => EncryptedDnsKind::Doh,
                _ => {
                    return Err(DecodeError::BadEnum {
                        field: "encrypted dns kind",
                    })
                }
            };
            let protocol = d.get_u8()?;
            let daddr = d.get_ip()?;
            let dport = d.get_u16()?;
            let basis = match d.get_u8()? {
                0 => EncryptedDnsBasis::Port,
                1 => EncryptedDnsBasis::KnownAddress,
                2 => EncryptedDnsBasis::KnownHostname,
                _ => {
                    return Err(DecodeError::BadEnum {
                        field: "encrypted dns basis",
                    })
                }
            };
            let flags = d.get_u8()?;
            check_flags(flags, ENC_FLAGS)?;
            let comm = opt_str(d, flags, ENC_COMM)?;
            let remote_domain = opt_str(d, flags, ENC_DOMAIN)?;
            TelemetryRecord::EncryptedDns(EncryptedDnsEvent {
                pid,
                comm,
                kind,
                protocol,
                daddr,
                dport,
                basis,
                remote_domain,
                timestamp_ns: ts,
            })
        }
        _ => return Err(DecodeError::Invalid("record kind")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::MAX_STR;
    use crate::frame::{encode_seal_trailer, MAX_PAYLOAD};

    const TS: u64 = 1_700_000_000_123_456_789;
    const UUID: &str = "0123abcd-4567-89ef-0123-456789abcdef";

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn exec(full: bool, comm: &str, filename: &str) -> Body {
        Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
            pid: u32::MAX,
            ppid: 0,
            uid: 1000,
            gid: 100,
            comm: comm.into(),
            filename: filename.into(),
            exe_hash: full.then_some([0xA5; 32]),
            exe_path: full.then(|| "/usr/bin/real".to_string()),
            snapshot: full,
            timestamp_ns: TS,
        }))
    }

    fn dns(full: bool, answers: usize) -> Body {
        Body::Record(TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "10.0.0.2:5353".parse().unwrap(),
            server_addr: "[2001:db8::53]:53".parse().unwrap(),
            client_pid: full.then_some(77),
            client_comm: full.then(|| "curl".to_string()),
            domain: "example.com".into(),
            qtype: 28,
            action: if full {
                DnsAction::Malformed
            } else {
                DnsAction::Observed
            },
            rcode: full.then_some(3),
            latency_us: u64::MAX,
            timestamp_ns: TS,
            answers: (0..answers)
                .map(|i| {
                    if i % 2 == 0 {
                        v4(&format!("192.0.2.{}", i % 250))
                    } else {
                        v4(&format!("2001:db8::{:x}", i))
                    }
                })
                .collect(),
            truncated: full,
            unsolicited: full,
        }))
    }

    fn samples() -> Vec<Body> {
        let mut v = vec![
            exec(false, "", ""),
            exec(true, "bash", "/bin/bash"),
            exec(true, &"c".repeat(MAX_STR), &"f".repeat(MAX_STR)),
            Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid: 1,
                exit_code: i32::MIN,
                duration_ms: None,
                timestamp_ns: TS,
            })),
            Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid: 1,
                exit_code: i32::MAX,
                duration_ms: Some(u64::MAX),
                timestamp_ns: TS,
            })),
            dns(false, 0),
            dns(true, 3),
            dns(true, 600),
        ];
        for (s, d, dom) in [
            ("10.1.2.3", "93.184.216.34", None),
            ("::1", "2001:db8::9", Some("a.example")),
        ] {
            v.push(Body::Record(TelemetryRecord::SocketState(SocketEvent {
                pid: 5,
                protocol: 6,
                family: if s == "::1" { 10 } else { 2 },
                saddr: v4(s),
                daddr: v4(d),
                sport: 65535,
                dport: 443,
                old_state: 2,
                new_state: 1,
                timestamp_ns: TS,
                remote_domain: dom.map(str::to_string),
            })));
        }
        for (full, kind, basis) in [
            (false, EncryptedDnsKind::Dot, EncryptedDnsBasis::Port),
            (true, EncryptedDnsKind::Doq, EncryptedDnsBasis::KnownAddress),
            (
                true,
                EncryptedDnsKind::Doh,
                EncryptedDnsBasis::KnownHostname,
            ),
        ] {
            v.push(Body::Record(TelemetryRecord::EncryptedDns(
                EncryptedDnsEvent {
                    pid: 0,
                    comm: full.then(|| "firefox".to_string()),
                    kind,
                    protocol: 6,
                    daddr: v4(if full {
                        "2606:4700:4700::1111"
                    } else {
                        "1.1.1.1"
                    }),
                    dport: 853,
                    basis,
                    remote_domain: full.then(|| "dns.google".to_string()),
                    timestamp_ns: TS,
                },
            )));
        }
        v.extend([
            Body::Boot(Boot {
                timestamp_ns: TS,
                daemon_pid: 4242,
                version: "0.1.0".into(),
                bpf: false,
                observe: false,
                boot_id: None,
                boot_time_ns: None,
                seal: None,
            }),
            Body::Boot(Boot {
                timestamp_ns: TS,
                daemon_pid: 4242,
                version: "0.1.0".into(),
                bpf: true,
                observe: true,
                boot_id: Some(UUID.into()),
                boot_time_ns: Some(u64::MAX),
                seal: Some(SealInfo {
                    run: 9,
                    prev_segment: 41,
                    epoch_len_s: 900,
                    epoch_start_ns: TS,
                    fingerprint: [7; 16],
                }),
            }),
            Body::Shutdown(Shutdown {
                timestamp_ns: TS,
                boot_id: None,
            }),
            Body::Shutdown(Shutdown {
                timestamp_ns: TS,
                boot_id: Some(UUID.into()),
            }),
            Body::Heartbeat(Heartbeat {
                timestamp_ns: TS,
                beat: 1,
            }),
            Body::Notice(Notice {
                timestamp_ns: TS,
                level: NoticeLevel::Warning,
                message: String::new(),
            }),
            Body::Notice(Notice {
                timestamp_ns: TS,
                level: NoticeLevel::Warning,
                message: "x".repeat(MAX_STR),
            }),
            Body::Reload(Reload {
                timestamp_ns: TS,
                target: "whitelist".into(),
                rules: 12,
                elapsed_ms: u32::MAX,
                path: "/etc/eyelid/wl.txt".into(),
            }),
            Body::SegmentStart(SegmentStart {
                timestamp_ns: TS,
                segment: 1,
                prev: None,
                prev_unreadable: false,
            }),
            Body::SegmentStart(SegmentStart {
                timestamp_ns: TS,
                segment: 1,
                prev: None,
                prev_unreadable: true,
            }),
            Body::SegmentStart(SegmentStart {
                timestamp_ns: TS,
                segment: 8,
                prev: Some(PrevSegment {
                    segment: 7,
                    link: [3; 16],
                    seq: u64::MAX,
                    truncated: false,
                }),
                prev_unreadable: false,
            }),
            Body::SegmentStart(SegmentStart {
                timestamp_ns: TS,
                segment: 8,
                prev: Some(PrevSegment {
                    segment: 7,
                    link: [3; 16],
                    seq: 5,
                    truncated: true,
                }),
                prev_unreadable: false,
            }),
            Body::SegmentEnd(SegmentEnd {
                timestamp_ns: TS,
                next_segment: 9,
            }),
            Body::Retire(Retire {
                timestamp_ns: TS,
                segment: 2,
                bytes: 1 << 40,
                last_ts: TS,
                reason: RetireReason::RetainBytes,
            }),
            Body::Retire(Retire {
                timestamp_ns: TS,
                segment: 3,
                bytes: 0,
                last_ts: 0,
                reason: RetireReason::RetainAge,
            }),
        ]);
        for bits in 1..=255u8 {
            // All 8 ops individually and a spread of combinations.
            if bits.count_ones() == 1 || bits == 0xFF || bits == 0b0101_0101 {
                v.push(Body::LogTamper(LogTamper {
                    timestamp_ns: TS,
                    pid: 1,
                    ops: TamperOps::from_bits(bits),
                    comm: (bits % 2 == 0).then(|| "chattr".to_string()),
                    path: "/var/log/eyelid/eyelidd-0000000001.elog".into(),
                }));
            }
        }
        for severity in Severity::ALL {
            let full = severity >= Severity::High;
            v.push(Body::Alert(Alert {
                timestamp_ns: TS,
                rule: "hash_mismatch".into(),
                severity,
                pid: full.then_some(4242),
                comm: full.then(|| "ls".to_string()),
                summary: "binary /usr/bin/ls does not match the manifest".into(),
                details: if full {
                    vec![
                        ("path".into(), "/usr/bin/ls".into()),
                        ("expected".into(), "ab".repeat(32)),
                        ("actual".into(), "cd".repeat(32)),
                    ]
                } else {
                    Vec::new()
                },
            }));
        }
        v
    }

    /// Payload as it appears in a frame: body fields plus a trailer for sealing kinds.
    fn wire(body: &Body, trailer: SealTrailer) -> Vec<u8> {
        let mut p = Vec::new();
        encode_payload(body, &mut p);
        if has_seal_trailer(body.kind()) {
            encode_seal_trailer(&trailer, &mut p);
        }
        p
    }

    #[test]
    fn round_trip_every_sample() {
        let sealed = SealTrailer::Sealed {
            epoch: 12,
            mac: [9; 32],
        };
        for body in samples() {
            for trailer in [SealTrailer::Unsealed, sealed] {
                let p = wire(&body, trailer);
                assert!(!p.is_empty() && p.len() <= MAX_PAYLOAD);
                let (got, seal) = decode_payload(body.kind(), body.timestamp_ns(), &p)
                    .unwrap_or_else(|e| panic!("{body:?}: {e}"));
                assert_eq!(got, body);
                assert_eq!(seal, has_seal_trailer(body.kind()).then_some(trailer));
            }
        }
    }

    #[test]
    fn timestamp_comes_from_the_header_not_the_payload() {
        let (b, _) = decode_payload(
            FrameKind::Heartbeat,
            99,
            &wire(
                &Body::Heartbeat(Heartbeat {
                    timestamp_ns: 1,
                    beat: 3,
                }),
                SealTrailer::Unsealed,
            ),
        )
        .unwrap();
        assert_eq!(b.timestamp_ns(), 99);
    }

    #[test]
    fn strings_truncate_at_char_boundary_on_encode() {
        let long = format!("{}é", "a".repeat(MAX_STR - 1)); // 'é' straddles MAX_STR
        let body = Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            message: long.clone(),
        });
        let (got, _) =
            decode_payload(FrameKind::Notice, TS, &wire(&body, SealTrailer::Unsealed)).unwrap();
        let Body::Notice(n) = got else { panic!() };
        assert_eq!(n.message, "a".repeat(MAX_STR - 1));
        assert!(long.starts_with(&n.message));
    }

    #[test]
    fn answers_are_capped_and_worst_case_fits() {
        let Body::Record(TelemetryRecord::DnsQuery(mut q)) = dns(true, 0) else {
            panic!()
        };
        q.domain = "d".repeat(MAX_STR);
        q.client_comm = Some("c".repeat(MAX_STR));
        q.server_addr = "[2001:db8::1]:53".parse().unwrap();
        q.client_addr = "[2001:db8::2]:53".parse().unwrap();
        q.answers = vec![v4("2001:db8::7"); 5000];
        let body = Body::Record(TelemetryRecord::DnsQuery(q));
        let p = wire(&body, SealTrailer::Unsealed);
        assert!(p.len() <= MAX_PAYLOAD, "{}", p.len());
        let (Body::Record(TelemetryRecord::DnsQuery(got)), _) =
            decode_payload(FrameKind::DnsQuery, TS, &p).unwrap()
        else {
            panic!()
        };
        assert_eq!(got.answers.len(), MAX_ANSWERS);

        // Exec with all three strings at MAX_STR.
        let Body::Record(TelemetryRecord::ProcessExec(mut e)) = exec(true, "", "") else {
            panic!()
        };
        e.comm = "c".repeat(MAX_STR);
        e.filename = "f".repeat(MAX_STR);
        e.exe_path = Some("p".repeat(MAX_STR));
        let p = wire(
            &Body::Record(TelemetryRecord::ProcessExec(e)),
            SealTrailer::Unsealed,
        );
        assert!(p.len() <= MAX_PAYLOAD);
    }

    #[test]
    fn boot_id_is_binary_and_unparsable_is_omitted() {
        let boot = |id: Option<&str>| {
            Body::Boot(Boot {
                timestamp_ns: TS,
                daemon_pid: 1,
                version: String::new(),
                bpf: false,
                observe: false,
                boot_id: id.map(str::to_string),
                boot_time_ns: None,
                seal: None,
            })
        };
        let with = wire(&boot(Some(UUID)), SealTrailer::Unsealed);
        let without = wire(&boot(None), SealTrailer::Unsealed);
        assert_eq!(with.len(), without.len() + 16);
        // Uppercase input is normalized to lowercase.
        let (Body::Boot(b), _) = decode_payload(
            FrameKind::Boot,
            TS,
            &wire(&boot(Some(&UUID.to_uppercase())), SealTrailer::Unsealed),
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(b.boot_id.as_deref(), Some(UUID));
        for bad in [
            "",
            "not-a-uuid",
            "0123abcd-4567-89ef-0123-456789abcdeg",
            "0123abcd456789ef0123456789abcdef0000",
        ] {
            assert_eq!(
                wire(&boot(Some(bad)), SealTrailer::Unsealed),
                without,
                "{bad}"
            );
        }
    }

    #[test]
    fn tamper_ops_names_and_zero_rejected() {
        let all = TamperOps::from_bits(0xFF);
        assert_eq!(
            all.names().collect::<Vec<_>>(),
            [
                "close_write",
                "attrib",
                "create",
                "delete",
                "moved_from",
                "moved_to",
                "dir_gone",
                "overflow"
            ]
        );
        let two = TamperOps::ATTRIB | TamperOps::DELETE;
        assert_eq!(two.names().collect::<Vec<_>>(), ["attrib", "delete"]);
        assert!(two.contains(TamperOps::DELETE) && !two.contains(TamperOps::CREATE));
        assert_eq!(TamperOps::empty().names().count(), 0);

        let mut p = Vec::new();
        Enc::new(&mut p).put_u32(1);
        p.extend_from_slice(&[0, 0]); // ops = 0, flags = 0
        Enc::new(&mut p).put_str("/x");
        assert_eq!(
            decode_payload(FrameKind::LogTamper, TS, &p),
            Err(DecodeError::Invalid("tamper ops"))
        );
    }

    #[test]
    fn boot_with_out_of_range_epoch_length_is_undecodable() {
        for bad in [0u32, 1, 59, 86_401, u32::MAX] {
            let body = Body::Boot(Boot {
                timestamp_ns: TS,
                daemon_pid: 1,
                version: "t".into(),
                bpf: false,
                observe: false,
                boot_id: None,
                boot_time_ns: None,
                seal: Some(SealInfo {
                    run: 1,
                    prev_segment: 0,
                    epoch_len_s: bad,
                    epoch_start_ns: 0,
                    fingerprint: [1; 16],
                }),
            });
            let p = wire(&body, SealTrailer::Unsealed);
            assert_eq!(
                decode_payload(FrameKind::Boot, TS, &p),
                Err(DecodeError::Invalid("seal epoch length")),
                "{bad}"
            );
        }
    }

    #[test]
    fn unknown_flag_and_enum_values_are_errors() {
        // Notice level 2 is reserved.
        let mut p = vec![2, 0, 0];
        assert_eq!(
            decode_payload(FrameKind::Notice, TS, &p),
            Err(DecodeError::BadEnum {
                field: "notice level"
            })
        );
        p[0] = 1;
        assert!(decode_payload(FrameKind::Notice, TS, &p).is_ok());

        // Retire reason 2.
        let mut p = vec![0u8; 24];
        p.push(2);
        assert_eq!(
            decode_payload(FrameKind::Retire, TS, &p),
            Err(DecodeError::BadEnum {
                field: "retire reason"
            })
        );

        // Undefined flag bit in the exec flags byte (after pid, ppid, uid, gid).
        let body = exec(true, "a", "b");
        let mut p = wire(&body, SealTrailer::Unsealed);
        p[16] |= 0x80;
        assert_eq!(
            decode_payload(FrameKind::ProcessExec, TS, &p),
            Err(DecodeError::BadFlags)
        );

        // SegmentStart: prev_truncated without prev.
        let mut p = Vec::new();
        let mut e = Enc::new(&mut p);
        e.put_u64(1);
        e.put_u8(SEG_PREV_TRUNCATED);
        assert_eq!(
            decode_payload(FrameKind::SegmentStart, TS, &p),
            Err(DecodeError::BadFlags)
        );

        // Seal trailer flag other than 0/1.
        let mut p = Vec::new();
        Enc::new(&mut p).put_u64(1);
        p.push(2);
        assert_eq!(
            decode_payload(FrameKind::Heartbeat, TS, &p),
            Err(DecodeError::BadEnum { field: "sealed" })
        );

        // DNS action 2.
        let mut p = wire(&dns(false, 0), SealTrailer::Unsealed);
        let action_off = p.len() - 8 - 2 - 1; // action, latency_us (8), answer_count (2)
        p[action_off] = 2;
        assert_eq!(
            decode_payload(FrameKind::DnsQuery, TS, &p),
            Err(DecodeError::BadEnum {
                field: "dns action"
            })
        );
    }

    #[test]
    fn alert_fields_are_bounded_and_worst_case_fits() {
        let long = "x".repeat(MAX_STR);
        let body = Body::Alert(Alert {
            timestamp_ns: TS,
            rule: long.clone(),
            severity: Severity::Critical,
            pid: Some(1),
            comm: Some(long.clone()),
            summary: long.clone(),
            details: (0..ALERT_MAX_DETAILS + 3).map(|_| (long.clone(), long.clone())).collect(),
        });
        let p = wire(&body, SealTrailer::Unsealed);
        assert!(p.len() <= MAX_PAYLOAD, "{} bytes", p.len());
        let (got, _) = decode_payload(FrameKind::Alert, TS, &p).unwrap();
        let Body::Alert(a) = got else { panic!("not an alert") };
        assert_eq!(a.rule.len(), ALERT_MAX_RULE);
        assert_eq!(a.summary.len(), ALERT_MAX_TEXT);
        assert_eq!(a.details.len(), ALERT_MAX_DETAILS);
        assert!(a.details.iter().all(|(k, v)| k.len() == ALERT_MAX_KEY && v.len() == ALERT_MAX_TEXT));

        // Hand-built payloads the encoder never writes are rejected.
        let mut p = Vec::new();
        let mut e = Enc::new(&mut p);
        e.put_str("r");
        e.put_u8(5);
        assert_eq!(
            decode_payload(FrameKind::Alert, TS, &p),
            Err(DecodeError::BadEnum { field: "alert severity" })
        );
        let mut p = Vec::new();
        let mut e = Enc::new(&mut p);
        e.put_str(&"r".repeat(ALERT_MAX_RULE + 1));
        e.put_u8(1);
        e.put_u8(0);
        e.put_str("s");
        e.put_u8(0);
        assert_eq!(decode_payload(FrameKind::Alert, TS, &p), Err(DecodeError::Invalid("alert rule")));
        let mut p = Vec::new();
        let mut e = Enc::new(&mut p);
        e.put_str("r");
        e.put_u8(1);
        e.put_u8(0);
        e.put_str("s");
        e.put_u8(ALERT_MAX_DETAILS as u8 + 1);
        assert_eq!(
            decode_payload(FrameKind::Alert, TS, &p),
            Err(DecodeError::Invalid("alert detail count"))
        );
    }

    #[test]
    fn appended_bytes_are_trailing() {
        for body in samples() {
            let mut p = wire(&body, SealTrailer::Unsealed);
            p.push(0);
            assert_eq!(
                decode_payload(body.kind(), TS, &p),
                Err(DecodeError::Trailing),
                "{:?}",
                body.kind()
            );
        }
    }

    #[test]
    fn every_strict_prefix_fails() {
        let sealed = SealTrailer::Sealed {
            epoch: 3,
            mac: [1; 32],
        };
        for body in samples() {
            let p = wire(&body, sealed);
            if p.len() > 400 {
                continue;
            }
            for n in 0..p.len() {
                assert!(
                    decode_payload(body.kind(), TS, &p[..n]).is_err(),
                    "{:?} prefix {n}",
                    body.kind()
                );
            }
        }
    }

    #[test]
    fn every_single_byte_flip_never_panics() {
        let sealed = SealTrailer::Sealed {
            epoch: 3,
            mac: [1; 32],
        };
        for body in samples() {
            let p = wire(&body, sealed);
            if p.len() > 400 {
                continue;
            }
            let mut q = p.clone();
            for i in 0..p.len() {
                for x in 1..=255u8 {
                    q[i] = p[i] ^ x;
                    // Err or a valid body; both are fine, a panic is not.
                    let _ = decode_payload(body.kind(), TS, &q);
                }
                q[i] = p[i];
            }
        }
    }

    #[test]
    fn decoding_garbage_as_every_kind_never_panics() {
        let junk: Vec<u8> = (0..200u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        for kind in FrameKind::ALL {
            for n in 0..junk.len() {
                let _ = decode_payload(kind, 0, &junk[..n]);
            }
        }
        // A huge DNS answer count with no data must not allocate or loop.
        let Body::Record(TelemetryRecord::DnsQuery(mut q)) = dns(false, 0) else {
            panic!()
        };
        q.answers.clear();
        let mut p = wire(
            &Body::Record(TelemetryRecord::DnsQuery(q)),
            SealTrailer::Unsealed,
        );
        let n = p.len();
        p[n - 2] = 0xFF;
        p[n - 1] = 0xFF;
        assert_eq!(
            decode_payload(FrameKind::DnsQuery, TS, &p),
            Err(DecodeError::Short)
        );
    }

    #[test]
    fn kinds_match_bodies() {
        for body in samples() {
            let (_, seal) =
                decode_payload(body.kind(), TS, &wire(&body, SealTrailer::Unsealed)).unwrap();
            assert_eq!(seal.is_some(), has_seal_trailer(body.kind()));
        }
        assert_eq!(dns(false, 0).kind(), FrameKind::DnsQuery);
    }
}
