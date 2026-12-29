//! Decoded frame bodies and their payload codec (plan sections 3.4 and 5.1).
//!
//! `timestamp_ns` lives in the frame header, not in the payload: `decode_payload` takes it as
//! an argument and puts it back into the body. The seal trailer is a frame-level property and
//! is not part of [`Body`]; `encode_payload` never writes it, `decode_payload` returns it.

use std::net::IpAddr;

use eyelid_common::alert::{ALERT_MAX_DETAILS, ALERT_MAX_KEY, ALERT_MAX_RULE, ALERT_MAX_TEXT};
use eyelid_common::device::{
    DEVICE_MAX_ATTRS, DEVICE_MAX_ATTR_NAME, DEVICE_MAX_ATTR_VALUE, DEVICE_MAX_DEVPATH,
    DEVICE_MAX_KEY,
};
use eyelid_common::{
    Alert, DeviceAction, DeviceClass, DeviceEvent, DeviceItem, DnsAction, DnsEvent,
    EncryptedDnsBasis, EncryptedDnsEvent, EncryptedDnsKind, HwInventory, ProcessEvent,
    ProcessExitEvent, Severity, SocketEvent, TelemetryRecord,
};

use crate::codec::{Dec, DecodeError, Enc};
use crate::frame::{decode_seal_trailer, SealTrailer, MAX_PAYLOAD};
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
    DeviceEvent(DeviceEvent),
    HwInventory(HwInventory),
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
            Self::DeviceEvent(_) => FrameKind::DeviceEvent,
            Self::HwInventory(_) => FrameKind::HwInventory,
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
            Self::DeviceEvent(b) => b.timestamp_ns,
            Self::HwInventory(b) => b.timestamp_ns,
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
    /// This run loaded and attached a new tap set: its `/proc` snapshot lists every process live
    /// when the taps attached, so every process started before this frame and absent from it is gone.
    pub taps_loaded: bool,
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
    /// Stable snake_case category (at most [`NOTICE_MAX_CATEGORY`] bytes); see
    /// [`NoticeCategory`](crate::notice::NoticeCategory). A name this build does not know is
    /// kept as written.
    pub category: String,
    /// The severity the operator configured for the category when the notice was written.
    pub severity: Severity,
}

/// Longest notice category name in bytes.
pub const NOTICE_MAX_CATEGORY: usize = 32;

/// Category of a notice whose frame carries none (written before categories existed).
pub const NOTICE_LEGACY_CATEGORY: &str = "general";

/// A category is 1 to [`NOTICE_MAX_CATEGORY`] bytes of `[a-z0-9_]`.
fn valid_notice_category(c: &str) -> bool {
    (1..=NOTICE_MAX_CATEGORY).contains(&c.len())
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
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
const EXEC_UNLINKED: u8 = 1 << 3;
const EXEC_FLAGS: u8 = EXEC_HASH | EXEC_PATH | EXEC_SNAPSHOT | EXEC_UNLINKED;

const EXIT_DURATION: u8 = 1 << 0;

const SOCK_DOMAIN: u8 = 1 << 0;

const DNS_PID: u8 = 1 << 0;
const DNS_COMM: u8 = 1 << 1;
const DNS_RCODE: u8 = 1 << 2;
const DNS_TRUNCATED: u8 = 1 << 3;
const DNS_UNSOLICITED: u8 = 1 << 4;
const DNS_LATE: u8 = 1 << 5;
const DNS_FLAGS: u8 = DNS_PID | DNS_COMM | DNS_RCODE | DNS_TRUNCATED | DNS_UNSOLICITED | DNS_LATE;

const ENC_COMM: u8 = 1 << 0;
const ENC_DOMAIN: u8 = 1 << 1;
const ENC_FLAGS: u8 = ENC_COMM | ENC_DOMAIN;

const BOOT_BPF: u8 = 1 << 0;
const BOOT_OBSERVE: u8 = 1 << 1;
const BOOT_ID: u8 = 1 << 2;
const BOOT_TIME: u8 = 1 << 3;
const BOOT_SEAL: u8 = 1 << 4;
const BOOT_TAPS_LOADED: u8 = 1 << 5;
const BOOT_FLAGS: u8 = BOOT_BPF | BOOT_OBSERVE | BOOT_ID | BOOT_TIME | BOOT_SEAL | BOOT_TAPS_LOADED;

const SHUTDOWN_BOOT_ID: u8 = 1 << 0;

const TAMPER_COMM: u8 = 1 << 0;

const ALERT_PID: u8 = 1 << 0;
const ALERT_COMM: u8 = 1 << 1;
const ALERT_FLAGS: u8 = ALERT_PID | ALERT_COMM;

const SEG_PREV: u8 = 1 << 0;
const SEG_PREV_TRUNCATED: u8 = 1 << 1;
const SEG_PREV_UNREADABLE: u8 = 1 << 2;
const SEG_FLAGS: u8 = SEG_PREV | SEG_PREV_TRUNCATED | SEG_PREV_UNREADABLE;

const DEV_ITEM: u8 = 1 << 0;
const DEV_FLAGS: u8 = DEV_ITEM;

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

// ---- device items --------------------------------------------------------------------------

/// Bytes of the fixed part of an `HwInventory` payload: class, part, parts, digest, count.
const INV_HEADER_LEN: usize = 1 + 2 + 2 + 32 + 2;

/// Payload budget `split_inventory` fills; the rest of `MAX_PAYLOAD` is margin.
const INV_PART_BUDGET: usize = MAX_PAYLOAD - 1024;

/// Bytes `put_str_max(s, max)` writes.
fn str_len(s: &str, max: usize) -> usize {
    2 + truncated_len(s, max)
}

/// Length of `s` cut to at most `max` bytes at a char boundary.
fn truncated_len(s: &str, max: usize) -> usize {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    n
}

/// Bytes `put_item` writes for `item`.
fn item_len(item: &DeviceItem) -> usize {
    let attrs = &item.attrs[..item.attrs.len().min(DEVICE_MAX_ATTRS)];
    1 + str_len(&item.key, DEVICE_MAX_KEY)
        + 1
        + attrs
            .iter()
            .map(|(k, v)| str_len(k, DEVICE_MAX_ATTR_NAME) + str_len(v, DEVICE_MAX_ATTR_VALUE))
            .sum::<usize>()
}

fn put_item(e: &mut Enc<'_>, item: &DeviceItem) {
    e.put_u8(item.class as u8);
    e.put_str_max(&item.key, DEVICE_MAX_KEY);
    let attrs = &item.attrs[..item.attrs.len().min(DEVICE_MAX_ATTRS)];
    e.put_u8(attrs.len() as u8);
    for (k, v) in attrs {
        e.put_str_max(k, DEVICE_MAX_ATTR_NAME);
        e.put_str_max(v, DEVICE_MAX_ATTR_VALUE);
    }
}

fn get_class(d: &mut Dec<'_>) -> Result<DeviceClass, DecodeError> {
    DeviceClass::from_u8(d.get_u8()?).ok_or(DecodeError::BadEnum {
        field: "device class",
    })
}

/// Reads one item; its class must be `class`.
fn get_item(d: &mut Dec<'_>, class: DeviceClass) -> Result<DeviceItem, DecodeError> {
    if get_class(d)? != class {
        return Err(DecodeError::Invalid("device item class"));
    }
    let key = get_str_max(d, DEVICE_MAX_KEY, "device key")?;
    let count = d.get_u8()? as usize;
    if count > DEVICE_MAX_ATTRS {
        return Err(DecodeError::Invalid("device attribute count"));
    }
    let mut attrs = Vec::with_capacity(count);
    for _ in 0..count {
        let k = get_str_max(d, DEVICE_MAX_ATTR_NAME, "device attribute name")?;
        let v = get_str_max(d, DEVICE_MAX_ATTR_VALUE, "device attribute value")?;
        attrs.push((k, v));
    }
    Ok(DeviceItem { class, key, attrs })
}

/// Splits the inventory of one class into `HwInventory` parts whose payloads each stay below
/// `MAX_PAYLOAD` (sized by the actual encoded length, with margin). Items keep their order;
/// at least one part is returned, an empty inventory being one part without items. Every part
/// carries the same `digest`.
pub fn split_inventory(
    ts: u64,
    class: DeviceClass,
    digest: [u8; 32],
    items: &[DeviceItem],
) -> Vec<HwInventory> {
    let mut chunks: Vec<&[DeviceItem]> = Vec::new();
    let mut start = 0;
    let mut used = INV_HEADER_LEN;
    for (i, item) in items.iter().enumerate() {
        let n = item_len(item);
        // The u16 item count caps a part as well; an item never exceeds the budget on its own.
        if i > start && (used + n > INV_PART_BUDGET || i - start >= u16::MAX as usize) {
            chunks.push(&items[start..i]);
            start = i;
            used = INV_HEADER_LEN;
        }
        used += n;
    }
    chunks.push(&items[start..]);
    let parts = chunks.len().min(u16::MAX as usize) as u16;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| HwInventory {
            timestamp_ns: ts,
            class,
            part: i as u16 + 1,
            parts,
            digest,
            items: c.to_vec(),
        })
        .collect()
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
                    | flag(b.seal.is_some(), BOOT_SEAL)
                    | flag(b.taps_loaded, BOOT_TAPS_LOADED),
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
            // Never writes a frame the decoder rejects.
            let category = if valid_notice_category(&n.category) {
                &n.category
            } else {
                NOTICE_LEGACY_CATEGORY
            };
            e.put_str(category);
            e.put_u8(n.severity as u8);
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
        Body::DeviceEvent(v) => {
            e.put_u8(v.action as u8);
            e.put_u8(v.class as u8);
            e.put_u8(flag(v.item.is_some(), DEV_ITEM));
            e.put_str_max(&v.devpath, DEVICE_MAX_DEVPATH);
            if let Some(item) = &v.item {
                put_item(&mut e, item);
            }
        }
        Body::HwInventory(v) => {
            e.put_u8(v.class as u8);
            e.put_u16(v.part);
            e.put_u16(v.parts);
            e.put_bytes(&v.digest);
            e.put_u16(v.items.len() as u16);
            for item in &v.items {
                put_item(&mut e, item);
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
                    | flag(p.snapshot, EXEC_SNAPSHOT)
                    | flag(p.unlinked, EXEC_UNLINKED),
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
                    | flag(d.unsolicited, DNS_UNSOLICITED)
                    | flag(d.late, DNS_LATE),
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
                taps_loaded: flags & BOOT_TAPS_LOADED != 0,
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
            let message = d.get_str()?;
            // A payload that ends after the message is a 0.2.x notice.
            let (category, severity) = if d.remaining() == 0 {
                (NOTICE_LEGACY_CATEGORY.to_owned(), Severity::Medium)
            } else {
                let category = get_str_max(&mut d, NOTICE_MAX_CATEGORY, "notice category")?;
                if !valid_notice_category(&category) {
                    return Err(DecodeError::Invalid("notice category"));
                }
                let severity = Severity::from_u8(d.get_u8()?).ok_or(DecodeError::BadEnum {
                    field: "notice severity",
                })?;
                (category, severity)
            };
            Body::Notice(Notice {
                timestamp_ns: ts,
                level,
                message,
                category,
                severity,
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
        FrameKind::DeviceEvent => {
            let action = DeviceAction::from_u8(d.get_u8()?).ok_or(DecodeError::BadEnum {
                field: "device action",
            })?;
            let class = get_class(&mut d)?;
            let flags = d.get_u8()?;
            check_flags(flags, DEV_FLAGS)?;
            let devpath = get_str_max(&mut d, DEVICE_MAX_DEVPATH, "device path")?;
            let item = if flags & DEV_ITEM != 0 {
                Some(get_item(&mut d, class)?)
            } else {
                None
            };
            Body::DeviceEvent(DeviceEvent {
                timestamp_ns: ts,
                action,
                class,
                devpath,
                item,
            })
        }
        FrameKind::HwInventory => {
            let class = get_class(&mut d)?;
            let part = d.get_u16()?;
            let parts = d.get_u16()?;
            if part == 0 || part > parts {
                return Err(DecodeError::Invalid("inventory part"));
            }
            let digest = d.get_array::<32>()?;
            let count = d.get_u16()? as usize;
            // Each item is at least 4 bytes, so a forged count cannot outgrow the payload.
            let mut items = Vec::with_capacity(count.min(d.remaining() / 4));
            for _ in 0..count {
                items.push(get_item(&mut d, class)?);
            }
            Body::HwInventory(HwInventory {
                timestamp_ns: ts,
                class,
                part,
                parts,
                digest,
                items,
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
                unlinked: flags & EXEC_UNLINKED != 0,
                exe_name: String::new(),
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
                late: flags & DNS_LATE != 0,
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
mod tests;
