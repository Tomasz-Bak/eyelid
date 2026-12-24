//! Sans-IO stream decoder (plan sections 4.1, 4.2 and 5.3).
//!
//! The caller owns the byte buffer: it passes everything not yet consumed (starting at the
//! decoder's current offset) and drops `consumed` bytes after each step.

use std::collections::VecDeque;
use std::fmt;

use crate::body::{decode_payload, has_seal_trailer, Body, SealInfo};
use crate::chain::ChainState;
use crate::codec::DecodeError;
use crate::frame::{
    parse_header, Header, HeaderError, SealTrailer, HEADER_LEN, LINK_LEN, MAGIC, MAX_FRAME,
    SEAL_MAC_LEN,
};
use crate::kind::FrameKind;
use crate::seal::{epoch_at, Seed, SeedKeys};
use eyelid_common::TelemetryRecord;

/// Seal epochs above this are reported `Invalid` without deriving the key when the run's
/// `SealInfo` is unknown (with it, the epoch is bounded by the frame's own timestamp and the
/// verifier's clock): reaching them would cost minutes of hashing, and a forged seal could
/// demand it for free. The seed's total derivation budget bounds what remains.
const MAX_VERIFY_EPOCH: u64 = 1 << 24;

/// A seal may be this many epochs past the epoch of its own frame's timestamp and past the
/// epoch of the verifier's clock (key ratcheted ahead of the clock); more is `Invalid`
/// without deriving.
const MAX_EPOCH_AHEAD: u64 = 2;

/// Non-snapshot frames older than the previous seal by more than this are `Backdated`.
const BACKDATE_SLACK_NS: u64 = 60_000_000_000;

/// One decoded frame.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    /// Offset of the frame's first byte in the stream.
    pub offset: u64,
    pub seq: u64,
    pub body: Body,
    /// The link stored in the frame (the chain state after it).
    pub link: [u8; 16],
    pub seal: SealCheck,
}

/// Outcome of checking a frame's seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealCheck {
    /// The kind carries no seal.
    NotApplicable,
    /// The writer had no key.
    Unsealed,
    /// Sealed, but no usable seed (none given, wrong seed, or unknown chain state).
    Unchecked {
        epoch: u64,
    },
    Valid {
        epoch: u64,
    },
    Invalid {
        epoch: u64,
    },
    /// The MAC is valid but the seal's epoch is more than one past the epoch of the oldest
    /// frame it covers.
    Late {
        epoch: u64,
        frames_epoch: u64,
    },
}

/// Something wrong with the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anomaly {
    Corrupt {
        offset: u64,
        skipped: u64,
        reason: String,
    },
    ChainBreak {
        offset: u64,
        seq: u64,
    },
    Undecodable {
        offset: u64,
        kind: FrameKind,
        reason: String,
    },
    SeqGap {
        offset: u64,
        expected: u64,
        got: u64,
    },
    BadSeq {
        offset: u64,
        seq: u64,
        kind: FrameKind,
    },
    TruncatedTail {
        offset: u64,
        have: u64,
    },
    /// A file read from its start does not begin with a `SegmentStart`.
    MissingSegmentStart {
        offset: u64,
    },
    /// A non-snapshot frame is older than the previous seal of its run by more than a minute.
    Backdated {
        offset: u64,
        ts: u64,
        floor: u64,
    },
}

impl Anomaly {
    /// Stream offset the anomaly refers to.
    pub fn offset(&self) -> u64 {
        match self {
            Self::Corrupt { offset, .. }
            | Self::ChainBreak { offset, .. }
            | Self::Undecodable { offset, .. }
            | Self::SeqGap { offset, .. }
            | Self::BadSeq { offset, .. }
            | Self::TruncatedTail { offset, .. }
            | Self::MissingSegmentStart { offset }
            | Self::Backdated { offset, .. } => *offset,
        }
    }

    /// Short kebab-case name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Corrupt { .. } => "corrupt",
            Self::ChainBreak { .. } => "chain-break",
            Self::Undecodable { .. } => "undecodable",
            Self::SeqGap { .. } => "seq-gap",
            Self::BadSeq { .. } => "bad-seq",
            Self::TruncatedTail { .. } => "truncated-tail",
            Self::MissingSegmentStart { .. } => "missing-segment-start",
            Self::Backdated { .. } => "backdated",
        }
    }
}

impl fmt::Display for Anomaly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt {
                offset,
                skipped,
                reason,
            } => write!(
                f,
                "corrupt data at {offset}: skipped {skipped} bytes ({reason})"
            ),
            Self::ChainBreak { offset, seq } => {
                write!(f, "chain break at {offset} (seq {seq})")
            }
            Self::Undecodable {
                offset,
                kind,
                reason,
            } => write!(f, "undecodable {kind} frame at {offset}: {reason}"),
            Self::SeqGap {
                offset,
                expected,
                got,
            } => write!(
                f,
                "sequence gap at {offset}: expected {expected}, got {got}"
            ),
            Self::BadSeq { offset, seq, kind } => {
                write!(f, "bad sequence number {seq} on {kind} frame at {offset}")
            }
            Self::TruncatedTail { offset, have } => {
                write!(f, "truncated frame at {offset}: {have} bytes present")
            }
            Self::MissingSegmentStart { offset } => {
                write!(
                    f,
                    "file does not begin with a segment start (frame at {offset})"
                )
            }
            Self::Backdated { offset, ts, floor } => write!(
                f,
                "frame at {offset} is backdated: ts {ts} is older than {floor}"
            ),
        }
    }
}

/// Result of one [`StreamDecoder::next`] call.
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Nothing to report without more input (or, at end of input, nothing left).
    NeedMore,
    /// A frame; the caller drops `consumed` bytes.
    Frame { frame: Frame, consumed: usize },
    /// An anomaly; the caller drops `consumed` bytes (possibly 0 when a frame follows).
    Anomaly { anomaly: Anomaly, consumed: usize },
}

type Decoded = Result<(Body, Option<SealTrailer>), DecodeError>;

#[expect(
    clippy::large_enum_variant,
    reason = "short-lived per-frame value; boxing Accept would allocate on every decoded frame"
)]
enum Cand {
    Accept(Header, Decoded),
    Reject,
    NeedMore,
    Truncated,
}

/// Incremental frame decoder with chain, sequence and seal checking.
pub struct StreamDecoder {
    /// Stream offset of the first byte of the next `next` buffer.
    offset: u64,
    /// `offset` is known to be a frame boundary.
    boundary: bool,
    /// The stream is a whole file read from its start (a `SegmentStart` is expected at 0).
    origin: bool,
    /// Chain state after the last frame; `None` when unanchored.
    state: Option<ChainState>,
    last_seq: Option<u64>,
    seeds: Option<SeedKeys>,
    seed_fp: Option<[u8; 16]>,
    /// Seal parameters of the current run (from `Boot`).
    info: Option<SealInfo>,
    /// Smallest header ts of the non-snapshot frames since the previous seal.
    min_ts: Option<u64>,
    /// Highest seal epoch of the run seen so far, valid or not (but within the caps): a lower
    /// one is `Invalid` without deriving, so alternating epochs cannot force re-derivation.
    max_epoch: Option<u64>,
    /// Header ts of the run's `Boot`: records older than it are the tap backlog written while
    /// the daemon was down, and floor the first seal's `Late` check.
    boot_ts: Option<u64>,
    /// The run's first live tap record (a non-snapshot `ProcessExec`, `ProcessExit` or
    /// `SocketState` not older than `Boot`) was seen: the tap emits snapshot execs, then the
    /// backlog, then live records, so from here on snapshot execs and pre-`Boot` frames lose
    /// their age exemption.
    live_seen: bool,
    /// Wall clock of the verifier (ns), capping the epochs it will derive towards.
    now_ns: u64,
    /// Header ts of the previous seal of the run (verified or unchecked).
    seal_ts: Option<u64>,
    /// Steps already computed; their bytes are consumed as they are handed out.
    queue: VecDeque<Step>,
    /// Unreported bad region starting at `offset`: the reason of the first `Corrupt`. It is
    /// reported, with its full length, once the next frame boundary is confirmed.
    pending: Option<String>,
    /// Bytes at the front of the buffer already known bad (the first byte of a bad frame).
    lead: usize,
}

impl Default for StreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamDecoder {
    fn blank(boundary: bool, origin: bool) -> Self {
        Self {
            offset: 0,
            boundary,
            origin,
            state: None,
            last_seq: None,
            seeds: None,
            seed_fp: None,
            info: None,
            min_ts: None,
            max_epoch: None,
            boot_ts: None,
            live_seen: false,
            now_ns: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
            seal_ts: None,
            queue: VecDeque::new(),
            pending: None,
            lead: 0,
        }
    }

    /// A decoder at offset 0 of a file: the first frame is taken to start there.
    pub fn new() -> Self {
        Self::blank(true, true)
    }

    /// A decoder starting mid-stream (tail seek): it first finds a frame boundary.
    pub fn new_unanchored() -> Self {
        Self::blank(false, false)
    }

    /// Enables `Valid`/`Invalid`/`Late` seal results against `seed`.
    pub fn with_seed(self, seed: &Seed) -> Self {
        self.with_seed_keys(SeedKeys::new(seed))
    }

    /// Like [`with_seed`](Self::with_seed), with a key cache the caller keeps across
    /// decoders: its derivation budget and verified keys carry over, so switching between
    /// several seeds never starts a fresh budget.
    pub fn with_seed_keys(mut self, keys: SeedKeys) -> Self {
        self.seed_fp = Some(keys.fingerprint());
        self.seeds = Some(keys);
        self
    }

    /// Hands the key cache back (seal checks are `Unchecked` until another is set).
    pub fn take_seed_keys(&mut self) -> Option<SeedKeys> {
        self.seed_fp = None;
        self.seeds.take()
    }

    /// Sets the verifier's wall clock (unix ns; default: now). A seal epoch more than two
    /// past the epoch of this time is `Invalid` without deriving.
    pub fn with_now(mut self, now_ns: u64) -> Self {
        self.now_ns = now_ns;
        self
    }

    /// Sets the seal parameters of the run in progress, to carry them into the next segment.
    pub fn with_run_seal_info(mut self, info: Option<SealInfo>) -> Self {
        self.info = info;
        self
    }

    /// The seal parameters of the run in progress (from the last `Boot`).
    pub fn run_seal_info(&self) -> Option<&SealInfo> {
        self.info.as_ref()
    }

    /// Stream offset of the next unconsumed byte.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Back to the start of a file that may be re-read: offset 0, chain, sequence and the
    /// seal-ordering state forgotten. The seed (with its key cache) and the run's seal info
    /// are kept.
    pub fn reset(&mut self) {
        self.rewind();
        self.min_ts = None;
        self.max_epoch = None;
        self.boot_ts = None;
        self.live_seen = false;
        self.seal_ts = None;
    }

    /// The decoder for the next file of the same history: a fresh origin-mode decoder at
    /// offset 0 with no chain anchor or sequence, keeping the seed key cache, the run's seal
    /// info and the seal-tracking state (previous seal epoch/ts, frames since it).
    pub fn next_file(mut self) -> StreamDecoder {
        self.rewind();
        self
    }

    fn rewind(&mut self) {
        self.offset = 0;
        self.boundary = true;
        self.origin = true;
        self.state = None;
        self.last_seq = None;
        self.queue.clear();
        self.pending = None;
        self.lead = 0;
    }

    /// Next step. `buf` starts at [`offset`](Self::offset); drop `consumed` bytes afterwards.
    /// `at_eof` says no more bytes will ever follow `buf`.
    pub fn next(&mut self, buf: &[u8], at_eof: bool) -> Step {
        if let Some(step) = self.pop() {
            return step;
        }
        if self.boundary {
            self.at_boundary(buf, at_eof)
        } else {
            self.resync(buf, at_eof)
        }
    }

    fn pop(&mut self) -> Option<Step> {
        let step = self.queue.pop_front()?;
        match &step {
            Step::Frame { consumed, .. } | Step::Anomaly { consumed, .. } => {
                self.offset += *consumed as u64;
            }
            Step::NeedMore => {}
        }
        Some(step)
    }

    fn emit_one(&mut self, step: Step) -> Step {
        self.queue.push_back(step);
        self.pop().unwrap_or(Step::NeedMore)
    }

    fn at_boundary(&mut self, buf: &[u8], at_eof: bool) -> Step {
        if buf.is_empty() {
            return Step::NeedMore;
        }
        match parse_header(buf) {
            Ok(h) => {
                let total = HEADER_LEN + h.len as usize + LINK_LEN;
                if buf.len() < total {
                    return if at_eof {
                        self.truncated(buf, 0)
                    } else {
                        Step::NeedMore
                    };
                }
                let decoded = decode_payload(h.kind, h.ts, &buf[HEADER_LEN..total - LINK_LEN]);
                self.handle_frame(buf, 0, &h, decoded, at_eof)
            }
            Err(HeaderError::Short) if magic_prefix(buf) => {
                if at_eof {
                    self.truncated(buf, 0)
                } else {
                    Step::NeedMore
                }
            }
            Err(e) => {
                let reason = match e {
                    HeaderError::Short => HeaderError::BadMagic.to_string(),
                    e => e.to_string(),
                };
                self.corrupt(buf, reason, at_eof)
            }
        }
    }

    /// Queues the pending `Corrupt` for the `skipped` bytes before a confirmed boundary (0
    /// bytes consumed: the step that follows carries them).
    fn flush_pending(&mut self, skipped: usize) {
        if let Some(reason) = self.pending.take() {
            if skipped > 0 {
                self.queue.push_back(Step::Anomaly {
                    anomaly: Anomaly::Corrupt {
                        offset: self.offset,
                        skipped: skipped as u64,
                        reason,
                    },
                    consumed: 0,
                });
            }
        }
    }

    fn truncated(&mut self, buf: &[u8], p: usize) -> Step {
        self.flush_pending(p);
        self.queue.push_back(Step::Anomaly {
            anomaly: Anomaly::TruncatedTail {
                offset: self.offset + p as u64,
                have: (buf.len() - p) as u64,
            },
            consumed: buf.len(),
        });
        self.pop().unwrap_or(Step::NeedMore)
    }

    /// The frame at the front of `buf` is bad: the decoder turns unanchored and the bad region
    /// is reported once the next frame boundary is confirmed, so its length never depends on
    /// how the input was chunked.
    fn corrupt(&mut self, buf: &[u8], reason: String, at_eof: bool) -> Step {
        self.boundary = false;
        self.state = None;
        self.pending = Some(reason);
        self.lead = 1;
        self.resync(buf, at_eof)
    }

    /// Unanchored: look for the next frame whose payload decodes and which is followed by a
    /// valid header or the end of input.
    fn resync(&mut self, buf: &[u8], at_eof: bool) -> Step {
        let mut p = self.lead;
        loop {
            let Some(rel) = buf
                .get(p..)
                .and_then(|s| s.windows(2).position(|w| w == MAGIC))
            else {
                if at_eof {
                    return self.end_of_input(buf);
                }
                let keep = usize::from(buf.last() == Some(&MAGIC[0]));
                if buf.len() - keep >= MAX_FRAME {
                    return self.chunk();
                }
                return Step::NeedMore;
            };
            p += rel;
            if p >= MAX_FRAME {
                return self.chunk();
            }
            match candidate(&buf[p..], at_eof) {
                Cand::Accept(h, decoded) => {
                    return self.handle_frame(buf, p, &h, decoded, at_eof);
                }
                Cand::Reject => p += 1,
                Cand::NeedMore => return Step::NeedMore,
                Cand::Truncated => return self.truncated(buf, p),
            }
        }
    }

    /// End of input with no frame found: whatever is left is the bad region.
    fn end_of_input(&mut self, buf: &[u8]) -> Step {
        let Some(reason) = self.pending.take() else {
            return Step::NeedMore;
        };
        let anomaly = Anomaly::Corrupt {
            offset: self.offset,
            skipped: buf.len() as u64,
            reason,
        };
        self.emit_one(Step::Anomaly {
            anomaly,
            consumed: buf.len(),
        })
    }

    /// `MAX_FRAME` bytes of bad region without a boundary: report and drop exactly that many
    /// (bounding the caller's buffer, whatever the chunking), then keep accounting.
    fn chunk(&mut self) -> Step {
        let reason = self
            .pending
            .get_or_insert_with(|| "no frame boundary in data".to_string())
            .clone();
        self.lead = 0;
        self.emit_one(Step::Anomaly {
            anomaly: Anomaly::Corrupt {
                offset: self.offset,
                skipped: MAX_FRAME as u64,
                reason,
            },
            consumed: MAX_FRAME,
        })
    }

    /// Chain, sequence and seal handling of the whole frame at `buf[p..]` (all its bytes are
    /// present). `p` bytes of skipped garbage precede it.
    fn handle_frame(
        &mut self,
        buf: &[u8],
        p: usize,
        h: &Header,
        decoded: Decoded,
        at_eof: bool,
    ) -> Step {
        let offset = self.offset + p as u64;
        let len = h.len as usize;
        let header = &buf[p..p + HEADER_LEN];
        let payload = &buf[p + HEADER_LEN..p + HEADER_LEN + len];
        let mut link = [0u8; 16];
        link.copy_from_slice(&buf[p + HEADER_LEN + len..p + HEADER_LEN + len + LINK_LEN]);
        let consumed = p + HEADER_LEN + len + LINK_LEN;

        // A SegmentStart carries the state it starts from; everything else continues the chain.
        let prev = match &decoded {
            Ok((Body::SegmentStart(s), _)) => {
                Some(ChainState(s.prev.as_ref().map_or([0; 16], |x| x.link)))
            }
            _ => self.state,
        };
        let linked = prev.map(|pv| pv.next(header, payload).0 == link);

        let (body, trailer) = match decoded {
            Ok(v) => v,
            Err(e) => {
                if linked == Some(true) {
                    let mut anomalies = Vec::new();
                    self.check_seq(offset, h, &mut anomalies, false);
                    self.state = Some(ChainState(link));
                    let undecodable = Anomaly::Undecodable {
                        offset,
                        kind: h.kind,
                        reason: e.to_string(),
                    };
                    return self.emit_all(anomalies, Some(undecodable), None, consumed);
                }
                debug_assert_eq!(p, 0);
                return self.corrupt(buf, e.to_string(), at_eof);
            }
        };

        self.lead = 0;
        self.flush_pending(p);
        let mut anomalies = Vec::new();
        if self.origin && offset == 0 && h.kind != FrameKind::SegmentStart {
            anomalies.push(Anomaly::MissingSegmentStart { offset });
        }
        if linked == Some(false) {
            anomalies.push(Anomaly::ChainBreak { offset, seq: h.seq });
        }
        self.check_seq(offset, h, &mut anomalies, true);

        let snapshot = matches!(
            &body,
            Body::Record(TelemetryRecord::ProcessExec(e)) if e.snapshot
        );
        // A snapshot exec carries its process's start time, however old, and records older
        // than the run's `Boot` are the tap backlog: both are exempt only until the run's
        // first live tap record.
        let window_open = !self.live_seen;
        let exempt_snapshot = snapshot && window_open;
        let backlog = window_open && self.boot_ts.is_some_and(|b| h.ts < b);
        if let Body::Boot(b) = &body {
            self.info = b.seal.clone();
            self.min_ts = None;
            self.max_epoch = None;
            self.boot_ts = Some(h.ts);
            self.live_seen = false;
            self.seal_ts = None;
            if let Some(seeds) = self.seeds.as_mut() {
                seeds.mark_run_start();
            }
        } else if !exempt_snapshot && !backlog {
            // Until the first seal the floor is the run's `Boot`.
            if let Some(last) = self.seal_ts.or(self.boot_ts) {
                let floor = last.saturating_sub(BACKDATE_SLACK_NS);
                if h.ts < floor {
                    anomalies.push(Anomaly::Backdated {
                        offset,
                        ts: h.ts,
                        floor,
                    });
                }
            }
        }
        let seal = match trailer {
            None => SealCheck::NotApplicable,
            Some(SealTrailer::Unsealed) => SealCheck::Unsealed,
            Some(SealTrailer::Sealed { epoch, mac }) => {
                self.verify_seal(epoch, &mac, prev, header, payload, h.ts)
            }
        };
        if has_seal_trailer(h.kind) {
            if matches!(
                seal,
                SealCheck::Valid { .. } | SealCheck::Late { .. } | SealCheck::Unchecked { .. }
            ) {
                self.seal_ts = Some(h.ts);
            }
            self.min_ts = None;
        } else if !exempt_snapshot && !matches!(body, Body::Boot(_)) {
            self.min_ts = Some(self.min_ts.map_or(h.ts, |m| m.min(h.ts)));
        }
        if matches!(
            &body,
            Body::Record(
                TelemetryRecord::ProcessExec(_)
                    | TelemetryRecord::ProcessExit(_)
                    | TelemetryRecord::SocketState(_)
            )
        ) && !snapshot
            && self.boot_ts.is_none_or(|b| h.ts >= b)
        {
            self.live_seen = true;
        }

        self.state = Some(ChainState(link));
        self.boundary = true;
        let frame = Frame {
            offset,
            seq: h.seq,
            body,
            link,
            seal,
        };
        self.emit_all(anomalies, None, Some(frame), consumed)
    }

    /// Queues `anomalies` (0 bytes each), then `last`/`frame` carrying `consumed`.
    fn emit_all(
        &mut self,
        anomalies: Vec<Anomaly>,
        last: Option<Anomaly>,
        frame: Option<Frame>,
        consumed: usize,
    ) -> Step {
        for anomaly in anomalies {
            self.queue.push_back(Step::Anomaly {
                anomaly,
                consumed: 0,
            });
        }
        if let Some(anomaly) = last {
            self.queue.push_back(Step::Anomaly { anomaly, consumed });
        } else if let Some(frame) = frame {
            self.queue.push_back(Step::Frame { frame, consumed });
        }
        self.pop().unwrap_or(Step::NeedMore)
    }

    fn check_seq(&mut self, offset: u64, h: &Header, out: &mut Vec<Anomaly>, bad_seq: bool) {
        if h.kind == FrameKind::SegmentStart {
            if bad_seq && (h.seq != 0 || (self.origin && offset != 0)) {
                out.push(Anomaly::BadSeq {
                    offset,
                    seq: h.seq,
                    kind: h.kind,
                });
            }
        } else if h.seq == 0 {
            if bad_seq {
                out.push(Anomaly::BadSeq {
                    offset,
                    seq: h.seq,
                    kind: h.kind,
                });
            }
        } else if let Some(last) = self.last_seq {
            let expected = last.wrapping_add(1);
            if h.seq != expected {
                out.push(Anomaly::SeqGap {
                    offset,
                    expected,
                    got: h.seq,
                });
            }
        }
        self.last_seq = Some(h.seq);
    }

    fn verify_seal(
        &mut self,
        epoch: u64,
        mac: &[u8; SEAL_MAC_LEN],
        prev: Option<ChainState>,
        header: &[u8],
        payload: &[u8],
        ts: u64,
    ) -> SealCheck {
        let (Some(seeds), Some(fp)) = (self.seeds.as_mut(), self.seed_fp.as_ref()) else {
            return SealCheck::Unchecked { epoch };
        };
        if self.info.as_ref().is_some_and(|i| i.fingerprint != *fp) {
            return SealCheck::Unchecked { epoch };
        }
        let (Some(prev), Some(body_len)) = (prev, payload.len().checked_sub(SEAL_MAC_LEN)) else {
            return SealCheck::Unchecked { epoch };
        };
        // Bounds first: none of these derive a key.
        if self.max_epoch.is_some_and(|highest| epoch < highest) {
            return SealCheck::Invalid { epoch };
        }
        let cap = match &self.info {
            Some(info) => epoch_at(info.epoch_start_ns, info.epoch_len_s, ts)
                .min(epoch_at(info.epoch_start_ns, info.epoch_len_s, self.now_ns))
                .saturating_add(MAX_EPOCH_AHEAD),
            None => MAX_VERIFY_EPOCH,
        };
        if epoch > cap {
            return SealCheck::Invalid { epoch };
        }
        // Whatever the MAC says, this attempt raises the run's floor and moves the key
        // cursor: the same range is never derived twice.
        self.max_epoch = Some(self.max_epoch.map_or(epoch, |m| m.max(epoch)));
        if !seeds.verify(epoch, &prev, header, &payload[..body_len], mac) {
            return SealCheck::Invalid { epoch };
        }
        if let Some(info) = &self.info {
            // The oldest frame this seal covers, never older than the previous seal (for the
            // run's first seal: than its `Boot`, as the backlog predates it).
            let floor = self.seal_ts.or(self.boot_ts).unwrap_or(0);
            let first = self.min_ts.unwrap_or(ts).max(floor);
            let frames_epoch = epoch_at(info.epoch_start_ns, info.epoch_len_s, first);
            if epoch > frames_epoch.saturating_add(1) {
                return SealCheck::Late {
                    epoch,
                    frames_epoch,
                };
            }
        }
        SealCheck::Valid { epoch }
    }
}

/// `buf` (shorter than a header) could still be the start of a frame.
fn magic_prefix(buf: &[u8]) -> bool {
    buf[0] == MAGIC[0] && (buf.len() < 2 || buf[1] == MAGIC[1])
}

/// Judges the candidate frame at the front of `buf` (which starts with the magic).
fn candidate(buf: &[u8], at_eof: bool) -> Cand {
    let h = match parse_header(buf) {
        Ok(h) => h,
        Err(HeaderError::Short) if !at_eof => return Cand::NeedMore,
        Err(_) => return Cand::Reject,
    };
    let total = HEADER_LEN + h.len as usize + LINK_LEN;
    if buf.len() < total {
        return if at_eof {
            Cand::Truncated
        } else {
            Cand::NeedMore
        };
    }
    let decoded = decode_payload(h.kind, h.ts, &buf[HEADER_LEN..total - LINK_LEN]);
    if decoded.is_err() {
        return Cand::Reject;
    }
    let rest = &buf[total..];
    if rest.is_empty() {
        return if at_eof {
            Cand::Accept(h, decoded)
        } else {
            Cand::NeedMore
        };
    }
    match parse_header(rest) {
        Ok(_) => Cand::Accept(h, decoded),
        Err(HeaderError::Short) => {
            if !at_eof {
                Cand::NeedMore
            } else if magic_prefix(rest) {
                Cand::Accept(h, decoded)
            } else {
                Cand::Reject
            }
        }
        Err(_) => Cand::Reject,
    }
}

#[cfg(test)]
mod tests;
