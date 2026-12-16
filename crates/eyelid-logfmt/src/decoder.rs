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
            && self.boot_ts.map_or(true, |b| h.ts >= b)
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
mod tests {
    use super::*;
    use crate::body::{Boot, Heartbeat, PrevSegment, SegmentEnd, SegmentStart, Shutdown};
    use crate::encoder::FrameEncoder;
    use crate::seal::{epoch_key, SealKey};
    use eyelid_common::{DnsAction, DnsEvent, ProcessEvent, ProcessExitEvent, TelemetryRecord};

    const SEC: u64 = 1_000_000_000;
    const EPOCH_LEN_S: u32 = 1000;

    fn seed(n: u8) -> Seed {
        Seed::from_hex(&format!("{n:02x}").repeat(32)).unwrap()
    }

    fn seg_start(ts: u64, segment: u64, prev: Option<PrevSegment>) -> Body {
        Body::SegmentStart(SegmentStart {
            timestamp_ns: ts,
            segment,
            prev,
            prev_unreadable: false,
        })
    }

    fn boot(ts: u64, seal: Option<SealInfo>) -> Body {
        Body::Boot(Boot {
            timestamp_ns: ts,
            daemon_pid: 7,
            version: "t".to_string(),
            bpf: true,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal,
        })
    }

    fn info(seed: &Seed) -> SealInfo {
        SealInfo {
            run: 1,
            prev_segment: 0,
            epoch_len_s: EPOCH_LEN_S,
            epoch_start_ns: 0,
            fingerprint: seed.fingerprint(),
        }
    }

    fn exit(pid: u32, ts: u64) -> Body {
        Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid,
            exit_code: 3,
            duration_ms: None,
            timestamp_ns: ts,
        }))
    }

    fn snapshot_exec(ts: u64) -> Body {
        Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 5,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "x".to_string(),
            filename: "/bin/x".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: true,
            timestamp_ns: ts,
        }))
    }

    fn dns(ts: u64) -> Body {
        Body::Record(TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "10.0.0.2:5353".parse().unwrap(),
            server_addr: "10.0.0.1:53".parse().unwrap(),
            client_pid: None,
            client_comm: None,
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: None,
            latency_us: 0,
            timestamp_ns: ts,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        }))
    }

    fn beat(n: u64, ts: u64) -> Body {
        Body::Heartbeat(Heartbeat {
            timestamp_ns: ts,
            beat: n,
        })
    }

    /// Frames as separate byte vectors.
    fn encode_all(enc: &mut FrameEncoder, bodies: &[Body]) -> Vec<Vec<u8>> {
        bodies.iter().map(|b| enc.encode(b).to_vec()).collect()
    }

    /// SegmentStart, Boot, 46 records with a heartbeat every 10th, closing heartbeat: 50 frames.
    fn run50() -> Vec<Vec<u8>> {
        let mut bodies = vec![seg_start(SEC, 0, None), boot(SEC + 1, None)];
        for i in 0..47u64 {
            let ts = SEC + 10 + i;
            if i % 10 == 9 {
                bodies.push(beat(i, ts));
            } else {
                bodies.push(exit(1000 + i as u32, ts));
            }
        }
        bodies.push(beat(99, SEC + 100));
        assert_eq!(bodies.len(), 50);
        encode_all(&mut FrameEncoder::new(None), &bodies)
    }

    fn decode_all(buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
        decode_with(StreamDecoder::new(), buf)
    }

    fn decode_with(mut dec: StreamDecoder, buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
        drain(&mut dec, buf)
    }

    fn drain(dec: &mut StreamDecoder, buf: &[u8]) -> (Vec<Frame>, Vec<Anomaly>) {
        let (mut frames, mut anomalies) = (Vec::new(), Vec::new());
        let mut at = 0;
        loop {
            match dec.next(&buf[at..], true) {
                Step::NeedMore => break,
                Step::Frame { frame, consumed } => {
                    frames.push(frame);
                    at += consumed;
                }
                Step::Anomaly { anomaly, consumed } => {
                    anomalies.push(anomaly);
                    at += consumed;
                }
            }
        }
        (frames, anomalies)
    }

    fn names(a: &[Anomaly]) -> Vec<&'static str> {
        a.iter().map(Anomaly::name).collect()
    }

    fn offsets(fr: &[Vec<u8>]) -> Vec<u64> {
        let mut v = Vec::new();
        let mut at = 0;
        for f in fr {
            v.push(at);
            at += f.len() as u64;
        }
        v
    }

    #[test]
    fn clean_run_decodes_without_anomalies() {
        let fr = run50();
        let (frames, anomalies) = decode_all(&fr.concat());
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(frames.len(), 50);
        for (i, f) in frames.iter().enumerate() {
            assert_eq!(f.seq, i as u64);
        }
        assert_eq!(frames[0].offset, 0);
        assert_eq!(frames[1].offset, fr[0].len() as u64);
        // Unsealed heartbeats say so; other kinds have no seal.
        assert_eq!(frames[0].seal, SealCheck::NotApplicable);
        assert!(frames.iter().any(|f| f.seal == SealCheck::Unsealed));
    }

    #[test]
    fn payload_flip_is_one_chain_break_at_that_offset() {
        let fr = run50();
        let offs = offsets(&fr);
        let mut buf = fr.concat();
        // The pid of frame 20 (a record).
        let at = offs[20] as usize + HEADER_LEN + 1;
        buf[at] ^= 0x40;
        let (frames, anomalies) = decode_all(&buf);
        assert_eq!(frames.len(), 50);
        assert_eq!(
            anomalies,
            vec![Anomaly::ChainBreak {
                offset: offs[20],
                seq: 20
            }]
        );
    }

    #[test]
    fn deleted_frame_is_chain_break_and_seq_gap() {
        let fr = run50();
        let offs = offsets(&fr);
        let mut parts = fr.clone();
        parts.remove(20);
        let (frames, anomalies) = decode_all(&parts.concat());
        assert_eq!(frames.len(), 49);
        let mut n = names(&anomalies);
        n.sort_unstable();
        assert_eq!(n, vec!["chain-break", "seq-gap"]);
        assert!(anomalies.iter().all(|a| a.offset() == offs[20]));
        assert!(anomalies.contains(&Anomaly::SeqGap {
            offset: offs[20],
            expected: 20,
            got: 21
        }));
    }

    #[test]
    fn swapped_frames_break_at_both() {
        let fr = run50();
        let offs = offsets(&fr);
        let mut parts = fr.clone();
        parts.swap(20, 21);
        let (frames, anomalies) = decode_all(&parts.concat());
        assert_eq!(frames.len(), 50);
        let breaks: Vec<u64> = anomalies
            .iter()
            .filter(|a| a.name() == "chain-break")
            .map(Anomaly::offset)
            .collect();
        // Frame 22 was chained after the old frame 21, so it breaks too; the first two are
        // the swapped frames themselves.
        assert_eq!(breaks[..2], [offs[20], offs[20] + fr[21].len() as u64]);
        assert!(!breaks.contains(&offs[23]));
    }

    #[test]
    fn inserted_frame_is_chain_break_and_seq_gap() {
        let fr = run50();
        let mut parts = fr.clone();
        parts.insert(21, fr[10].clone());
        let (frames, anomalies) = decode_all(&parts.concat());
        assert_eq!(frames.len(), 51);
        let n = names(&anomalies);
        assert!(n.contains(&"chain-break"), "{n:?}");
        assert!(n.contains(&"seq-gap"), "{n:?}");
        // Verification resumes after the foreign frame.
        let last = anomalies.last().unwrap().offset();
        assert!(last <= parts[..23].iter().map(Vec::len).sum::<usize>() as u64);
    }

    #[test]
    fn garbage_between_frames_is_corrupt_with_exact_skip() {
        let fr = run50();
        let offs = offsets(&fr);
        let garbage = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
        let mut buf = Vec::new();
        for (i, f) in fr.iter().enumerate() {
            if i == 20 {
                buf.extend_from_slice(&garbage);
            }
            buf.extend_from_slice(f);
        }
        let (frames, anomalies) = decode_all(&buf);
        assert_eq!(frames.len(), 50);
        assert_eq!(
            anomalies,
            vec![Anomaly::Corrupt {
                offset: offs[20],
                skipped: garbage.len() as u64,
                reason: "bad magic".to_string()
            }]
        );
        assert_eq!(frames[20].offset, offs[20] + garbage.len() as u64);
        assert_eq!(frames[20].seq, 20);
    }

    #[test]
    fn cut_tail_is_truncated_tail() {
        let fr = run50();
        let buf = fr.concat();
        let cut = buf.len() - 10;
        let (frames, anomalies) = decode_all(&buf[..cut]);
        assert_eq!(frames.len(), 49);
        let last_off = *offsets(&fr).last().unwrap();
        assert_eq!(
            anomalies,
            vec![Anomaly::TruncatedTail {
                offset: last_off,
                have: cut as u64 - last_off
            }]
        );
        // In follow mode a partial frame just waits.
        let mut dec = StreamDecoder::new();
        let tail_start = last_off as usize;
        let mut at = 0;
        loop {
            match dec.next(&buf[at..cut], false) {
                Step::Frame { consumed, .. } => at += consumed,
                Step::NeedMore => break,
                Step::Anomaly { anomaly, .. } => panic!("{anomaly}"),
            }
        }
        assert_eq!(at, tail_start);
    }

    #[test]
    fn unanchored_start_lands_on_a_real_boundary_at_every_offset() {
        // pid 0x00011DE7 puts E7 1D 01 00 (magic, version, kind 0) into the payload.
        let mut enc = FrameEncoder::new(None);
        let bodies = [
            seg_start(SEC, 0, None),
            exit(0x0001_1DE7, SEC + 1),
            exit(0x0001_1DE7, SEC + 2),
        ];
        let fr = encode_all(&mut enc, &bodies);
        let buf = fr.concat();
        assert!(buf.windows(4).any(|w| w == [0xE7, 0x1D, 0x01, 0x00]));
        let bounds = offsets(&fr);
        for start in 0..=buf.len() {
            let (frames, _) = decode_with(StreamDecoder::new_unanchored(), &buf[start..]);
            if let Some(first) = frames.first() {
                let abs = start as u64 + first.offset;
                assert!(bounds.contains(&abs), "start {start}: first frame at {abs}");
            }
            if start <= bounds[2] as usize {
                assert!(!frames.is_empty(), "start {start}: found nothing");
            }
        }
    }

    // ---- seals ----

    /// A sealed run with heartbeats at the given (epoch, ts) pairs; returns the frames.
    fn sealed_run(seed: &Seed, beats: &[(u64, u64)]) -> Vec<Vec<u8>> {
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(seed)));
        let head = [seg_start(SEC, 0, None), boot(SEC + 1, Some(info(seed)))];
        let mut out = encode_all(&mut enc, &head);
        for (i, &(epoch, ts)) in beats.iter().enumerate() {
            enc.ratchet_to(epoch);
            out.push(enc.encode(&exit(1, ts)).to_vec());
            out.push(enc.encode(&beat(i as u64 + 1, ts + 1)).to_vec());
        }
        out
    }

    fn seals(frames: &[Frame]) -> Vec<SealCheck> {
        frames
            .iter()
            .map(|f| f.seal)
            .filter(|s| *s != SealCheck::NotApplicable)
            .collect()
    }

    #[test]
    fn seeded_decoder_validates_across_ratchet() {
        let s = seed(1);
        let beats: Vec<(u64, u64)> = (0..=5).map(|e| (e, e * EPOCH_LEN_S as u64 * SEC)).collect();
        let buf = sealed_run(&s, &beats).concat();
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        let want: Vec<SealCheck> = (0..=5).map(|epoch| SealCheck::Valid { epoch }).collect();
        assert_eq!(seals(&frames), want);

        // Without a seed the same seals are merely unchecked.
        let (frames, _) = decode_all(&buf);
        let want: Vec<SealCheck> = (0..=5)
            .map(|epoch| SealCheck::Unchecked { epoch })
            .collect();
        assert_eq!(seals(&frames), want);
    }

    #[test]
    fn flipped_mac_byte_is_invalid() {
        let s = seed(1);
        let fr = sealed_run(&s, &[(0, SEC), (1, 1001 * SEC)]);
        let mut parts = fr.clone();
        let last = parts.len() - 1;
        // Last 16 bytes are the link; the MAC ends right before.
        let at = parts[last].len() - LINK_LEN - 3;
        parts[last][at] ^= 1;
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &parts.concat());
        assert_eq!(names(&anomalies), vec!["chain-break"]);
        assert_eq!(
            seals(&frames),
            vec![
                SealCheck::Valid { epoch: 0 },
                SealCheck::Invalid { epoch: 1 }
            ]
        );
    }

    #[test]
    fn relinked_chain_after_edit_keeps_original_mac_invalid() {
        let s = seed(1);
        let fr = sealed_run(&s, &[(0, SEC), (0, 2 * SEC)]);
        // Edit the first record's pid, then recompute every link but keep each MAC.
        let mut parts = fr.clone();
        parts[2][HEADER_LEN + 1] ^= 0x40;
        let mut state = ChainState::ZERO;
        for part in parts.iter_mut() {
            let n = part.len();
            state = state.next(&part[..HEADER_LEN], &part[HEADER_LEN..n - LINK_LEN]);
            part[n - LINK_LEN..].copy_from_slice(&state.0);
        }
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &parts.concat());
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(
            seals(&frames),
            vec![
                SealCheck::Invalid { epoch: 0 },
                SealCheck::Invalid { epoch: 0 }
            ]
        );
    }

    #[test]
    fn mac_under_next_epoch_key_labelled_old_epoch_is_invalid() {
        let s = seed(1);
        // Seal with K_1 but write epoch 0 into the trailer.
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 1)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        let mut hb = enc.encode(&beat(1, SEC + 2)).to_vec();
        let epoch_at_off = hb.len() - LINK_LEN - SEAL_MAC_LEN - 8;
        hb[epoch_at_off..epoch_at_off + 8].copy_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&hb);
        let (frames, _) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 0 }]);
    }

    #[test]
    fn seal_far_past_frames_epoch_is_late() {
        let s = seed(1);
        // A record in epoch 0 sits unsealed until a heartbeat in epoch 3, sealed with epoch 3.
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&exit(1, SEC + 2)));
        enc.ratchet_to(3);
        buf.extend_from_slice(enc.encode(&beat(1, 3 * EPOCH_LEN_S as u64 * SEC + 5)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert!(anomalies.is_empty());
        assert_eq!(
            seals(&frames),
            vec![SealCheck::Late {
                epoch: 3,
                frames_epoch: 0
            }]
        );

        // One past the frames' epoch is the tolerated boundary crossing.
        let fr = sealed_run(&s, &[(1, SEC)]);
        let (frames, _) = decode_with(StreamDecoder::new().with_seed(&s), &fr.concat());
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 1 }]);
    }

    #[test]
    fn seal_epoch_far_past_its_own_timestamp_is_invalid_without_deriving() {
        let s = seed(1);
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        // Epoch 3 on a frame stamped in epoch 0: more than two ahead of the clock.
        enc.ratchet_to(3);
        buf.extend_from_slice(enc.encode(&beat(1, SEC + 3)));
        let mut dec = StreamDecoder::new().with_seed(&s);
        let (frames, _) = drain(&mut dec, &buf);
        assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 3 }]);
        assert_eq!(dec.seeds.as_ref().unwrap().derived, 0);
    }

    #[test]
    fn suspend_like_epoch_jump_between_seals_is_valid() {
        let s = seed(1);
        let fr = sealed_run(&s, &[(0, SEC), (10, 10 * EPOCH_LEN_S as u64 * SEC)]);
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &fr.concat());
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(
            seals(&frames),
            vec![
                SealCheck::Valid { epoch: 0 },
                SealCheck::Valid { epoch: 10 }
            ]
        );
    }

    #[test]
    fn epoch_going_backwards_in_a_run_is_invalid_across_files() {
        let s = seed(1);
        let ts = 2 * EPOCH_LEN_S as u64 * SEC + 1;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 2)));
        let mut first = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        first.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        first.extend_from_slice(enc.encode(&beat(1, ts)));
        let (link, seq) = enc.state();
        let prev = PrevSegment {
            segment: 0,
            link,
            seq,
            truncated: false,
        };
        // The second file is sealed by an older key (epoch 1) than the first file's seal.
        let mut enc2 = FrameEncoder::new(Some(epoch_key(&s, 1)));
        let mut second = enc2.encode(&seg_start(ts + 1, 1, Some(prev))).to_vec();
        second.extend_from_slice(enc2.encode(&beat(2, ts + 2)));

        let mut dec = StreamDecoder::new().with_seed(&s);
        let (frames, _) = drain(&mut dec, &first);
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 2 }]);
        let (frames, _) = decode_with(dec.next_file(), &second);
        assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 1 }]);
        // A decoder that forgot the run would accept it.
        let (frames, _) = decode_with(
            StreamDecoder::new()
                .with_seed(&s)
                .with_run_seal_info(Some(info(&s))),
            &second,
        );
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 1 }]);
    }

    #[test]
    fn backdated_frame_is_flagged_but_snapshot_exec_is_not() {
        let s = seed(1);
        let t = 5 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&beat(1, t)));
        // A snapshot exec carries the process start time, however old.
        buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
        let old_at = buf.len() as u64;
        buf.extend_from_slice(enc.encode(&exit(9, 2 * SEC)));
        // 59 s before the seal is within the slack.
        buf.extend_from_slice(enc.encode(&exit(9, t - 59 * SEC)));
        buf.extend_from_slice(enc.encode(&beat(2, t + 10 * SEC)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert_eq!(
            anomalies,
            vec![Anomaly::Backdated {
                offset: old_at,
                ts: 2 * SEC,
                floor: t - 60 * SEC
            }]
        );
        // The old record is floored at the previous seal: no Late, no Invalid.
        assert_eq!(
            seals(&frames),
            vec![SealCheck::Valid { epoch: 5 }, SealCheck::Valid { epoch: 5 }]
        );
    }

    #[test]
    fn snapshot_exec_after_a_live_record_is_backdated() {
        let s = seed(1);
        let t = 5 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&beat(1, t)));
        buf.extend_from_slice(enc.encode(&exit(9, t + 1)));
        let fake_at = buf.len() as u64;
        buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
        buf.extend_from_slice(enc.encode(&beat(2, t + 10 * SEC)));
        let (_, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert_eq!(
            anomalies,
            vec![Anomaly::Backdated {
                offset: fake_at,
                ts: SEC,
                floor: t - 60 * SEC
            }]
        );
    }

    #[test]
    fn backlog_older_than_boot_is_neither_late_nor_backdated() {
        let s = seed(1);
        let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
        // Records the tap kept while the daemon was down: epoch 0 timestamps.
        buf.extend_from_slice(enc.encode(&exit(8, SEC + 2)));
        buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
        // More backlog after the first seal.
        buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
        buf.extend_from_slice(enc.encode(&beat(2, boot_ts + 10)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(
            seals(&frames),
            vec![SealCheck::Valid { epoch: 3 }, SealCheck::Valid { epoch: 3 }]
        );
    }

    #[test]
    fn pre_boot_frame_after_the_first_live_record_is_backdated() {
        let s = seed(1);
        let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
        // The first live tap record closes the backlog window.
        buf.extend_from_slice(enc.encode(&exit(8, boot_ts + 1)));
        let forged_at = buf.len() as u64;
        buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
        buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert_eq!(
            anomalies,
            vec![Anomaly::Backdated {
                offset: forged_at,
                ts: SEC + 3,
                floor: boot_ts - 60 * SEC
            }]
        );
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 3 }]);
    }

    #[test]
    fn dns_query_in_the_backlog_does_not_close_the_window() {
        let s = seed(1);
        let boot_ts = 3 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 3)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(boot_ts, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&exit(8, SEC + 2)));
        // The DNS observer runs concurrently with the drain, and notices are markers.
        buf.extend_from_slice(enc.encode(&dns(boot_ts + 1)));
        buf.extend_from_slice(enc.encode(&exit(9, SEC + 3)));
        buf.extend_from_slice(enc.encode(&beat(1, boot_ts + 5)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 3 }]);
    }

    #[test]
    fn alternating_forged_epochs_derive_each_range_once() {
        let s = seed(1);
        let e = 10u64;
        let t = e * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, e)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        // Epoch E with a bad MAC, then epoch 0, then a genuine epoch E again.
        let mut hb1 = enc.encode(&beat(1, t + 1)).to_vec();
        let mac_at = hb1.len() - LINK_LEN - 3;
        hb1[mac_at] ^= 1;
        buf.extend_from_slice(&hb1);
        let mut hb2 = enc.encode(&beat(2, t + 2)).to_vec();
        let epoch_off = hb2.len() - LINK_LEN - SEAL_MAC_LEN - 8;
        hb2[epoch_off..epoch_off + 8].copy_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&hb2);
        buf.extend_from_slice(enc.encode(&beat(3, t + 3)));
        let mut dec = StreamDecoder::new().with_seed(&s);
        let (frames, _) = drain(&mut dec, &buf);
        assert_eq!(
            seals(&frames),
            vec![
                SealCheck::Invalid { epoch: e },
                SealCheck::Invalid { epoch: 0 },
                SealCheck::Valid { epoch: e }
            ]
        );
        assert_eq!(dec.seeds.as_ref().unwrap().derived, e);
    }

    #[test]
    fn key_cache_handed_to_a_new_decoder_keeps_its_derivations() {
        let s = seed(1);
        let l = EPOCH_LEN_S as u64 * SEC;
        let run_at = |epoch: u64| {
            let mut enc = FrameEncoder::new(Some(epoch_key(&s, epoch)));
            let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
            buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
            buf.extend_from_slice(enc.encode(&beat(1, epoch * l + 5)));
            buf
        };
        let mut first = StreamDecoder::new().with_seed(&s);
        let (frames, _) = drain(&mut first, &run_at(10));
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 10 }]);
        let keys = first.take_seed_keys().unwrap();
        assert_eq!(keys.derived, 10);
        assert!(first.seeds.is_none() && first.seed_fp.is_none());
        // A later file of the same seed resumes from the verified key, not from `K_0`.
        let mut second = StreamDecoder::new().with_seed_keys(keys);
        let (frames, _) = drain(&mut second, &run_at(12));
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 12 }]);
        assert_eq!(second.seeds.as_ref().unwrap().derived, 12);
    }

    #[test]
    fn epoch_beyond_the_verifiers_clock_is_invalid_without_deriving() {
        let s = seed(1);
        let l = EPOCH_LEN_S as u64 * SEC;
        let at_epoch = |epoch: u64| {
            let mut enc = FrameEncoder::new(Some(epoch_key(&s, epoch)));
            let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
            buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
            buf.extend_from_slice(enc.encode(&beat(1, epoch * l + 5)));
            buf
        };
        // The verifier's clock is in epoch 5: 7 is the furthest it will follow.
        let mut dec = StreamDecoder::new().with_seed(&s).with_now(5 * l);
        let (frames, _) = drain(&mut dec, &at_epoch(8));
        assert_eq!(seals(&frames), vec![SealCheck::Invalid { epoch: 8 }]);
        assert_eq!(dec.seeds.as_ref().unwrap().derived, 0);
        let (frames, _) = decode_with(
            StreamDecoder::new().with_seed(&s).with_now(5 * l),
            &at_epoch(7),
        );
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 7 }]);
    }

    #[test]
    fn snapshot_exec_alone_after_a_seal_is_neither_backdated_nor_late() {
        let s = seed(1);
        let t = 5 * EPOCH_LEN_S as u64 * SEC;
        let mut enc = FrameEncoder::new(Some(epoch_key(&s, 5)));
        let mut buf = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        buf.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        buf.extend_from_slice(enc.encode(&beat(1, t)));
        buf.extend_from_slice(enc.encode(&snapshot_exec(SEC)));
        buf.extend_from_slice(enc.encode(&beat(2, t + 5)));
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&s), &buf);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(
            seals(&frames),
            vec![SealCheck::Valid { epoch: 5 }, SealCheck::Valid { epoch: 5 }]
        );
    }

    #[test]
    fn file_not_starting_with_segment_start_is_reported() {
        let fr = run50();
        // Drop the SegmentStart: the Boot is now the first frame.
        let (frames, anomalies) = decode_all(&fr[1..].concat());
        assert!(!frames.is_empty());
        assert!(
            anomalies.contains(&Anomaly::MissingSegmentStart { offset: 0 }),
            "{anomalies:?}"
        );
        // Decoding went on past it.
        assert!(frames.iter().any(|f| f.seq == 49));
        // A whole file and the next_file decoder are clean / report likewise.
        let (_, anomalies) = decode_all(&fr.concat());
        assert!(anomalies.is_empty());
        let (_, anomalies) = decode_with(StreamDecoder::new().next_file(), &fr[1..].concat());
        assert!(anomalies.contains(&Anomaly::MissingSegmentStart { offset: 0 }));
    }

    #[test]
    fn wrong_seed_is_unchecked_never_invalid() {
        let s = seed(1);
        let buf = sealed_run(&s, &[(0, SEC), (2, 2000 * SEC)]).concat();
        let other = seed(2);
        let (frames, anomalies) = decode_with(StreamDecoder::new().with_seed(&other), &buf);
        assert!(anomalies.is_empty());
        assert_eq!(
            seals(&frames),
            vec![
                SealCheck::Unchecked { epoch: 0 },
                SealCheck::Unchecked { epoch: 2 }
            ]
        );
    }

    #[test]
    fn run_seal_info_carries_into_next_file() {
        let s = seed(1);
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
        let mut first = enc.encode(&seg_start(SEC, 0, None)).to_vec();
        first.extend_from_slice(enc.encode(&boot(SEC + 1, Some(info(&s)))));
        first.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
            timestamp_ns: SEC + 2,
            next_segment: 1,
        })));
        let (link, seq) = enc.state();
        let mut dec = StreamDecoder::new().with_seed(&s);
        let mut at = 0;
        while let Step::Frame { consumed, .. } | Step::Anomaly { consumed, .. } =
            dec.next(&first[at..], true)
        {
            at += consumed;
        }
        let carried = dec.run_seal_info().cloned();
        assert_eq!(carried.as_ref().map(|i| i.run), Some(1));

        let prev = PrevSegment {
            segment: 0,
            link,
            seq,
            truncated: false,
        };
        let mut second = enc.encode(&seg_start(SEC + 3, 1, Some(prev))).to_vec();
        second.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
            timestamp_ns: SEC + 4,
            boot_id: None,
        })));
        let dec = StreamDecoder::new()
            .with_seed(&s)
            .with_run_seal_info(carried);
        let (frames, anomalies) = decode_with(dec, &second);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(seals(&frames), vec![SealCheck::Valid { epoch: 0 }]);
    }

    #[test]
    fn segment_start_not_at_file_offset_zero_is_bad_seq() {
        let fr = run50();
        let mut parts = vec![fr[0].clone(), fr[1].clone()];
        // A second SegmentStart (same bytes as the first: its own link is checked too).
        parts.push(fr[0].clone());
        let (_, anomalies) = decode_all(&parts.concat());
        assert!(names(&anomalies).contains(&"bad-seq"), "{anomalies:?}");
    }

    #[test]
    fn bad_link_and_undecodable_payload_is_corrupt_and_resyncs() {
        let fr = run50();
        let offs = offsets(&fr);
        let mut buf = fr.concat();
        // Frame 20 is a record: break the payload tag (flags/tag area) and its link.
        let o = offs[20] as usize;
        let n = fr[20].len();
        for b in &mut buf[o + HEADER_LEN..o + n] {
            *b = 0xFF;
        }
        let (frames, anomalies) = decode_all(&buf);
        assert_eq!(anomalies.first().map(Anomaly::name), Some("corrupt"));
        assert_eq!(anomalies.first().map(Anomaly::offset), Some(offs[20]));
        // The decoder recovers at the next frame.
        assert!(frames.iter().any(|f| f.seq == 21));
        assert!(frames.iter().any(|f| f.seq == 49));
    }
}
