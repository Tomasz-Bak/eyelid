//! Cross-segment history checks (plan section 4.4) and per-run summaries.

use std::collections::BTreeSet;
use std::path::Path;

use eyelid_common::TelemetryRecord;

use crate::body::{Body, Boot, SegmentStart};
use crate::decoder::SealCheck;
use crate::reader::Item;

/// Most `MissingSegment` anomalies reported for one gap.
const MAX_MISSING_PER_GAP: usize = 64;

/// A history-level finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryAnomaly {
    /// A segment's `SegmentStart` does not continue the previous file (or is out of order).
    HistoryBreak { segment: u64 },
    /// A segment index is missing: absent between two present files, or named as the next
    /// segment by the newest file's `SegmentEnd`. A `Retire` never accounts for it: retention
    /// only deletes the oldest segments.
    MissingSegment { index: u64 },
    /// The same segment index appears twice.
    DuplicateSegment { index: u64 },
    /// The oldest segment's predecessor is absent and no `Retire` covers it, or the oldest
    /// file does not begin with a usable `SegmentStart`.
    UnaccountedStart { segment: u64 },
    /// A run's `Boot` says the previous segment index was not below the run's own.
    SegmentRollback { segment: u64, prev_segment: u64 },
    /// A segment has no `SegmentEnd`/`Shutdown` and the next one starts a new run.
    UncleanStop { segment: u64 },
    /// A `Boot` that is not the frame directly after its file's `SegmentStart`.
    MisplacedBoot { segment: u64 },
    /// Frames follow a `Shutdown` or `SegmentEnd` within the same file.
    FrameAfterEnd { segment: u64 },
    /// A `Retire` outside the segment prologue, not from a later segment, or naming a
    /// segment that is still present: it accounts for nothing.
    BadRetire { segment: u64, retired: u64 },
}

/// How a run was sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunSealing {
    Sealed,
    Unsealed,
    /// Sealed, but the seed does not match the run's fingerprint.
    KeyMismatch,
    /// Sealed, but no seed was given.
    NotChecked,
}

/// One daemon run, accumulated over all its frames and files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunSummary {
    /// Timestamp of `Boot`; 0 for frames that precede any `Boot`.
    pub boot_ts: u64,
    pub boot_id: Option<String>,
    pub run: Option<u64>,
    pub frames: u64,
    pub sealing: RunSealing,
    pub last_sealed_seq: Option<u64>,
    /// Frames after the last sealed frame.
    pub unsealed_tail: u64,
    /// Decoder anomalies seen in this run.
    pub anomalies: u64,
    pub invalid_seals: u64,
    pub late_seals: u64,
    /// Seed fingerprint announced by the run's `Boot`.
    pub fingerprint: Option<[u8; 16]>,
    /// Epoch length announced by the run's `Boot`.
    pub epoch_len_s: Option<u32>,
    /// Sealable frames (`Heartbeat`/`Shutdown`/`SegmentEnd`) written without a seal in a run
    /// whose `Boot` announced one. The daemon always seals once it holds a key, so this only
    /// happens when frames were forged or rewritten.
    pub stripped_seals: u64,
    /// Header timestamp of the last valid, unchecked or late seal.
    pub last_seal_ts: Option<u64>,
    /// Header timestamp of the run's last frame (snapshot records excluded; 0 without any).
    pub last_frame_ts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryReport {
    pub anomalies: Vec<HistoryAnomaly>,
    pub runs: Vec<RunSummary>,
}

/// The accumulator of one run.
struct Run {
    pre: bool,
    boot_ts: u64,
    boot_id: Option<String>,
    run: Option<u64>,
    /// `Boot` announced seal parameters.
    has_info: bool,
    fingerprint: Option<[u8; 16]>,
    epoch_len_s: Option<u32>,
    /// Segment index of the file holding `Boot`.
    boot_segment: Option<u64>,
    prev_segment: Option<u64>,
    frames: u64,
    valid: u64,
    late: u64,
    invalid: u64,
    unchecked: u64,
    stripped: u64,
    last_sealed_seq: Option<u64>,
    last_seal_ts: Option<u64>,
    last_frame_ts: u64,
    tail: u64,
    anomalies: u64,
}

impl Run {
    fn pre() -> Run {
        Run {
            pre: true,
            boot_ts: 0,
            boot_id: None,
            run: None,
            has_info: false,
            fingerprint: None,
            epoch_len_s: None,
            boot_segment: None,
            prev_segment: None,
            frames: 0,
            valid: 0,
            late: 0,
            invalid: 0,
            unchecked: 0,
            stripped: 0,
            last_sealed_seq: None,
            last_seal_ts: None,
            last_frame_ts: 0,
            tail: 0,
            anomalies: 0,
        }
    }

    fn boot(b: &Boot, segment: Option<u64>) -> Run {
        Run {
            pre: false,
            boot_ts: b.timestamp_ns,
            boot_id: b.boot_id.clone(),
            run: b.seal.as_ref().map(|s| s.run),
            has_info: b.seal.is_some(),
            fingerprint: b.seal.as_ref().map(|s| s.fingerprint),
            epoch_len_s: b.seal.as_ref().map(|s| s.epoch_len_s),
            boot_segment: segment,
            prev_segment: b.seal.as_ref().map(|s| s.prev_segment),
            ..Run::pre()
        }
    }

    fn add_plain(&mut self, ts: u64) {
        self.frames += 1;
        self.tail += 1;
        self.last_frame_ts = ts;
    }

    fn add(&mut self, seq: u64, ts: u64, seal: SealCheck, snapshot: bool) {
        self.frames += 1;
        if !snapshot {
            self.last_frame_ts = ts;
        }
        let sealed = match seal {
            SealCheck::NotApplicable => false,
            SealCheck::Unsealed => {
                if self.has_info {
                    self.stripped += 1;
                }
                false
            }
            SealCheck::Unchecked { .. } => {
                self.unchecked += 1;
                true
            }
            SealCheck::Valid { .. } => {
                self.valid += 1;
                true
            }
            SealCheck::Invalid { .. } => {
                self.invalid += 1;
                false
            }
            SealCheck::Late { .. } => {
                self.late += 1;
                true
            }
        };
        if sealed {
            self.last_sealed_seq = Some(seq);
            self.last_seal_ts = Some(ts);
            self.tail = 0;
        } else {
            self.tail += 1;
        }
    }

    fn empty(&self) -> bool {
        self.frames == 0 && self.anomalies == 0
    }

    /// `(invalid, unchecked)` counts. Frames before any `Boot` carry no `SealInfo`, so a
    /// wrong seed cannot be told from forgery by fingerprint: when none of their seals
    /// verified, the seed is taken to be the wrong one and the seals are unchecked.
    fn seal_counts(&self) -> (u64, u64) {
        if self.pre && self.valid + self.late == 0 {
            (0, self.unchecked + self.invalid)
        } else {
            (self.invalid, self.unchecked)
        }
    }

    fn sealing(&self, seed_checked: bool) -> RunSealing {
        let (invalid, unchecked) = self.seal_counts();
        if self.valid + self.late + invalid > 0 {
            RunSealing::Sealed
        } else if unchecked > 0 {
            if seed_checked {
                RunSealing::KeyMismatch
            } else {
                RunSealing::NotChecked
            }
        } else {
            RunSealing::Unsealed
        }
    }

    fn summary(&self, seed_checked: bool) -> RunSummary {
        RunSummary {
            boot_ts: self.boot_ts,
            boot_id: self.boot_id.clone(),
            run: self.run,
            frames: self.frames,
            sealing: self.sealing(seed_checked),
            last_sealed_seq: self.last_sealed_seq,
            unsealed_tail: self.tail,
            anomalies: self.anomalies,
            invalid_seals: self.seal_counts().0,
            late_seals: self.late,
            fingerprint: self.fingerprint,
            epoch_len_s: self.epoch_len_s,
            stripped_seals: self.stripped,
            last_seal_ts: self.last_seal_ts,
            last_frame_ts: self.last_frame_ts,
        }
    }
}

/// What the next file needs to know about the previous indexed one.
struct PrevFile {
    index: u64,
    /// Link and seq of its last frame, if it had any.
    last: Option<([u8; 16], u64)>,
    ended_clean: bool,
    /// `next_segment` of its `SegmentEnd`.
    end_next: Option<u64>,
}

#[derive(Default)]
struct CurFile {
    active: bool,
    name_segment: Option<u64>,
    resolved: bool,
    /// Segment index after resolution; `None` for unindexed or rejected files.
    index: Option<u64>,
    /// The index the file claims, also for rejected files (for reporting).
    label: Option<u64>,
    /// Rejected as duplicate or out of order: must not become the "previous file".
    rejected: bool,
    frame_no: u64,
    has_start: bool,
    /// Every frame so far belongs to the segment prologue (`SegmentStart`, `Boot`,
    /// `Retire`s), the only place a `Retire` counts.
    prologue: bool,
    last: Option<([u8; 16], u64)>,
    ended_clean: bool,
    /// A `Shutdown` or `SegmentEnd` was seen.
    ended: bool,
    after_end_reported: bool,
    end_next: Option<u64>,
}

/// Feeds the items of a log's files, in order, and reports history-level findings.
pub struct HistoryVerifier {
    seed_checked: bool,
    anomalies: Vec<HistoryAnomaly>,
    runs: Vec<RunSummary>,
    run: Run,
    /// Timestamp of a `SegmentStart` frame seen first in a file, not yet attributed to a run.
    pending_start: Option<u64>,
    cur: CurFile,
    prev: Option<PrevFile>,
    seen: BTreeSet<u64>,
    /// `(containing segment, retired segment)` of the well-placed `Retire`s; whether they
    /// count depends on which segments turn out to be present.
    claims: Vec<(u64, u64)>,
    /// Index ranges `lo..hi` skipped between two files.
    gaps: Vec<(u64, u64)>,
    /// Segment and predecessor index of the oldest file when it names a predecessor.
    oldest_pred: Option<(u64, u64)>,
    any_indexed: bool,
    /// Segments listed but gone when opened (retired during the scan).
    vanished: BTreeSet<u64>,
    /// Segments created after the listing was taken.
    appeared: BTreeSet<u64>,
}

impl HistoryVerifier {
    /// `seed_checked`: the decoder was given the seed, so seal results are meaningful.
    pub fn new(seed_checked: bool) -> Self {
        HistoryVerifier {
            seed_checked,
            anomalies: Vec::new(),
            runs: Vec::new(),
            run: Run::pre(),
            pending_start: None,
            cur: CurFile::default(),
            prev: None,
            seen: BTreeSet::new(),
            claims: Vec::new(),
            gaps: Vec::new(),
            oldest_pred: None,
            any_indexed: false,
            vanished: BTreeSet::new(),
            appeared: BTreeSet::new(),
        }
    }

    /// Segment `index` was listed but vanished before it could be opened: retention retired it
    /// during the scan. It counts as retired, never as missing or as an unaccounted start.
    pub fn note_vanished(&mut self, index: u64) {
        self.vanished.insert(index);
    }

    /// Segment `index` was created after the listing was taken (the log rotated during the
    /// scan): it satisfies a trailing `SegmentEnd` that names it.
    pub fn note_appeared(&mut self, index: u64) {
        self.appeared.insert(index);
    }

    /// Starts a file. `segment` is the index parsed from its name, if it has one.
    pub fn begin_file(&mut self, _path: &Path, segment: Option<u64>) {
        if self.cur.active {
            self.end_file();
        }
        self.cur = CurFile {
            active: true,
            name_segment: segment,
            ..CurFile::default()
        };
    }

    pub fn observe(&mut self, item: &Item) {
        match item {
            Item::Anomaly(_) => self.run.anomalies += 1,
            Item::Frame(f) => {
                if !self.cur.active {
                    self.begin_file(Path::new(""), None);
                }
                self.frame(f.seq, &f.body, f.link, f.seal);
            }
        }
    }

    pub fn end_file(&mut self) {
        if !self.cur.active {
            return;
        }
        if !self.cur.resolved {
            self.resolve(None, true);
        }
        self.flush_pending();
        let cur = std::mem::take(&mut self.cur);
        match cur.index {
            Some(index) => {
                self.prev = Some(PrevFile {
                    index,
                    last: cur.last,
                    ended_clean: cur.ended_clean,
                    end_next: cur.end_next,
                });
            }
            None if !cur.rejected => self.prev = None,
            None => {}
        }
    }

    pub fn finish(mut self) -> HistoryReport {
        self.end_file();
        self.close_run();
        // A `Retire` accounts for a segment only while that segment is gone.
        let mut retired = BTreeSet::new();
        for &(segment, r) in &self.claims {
            if self.seen.contains(&r) {
                self.anomalies.push(HistoryAnomaly::BadRetire {
                    segment,
                    retired: r,
                });
            } else {
                retired.insert(r);
            }
        }
        for &(lo, hi) in &self.gaps {
            for index in (lo..hi)
                .filter(|i| !self.vanished.contains(i))
                .take(MAX_MISSING_PER_GAP)
            {
                self.anomalies
                    .push(HistoryAnomaly::MissingSegment { index });
            }
        }
        // The newest file names the segment that was to follow it.
        if let Some(next) = self.prev.as_ref().and_then(|p| p.end_next) {
            if !self.seen.contains(&next)
                && !self.appeared.contains(&next)
                && !self.vanished.contains(&next)
            {
                self.anomalies
                    .push(HistoryAnomaly::MissingSegment { index: next });
            }
        }
        if let Some((segment, pred)) = self.oldest_pred {
            if segment.checked_sub(1) != Some(pred)
                || !(retired.contains(&pred) || self.vanished.contains(&pred))
            {
                self.anomalies
                    .push(HistoryAnomaly::UnaccountedStart { segment });
            }
        }
        HistoryReport {
            anomalies: self.anomalies,
            runs: self.runs,
        }
    }

    fn flush_pending(&mut self) {
        if let Some(ts) = self.pending_start.take() {
            self.run.add_plain(ts);
        }
    }

    fn close_run(&mut self) {
        let run = std::mem::replace(&mut self.run, Run::pre());
        if run.pre && run.empty() {
            return;
        }
        if !run.pre && self.seed_checked && run.valid > 0 {
            // Segment 0 is the stdout stream: it has no segment sequence to roll back.
            if let (Some(segment), Some(prev_segment)) = (run.boot_segment, run.prev_segment) {
                if segment != 0 && prev_segment >= segment {
                    self.anomalies.push(HistoryAnomaly::SegmentRollback {
                        segment,
                        prev_segment,
                    });
                }
            }
        }
        self.runs.push(run.summary(self.seed_checked));
    }

    /// Order, gap and link checks of the file that is starting; `start` is its first frame
    /// when that is a `SegmentStart`, `empty` says the file holds no frame at all.
    fn resolve(&mut self, start: Option<&SegmentStart>, empty: bool) {
        self.cur.resolved = true;
        self.cur.has_start = start.is_some();
        let index = match (start, self.cur.name_segment) {
            (Some(s), Some(n)) if s.segment != n => {
                self.anomalies
                    .push(HistoryAnomaly::HistoryBreak { segment: n });
                Some(s.segment)
            }
            (Some(s), _) => Some(s.segment),
            (None, n) => n,
        };
        self.cur.label = index;
        let Some(index) = index else {
            return;
        };
        if self.seen.contains(&index) {
            self.anomalies
                .push(HistoryAnomaly::DuplicateSegment { index });
            self.cur.rejected = true;
            return;
        }
        if self.prev.as_ref().is_some_and(|p| index < p.index) {
            self.anomalies
                .push(HistoryAnomaly::HistoryBreak { segment: index });
            self.cur.rejected = true;
            return;
        }
        self.seen.insert(index);
        self.cur.index = Some(index);
        let first = !self.any_indexed;
        self.any_indexed = true;
        if first {
            match start {
                // A head with no start frame lost its beginning (an empty file proves
                // nothing either way: the next file's link check covers it).
                None if !empty => self
                    .anomalies
                    .push(HistoryAnomaly::UnaccountedStart { segment: index }),
                None => {}
                Some(s) => match &s.prev {
                    Some(p) => self.oldest_pred = Some((index, p.segment)),
                    None if index > 1 && !s.prev_unreadable => self
                        .anomalies
                        .push(HistoryAnomaly::UnaccountedStart { segment: index }),
                    None => {}
                },
            }
        }
        let Some(prev) = &self.prev else {
            return;
        };
        let (prev_index, prev_last, prev_next) = (prev.index, prev.last, prev.end_next);
        // The file that follows is the one the previous `SegmentEnd` named.
        let expected = prev_next.map_or(prev_index + 1, |n| n.max(prev_index + 1));
        let mut ok = if empty {
            // Nothing in it to link; the file after it vouches for it (`prev_unreadable`).
            true
        } else if index == prev_index + 1 {
            match (start, prev_last) {
                (None, _) => false,
                (Some(s), last) => match (&s.prev, last) {
                    (Some(p), Some((link, seq))) => {
                        p.segment == prev_index && p.link == link && p.seq == seq
                    }
                    (None, None) => s.prev_unreadable,
                    _ => false,
                },
            }
        } else {
            // The predecessor is a missing file: it can only be checked by name.
            match start {
                Some(s) => s
                    .prev
                    .as_ref()
                    .map_or(s.prev_unreadable, |p| p.segment == index - 1),
                None => false,
            }
        };
        if index > expected {
            self.gaps.push((expected, index));
        } else if index < expected {
            ok = false;
        }
        if !ok {
            self.anomalies
                .push(HistoryAnomaly::HistoryBreak { segment: index });
        }
    }

    fn frame(&mut self, seq: u64, body: &Body, link: [u8; 16], seal: SealCheck) {
        let ts = body.timestamp_ns();
        let snapshot = matches!(
            body,
            Body::Record(TelemetryRecord::ProcessExec(e)) if e.snapshot
        );
        let starts = if self.cur.resolved {
            false
        } else {
            let start = match body {
                Body::SegmentStart(s) => Some(s),
                _ => None,
            };
            self.resolve(start, false);
            start.is_some()
        };
        let label = self.cur.label.unwrap_or(0);
        let n = self.cur.frame_no;
        if self.cur.ended && !self.cur.after_end_reported {
            self.cur.after_end_reported = true;
            self.anomalies
                .push(HistoryAnomaly::FrameAfterEnd { segment: label });
        }
        let carry = self.pending_start.take();
        if let Body::Boot(b) = body {
            let placed = self.cur.has_start && n == 1;
            if !placed {
                self.anomalies
                    .push(HistoryAnomaly::MisplacedBoot { segment: label });
            }
            self.close_run();
            self.run = Run::boot(b, self.cur.index);
            if let Some(start_ts) = carry {
                self.run.add_plain(start_ts);
            }
            if placed {
                if let Some(p) = &self.prev {
                    if !p.ended_clean && self.cur.index.is_some() {
                        self.anomalies
                            .push(HistoryAnomaly::UncleanStop { segment: p.index });
                    }
                }
            }
        } else if let Some(start_ts) = carry {
            self.run.add_plain(start_ts);
        }
        if let Body::Retire(r) = body {
            // Retention deletes the oldest segments and records it at the top of the
            // segment it opens: only there, and only about an earlier segment, it counts.
            if !self.cur.rejected {
                if self.cur.prologue && r.segment < label {
                    self.claims.push((label, r.segment));
                } else {
                    self.anomalies.push(HistoryAnomaly::BadRetire {
                        segment: label,
                        retired: r.segment,
                    });
                }
            }
        }
        self.cur.prologue = match body {
            Body::SegmentStart(_) => n == 0,
            Body::Boot(_) => self.cur.prologue && n == 1,
            Body::Retire(_) => self.cur.prologue,
            _ => false,
        };
        match body {
            Body::Shutdown(_) => self.cur.ended = true,
            Body::SegmentEnd(e) => {
                self.cur.ended = true;
                self.cur.end_next = Some(e.next_segment);
            }
            _ => {}
        }
        self.cur.frame_no += 1;
        self.cur.last = Some((link, seq));
        self.cur.ended_clean = matches!(body, Body::SegmentEnd(_) | Body::Shutdown(_));
        if starts {
            self.pending_start = Some(ts);
        } else {
            self.run.add(seq, ts, seal, snapshot);
        }
    }
}

#[cfg(test)]
mod tests;
