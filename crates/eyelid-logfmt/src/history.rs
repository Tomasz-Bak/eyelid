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
mod tests {
    use super::*;
    use crate::body::{
        Body, Boot, Heartbeat, Notice, NoticeLevel, PrevSegment, Retire, RetireReason, SealInfo,
        SegmentEnd, Shutdown,
    };
    use crate::decoder::StreamDecoder;
    use crate::encoder::FrameEncoder;
    use crate::reader::FrameReader;
    use crate::seal::{SealKey, Seed};
    use crate::segment::{list_segments, parse_segment_name, segment_name};
    use std::path::PathBuf;

    const SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn tmpdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("eyelid-logfmt-hist-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn boot(ts: u64, seal: Option<SealInfo>) -> Body {
        Body::Boot(Boot {
            timestamp_ns: ts,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal,
        })
    }

    fn start(ts: u64, segment: u64, prev: Option<([u8; 16], u64)>, prev_segment: u64) -> Body {
        Body::SegmentStart(SegmentStart {
            timestamp_ns: ts,
            segment,
            prev: prev.map(|(link, seq)| PrevSegment {
                segment: prev_segment,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        })
    }

    /// Writes one segment through `enc`: SegmentStart, `extra` frames, one heartbeat, then a
    /// SegmentEnd naming the next index when `next` is set.
    fn write_segment(
        enc: &mut FrameEncoder,
        dir: &Path,
        index: u64,
        prev: Option<([u8; 16], u64)>,
        extra: &[Body],
        next: Option<u64>,
    ) {
        let mut out = Vec::new();
        let ts = index * 10;
        out.extend_from_slice(enc.encode(&start(ts, index, prev, index.wrapping_sub(1))));
        for b in extra {
            out.extend_from_slice(enc.encode(b));
        }
        out.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: ts + 1,
            beat: index,
        })));
        if let Some(n) = next {
            out.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
                timestamp_ns: ts + 2,
                next_segment: n,
            })));
        }
        std::fs::write(dir.join(segment_name(index)), out).unwrap();
    }

    /// Three rotated segments of one unsealed run; returns the final encoder state.
    fn three_segments(dir: &Path, middle_extra: &[Body]) {
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, dir, 1, None, &[boot(5, None)], Some(2));
        let prev = enc.state();
        write_segment(&mut enc, dir, 2, Some(prev), middle_extra, Some(3));
        let prev = enc.state();
        write_segment(&mut enc, dir, 3, Some(prev), &[], None);
    }

    fn verify_dir(dir: &Path, seed: Option<&Seed>) -> HistoryReport {
        verify_dir_noting(dir, seed, &[], &[])
    }

    fn verify_dir_noting(
        dir: &Path,
        seed: Option<&Seed>,
        vanished: &[u64],
        appeared: &[u64],
    ) -> HistoryReport {
        let mut v = HistoryVerifier::new(seed.is_some());
        for &i in vanished {
            v.note_vanished(i);
        }
        for &i in appeared {
            v.note_appeared(i);
        }
        let mut dec = StreamDecoder::new();
        if let Some(s) = seed {
            dec = dec.with_seed(s);
        }
        for (index, path) in list_segments(dir).unwrap() {
            assert_eq!(
                parse_segment_name(path.file_name().unwrap().to_str().unwrap()),
                Some(index)
            );
            v.begin_file(&path, Some(index));
            let mut r = FrameReader::from_decoder(std::fs::File::open(&path).unwrap(), dec);
            for item in r.by_ref() {
                v.observe(&item.unwrap());
            }
            dec = r.into_decoder().next_file();
            v.end_file();
        }
        v.finish()
    }

    fn retire(ts: u64, segment: u64) -> Body {
        Body::Retire(Retire {
            timestamp_ns: ts,
            segment,
            bytes: 100,
            last_ts: ts - 1,
            reason: RetireReason::RetainBytes,
        })
    }

    fn notice(ts: u64) -> Body {
        Body::Notice(Notice {
            timestamp_ns: ts,
            level: NoticeLevel::Warning,
            message: "n".into(),
        })
    }

    #[test]
    fn three_segments_verify_clean() {
        let d = tmpdir("clean");
        three_segments(&d, &[]);
        let r = verify_dir(&d, None);
        assert_eq!(r.anomalies, vec![]);
        assert_eq!(r.runs.len(), 1);
        assert_eq!(r.runs[0].anomalies, 0);
        assert_eq!(r.runs[0].sealing, RunSealing::Unsealed);
        // 3 starts, boot, 3 heartbeats, 2 ends
        assert_eq!(r.runs[0].frames, 9);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn deleted_middle_is_missing_even_with_a_retire() {
        let d = tmpdir("missing");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MissingSegment { index: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();

        // A Retire appended at the tail does not explain a deleted middle segment.
        let d = tmpdir("retired-middle");
        three_with(&d, &[], &[retire(31, 2)]);
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MissingSegment { index: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Segments 1..=3 of one run; `middle` and `third` follow the SegmentStart (and, in
    /// segment 1, the Boot) of segments 2 and 3.
    fn three_with(dir: &Path, middle: &[Body], third: &[Body]) {
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, dir, 1, None, &[boot(5, None)], Some(2));
        let prev = enc.state();
        write_segment(&mut enc, dir, 2, Some(prev), middle, Some(3));
        let prev = enc.state();
        write_segment(&mut enc, dir, 3, Some(prev), third, None);
    }

    #[test]
    fn retired_oldest_segment_is_accounted_by_a_prologue_retire() {
        let d = tmpdir("retired-oldest");
        three_with(&d, &[], &[retire(31, 1)]);
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn vanished_segments_count_as_retired() {
        // The oldest file was retired between the listing and the open.
        let d = tmpdir("vanished-oldest");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::UnaccountedStart { segment: 2 }]
        );
        let r = verify_dir_noting(&d, None, &[1], &[]);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();

        // One in the middle is no missing segment either.
        let d = tmpdir("vanished-middle");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let r = verify_dir_noting(&d, None, &[2], &[]);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn appeared_segment_satisfies_the_trailing_segment_end() {
        let d = tmpdir("appeared");
        // Segment 3 ends cleanly naming 4, which the listing predates.
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
        let prev = enc.state();
        write_segment(&mut enc, &d, 2, Some(prev), &[], Some(3));
        let prev = enc.state();
        write_segment(&mut enc, &d, 3, Some(prev), &[], Some(4));
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MissingSegment { index: 4 }]
        );
        let r = verify_dir_noting(&d, None, &[], &[4]);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retire_outside_the_prologue_counts_for_nothing() {
        let d = tmpdir("retire-late");
        three_with(&d, &[], &[notice(30), retire(31, 1)]);
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![
                HistoryAnomaly::BadRetire {
                    segment: 3,
                    retired: 1
                },
                HistoryAnomaly::UnaccountedStart { segment: 2 }
            ]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retire_naming_a_present_or_later_segment_is_bad() {
        let d = tmpdir("retire-present");
        three_with(&d, &[], &[retire(31, 2)]);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::BadRetire {
                segment: 3,
                retired: 2
            }]
        );
        std::fs::remove_dir_all(&d).unwrap();

        let d = tmpdir("retire-future");
        three_with(&d, &[retire(21, 9)], &[]);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::BadRetire {
                segment: 2,
                retired: 9
            }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retire_after_boot_in_the_prologue_counts() {
        let d = tmpdir("retire-after-boot");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
        let prev = enc.state();
        write_segment(&mut enc, &d, 2, Some(prev), &[], Some(3));
        let prev = enc.state();
        // A new run in segment 3 (after a clean SegmentEnd): Boot, then the Retires.
        write_segment(
            &mut enc,
            &d,
            3,
            Some(prev),
            &[boot(40, None), retire(41, 1)],
            None,
        );
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn deleted_newest_segments_are_missing() {
        let d = tmpdir("newest");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(3))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MissingSegment { index: 3 }]
        );
        std::fs::remove_dir_all(&d).unwrap();

        // The skipped index is the one the SegmentEnd named.
        let d = tmpdir("newest-two");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        std::fs::remove_file(d.join(segment_name(3))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MissingSegment { index: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn misplaced_boot_is_reported() {
        let d = tmpdir("misplaced");
        let mut enc = FrameEncoder::new(None);
        write_segment(
            &mut enc,
            &d,
            1,
            None,
            &[boot(5, None), notice(6), boot(7, None)],
            None,
        );
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::MisplacedBoot { segment: 1 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn frames_after_shutdown_or_segment_end_are_reported_once() {
        let d = tmpdir("after-end");
        let shutdown = Body::Shutdown(Shutdown {
            timestamp_ns: 9,
            boot_id: None,
        });
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None), shutdown], None);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::FrameAfterEnd { segment: 1 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn head_deletion_is_unaccounted() {
        // The oldest file lost its SegmentStart (and with it the Boot's place).
        let d = tmpdir("head-cut");
        let mut enc = FrameEncoder::new(None);
        let mut out = enc.encode(&start(10, 2, None, 1)).to_vec();
        let first = out.len();
        out.extend_from_slice(enc.encode(&boot(5, None)));
        out.extend_from_slice(enc.encode(&notice(11)));
        std::fs::write(d.join(segment_name(2)), &out[first..]).unwrap();
        let r = verify_dir(&d, None);
        assert!(
            r.anomalies
                .contains(&HistoryAnomaly::UnaccountedStart { segment: 2 }),
            "{:?}",
            r.anomalies
        );
        assert!(r
            .anomalies
            .contains(&HistoryAnomaly::MisplacedBoot { segment: 2 }));
        std::fs::remove_dir_all(&d).unwrap();

        // A first file claiming index 2 but no predecessor, readable or not.
        let d = tmpdir("head-no-prev");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 2, None, &[boot(5, None)], None);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::UnaccountedStart { segment: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn empty_segment_then_prev_unreadable_is_an_unclean_stop() {
        let d = tmpdir("empty-seg");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
        std::fs::write(d.join(segment_name(2)), b"").unwrap();
        let mut enc = FrameEncoder::new(None);
        let mut out = enc
            .encode(&Body::SegmentStart(SegmentStart {
                timestamp_ns: 30,
                segment: 3,
                prev: None,
                prev_unreadable: true,
            }))
            .to_vec();
        out.extend_from_slice(enc.encode(&boot(50, None)));
        std::fs::write(d.join(segment_name(3)), out).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::UncleanStop { segment: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();

        // Without the claim, the empty segment breaks the history.
        let d = tmpdir("empty-seg-unclaimed");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
        std::fs::write(d.join(segment_name(2)), b"").unwrap();
        let prev = enc.state();
        write_segment(&mut enc, &d, 3, Some(prev), &[boot(50, None)], None);
        let r = verify_dir(&d, None);
        assert!(r
            .anomalies
            .contains(&HistoryAnomaly::HistoryBreak { segment: 3 }));
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn info_for(seed: &Seed, prev_segment: u64) -> SealInfo {
        SealInfo {
            run: 1,
            prev_segment,
            epoch_len_s: 900,
            epoch_start_ns: 0,
            fingerprint: seed.fingerprint(),
        }
    }

    #[test]
    fn frames_forged_after_a_seal_without_seals_show_as_stripped() {
        let seed = Seed::from_hex(SEED_HEX).unwrap();
        let d = tmpdir("stripped");
        // Segment 1 is sealed; segment 2 continues its chain but without any seal.
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
        write_segment(
            &mut enc,
            &d,
            1,
            None,
            &[boot(5, Some(info_for(&seed, 0)))],
            Some(2),
        );
        let prev = enc.state();
        let mut forger = FrameEncoder::new(None);
        write_segment(&mut forger, &d, 2, Some(prev), &[], None);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.anomalies, vec![]);
        let run = &r.runs[0];
        assert_eq!(run.sealing, RunSealing::Sealed);
        assert_eq!(run.stripped_seals, 1);
        assert_eq!(run.fingerprint, Some(seed.fingerprint()));
        assert_eq!(run.epoch_len_s, Some(900));
        // Last seal: segment 1's SegmentEnd (ts 12); last frame: segment 2's heartbeat.
        assert_eq!(run.last_seal_ts, Some(12));
        assert_eq!(run.last_frame_ts, 21);
        assert_eq!(run.unsealed_tail, 2);
        std::fs::remove_dir_all(&d).unwrap();

        // A properly sealed run has none, and a run without seal info never counts.
        let d = tmpdir("not-stripped");
        sealed_segment(&d, &seed, 0);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].stripped_seals, 0);
        assert_eq!(r.runs[0].last_seal_ts, Some(11));
        std::fs::remove_dir_all(&d).unwrap();
        let d = tmpdir("never-sealed");
        three_segments(&d, &[]);
        let r = verify_dir(&d, None);
        assert_eq!(r.runs[0].stripped_seals, 0);
        assert_eq!(r.runs[0].fingerprint, None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wrong_seed_on_frames_without_boot_is_key_mismatch_not_invalid() {
        let seed = Seed::from_hex(SEED_HEX).unwrap();
        let other = Seed::from_hex(&"ab".repeat(32)).unwrap();
        // The file holds no Boot (the head was rotated away): seals carry no fingerprint.
        let d = tmpdir("pre-wrong");
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
        write_segment(&mut enc, &d, 1, None, &[], None);
        let r = verify_dir(&d, Some(&other));
        assert_eq!(r.runs[0].sealing, RunSealing::KeyMismatch);
        assert_eq!(r.runs[0].invalid_seals, 0);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
        std::fs::remove_dir_all(&d).unwrap();

        // Once one seal verified, a bad one stays Invalid.
        let d = tmpdir("pre-forged");
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
        write_segment(&mut enc, &d, 1, None, &[], Some(2));
        let prev = enc.state();
        let mut forger = FrameEncoder::new(Some(SealKey::from_seed(&other)));
        write_segment(&mut forger, &d, 2, Some(prev), &[], None);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
        assert_eq!(r.runs[0].invalid_seals, 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn segment_zero_is_not_a_rollback() {
        let seed = Seed::from_hex(SEED_HEX).unwrap();
        let d = tmpdir("stdout-seg");
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&seed)));
        write_segment(
            &mut enc,
            &d,
            0,
            None,
            &[boot(5, Some(info_for(&seed, 0)))],
            None,
        );
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotated_and_retired_history_of_three_runs_is_clean() {
        let d = tmpdir("three-runs");
        let mut enc = FrameEncoder::new(None);
        // Run 1: segments 1-2 (clean Shutdown ends it).
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
        let prev = enc.state();
        let shutdown = Body::Shutdown(Shutdown {
            timestamp_ns: 29,
            boot_id: None,
        });
        let mut out = Vec::new();
        out.extend_from_slice(enc.encode(&start(20, 2, Some(prev), 1)));
        out.extend_from_slice(enc.encode(&shutdown));
        std::fs::write(d.join(segment_name(2)), out).unwrap();
        // Run 2: segments 3-4; run 3: segments 5-6 (each with a Boot after SegmentStart).
        let mut next = 3;
        for run in 2..=3u64 {
            let prev = enc.state();
            write_segment(
                &mut enc,
                &d,
                next,
                Some(prev),
                &[boot(run * 100, None)],
                Some(next + 1),
            );
            let prev = enc.state();
            let extra: Vec<Body> = if run == 3 {
                vec![retire(1000, 1), retire(1001, 2)]
            } else {
                vec![]
            };
            let mut out = Vec::new();
            out.extend_from_slice(enc.encode(&start((next + 1) * 10, next + 1, Some(prev), next)));
            for b in &extra {
                out.extend_from_slice(enc.encode(b));
            }
            out.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
                timestamp_ns: 5000 + run,
                boot_id: None,
            })));
            std::fs::write(d.join(segment_name(next + 1)), out).unwrap();
            next += 2;
        }
        // Retention removed segments 1 and 2; the Retires live in segment 6's prologue.
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(r.anomalies, vec![]);
        // Runs 2 and 3 are intact; run 1 left with its retired segments.
        assert_eq!(r.runs.iter().filter(|x| x.boot_ts != 0).count(), 2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn oldest_segment_needs_retire_for_predecessor() {
        let d = tmpdir("oldest");
        three_segments(&d, &[]);
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::UnaccountedStart { segment: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rewritten_prev_link_is_history_break() {
        let d = tmpdir("break");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], Some(2));
        let (mut link, seq) = enc.state();
        link[0] ^= 0xff;
        write_segment(&mut enc, &d, 2, Some((link, seq)), &[], Some(3));
        let prev = enc.state();
        write_segment(&mut enc, &d, 3, Some(prev), &[], None);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::HistoryBreak { segment: 2 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn duplicate_segment_is_reported() {
        let mut v = HistoryVerifier::new(false);
        let d = tmpdir("dup");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
        let p = d.join(segment_name(1));
        for _ in 0..2 {
            v.begin_file(&p, Some(1));
            for item in FrameReader::new(std::fs::File::open(&p).unwrap()) {
                v.observe(&item.unwrap());
            }
            v.end_file();
        }
        let r = v.finish();
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::DuplicateSegment { index: 1 }]
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unclean_stop_before_new_run() {
        let d = tmpdir("unclean");
        let mut enc = FrameEncoder::new(None);
        write_segment(&mut enc, &d, 1, None, &[boot(5, None)], None);
        let prev = enc.state();
        write_segment(&mut enc, &d, 2, Some(prev), &[boot(50, None)], None);
        let r = verify_dir(&d, None);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::UncleanStop { segment: 1 }]
        );
        assert_eq!(r.runs.len(), 2);

        // A clean Shutdown first: no warning.
        let d2 = tmpdir("clean-stop");
        let mut enc = FrameEncoder::new(None);
        let shutdown = Body::Shutdown(Shutdown {
            timestamp_ns: 9,
            boot_id: None,
        });
        let mut out = Vec::new();
        out.extend_from_slice(enc.encode(&start(1, 1, None, 0)));
        out.extend_from_slice(enc.encode(&boot(5, None)));
        out.extend_from_slice(enc.encode(&shutdown));
        std::fs::write(d2.join(segment_name(1)), out).unwrap();
        let prev = enc.state();
        write_segment(&mut enc, &d2, 2, Some(prev), &[boot(50, None)], None);
        assert_eq!(verify_dir(&d2, None).anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();
        std::fs::remove_dir_all(&d2).unwrap();
    }

    fn sealed_segment(dir: &Path, seed: &Seed, prev_segment: u64) {
        let info = SealInfo {
            run: 1,
            prev_segment,
            epoch_len_s: 900,
            epoch_start_ns: 0,
            fingerprint: seed.fingerprint(),
        };
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(seed)));
        write_segment(&mut enc, dir, 1, None, &[boot(5, Some(info))], None);
    }

    #[test]
    fn seed_checked_rollback_is_reported() {
        let seed = Seed::from_hex(SEED_HEX).unwrap();

        let d = tmpdir("rollback");
        sealed_segment(&d, &seed, 5);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
        assert_eq!(
            r.anomalies,
            vec![HistoryAnomaly::SegmentRollback {
                segment: 1,
                prev_segment: 5
            }]
        );
        // Without the seed the seals cannot vouch for the claim.
        let r = verify_dir(&d, None);
        assert_eq!(r.runs[0].sealing, RunSealing::NotChecked);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();

        let d = tmpdir("norollback");
        sealed_segment(&d, &seed, 0);
        let r = verify_dir(&d, Some(&seed));
        assert_eq!(r.runs[0].sealing, RunSealing::Sealed);
        assert_eq!(r.runs[0].unsealed_tail, 0);
        assert_eq!(r.anomalies, vec![]);
        std::fs::remove_dir_all(&d).unwrap();

        // A different seed cannot check the seals.
        let other = Seed::from_hex(&"ab".repeat(32)).unwrap();
        let d = tmpdir("mismatch");
        sealed_segment(&d, &seed, 0);
        let r = verify_dir(&d, Some(&other));
        assert_eq!(r.runs[0].sealing, RunSealing::KeyMismatch);
        assert_eq!(r.runs[0].invalid_seals, 0);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
