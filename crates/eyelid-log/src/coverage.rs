//! Log coverage analysis from daemon heartbeats.
//!
//! The daemon writes a `heartbeat` line every `heartbeat_secs` with a `seq` that starts at 1 for
//! each daemon run and grows by exactly 1. A reader that sees a long silence, a skipped `seq` or
//! a `seq` that goes backwards knows the log is incomplete: records were lost, the file was
//! truncated or replaced, or the daemon restarted without writing a `boot` line.
//!
//! Heartbeats are analysed per daemon run (from a `boot` line to the next `boot` or `shutdown`
//! line; heartbeats before any boot line form an implicit run). Within a run:
//!
//! * The expected interval is the median delta between consecutive heartbeats (the lower median,
//!   so a few long silences cannot raise it) once the run has at least 3 heartbeats. With fewer,
//!   the daemon's contract (first beat one interval after the boot line) makes the
//!   boot-to-first-heartbeat delta the interval sample; only a run without a boot line and
//!   without two deltas falls back to 60 s. Once deltas exist the boot delta no longer feeds the
//!   median, it is just checked against it.
//! * A `heartbeat_gap` is a delta, the boot-to-first-heartbeat delta, or the last-heartbeat-to-end
//!   delta (shutdown, next boot, or the newest timestamp in the log for a run still open) greater
//!   than 2.5x the interval.
//! * A `seq_jump` is `seq > previous + 1`; a `seq_reset` is `seq <= previous`. The delta around
//!   such a heartbeat is covered by that finding and is neither reported as a `heartbeat_gap`
//!   nor used for the median.
//! * A run without any heartbeat (daemon predating them, or `heartbeat_secs = 0`) yields no
//!   findings.
//!
//! Memory is bounded regardless of log size: per run the tracker keeps running state, at most
//! [`MAX_DELTAS`] sampled deltas for the median (reservoir sampling; exact below the cap) and at
//! most [`MAX_PENDING`] unconfirmed findings. Over all runs at most [`MAX_GAPS_KEPT`] gaps are
//! kept, in log order, next to an exact total. Because the interval is only final at the end of
//! a run, a delta is remembered as a candidate when it exceeds 2.5x the interval estimated so
//! far (refreshed on every delta for the first 8 and every 64 deltas after) and confirmed at the
//! end of the run; pending findings beyond [`MAX_PENDING`] in one run are counted but not listed.

use eyelid_logfmt::body::Heartbeat;

const NS_PER_SEC: u64 = 1_000_000_000;

/// Expected heartbeat interval when a run has too few heartbeats to infer one.
pub const DEFAULT_INTERVAL_NS: u64 = 60 * NS_PER_SEC;
/// Gaps kept in [`Coverage::gaps`]; [`Coverage::gaps_total`] stays exact.
pub const MAX_GAPS_KEPT: usize = 200;
/// Heartbeat deltas sampled per run for the median.
pub const MAX_DELTAS: usize = 1024;
/// Unconfirmed findings (gap candidates, seq anomalies) held per run.
pub const MAX_PENDING: usize = 1024;

pub const KIND_GAP: &str = "heartbeat_gap";
pub const KIND_SEQ_JUMP: &str = "seq_jump";
pub const KIND_SEQ_RESET: &str = "seq_reset";

/// A period over which the log cannot be proven complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageGap {
    /// `heartbeat_gap`, `seq_jump` or `seq_reset`.
    pub kind: String,
    /// The last heartbeat (or boot) before the problem.
    pub start_ns: u64,
    /// The heartbeat (or last record) after it.
    pub end_ns: u64,
    pub detail: String,
}

impl CoverageGap {
    /// T lies strictly between the two observations, where nothing is vouched for.
    pub fn contains(&self, ts: u64) -> bool {
        self.start_ns < ts && ts < self.end_ns
    }

    /// The gap intersects the closed period `lo..=hi`.
    pub fn overlaps(&self, lo: u64, hi: u64) -> bool {
        self.start_ns < hi && self.end_ns > lo
    }
}

/// The outcome of the analysis.
#[derive(Debug, Default)]
pub struct Coverage {
    /// Heartbeat lines seen.
    pub heartbeats: u64,
    /// The first [`MAX_GAPS_KEPT`] gaps in log order.
    pub gaps: Vec<CoverageGap>,
    /// All gaps found, including those not kept in `gaps`.
    pub gaps_total: u64,
}

/// True when `delta` exceeds 2.5x `interval`.
fn is_gap(delta: u64, interval: u64) -> bool {
    delta.saturating_mul(2) > interval.saturating_mul(5)
}

/// Expected interval: the lower median of at least 2 deltas (3 heartbeats), else `fallback`.
fn interval_of(deltas: &[u64], fallback: u64) -> u64 {
    if deltas.len() < 2 {
        return fallback;
    }
    let mut sorted = deltas.to_vec();
    sorted.sort_unstable();
    match sorted[(sorted.len() - 1) / 2] {
        0 => fallback,
        m => m,
    }
}

fn fmt_dur(ns: u64) -> String {
    let ms = ns / 1_000_000;
    if ms < 1000 {
        return format!("{ms}ms");
    }
    let s = ms / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        _ => format!("{}h{:02}m{:02}s", s / 3600, s % 3600 / 60, s % 60),
    }
}

/// Running state of one daemon run.
struct Run {
    /// The boot line's time; `None` for the implicit run of heartbeats before any boot line.
    start_ns: Option<u64>,
    heartbeats: u64,
    last_hb_ns: u64,
    last_seq: u64,
    /// Deltas observed in total; `deltas` holds a uniform sample of at most `MAX_DELTAS`.
    delta_count: u64,
    deltas: Vec<u64>,
    /// Interval estimated from the deltas so far.
    interval_ns: u64,
    rng: u64,
    /// Deltas that exceeded 2.5x the interval estimate when seen; confirmed at the run's end.
    candidates: Vec<(u64, u64)>,
    /// Sequence anomalies, final as soon as seen.
    events: Vec<CoverageGap>,
    /// Pending findings that did not fit.
    overflow: u64,
    /// Boot line to first heartbeat; the interval sample while fewer than 2 deltas exist.
    first_delta_ns: Option<u64>,
}

impl Run {
    fn new(start_ns: Option<u64>) -> Self {
        Self {
            start_ns,
            heartbeats: 0,
            last_hb_ns: 0,
            last_seq: 0,
            delta_count: 0,
            deltas: Vec::new(),
            interval_ns: DEFAULT_INTERVAL_NS,
            rng: 0x9E37_79B9_7F4A_7C15,
            candidates: Vec::new(),
            events: Vec::new(),
            overflow: 0,
            first_delta_ns: None,
        }
    }

    /// Interval to assume while the run has fewer than 2 deltas.
    fn fallback(&self) -> u64 {
        self.first_delta_ns.unwrap_or(DEFAULT_INTERVAL_NS)
    }

    fn next_random(&mut self) -> u64 {
        // xorshift64: deterministic, so the same log always yields the same report.
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    fn add_candidate(&mut self, start: u64, end: u64) {
        if self.candidates.len() < MAX_PENDING {
            self.candidates.push((start, end));
        } else {
            self.overflow += 1;
        }
    }

    fn add_event(&mut self, gap: CoverageGap) {
        if self.events.len() < MAX_PENDING {
            self.events.push(gap);
        } else {
            self.overflow += 1;
        }
    }

    /// A delta between two consecutive heartbeats with consecutive `seq`.
    fn add_delta(&mut self, start: u64, end: u64) {
        let delta = end - start;
        self.delta_count += 1;
        if self.deltas.len() < MAX_DELTAS {
            self.deltas.push(delta);
        } else {
            let j = self.next_random() % self.delta_count;
            if let Some(slot) = self.deltas.get_mut(j as usize) {
                *slot = delta;
            }
        }
        if self.delta_count <= 8 || self.delta_count.is_multiple_of(64) {
            self.interval_ns = interval_of(&self.deltas, self.fallback());
        }
        if is_gap(delta, self.interval_ns) {
            self.add_candidate(start, end);
        }
    }

    fn heartbeat(&mut self, hb: &Heartbeat) {
        let ts = hb.timestamp_ns;
        if self.heartbeats == 0 {
            if let Some(boot) = self.start_ns.filter(|&boot| ts > boot) {
                // Always a candidate: whether it is a gap depends on the interval the run
                // turns out to have; with no deltas the delta is its own interval sample.
                self.add_candidate(boot, ts);
                self.first_delta_ns = Some(ts - boot);
                self.interval_ns = ts - boot;
            }
        } else {
            let prev = self.last_seq;
            let expected = prev.saturating_add(1);
            if hb.beat == expected {
                if ts > self.last_hb_ns {
                    self.add_delta(self.last_hb_ns, ts);
                }
            } else if hb.beat > expected {
                let missing = hb.beat - expected;
                self.add_event(CoverageGap {
                    kind: KIND_SEQ_JUMP.to_owned(),
                    start_ns: self.last_hb_ns,
                    end_ns: ts.max(self.last_hb_ns),
                    detail: format!(
                        "{missing} heartbeat{} missing (seq {prev} -> {}); records may have been lost",
                        if missing == 1 { "" } else { "s" },
                        hb.beat
                    ),
                });
            } else {
                self.add_event(CoverageGap {
                    kind: KIND_SEQ_RESET.to_owned(),
                    start_ns: self.last_hb_ns,
                    end_ns: ts.max(self.last_hb_ns),
                    detail: format!(
                        "seq went from {prev} to {}; file truncated/replaced or restart without boot line",
                        hb.beat
                    ),
                });
            }
        }
        self.heartbeats += 1;
        self.last_seq = hb.beat;
        self.last_hb_ns = ts;
    }
}

/// Streaming coverage analysis; feed lines in log order, then [`CoverageTracker::finish`].
#[derive(Default)]
pub struct CoverageTracker {
    run: Option<Run>,
    /// Newest timestamp of any line seen: where a run still open at the end of the log ends.
    last_seen_ns: u64,
    heartbeats: u64,
    gaps: Vec<CoverageGap>,
    gaps_total: u64,
}

impl CoverageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Notes the timestamp of a record (or any other timestamped line).
    pub fn observe(&mut self, ts: u64) {
        self.last_seen_ns = self.last_seen_ns.max(ts);
    }

    /// A daemon start. A run that is still open ended without a shutdown marker, at the newest
    /// timestamp seen before this start.
    pub fn boot(&mut self, ts: u64) {
        self.end_run(self.last_seen_ns.min(ts));
        self.observe(ts);
        self.run = Some(Run::new(Some(ts)));
    }

    /// A clean daemon stop.
    pub fn shutdown(&mut self, ts: u64) {
        self.end_run(ts);
        self.observe(ts);
    }

    pub fn heartbeat(&mut self, hb: &Heartbeat) {
        self.observe(hb.timestamp_ns);
        self.heartbeats += 1;
        self.run.get_or_insert_with(|| Run::new(None)).heartbeat(hb);
    }

    /// Confirms the pending findings of the current run, whose last timestamp is `end_ns`.
    fn end_run(&mut self, end_ns: u64) {
        let Some(run) = self.run.take() else { return };
        if run.heartbeats == 0 {
            return;
        }
        let interval = interval_of(&run.deltas, run.fallback());
        let mut found = run.events;
        for &(start, end) in &run.candidates {
            if is_gap(end - start, interval) {
                found.push(silence(start, end, interval));
            }
        }
        if end_ns > run.last_hb_ns && is_gap(end_ns - run.last_hb_ns, interval) {
            found.push(silence(run.last_hb_ns, end_ns, interval));
        }
        found.sort_by_key(|g| (g.start_ns, g.end_ns));
        self.gaps_total += found.len() as u64 + run.overflow;
        let room = MAX_GAPS_KEPT.saturating_sub(self.gaps.len());
        self.gaps.extend(found.into_iter().take(room));
    }

    /// Ends the open run at the newest timestamp seen and returns the result.
    pub fn finish(mut self) -> Coverage {
        self.end_run(self.last_seen_ns);
        Coverage {
            heartbeats: self.heartbeats,
            gaps: self.gaps,
            gaps_total: self.gaps_total,
        }
    }
}

fn silence(start: u64, end: u64, interval: u64) -> CoverageGap {
    CoverageGap {
        kind: KIND_GAP.to_owned(),
        start_ns: start,
        end_ns: end,
        detail: format!(
            "no heartbeat for {} (expected every {})",
            fmt_dur(end - start),
            fmt_dur(interval)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1_000_000_000;

    fn hb(ts: u64, beat: u64) -> Heartbeat {
        Heartbeat {
            timestamp_ns: ts,
            beat,
        }
    }

    #[test]
    fn consecutive_beats_have_no_gaps() {
        let mut c = CoverageTracker::new();
        c.boot(0);
        for i in 1..=10 {
            c.heartbeat(&hb(i * 10 * SEC, i));
        }
        c.shutdown(100 * SEC);
        let cov = c.finish();
        assert_eq!(cov.heartbeats, 10);
        assert_eq!(cov.gaps_total, 0);
        assert!(cov.gaps.is_empty(), "{:?}", cov.gaps);
    }

    #[test]
    fn long_silence_between_beats_is_a_heartbeat_gap() {
        let mut c = CoverageTracker::new();
        c.boot(0);
        for i in 1..=5 {
            c.heartbeat(&hb(i * 10 * SEC, i));
        }
        c.heartbeat(&hb(100 * SEC, 6));
        c.heartbeat(&hb(110 * SEC, 7));
        c.shutdown(120 * SEC);
        let cov = c.finish();
        assert_eq!(cov.gaps_total, 1);
        let g = &cov.gaps[0];
        assert_eq!(
            (g.kind.as_str(), g.start_ns, g.end_ns),
            (KIND_GAP, 50 * SEC, 100 * SEC)
        );
        assert_eq!(g.detail, "no heartbeat for 50s (expected every 10s)");
    }

    #[test]
    fn silence_before_shutdown_is_a_heartbeat_gap() {
        let mut c = CoverageTracker::new();
        c.boot(0);
        for i in 1..=3 {
            c.heartbeat(&hb(i * 10 * SEC, i));
        }
        c.shutdown(100 * SEC);
        let cov = c.finish();
        assert_eq!(cov.gaps_total, 1);
        let g = &cov.gaps[0];
        assert_eq!(
            (g.kind.as_str(), g.start_ns, g.end_ns),
            (KIND_GAP, 30 * SEC, 100 * SEC)
        );
        assert_eq!(g.detail, "no heartbeat for 1m10s (expected every 10s)");
    }

    #[test]
    fn skipped_beat_is_a_seq_jump() {
        let mut c = CoverageTracker::new();
        c.boot(0);
        c.heartbeat(&hb(10 * SEC, 1));
        c.heartbeat(&hb(20 * SEC, 2));
        c.heartbeat(&hb(40 * SEC, 4));
        c.shutdown(50 * SEC);
        let cov = c.finish();
        assert_eq!(cov.gaps_total, 1, "{:?}", cov.gaps);
        let g = &cov.gaps[0];
        assert_eq!(
            (g.kind.as_str(), g.start_ns, g.end_ns),
            (KIND_SEQ_JUMP, 20 * SEC, 40 * SEC)
        );
        assert!(
            g.detail.starts_with("1 heartbeat missing (seq 2 -> 4)"),
            "{}",
            g.detail
        );
    }

    #[test]
    fn backwards_beat_is_a_seq_reset() {
        let mut c = CoverageTracker::new();
        c.boot(0);
        c.heartbeat(&hb(10 * SEC, 5));
        c.heartbeat(&hb(20 * SEC, 1));
        c.shutdown(30 * SEC);
        let cov = c.finish();
        assert_eq!(cov.gaps_total, 1, "{:?}", cov.gaps);
        let g = &cov.gaps[0];
        assert_eq!(
            (g.kind.as_str(), g.start_ns, g.end_ns),
            (KIND_SEQ_RESET, 10 * SEC, 20 * SEC)
        );
        assert!(
            g.detail.starts_with("seq went from 5 to 1;"),
            "{}",
            g.detail
        );
    }
}
