//! Loading the history of the current system boot from a log directory: the part of the log
//! that precedes what a followed log delivers live (`eyelid-top` fills its tabs with it and
//! runs its reports, timelines and summary over it). A daemon restart within one boot does not
//! end it: the newest daemon run and every earlier run with the same kernel boot id are read.
//!
//! [`plan`] picks the segments, reading only the first frames of each; [`scan`] decodes them,
//! stopping at the [`Cutoff`] (where the live follow begins), so no frame is seen twice.

use std::fs::File;
use std::io;
use std::path::Path;

use eyelid_logfmt::body::Body;
use eyelid_logfmt::follow::ReplayStart;
use eyelid_logfmt::reader::{FrameReader, Item, SegmentTracker};
use eyelid_logfmt::segment::list_segments;

use crate::input::{self, Event, Flow, Source};

/// Where the live follow begins: the history ends right before this frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cutoff {
    pub segment: u64,
    /// Offset of the first live frame in `segment`.
    pub offset: u64,
}

impl Cutoff {
    /// The cutoff for a source whose first delivered frame is `start`; `None` when the file is
    /// not a named segment.
    pub fn from_replay(start: &ReplayStart) -> Option<Cutoff> {
        Some(Cutoff {
            segment: start.segment?,
            offset: start.offset,
        })
    }
}

/// The segments to read, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunPlan {
    pub sources: Vec<Source>,
    /// Bytes each source contributes (the cutoff segment only up to the cutoff); parallel to
    /// `sources`.
    pub sizes: Vec<u64>,
    /// Time of the oldest planned `Boot`: the start of the first daemon run of this system
    /// boot the plan reaches.
    pub run_start_ns: Option<u64>,
    /// Daemon runs the plan starts (`Boot` frames among its segment heads).
    pub runs: usize,
    /// Sum of `sizes`.
    pub total_bytes: u64,
    /// The plan may not reach back to the start of the system boot: older segments were left
    /// out (byte budget), a segment's head was damaged so a run boundary is unknown, or the
    /// segment holding a run's `Boot` is gone so its boot cannot be told.
    pub truncated: bool,
}

/// Lets a scan be cancelled and report its progress.
pub trait ScanCtl {
    fn cancelled(&self) -> bool;
    /// Bytes of the plan processed so far (never above `total_bytes`).
    fn progress(&mut self, done_bytes: u64);
}

/// How a scan ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEnd {
    Completed,
    Cancelled,
}

/// Smallest progress step reported while scanning one segment.
const PROGRESS_STEP: u64 = 64 * 1024;

/// What the first two frames of a segment say about where its run starts.
enum Head {
    /// A `Boot` is among them (it is always the frame right after the `SegmentStart`): its
    /// time and kernel boot id.
    Boot { ts: u64, boot_id: Option<String> },
    /// Two clean frames and no `Boot`: the segment continues a run.
    Continues,
    /// An anomaly or read error among the head frames: whether a `Boot` was damaged is unknown.
    Unknown,
}

fn head_of(file: &File) -> Head {
    let mut frames = 0;
    for item in FrameReader::new(file) {
        match item {
            Ok(Item::Frame(f)) => {
                if let Body::Boot(b) = &f.body {
                    return Head::Boot {
                        ts: b.timestamp_ns,
                        boot_id: b.boot_id.clone(),
                    };
                }
                frames += 1;
                if frames == 2 {
                    return Head::Continues;
                }
            }
            Ok(Item::Anomaly(_)) | Err(_) => return Head::Unknown,
        }
    }
    // Fewer than two frames: a file that is empty or just created continues the run.
    Head::Continues
}

/// The segments of the current system boot in `dir`, up to and including the cutoff segment.
///
/// Segments are walked newest to oldest, reading only their first frames. A segment that
/// starts a daemon run (a `Boot` right after its `SegmentStart`) ends the walk unless its
/// kernel boot id is known and the same as the newest run's: a restart or reload of the
/// daemon continues the walk, a system boot (or a `Boot` without a boot id) stops it. The
/// segments between two runs are kept only once the older run's `Boot` shows they belong to
/// this boot. With `max_bytes`, the oldest segments beyond the budget are dropped
/// (`truncated`); the newest segment is always kept. Segments that vanish meanwhile are
/// skipped.
pub fn plan(dir: &Path, cutoff: &Cutoff, max_bytes: Option<u64>) -> io::Result<RunPlan> {
    let mut picked: Vec<(Source, u64)> = Vec::new();
    let mut total = 0u64;
    // Leading entries of `picked` (and their bytes) known to belong to this boot; the rest
    // belong to a run whose `Boot` has not been reached yet.
    let mut confirmed = 0usize;
    let mut confirmed_total = 0u64;
    // The newest run's boot id, once its `Boot` was seen.
    let mut boot: Option<Option<String>> = None;
    let mut run_start_ns = None;
    let mut runs = 0usize;
    let mut truncated = false;
    for (index, path) in list_segments(dir)?
        .into_iter()
        .rev()
        .filter(|(i, _)| *i <= cutoff.segment)
    {
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let len = file.metadata()?.len();
        let bytes = if index == cutoff.segment {
            len.min(cutoff.offset)
        } else {
            len
        };
        if let Some(max) = max_bytes {
            if !picked.is_empty() && total.saturating_add(bytes) > max {
                truncated = true;
                break;
            }
        }
        let head = head_of(&file);
        let source = Source::File {
            path,
            segment: Some(index),
        };
        match head {
            Head::Boot { ts, boot_id } => {
                let same_boot = match &boot {
                    None => true,
                    Some(newest) => newest.is_some() && *newest == boot_id,
                };
                if !same_boot {
                    // An earlier system boot: the segments since the last planned `Boot`
                    // continue its run.
                    picked.truncate(confirmed);
                    total = confirmed_total;
                    break;
                }
                picked.push((source, bytes));
                total += bytes;
                confirmed = picked.len();
                confirmed_total = total;
                run_start_ns = Some(ts);
                runs += 1;
                let known = boot_id.is_some();
                boot.get_or_insert(boot_id);
                if !known {
                    break;
                }
            }
            Head::Continues => {
                picked.push((source, bytes));
                total += bytes;
            }
            // The run's start cannot be told from here; older segments may belong to an
            // earlier run, so the walk stops and the plan is marked `truncated`.
            Head::Unknown => {
                picked.push((source, bytes));
                total += bytes;
                truncated = true;
                break;
            }
        }
    }
    if boot.is_some() && picked.len() > confirmed {
        // Segments older than the oldest planned `Boot` whose own run start was not reached
        // (retired, damaged, or cut by the budget): they may come from an earlier system boot.
        picked.truncate(confirmed);
        total = confirmed_total;
        truncated = true;
    }
    picked.reverse();
    let (sources, sizes) = picked.into_iter().unzip();
    Ok(RunPlan {
        sources,
        sizes,
        run_start_ns,
        runs,
        total_bytes: total,
        truncated,
    })
}

/// Hands every item of the plan's segments to `on`, in order; in the cutoff segment only the
/// frames (and anomalies) that start before `cutoff.offset`. A segment retired meanwhile is
/// skipped. `on` also gets the segment the item was read from: the segment of its file,
/// taken over by each `SegmentStart` frame, never carried from the previous file.
pub fn scan(
    plan: &RunPlan,
    cutoff: &Cutoff,
    ctl: &mut dyn ScanCtl,
    on: &mut dyn FnMut(&Item, Option<u64>),
) -> io::Result<ScanEnd> {
    let mut next = 0usize;
    let mut base = 0u64;
    let mut cancelled = false;
    let mut reported = 0u64;
    let mut segments = SegmentTracker::default();
    ctl.progress(0);
    input::scan_events(&plan.sources, &[], &mut |source, event| {
        let is_cutoff =
            matches!(source, Source::File { segment: Some(s), .. } if *s == cutoff.segment);
        let size = plan.sizes.get(next).copied().unwrap_or(0);
        match event {
            Event::Begin => {
                segments = SegmentTracker::new(match source {
                    Source::File { segment, .. } => *segment,
                    Source::Stdin => None,
                });
            }
            Event::Vanished | Event::End => {
                base += size;
                next += 1;
                reported = base.min(plan.total_bytes);
                ctl.progress(reported);
            }
            Event::Item(item) => {
                if ctl.cancelled() {
                    cancelled = true;
                    return Ok(Flow::Stop);
                }
                let offset = match item {
                    Item::Frame(f) => f.offset,
                    Item::Anomaly(a) => a.offset(),
                };
                if is_cutoff && offset >= cutoff.offset {
                    return Ok(Flow::Stop);
                }
                segments.observe(item);
                on(item, segments.current());
                let done = (base + offset.min(size)).min(plan.total_bytes);
                if done >= reported + PROGRESS_STEP {
                    reported = done;
                    ctl.progress(done);
                }
            }
        }
        Ok(Flow::Continue)
    })?;
    if !cancelled {
        ctl.progress(plan.total_bytes);
    }
    Ok(if cancelled {
        ScanEnd::Cancelled
    } else {
        ScanEnd::Completed
    })
}

#[cfg(test)]
mod tests;
