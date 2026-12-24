//! `eyelid-log verify`: checks chains, seals and segment history, one line per run.

use std::io::{self, Read, Write};
use std::path::Path;

use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{Anomaly, SealCheck};
use eyelid_logfmt::history::{HistoryAnomaly, HistoryVerifier, RunSealing};
use eyelid_logfmt::reader::Item;
use eyelid_logfmt::seal::Seed;
use eyelid_logfmt::segment::list_segments;

use crate::input::{self, Event, Flow, Source};
use eyelid_common::util::format_utc;

/// Reads a seed from `path` (`-` = stdin): 64 hex characters, whitespace trimmed.
pub fn read_seed(path: &str) -> Result<Seed, String> {
    let mut text = String::new();
    if path == "-" {
        io::stdin()
            .lock()
            .read_to_string(&mut text)
            .map_err(|e| format!("cannot read key from stdin: {e}"))?;
    } else {
        text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read key file {path}: {e}"))?;
    }
    Seed::from_hex(&text)
        .ok_or_else(|| format!("key {path} is not a seed (expected 64 hex characters)"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// Always fails the verification.
    Error,
    /// Unclean stops, unsealed runs, live torn tails: a warning, failing only with `--strict`.
    Strict,
    /// Informational; never fails.
    Warning,
}

struct Finding {
    text: String,
    severity: Severity,
}

/// Collects findings from the decoded items.
#[derive(Default)]
struct Observer {
    findings: Vec<Finding>,
    /// Index of a `TruncatedTail` finding that may turn out to be an unclean stop.
    pending_trunc: Option<usize>,
    anomalies: u64,
    /// Number of files begun so far; the current one is `files`.
    files: u64,
    prev_file_segment: Option<u64>,
    file_segment: Option<u64>,
    /// `prev.segment` of the current file's `SegmentStart`.
    start_prev: Option<u64>,
    /// File number of the last `Boot`.
    last_boot_file: Option<u64>,
    /// Per `Boot`, in order: does its run follow the previous file without missing segments?
    boots_contiguous: Vec<bool>,
}

impl Observer {
    fn push(&mut self, text: String, severity: Severity) -> usize {
        self.findings.push(Finding { text, severity });
        self.findings.len() - 1
    }

    fn begin_file(&mut self, segment: Option<u64>) {
        self.files += 1;
        self.prev_file_segment = self.file_segment;
        self.file_segment = segment;
        self.start_prev = None;
    }

    /// `newest`: the source is the last one, which the daemon may still be writing, so a torn
    /// tail there is a live write rather than damage.
    fn anomaly(&mut self, source: &Source, a: &Anomaly, newest: bool) {
        self.anomalies += 1;
        let live_tail = newest && matches!(a, Anomaly::TruncatedTail { .. });
        let idx = self.push(
            format!("{}:{} {a}", input::label(source), a.offset()),
            if live_tail {
                Severity::Strict
            } else {
                Severity::Error
            },
        );
        self.pending_trunc = matches!(a, Anomaly::TruncatedTail { .. }).then_some(idx);
    }

    fn frame(&mut self, source: &Source, offset: u64, body: &Body, seal: SealCheck) {
        // A torn tail directly followed by a new run is an unclean stop, not tampering.
        match (body, self.pending_trunc) {
            (Body::SegmentStart(_), Some(_)) => {}
            (Body::Boot(_), Some(i)) => {
                self.findings[i].severity = Severity::Strict;
                self.pending_trunc = None;
            }
            _ => self.pending_trunc = None,
        }
        if let Body::SegmentStart(s) = body {
            self.start_prev = s.prev.as_ref().map(|p| p.segment);
        }
        if matches!(body, Body::Boot(_)) {
            let contiguous = self.last_boot_file == Some(self.files)
                || match (self.prev_file_segment, self.start_prev) {
                    (Some(prev_file), Some(start_prev)) => prev_file == start_prev,
                    _ => true,
                };
            self.boots_contiguous.push(contiguous);
            self.last_boot_file = Some(self.files);
        }
        let loc = || format!("{}:{offset}", input::label(source));
        match seal {
            SealCheck::Invalid { epoch } => {
                self.push(
                    format!("{} seal invalid (epoch {epoch})", loc()),
                    Severity::Error,
                );
            }
            SealCheck::Late {
                epoch,
                frames_epoch,
            } => {
                self.push(
                    format!(
                        "{} seal late (epoch {epoch}, frames from epoch {frames_epoch})",
                        loc()
                    ),
                    Severity::Error,
                );
            }
            _ => {}
        }
    }
}

/// `1h 5m 3s`-style rendering of a span in nanoseconds.
fn format_span(ns: u64) -> String {
    let s = ns / 1_000_000_000;
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, s) => format!("{s}s"),
        (0, m, s) => format!("{m}m {s}s"),
        (h, m, s) => format!("{h}h {m}m {s}s"),
    }
}

fn history_text(a: &HistoryAnomaly) -> String {
    match a {
        HistoryAnomaly::HistoryBreak { segment } => {
            format!("history break at segment {segment}: it does not continue the previous segment")
        }
        HistoryAnomaly::MissingSegment { index } => {
            format!("segment {index} is missing and no retire record accounts for it")
        }
        HistoryAnomaly::DuplicateSegment { index } => format!("segment {index} appears twice"),
        HistoryAnomaly::UnaccountedStart { segment } => format!(
            "history begins at segment {segment}, earlier segments unaccounted for"
        ),
        HistoryAnomaly::SegmentRollback { segment, prev_segment } => format!(
            "run in segment {segment} claims previous segment {prev_segment}: segment numbering went backwards"
        ),
        HistoryAnomaly::MisplacedBoot { segment } => {
            format!("segment {segment} holds a run start that does not follow a segment start or a finished run")
        }
        HistoryAnomaly::FrameAfterEnd { segment } => {
            format!("segment {segment} has frames after its segment end")
        }
        HistoryAnomaly::BadRetire { segment, retired } => format!(
            "segment {segment} retires segment {retired}, which cannot have been retired then"
        ),
        HistoryAnomaly::UncleanStop { segment } => {
            format!("segment {segment} ended without a shutdown or segment end before a new run (unclean stop)")
        }
    }
}

/// Verifies `sources` in order and writes the report to `out`. Returns the exit code:
/// 0 clean, 1 anomalies (or, with `strict`, unsealed runs and unclean stops). `seeds` may
/// hold several seeds when the log spans re-keys; a run verifies if any seed matches its
/// fingerprint (see [`input::scan_events`]).
pub fn run(
    sources: &[Source],
    seeds: &[Seed],
    strict: bool,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let mut history = HistoryVerifier::new(!seeds.is_empty());
    let mut obs = Observer::default();
    let mut items_in_file = 0u64;
    // Sources passed so far, including vanished ones.
    let mut position = 0usize;
    // The "empty segment" finding of the previous file: `(finding, segment index)`.
    let mut empty_prev: Option<(usize, u64)> = None;
    // The same, handed to the current file to judge against its `SegmentStart`.
    let mut empty_check: Option<(usize, u64)> = None;
    input::scan_events(sources, seeds, &mut |source, event| {
        match event {
            Event::Vanished => {
                position += 1;
                empty_prev = None;
                if let Source::File {
                    segment: Some(index),
                    ..
                } = source
                {
                    history.note_vanished(*index);
                }
                obs.push(
                    format!("{}: retired during scan", input::label(source)),
                    Severity::Strict,
                );
            }
            Event::Begin => {
                position += 1;
                items_in_file = 0;
                empty_check = empty_prev.take();
                let segment = match source {
                    Source::Stdin => {
                        history.begin_file(Path::new("-"), None);
                        None
                    }
                    Source::File { path, segment } => {
                        history.begin_file(path, *segment);
                        *segment
                    }
                };
                obs.begin_file(segment);
            }
            Event::Item(item) => {
                items_in_file += 1;
                history.observe(item);
                // An empty segment directly followed by a start that could not read it is a
                // crash between creating the file and writing its start: an unclean stop.
                if let (Item::Frame(f), Some((finding, index))) = (item, empty_check.take()) {
                    if let Body::SegmentStart(s) = &f.body {
                        if s.prev.is_none() && s.prev_unreadable && s.segment == index + 1 {
                            obs.findings[finding].severity = Severity::Strict;
                            obs.anomalies = obs.anomalies.saturating_sub(1);
                        }
                    }
                }
                match item {
                    Item::Anomaly(a) => obs.anomaly(source, a, position == sources.len()),
                    Item::Frame(f) => obs.frame(source, f.offset, &f.body, f.seal),
                }
            }
            Event::End => {
                if items_in_file == 0 {
                    obs.anomalies += 1;
                    let finding = obs.push(
                        format!("{}: empty segment", input::label(source)),
                        Severity::Error,
                    );
                    if let Source::File {
                        segment: Some(index),
                        ..
                    } = source
                    {
                        empty_prev = Some((finding, *index));
                    }
                }
                empty_check = None;
                history.end_file();
            }
        }
        Ok(Flow::Continue)
    })?;
    // Segments the daemon created after the directories were listed.
    let mut listed: Vec<(&Path, u64)> = Vec::new();
    for source in sources {
        if let Source::File {
            path,
            segment: Some(index),
        } = source
        {
            if let Some(dir) = path.parent() {
                match listed.iter_mut().find(|(d, _)| *d == dir) {
                    Some((_, last)) => *last = (*last).max(*index),
                    None => listed.push((dir, *index)),
                }
            }
        }
    }
    for (dir, last) in listed {
        if let Ok(now) = list_segments(dir) {
            for (index, _) in now {
                if index > last {
                    history.note_appeared(index);
                }
            }
        }
    }
    let report = history.finish();

    if seeds.is_empty() {
        writeln!(out, "seals not checked (no --key-file)")?;
    }
    let mut frames = 0u64;
    let mut prev_run: Option<u64> = None;
    let mut prev_fingerprint: Option<[u8; 16]> = None;
    let newest_run = report.runs.len().checked_sub(1);
    let mut run_findings = Vec::new();
    // Runs before the first `Boot` have no entry in `boots_contiguous`.
    let pre_runs = report.runs.len().saturating_sub(obs.boots_contiguous.len());
    for (i, r) in report.runs.iter().enumerate() {
        let contiguous = i
            .checked_sub(pre_runs)
            .and_then(|b| obs.boots_contiguous.get(b))
            .copied()
            .unwrap_or(true);
        let n = r.run.map_or("?".to_string(), |n| n.to_string());
        let sealed = match r.sealing {
            RunSealing::Sealed => "yes",
            RunSealing::Unsealed => "no",
            RunSealing::KeyMismatch => "key-mismatch",
            RunSealing::NotChecked => "not-checked",
        };
        let short = r
            .boot_id
            .as_deref()
            .map_or("-".to_string(), |id| id.chars().take(8).collect());
        let last = r.last_sealed_seq.map_or("-".to_string(), |s| s.to_string());
        writeln!(
            out,
            "run {n} {} boot_id {short} frames {} sealed {sealed} last_sealed_seq {last} unsealed_tail {} anomalies {}",
            format_utc(r.boot_ts),
            r.frames,
            r.unsealed_tail,
            r.anomalies,
        )?;
        frames += r.frames;
        match r.sealing {
            RunSealing::Unsealed => run_findings.push(Finding {
                text: format!("run {n} is unsealed"),
                severity: Severity::Strict,
            }),
            RunSealing::NotChecked => run_findings.push(Finding {
                text: format!("run {n} is sealed but its seals were not checked"),
                severity: Severity::Warning,
            }),
            RunSealing::KeyMismatch => run_findings.push(Finding {
                text: format!("run {n} was sealed with a seed that none of the key files hold"),
                severity: Severity::Error,
            }),
            RunSealing::Sealed => {}
        }
        if r.stripped_seals > 0 {
            run_findings.push(Finding {
                text: format!("run {n} has {} stripped seals", r.stripped_seals),
                severity: Severity::Error,
            });
        }
        if let (Some(seal_ts), Some(epoch_len_s)) = (r.last_seal_ts, r.epoch_len_s) {
            let span = r.last_frame_ts.saturating_sub(seal_ts);
            if span > 2 * u64::from(epoch_len_s) * 1_000_000_000 {
                run_findings.push(Finding {
                    text: format!("run {n}: unsealed tail spans {}", format_span(span)),
                    // The newest run may still be writing; its next seal is not due yet.
                    severity: if Some(i) == newest_run {
                        Severity::Warning
                    } else {
                        Severity::Error
                    },
                });
            }
        }
        // A re-key restarts the run counter. Unsealed runs in between say nothing about it.
        if let (Some(cur), Some(prev)) = (r.fingerprint, prev_fingerprint) {
            if cur != prev {
                prev_run = None;
            }
        }
        if r.fingerprint.is_some() {
            prev_fingerprint = r.fingerprint;
        }
        if let Some(cur) = r.run {
            if let Some(prev) = prev_run {
                // Retention deletes whole old runs; missing segments are judged by history.
                if contiguous && cur != prev + 1 {
                    run_findings.push(Finding {
                        text: format!("run counter gap: run {prev} is followed by run {cur}"),
                        severity: Severity::Error,
                    });
                }
            }
            prev_run = Some(cur);
        }
    }

    let mut findings = std::mem::take(&mut obs.findings);
    findings.extend(run_findings);
    findings.extend(report.anomalies.iter().map(|a| Finding {
        text: history_text(a),
        severity: if matches!(a, HistoryAnomaly::UncleanStop { .. }) {
            Severity::Strict
        } else {
            Severity::Error
        },
    }));

    let (mut errors, mut warnings) = (0u64, 0u64);
    for f in &findings {
        let fatal = match f.severity {
            Severity::Error => true,
            Severity::Strict => strict,
            Severity::Warning => false,
        };
        if fatal {
            errors += 1;
            writeln!(out, "{}", f.text)?;
        } else {
            warnings += 1;
            writeln!(out, "{} (warning)", f.text)?;
        }
    }
    let code = i32::from(errors > 0);
    writeln!(
        out,
        "total runs {} frames {frames} decoder_anomalies {} errors {errors} warnings {warnings} result {}",
        report.runs.len(),
        obs.anomalies,
        if code == 0 { "ok" } else { "failed" },
    )?;
    Ok(code)
}

#[cfg(test)]
mod tests;
