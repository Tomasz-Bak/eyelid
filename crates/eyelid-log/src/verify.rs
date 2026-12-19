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
mod tests {
    use super::*;
    use eyelid_logfmt::body::{
        Boot, Heartbeat, Notice, NoticeLevel, PrevSegment, Retire, RetireReason, SealInfo,
        SegmentEnd, SegmentStart, Shutdown,
    };
    use eyelid_logfmt::encoder::FrameEncoder;
    use eyelid_logfmt::seal::SealKey;
    use eyelid_logfmt::segment::segment_name;
    use std::path::PathBuf;

    const SEED_HEX: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    const OTHER_HEX: &str = "ff02030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn tmpdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("eyelid-log-verify-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn seed(hex: &str) -> Seed {
        Seed::from_hex(hex).unwrap()
    }

    /// Writes segment `index` holding one run (`run`), sealed with the fixture seed when
    /// `sealed`. Returns the encoder state for the next segment's `prev`.
    fn write_run(
        dir: &Path,
        index: u64,
        prev: Option<([u8; 16], u64)>,
        run: u64,
        sealed: bool,
        retire: Option<u64>,
    ) -> ([u8; 16], u64) {
        write_run_full(dir, index, prev, run, SEED_HEX, sealed, sealed, retire)
    }

    /// Like [`write_run`], with the seed chosen and the key (`keyed`: seals written) separate
    /// from the `Boot`'s seal declaration (`declared`).
    #[allow(clippy::too_many_arguments)]
    fn write_run_full(
        dir: &Path,
        index: u64,
        prev: Option<([u8; 16], u64)>,
        run: u64,
        seed_hex: &str,
        keyed: bool,
        declared: bool,
        retire: Option<u64>,
    ) -> ([u8; 16], u64) {
        let s = seed(seed_hex);
        let mut enc = FrameEncoder::new(keyed.then(|| SealKey::from_seed(&s)));
        let ts = index * 1000;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: ts,
            segment: index,
            prev: prev.map(|(link, seq)| PrevSegment {
                segment: index - 1,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: ts + 1,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: Some("01234567-89ab-cdef-0123-456789abcdef".into()),
            boot_time_ns: None,
            seal: declared.then(|| SealInfo {
                run,
                prev_segment: index - 1,
                epoch_len_s: 900,
                epoch_start_ns: 0,
                fingerprint: s.fingerprint(),
            }),
        })));
        if let Some(segment) = retire {
            bytes.extend_from_slice(enc.encode(&Body::Retire(Retire {
                timestamp_ns: ts + 1,
                segment,
                bytes: 100,
                last_ts: 1,
                reason: RetireReason::RetainBytes,
            })));
        }
        for beat in 1..=2 {
            bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
                timestamp_ns: ts + 1 + beat,
                beat,
            })));
        }
        bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
            timestamp_ns: ts + 10,
            boot_id: None,
        })));
        std::fs::write(dir.join(segment_name(index)), bytes).unwrap();
        enc.state()
    }

    /// Three consecutive runs, one per segment.
    fn three_runs(dir: &Path, sealed: bool) {
        let p1 = write_run(dir, 1, None, 1, sealed, None);
        let p2 = write_run(dir, 2, Some(p1), 2, sealed, None);
        write_run(dir, 3, Some(p2), 3, sealed, None);
    }

    fn verify(dir: &Path, keys: &[&str], strict: bool) -> (i32, String) {
        let sources = input::expand(&[dir.display().to_string()]).unwrap();
        let mut out = Vec::new();
        let seeds: Vec<Seed> = keys.iter().map(|k| seed(k)).collect();
        let code = run(&sources, &seeds, strict, &mut out).unwrap();
        (code, String::from_utf8(out).unwrap())
    }

    #[test]
    fn clean_sealed_log_verifies() {
        let d = tmpdir("clean");
        three_runs(&d, true);
        let (code, out) = verify(&d, &[SEED_HEX], true);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("run 1 "), "{out}");
        assert!(out.contains("boot_id 01234567 "), "{out}");
        assert!(
            out.contains("sealed yes last_sealed_seq 4 unsealed_tail 0 anomalies 0"),
            "{out}"
        );
        assert!(out.contains("result ok"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn without_key_seals_are_not_checked() {
        let d = tmpdir("nokey");
        three_runs(&d, true);
        let (code, out) = verify(&d, &[], false);
        assert_eq!(code, 0, "{out}");
        assert!(
            out.starts_with("seals not checked (no --key-file)"),
            "{out}"
        );
        assert!(out.contains("sealed not-checked"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn flipped_payload_byte_fails() {
        let d = tmpdir("flip");
        three_runs(&d, true);
        let path = d.join(segment_name(2));
        let mut bytes = std::fs::read(&path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        std::fs::write(&path, bytes).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains("segment 2") || out.contains(&segment_name(2)),
            "{out}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unsealed_run_passes_unless_strict() {
        let d = tmpdir("unsealed");
        three_runs(&d, false);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("sealed no"), "{out}");
        let (code, out) = verify(&d, &[SEED_HEX], true);
        assert_eq!(code, 1, "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn deleted_middle_segment_fails() {
        let d = tmpdir("gap");
        three_runs(&d, true);
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("segment 2 is missing"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn missing_run_between_continuous_segments_fails() {
        let d = tmpdir("rungap");
        let p1 = write_run(&d, 1, None, 1, true, None);
        write_run(&d, 2, Some(p1), 3, true, None);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains("run counter gap: run 1 is followed by run 3"),
            "{out}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn retired_oldest_run_is_not_a_run_gap_but_a_deleted_middle_one_is_missing() {
        // Retention removed the oldest segment; segment 2's prologue records it.
        let d = tmpdir("retired-oldest");
        let p1 = write_run(&d, 1, None, 1, true, None);
        let p2 = write_run(&d, 2, Some(p1), 2, true, Some(1));
        write_run(&d, 3, Some(p2), 3, true, None);
        std::fs::remove_file(d.join(segment_name(1))).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("run counter gap"), "{out}");
        assert!(!out.contains("is missing"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();

        // A gap between present segments is never retention, Retire or not.
        let d = tmpdir("retired-middle");
        let p1 = write_run(&d, 1, None, 1, true, None);
        let p2 = write_run(&d, 2, Some(p1), 2, true, None);
        write_run(&d, 3, Some(p2), 3, true, Some(2));
        std::fs::remove_file(d.join(segment_name(2))).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("segment 2 is missing"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn empty_segment_file_fails() {
        let d = tmpdir("empty");
        three_runs(&d, true);
        std::fs::write(d.join(segment_name(2)), b"").unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains(&format!(
                "{}: empty segment",
                d.join(segment_name(2)).display()
            )),
            "{out}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn empty_segment_before_an_unreadable_start_is_only_an_unclean_stop() {
        let d = tmpdir("empty-unreadable");
        write_run(&d, 1, None, 1, true, None);
        std::fs::write(d.join(segment_name(2)), b"").unwrap();
        let mut enc = FrameEncoder::new(None);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 3000,
            segment: 3,
            prev: None,
            prev_unreadable: true,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: 3001,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal: None,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
            timestamp_ns: 3002,
            boot_id: None,
        })));
        std::fs::write(d.join(segment_name(3)), bytes).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("empty segment (warning)"), "{out}");
        assert!(out.contains("decoder_anomalies 0 "), "{out}");
        let (code, out) = verify(&d, &[SEED_HEX], true);
        assert_eq!(code, 1, "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn seed_order_does_not_matter_for_a_bootless_pre_run_after_a_rekey() {
        let d = tmpdir("rekey-retention");
        // Segment 1 (old seed, run 1) is retired; segment 2 continues that run without a
        // `Boot`; segment 3 starts a run under the new seed.
        let old = seed(SEED_HEX);
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&old)));
        enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1000,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }));
        enc.encode(&Body::Boot(Boot {
            timestamp_ns: 1001,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal: Some(SealInfo {
                run: 1,
                prev_segment: 0,
                epoch_len_s: 900,
                epoch_start_ns: 0,
                fingerprint: old.fingerprint(),
            }),
        }));
        let (link, seq) = enc.state();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 2000,
            segment: 2,
            prev: Some(PrevSegment {
                segment: 1,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Retire(Retire {
            timestamp_ns: 2000,
            segment: 1,
            bytes: 100,
            last_ts: 1,
            reason: RetireReason::RetainBytes,
        })));
        for beat in 1..=2 {
            bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
                timestamp_ns: 2000 + beat,
                beat,
            })));
        }
        bytes.extend_from_slice(enc.encode(&Body::Shutdown(Shutdown {
            timestamp_ns: 2010,
            boot_id: None,
        })));
        std::fs::write(d.join(segment_name(2)), bytes).unwrap();
        write_run_full(&d, 3, Some(enc.state()), 1, OTHER_HEX, true, true, None);
        for keys in [[SEED_HEX, OTHER_HEX], [OTHER_HEX, SEED_HEX]] {
            let (code, out) = verify(&d, &keys, false);
            assert_eq!(code, 0, "{keys:?}: {out}");
            assert!(!out.contains("seal invalid"), "{keys:?}: {out}");
            assert!(!out.contains("key-mismatch"), "{keys:?}: {out}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unsealed_run_between_sealed_runs_does_not_hide_a_counter_gap() {
        let d = tmpdir("unsealed-between");
        let p1 = write_run(&d, 1, None, 1, true, None);
        let p2 = write_run(&d, 2, Some(p1), 2, false, None);
        write_run(&d, 3, Some(p2), 5, true, None);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains("run counter gap: run 1 is followed by run 5"),
            "{out}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rotation_during_the_scan_is_not_a_missing_segment() {
        let d = tmpdir("live-rotation");
        let mut enc = FrameEncoder::new(None);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1000,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: 1001,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal: None,
        })));
        bytes.extend_from_slice(enc.encode(&Body::SegmentEnd(SegmentEnd {
            timestamp_ns: 1002,
            next_segment: 2,
        })));
        std::fs::write(d.join(segment_name(1)), bytes).unwrap();
        let sources = input::expand(&[d.display().to_string()]).unwrap();
        // The daemon rotates after the listing.
        let (link, seq) = enc.state();
        let next = enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 2000,
            segment: 2,
            prev: Some(PrevSegment {
                segment: 1,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        }));
        std::fs::write(d.join(segment_name(2)), next).unwrap();
        let mut out = Vec::new();
        let code = run(&sources, &[], false, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains("is missing"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn wrong_seed_is_a_key_mismatch_failure() {
        let d = tmpdir("wrongseed");
        three_runs(&d, true);
        let (code, out) = verify(&d, &[OTHER_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("sealed key-mismatch"), "{out}");
        assert!(!out.contains("(warning)"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Runs 1 and 2 sealed with the old seed, run 1 again after a re-key.
    fn rekeyed(dir: &Path) {
        let p1 = write_run_full(dir, 1, None, 1, SEED_HEX, true, true, None);
        let p2 = write_run_full(dir, 2, Some(p1), 2, SEED_HEX, true, true, None);
        write_run_full(dir, 3, Some(p2), 1, OTHER_HEX, true, true, None);
    }

    #[test]
    fn two_key_files_verify_a_log_across_a_rekey() {
        let d = tmpdir("rekey");
        rekeyed(&d);
        // Either order: each run is checked with the seed matching its fingerprint.
        for keys in [[SEED_HEX, OTHER_HEX], [OTHER_HEX, SEED_HEX]] {
            let (code, out) = verify(&d, &keys, true);
            assert_eq!(code, 0, "{out}");
            assert!(!out.contains("key-mismatch"), "{out}");
            assert!(!out.contains("run counter gap"), "{out}");
        }
        // With only the old seed the re-keyed run cannot be verified.
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("sealed key-mismatch"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn run_counter_restarts_after_a_rekey_but_not_otherwise() {
        let d = tmpdir("rekey-counter");
        rekeyed(&d);
        let (_, out) = verify(&d, &[SEED_HEX, OTHER_HEX], false);
        assert!(!out.contains("run counter gap"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();

        // Same seed, counter going back: still a gap.
        let d = tmpdir("same-key-counter");
        let p1 = write_run(&d, 1, None, 2, true, None);
        write_run(&d, 2, Some(p1), 1, true, None);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(
            out.contains("run counter gap: run 2 is followed by run 1"),
            "{out}"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stripped_seals_fail_without_strict() {
        let d = tmpdir("stripped");
        // Boot declares a sealed run, but every seal was removed (and the keyless chain redone).
        write_run_full(&d, 1, None, 1, SEED_HEX, false, true, None);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("stripped seals"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Two sealed runs of epoch length 60 s each; `long[i]` makes run `i` end with an
    /// unsealed frame ten minutes after its last seal. Neither run ends with a `Shutdown` (a
    /// sealed frame would end the unsealed tail), so run 1 also reports an unclean stop.
    fn tail_runs(dir: &Path, long: [bool; 2]) {
        let s = seed(SEED_HEX);
        let mut prev: Option<([u8; 16], u64)> = None;
        for (i, long) in long.into_iter().enumerate() {
            let index = i as u64 + 1;
            let mut enc = FrameEncoder::new(Some(SealKey::from_seed(&s)));
            let ts = index * 1_000_000_000_000;
            let mut bytes = Vec::new();
            bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
                timestamp_ns: ts,
                segment: index,
                prev: prev.map(|(link, seq)| PrevSegment {
                    segment: index - 1,
                    link,
                    seq,
                    truncated: false,
                }),
                prev_unreadable: false,
            })));
            bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
                timestamp_ns: ts + 1,
                daemon_pid: 1,
                version: "t".into(),
                bpf: false,
                observe: false,
                boot_id: None,
                boot_time_ns: None,
                seal: Some(SealInfo {
                    run: index,
                    prev_segment: index - 1,
                    epoch_len_s: 60,
                    epoch_start_ns: 0,
                    fingerprint: s.fingerprint(),
                }),
            })));
            enc.ratchet_to((ts + 2) / 60_000_000_000);
            bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
                timestamp_ns: ts + 2,
                beat: 1,
            })));
            if long {
                bytes.extend_from_slice(enc.encode(&Body::Notice(Notice {
                    // Exactly 600 s after the heartbeat seal at `ts + 2`.
                    timestamp_ns: ts + 2 + 600_000_000_000,
                    level: NoticeLevel::Warning,
                    message: "late".into(),
                })));
            }
            prev = Some(enc.state());
            std::fs::write(dir.join(segment_name(index)), bytes).unwrap();
        }
    }

    #[test]
    fn long_unsealed_tail_is_an_error_except_in_the_newest_run() {
        let d = tmpdir("tail-short");
        tail_runs(&d, [false, false]);
        let (_, out) = verify(&d, &[SEED_HEX], false);
        assert!(!out.contains("unsealed tail spans"), "{out}");
        std::fs::remove_dir_all(&d).unwrap();

        // The newest run may still be writing: a warning.
        let d = tmpdir("tail-newest");
        tail_runs(&d, [false, true]);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert!(
            out.contains("run 2: unsealed tail spans 10m 0s (warning)"),
            "{out}"
        );
        assert_eq!(code, 0, "{out}");
        std::fs::remove_dir_all(&d).unwrap();

        // An older run cannot be: an error.
        let d = tmpdir("tail-older");
        tail_runs(&d, [true, false]);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert!(out.contains("run 1: unsealed tail spans 10m 0s"), "{out}");
        assert!(
            !out.contains("run 1: unsealed tail spans 10m 0s (warning)"),
            "{out}"
        );
        assert_eq!(code, 1, "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn torn_tail_of_the_newest_file_is_a_live_write_warning() {
        let d = tmpdir("torn-newest");
        write_run(&d, 1, None, 1, true, None);
        let path = d.join(segment_name(1));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes.truncate(bytes.len() - 20);
        std::fs::write(&path, bytes).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("(warning)"), "{out}");
        let (code, _) = verify(&d, &[SEED_HEX], true);
        assert_eq!(code, 1);

        // The same damage in an older file followed by a clean run is the unclean-stop case
        // below; followed by nothing but a later file without a new run it is an error.
        let p = (|| {
            let f = std::fs::File::open(&path).unwrap();
            eyelid_logfmt::segment::tail_link(&f).unwrap().unwrap()
        })();
        let mut enc = FrameEncoder::new(None);
        let mut next = Vec::new();
        next.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 5000,
            segment: 2,
            prev: Some(PrevSegment {
                segment: 1,
                link: p.link,
                seq: p.seq,
                truncated: false,
            }),
            prev_unreadable: false,
        })));
        std::fs::write(d.join(segment_name(2)), next).unwrap();
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 1, "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn torn_tail_before_new_run_is_only_a_warning() {
        let d = tmpdir("torn");
        let p1 = write_run(&d, 1, None, 1, true, None);
        let path = d.join(segment_name(1));
        let mut bytes = std::fs::read(&path).unwrap();
        // Cut the final Shutdown frame in half: an unclean stop.
        bytes.truncate(bytes.len() - 20);
        std::fs::write(&path, bytes).unwrap();
        let _ = p1;
        // The next run chains from the last whole frame; fake it by reusing the real tail.
        let tail = {
            let f = std::fs::File::open(&path).unwrap();
            eyelid_logfmt::segment::tail_link(&f).unwrap().unwrap()
        };
        write_run(&d, 2, Some((tail.link, tail.seq)), 2, true, None);
        let (code, out) = verify(&d, &[SEED_HEX], false);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("(warning)"), "{out}");
        let (code, _) = verify(&d, &[SEED_HEX], true);
        assert_eq!(code, 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn key_file_is_parsed_trimmed() {
        let d = tmpdir("keyfile");
        let good = d.join("k");
        std::fs::write(&good, format!("  {SEED_HEX}\n")).unwrap();
        assert!(read_seed(good.to_str().unwrap()).is_ok());
        std::fs::write(&good, "nothex").unwrap();
        assert!(read_seed(good.to_str().unwrap())
            .unwrap_err()
            .contains("64 hex"));
        assert!(read_seed(d.join("absent").to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
