//! `eyelid-log verify-json`: checks notification JSON lines (schema v1) against the sealed log
//! they claim to come from.
//!
//! Every line is parsed strictly, its schema fields are checked, and the frame named by
//! `src.link` is looked up in the log (one scan for all lines). The notification is rebuilt from
//! that frame and rendered with the `host` of the line; the line must equal it structurally
//! (object key order is ignored, numbers compare by value). `host` is the one field the log
//! cannot vouch for.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Write};

use eyelid_common::util::escape_untrusted;
use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{Anomaly, Frame, SealCheck};
use eyelid_logfmt::json::{self, Value};
use eyelid_logfmt::notification::{Notification, SCHEMA_VERSION};
use eyelid_logfmt::reader::{Item, SegmentTracker};
use eyelid_logfmt::seal::Seed;

use crate::input::{self, Event, Flow, Source};

/// Longest accepted input line, in bytes.
pub const MAX_LINE: usize = 1 << 20;

/// What the log says about the seal covering a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealState {
    /// The next seal of the run verifies with the given key.
    Valid,
    /// Sealed, but no key (or no matching key) to check it with.
    Unchecked,
    /// The run was written without a key.
    Unsealed,
    /// No seal follows the frame in the scanned log yet (the live tail).
    Uncovered,
    /// The seal covering the frame is forged or damaged.
    Invalid,
    /// The seal's MAC is valid but its epoch is too late to cover the frame.
    Late,
    /// The log chain is broken at or after the frame, before the seal that would cover it
    /// (the frame or a later one was edited, removed or inserted).
    ChainBroken,
    /// The frame lost its coverage: the file ended without a seal and the next file does not
    /// continue it, or the next file is gone.
    NotCovered,
    /// A sealed run's seal was replaced by an unsealed trailer.
    Stripped,
}

impl SealState {
    fn of(seal: SealCheck) -> Option<Self> {
        match seal {
            SealCheck::NotApplicable => None,
            SealCheck::Unsealed => Some(Self::Unsealed),
            SealCheck::Unchecked { .. } => Some(Self::Unchecked),
            SealCheck::Valid { .. } => Some(Self::Valid),
            SealCheck::Invalid { .. } => Some(Self::Invalid),
            SealCheck::Late { .. } => Some(Self::Late),
        }
    }

    fn text(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Unchecked => "unchecked",
            Self::Unsealed => "unsealed",
            Self::Uncovered => "not yet covered",
            Self::Invalid => "invalid",
            Self::Late => "late",
            Self::ChainBroken => "chain broken",
            Self::NotCovered => "not covered",
            Self::Stripped => "stripped",
        }
    }

    /// Why this state fails a line; `keyed`: a key file was given, `strict`: `--strict`.
    fn failure(self, keyed: bool, strict: bool) -> Option<&'static str> {
        match self {
            Self::Invalid => Some("the seal covering the frame is forged or damaged"),
            Self::Late => Some("the seal covering the frame is too late to cover it"),
            Self::ChainBroken => Some("the chain is broken at or after the frame, before its seal"),
            Self::NotCovered => Some("no intact seal follows the frame"),
            Self::Stripped => Some("an unsealed trailer in a sealed run"),
            Self::Unchecked if keyed => Some("the seal does not verify with the given key files"),
            Self::Unsealed | Self::Unchecked | Self::Uncovered if strict => Some("--strict"),
            _ => None,
        }
    }
}

/// What a well-formed line with a non-null `src` claims.
struct Claim {
    segment: Option<u64>,
    link: [u8; 16],
    /// The line as read; parsed again when judged, so lines are not held as trees.
    text: Box<str>,
}

/// A line that passed the schema checks.
enum Checked {
    /// `src` is null: nothing in the log to compare with.
    Unverifiable,
    Claim(Box<Claim>),
}

enum Outcome {
    Verified(SealState),
    /// The first differing path, and why when the path alone does not say.
    Mismatch(String, Option<&'static str>),
    NotFound,
    Invalid(String),
    Unverifiable,
    SealFailed(SealState, &'static str),
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, String> {
    v.get(name).ok_or_else(|| format!("missing field {name}"))
}

fn string_field<'a>(v: &'a Value, name: &str) -> Result<&'a str, String> {
    field(v, name)?
        .as_str()
        .ok_or_else(|| format!("field {name} is not a string"))
}

/// A number literal as (negative, significant digits, decimal exponent of the last digit);
/// zero has no digits and is never negative.
fn normal(n: &str) -> Option<(bool, String, i64)> {
    let (neg, n) = match n.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, n),
    };
    let (mantissa, exp) = match n.find(['e', 'E']) {
        Some(i) => (&n[..i], n[i + 1..].parse::<i64>().ok()?),
        None => (n, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{int}{frac}");
    let exp = exp.checked_sub(i64::try_from(frac.len()).ok()?)?;
    let digits = digits.trim_start_matches('0');
    let trimmed = digits.trim_end_matches('0');
    if trimmed.is_empty() {
        return Some((false, String::new(), 0));
    }
    let exp = exp.checked_add(i64::try_from(digits.len() - trimmed.len()).ok()?)?;
    Some((neg, trimmed.to_owned(), exp))
}

/// Whether two number literals denote the same value.
fn numbers_equal(a: &str, b: &str) -> bool {
    a == b
        || match (normal(a), normal(b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
}

/// The value of a number that is a non-negative integer fitting `u64` (`5`, `5.0` and `5e0`
/// all count).
fn as_u64(v: &Value) -> Option<u64> {
    let Value::Number(n) = v else { return None };
    let (neg, digits, exp) = normal(n)?;
    if neg {
        return None;
    }
    if digits.is_empty() {
        return Some(0);
    }
    let zeros = usize::try_from(exp).ok()?;
    if digits.len().checked_add(zeros)? > 20 {
        return None;
    }
    format!("{digits}{}", "0".repeat(zeros)).parse().ok()
}

fn u64_field(v: &Value, name: &str) -> Result<u64, String> {
    as_u64(field(v, name)?).ok_or_else(|| format!("field {name} is not a non-negative integer"))
}

/// The `link` field: 32 lowercase hex characters.
fn parse_link(s: &str) -> Option<[u8; 16]> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let b = s.as_bytes();
    if b.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = digit(b[2 * i])? << 4 | digit(b[2 * i + 1])?;
    }
    Some(out)
}

/// Checks the schema-v1 shape of a parsed line.
fn check_schema(value: Value, text: &str) -> Result<Checked, String> {
    if !matches!(value, Value::Object(_)) {
        return Err("not a JSON object".to_owned());
    }
    match field(&value, "v")? {
        Value::Number(n) if numbers_equal(n, &SCHEMA_VERSION.to_string()) => {}
        Value::Number(n) => {
            return Err(format!(
                "unsupported schema version {} (expected {SCHEMA_VERSION})",
                escape_untrusted(n)
            ))
        }
        _ => return Err("field v is not a number".to_owned()),
    }
    for name in ["type", "rule", "severity", "time", "summary"] {
        string_field(&value, name)?;
    }
    string_field(&value, "host")?;
    u64_field(&value, "timestamp_ns")?;
    match field(&value, "pid")? {
        Value::Null => {}
        v if as_u64(v).is_some() => {}
        _ => return Err("field pid is neither null nor a non-negative integer".to_owned()),
    }
    match field(&value, "comm")? {
        Value::Null | Value::String(_) => {}
        _ => return Err("field comm is neither null nor a string".to_owned()),
    }
    match field(&value, "details")? {
        Value::Object(members) => {
            if members.iter().any(|(_, v)| !matches!(v, Value::String(_))) {
                return Err("field details has a value that is not a string".to_owned());
            }
        }
        _ => return Err("field details is not an object".to_owned()),
    }
    let src = field(&value, "src")?;
    if src.is_null() {
        return Ok(Checked::Unverifiable);
    }
    if !matches!(src, Value::Object(_)) {
        return Err("field src is neither null nor an object".to_owned());
    }
    let segment = match field(src, "segment").map_err(|e| format!("src: {e}"))? {
        Value::Null => None,
        v => Some(as_u64(v).ok_or("src.segment is neither null nor a non-negative integer")?),
    };
    u64_field(src, "seq").map_err(|e| format!("src: {e}"))?;
    let link = string_field(src, "link").map_err(|e| format!("src: {e}"))?;
    let link = parse_link(link).ok_or("src.link is not 32 lowercase hex characters")?;
    Ok(Checked::Claim(Box::new(Claim {
        segment,
        link,
        text: text.into(),
    })))
}

/// Parses and checks one input line.
fn check_line(bytes: &[u8]) -> Result<Checked, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "not valid UTF-8".to_owned())?;
    if text.trim_matches([' ', '\t', '\r']).is_empty() {
        return Err("empty line".to_owned());
    }
    let value = json::parse(text).map_err(|e| format!("not valid JSON: {e}"))?;
    check_schema(value, text)
}

/// Reads the next line of at most [`MAX_LINE`] bytes into `buf` (without its newline).
/// `None` at end of input; a longer line is skipped to its end and yields `Some(Err(()))`.
fn read_line(input: &mut dyn BufRead, buf: &mut Vec<u8>) -> io::Result<Option<Result<(), ()>>> {
    buf.clear();
    let mut too_long = false;
    let mut any = false;
    loop {
        let chunk = input.fill_buf()?;
        if chunk.is_empty() {
            break;
        }
        any = true;
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i, true),
            None => (chunk.len(), false),
        };
        if !too_long {
            if buf.len() + take > MAX_LINE {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        input.consume(take + usize::from(done));
        if done {
            break;
        }
    }
    Ok(match (any, too_long) {
        (false, _) => None,
        (true, true) => Some(Err(())),
        (true, false) => Some(Ok(())),
    })
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_owned()
    } else {
        format!("{path}.{key}")
    }
}

/// The path of the first difference between `want` and `got`: object member order is ignored,
/// members are visited in the order of `want` (then the extra members of `got`), numbers compare
/// by value. `None` when they are equal.
fn first_diff(path: &str, want: &Value, got: &Value) -> Option<String> {
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => {
            // Big objects are indexed; small ones are cheaper to scan.
            let index: Option<HashMap<&str, &Value>> =
                (g.len() > 8).then(|| g.iter().map(|(k, v)| (k.as_str(), v)).collect());
            let lookup = |k: &str| match &index {
                Some(m) => m.get(k).copied(),
                None => g.iter().find(|(gk, _)| gk == k).map(|(_, v)| v),
            };
            for (k, wv) in w {
                match lookup(k) {
                    Some(gv) => {
                        if let Some(d) = first_diff(&join(path, k), wv, gv) {
                            return Some(d);
                        }
                    }
                    None => return Some(join(path, k)),
                }
            }
            // Both sides hold unique keys, so `got` has extras exactly when it is longer.
            if g.len() > w.len() {
                let wanted: HashSet<&str> = w.iter().map(|(k, _)| k.as_str()).collect();
                return g
                    .iter()
                    .find(|(k, _)| !wanted.contains(k.as_str()))
                    .map(|(k, _)| join(path, k));
            }
            None
        }
        (Value::Array(w), Value::Array(g)) => {
            for (i, (wv, gv)) in w.iter().zip(g).enumerate() {
                if let Some(d) = first_diff(&format!("{path}[{i}]"), wv, gv) {
                    return Some(d);
                }
            }
            (w.len() != g.len()).then(|| format!("{path}[{}]", w.len().min(g.len())))
        }
        (Value::Number(w), Value::Number(g)) => (!numbers_equal(w, g)).then(|| path.to_owned()),
        _ => (want != got).then(|| path.to_owned()),
    }
}

/// A frame the lines asked for.
struct Found {
    frame: Frame,
    /// Segment of the file the frame was read from, when known.
    segment: Option<u64>,
    /// The frame linked to the one before it (no chain break at it).
    intact: bool,
    /// State of the seal covering the frame; `None` until one is met.
    seal: Option<SealState>,
}

/// Count and first location of stream anomalies met while scanning.
#[derive(Default)]
struct Anomalies {
    count: u64,
    first: Option<String>,
}

/// Where a file's last frame ended: what the next file's `SegmentStart` must name as `prev`.
#[derive(Clone, Copy)]
struct Tail {
    segment: Option<u64>,
    seq: u64,
    link: [u8; 16],
}

/// The state of one scan of the log that finds the frames the lines ask for and the seal that
/// covers each.
///
/// A seal covers a frame only if the chain is intact from the frame through the seal: a chain
/// break loses the coverage of every frame waiting for a seal, and a file boundary keeps it only
/// when the next file's `SegmentStart` names the last frame of the previous file.
struct Scan<'a> {
    wanted: &'a HashSet<[u8; 16]>,
    found: HashMap<[u8; 16], Found>,
    anomalies: Anomalies,
    segments: SegmentTracker,
    /// Found frames whose covering seal has not come yet.
    awaiting: Vec<[u8; 16]>,
    /// A chain break was reported; the next frame is the one that does not link.
    pending_break: bool,
    /// The run in progress declared seals in its `Boot`.
    run_sealed: bool,
    /// The last frame read, in this file or an earlier one.
    last: Option<Tail>,
    /// At the start of a file: the last frame before it, until the first frame is seen.
    entering: Option<Option<Tail>>,
    /// The previous frame of this file was its start (nothing, or a `SegmentStart`).
    at_head: bool,
}

impl<'a> Scan<'a> {
    fn new(wanted: &'a HashSet<[u8; 16]>) -> Self {
        Scan {
            wanted,
            found: HashMap::new(),
            anomalies: Anomalies::default(),
            segments: SegmentTracker::new(None),
            awaiting: Vec::new(),
            pending_break: false,
            run_sealed: false,
            last: None,
            entering: None,
            at_head: true,
        }
    }

    /// Frames waiting for a seal end in `state`.
    fn settle(&mut self, state: SealState) {
        for link in self.awaiting.drain(..) {
            if let Some(entry) = self.found.get_mut(&link) {
                entry.seal = Some(state);
            }
        }
    }

    fn begin(&mut self, segment: Option<u64>) {
        self.segments = SegmentTracker::new(segment);
        self.entering = Some(self.last.take());
        self.at_head = true;
        self.pending_break = false;
    }

    fn vanished(&mut self) {
        self.settle(SealState::NotCovered);
        self.last = None;
    }

    fn item(&mut self, source: &Source, item: &Item) {
        self.segments.observe(item);
        match item {
            Item::Anomaly(a) => {
                self.anomalies.count += 1;
                self.anomalies
                    .first
                    .get_or_insert_with(|| format!("{}:{}: {a}", input::label(source), a.offset()));
                if matches!(a, Anomaly::ChainBreak { .. }) {
                    self.pending_break = true;
                }
            }
            Item::Frame(f) => self.frame(f),
        }
    }

    fn frame(&mut self, f: &Frame) {
        if let Some(before) = self.entering.take() {
            let continues = match (&f.body, before) {
                (Body::SegmentStart(s), Some(t)) => s.prev.as_ref().is_some_and(|p| {
                    t.segment.is_none_or(|seg| seg == p.segment)
                        && p.seq == t.seq
                        && p.link == t.link
                }),
                _ => false,
            };
            if !continues {
                self.settle(SealState::NotCovered);
            }
        }
        let broken = std::mem::take(&mut self.pending_break);
        if broken {
            self.settle(SealState::ChainBroken);
        }
        // A `Boot` defines its run only at the head of a file.
        if let (true, false, Body::Boot(b)) = (self.at_head, broken, &f.body) {
            self.run_sealed = b.seal.is_some();
        }
        let mut state = SealState::of(f.seal);
        if state == Some(SealState::Unsealed) && self.run_sealed {
            state = Some(SealState::Stripped);
        }
        if self.wanted.contains(&f.link) {
            let take = match self.found.get(&f.link) {
                None => true,
                // An intact copy wins over a broken one.
                Some(old) => !old.intact && !broken,
            };
            if take {
                self.found.insert(
                    f.link,
                    Found {
                        frame: f.clone(),
                        segment: self.segments.current(),
                        intact: !broken,
                        seal: if broken {
                            Some(SealState::ChainBroken)
                        } else {
                            state
                        },
                    },
                );
                if !broken && state.is_none() {
                    self.awaiting.push(f.link);
                }
            }
        }
        // A seal covers every frame since the previous one.
        if let (Some(state), false) = (state, broken) {
            self.settle(state);
        }
        self.at_head = matches!(f.body, Body::SegmentStart(_));
        self.last = Some(Tail {
            segment: self.segments.current(),
            seq: f.seq,
            link: f.link,
        });
    }

    /// Frames still waiting at the end of the scan sit in the live tail of the last file.
    fn finish(mut self) -> (HashMap<[u8; 16], Found>, Anomalies) {
        self.settle(SealState::Uncovered);
        (self.found, self.anomalies)
    }
}

/// One scan of `sources` collecting the frames whose link is in `wanted`.
fn scan_log(
    sources: &[Source],
    seeds: &[Seed],
    wanted: &HashSet<[u8; 16]>,
) -> io::Result<(HashMap<[u8; 16], Found>, Anomalies)> {
    let mut scan = Scan::new(wanted);
    input::scan_events(sources, seeds, &mut |source, event| {
        match event {
            Event::Begin => scan.begin(source.segment()),
            Event::Item(item) => scan.item(source, item),
            Event::Vanished => scan.vanished(),
            Event::End => {}
        }
        Ok(Flow::Continue)
    })?;
    Ok(scan.finish())
}

/// Compares the claim of a line with the frame found for it.
fn judge(claim: &Claim, found: Option<&Found>, keyed: bool, strict: bool) -> Outcome {
    let Some(found) = found else {
        return Outcome::NotFound;
    };
    // A line that names a segment must name the one the frame was read from.
    let segment = claim.segment.and(found.segment);
    let Some(rebuilt) = Notification::from_frame(&found.frame, segment) else {
        return Outcome::Mismatch(
            "src.link".to_owned(),
            Some("the frame is not an alert, log_tamper or notice"),
        );
    };
    let got = json::parse(&claim.text).expect("the line parsed when it was read");
    let host = got.get("host").and_then(Value::as_str).unwrap_or_default();
    let want =
        json::parse(&rebuilt.to_json(host)).expect("Notification::to_json writes valid JSON");
    if let Some(path) = first_diff("", &want, &got) {
        return Outcome::Mismatch(path, None);
    }
    let state = found.seal.unwrap_or(SealState::Uncovered);
    match state.failure(keyed, strict) {
        Some(why) => Outcome::SealFailed(state, why),
        None => Outcome::Verified(state),
    }
}

/// Verifies the JSON lines of `input` against `sources` and writes one result per line and a
/// summary to `out`. Returns the exit code: 0 when every line is verified (or, without `strict`,
/// unverifiable), 1 otherwise.
pub fn run(
    input: &mut dyn BufRead,
    sources: &[Source],
    seeds: &[Seed],
    strict: bool,
    out: &mut dyn Write,
) -> io::Result<i32> {
    let mut checked: Vec<Result<Checked, String>> = Vec::new();
    let mut buf = Vec::new();
    while let Some(line) = read_line(input, &mut buf)? {
        checked.push(match line {
            Ok(()) => check_line(&buf),
            Err(()) => Err(format!("line longer than {MAX_LINE} bytes")),
        });
    }

    let wanted: HashSet<[u8; 16]> = checked
        .iter()
        .filter_map(|c| match c {
            Ok(Checked::Claim(c)) => Some(c.link),
            _ => None,
        })
        .collect();
    let (found, anomalies) = if wanted.is_empty() {
        (HashMap::new(), Anomalies::default())
    } else {
        scan_log(sources, seeds, &wanted)?
    };

    let mut counts = [0u64; 6];
    for (i, c) in checked.into_iter().enumerate() {
        let outcome = match c {
            Err(reason) => Outcome::Invalid(reason),
            Ok(Checked::Unverifiable) => Outcome::Unverifiable,
            Ok(Checked::Claim(claim)) => {
                judge(&claim, found.get(&claim.link), !seeds.is_empty(), strict)
            }
        };
        let n = i + 1;
        match outcome {
            Outcome::Verified(s) => {
                counts[0] += 1;
                writeln!(out, "line {n}: verified (seal {})", s.text())?;
            }
            Outcome::Mismatch(path, why) => {
                counts[1] += 1;
                let path = escape_untrusted(&path);
                match why {
                    Some(why) => writeln!(out, "line {n}: MISMATCH {path} ({why})")?,
                    None => writeln!(out, "line {n}: MISMATCH {path}")?,
                }
            }
            Outcome::NotFound => {
                counts[2] += 1;
                writeln!(out, "line {n}: not found")?;
            }
            Outcome::Invalid(reason) => {
                counts[3] += 1;
                writeln!(out, "line {n}: invalid: {}", escape_untrusted(&reason))?;
            }
            Outcome::Unverifiable => {
                counts[4] += 1;
                writeln!(out, "line {n}: unverifiable (src is null)")?;
            }
            Outcome::SealFailed(s, why) => {
                counts[5] += 1;
                writeln!(out, "line {n}: SEAL {} ({why})", s.text().to_uppercase())?;
            }
        }
    }

    let [verified, mismatch, not_found, invalid, unverifiable, seal_failed] = counts;
    let failures = mismatch + not_found + invalid + seal_failed + u64::from(strict) * unverifiable;
    let code = i32::from(failures > 0);
    writeln!(
        out,
        "lines {} verified {verified} mismatch {mismatch} not_found {not_found} invalid {invalid} \
         unverifiable {unverifiable} seal_failed {seal_failed} result {} (host is not covered by the log)",
        counts.iter().sum::<u64>(),
        if code == 0 { "ok" } else { "failed" },
    )?;
    if let Some(first) = &anomalies.first {
        eprintln!(
            "eyelid-log: {} integrity anomalies (first at {first}); run eyelid-log verify",
            anomalies.count
        );
    }
    Ok(code)
}

#[cfg(test)]
mod tests;
