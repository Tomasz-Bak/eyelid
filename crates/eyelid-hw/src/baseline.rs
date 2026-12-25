//! The audited hardware baseline `/etc/eyelid/hardware.toml`.
//!
//! The file is a strict, line-based subset of the flat TOML the other Eyelid config files use:
//! one table per item, named `[<class>."<key>"]`, followed by `<attr> = "<value>"` lines.
//!
//! ```text
//! #@ changed=2026-12-24T15:04:05Z by=alice basis=operator reason=new docking station
//! [usb."046d:c52b:ABC123"]
//! interfaces = "03/01/01 03/01/02"
//! product = "USB Receiver"
//! vendor_id = "046d"
//!
//! #@ removed class=usb key=046d:c52b:OLD changed=2026-12-24T15:10:00Z by=alice basis=operator reason=lost
//! ```
//!
//! Keys and values are untrusted sysfs text. Inside quotes `\\`, `\"`, `\n`, `\r`, `\t` and
//! `\u{hex}` are the only escapes, and every control, bidi or zero-width character is written
//! as `\u{hex}`, so a value can neither forge another line nor disguise itself in the file.
//! Parsing is total: every malformed line is an error carrying its line number, nothing is
//! skipped silently.
//!
//! Changes made through `eyelidd hardware` are audited with `#@ ` annotation lines that sit
//! directly above the table they describe (see [`Annotation`]); removals leave a
//! [`Tombstone`] line at the end of the file. [`diff_baselines`] compares two loads so a
//! reload can tell an audited change from a hand edit. Plain TOML readers treat `#@` lines as
//! comments.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use eyelid_common::conf::{is_reason, is_timestamp, is_token, parse_audit_fields, take_field};
use eyelid_common::device::{
    DEVICE_MAX_ATTRS, DEVICE_MAX_ATTR_NAME, DEVICE_MAX_ATTR_VALUE, DEVICE_MAX_KEY,
};
use eyelid_common::util::{hex_encode_32, is_deceptive_char};
use eyelid_common::{DeviceClass, DeviceItem};

const ANNOTATION_PREFIX: &str = "#@ ";
const TOMBSTONE_PREFIX: &str = "#@ removed ";

/// Largest baseline file [`Baseline::load`] reads, in bytes.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Most items (and, separately, most tombstones) one baseline file may hold.
pub const MAX_ITEMS: usize = 65_536;

const HEADER: &str = "\
# Eyelid hardware baseline: the hardware this machine is expected to have.
# Generated on install; changed only with `eyelidd hardware accept|remove --reason ...`.
# Every change is annotated with `#@` lines and alerted on reload. Do not edit by hand.
";

/// Audit record attached to a baseline item: `#@ changed=… by=… basis=… reason=…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    /// UTC timestamp, RFC 3339 with seconds (`2026-12-24T15:04:05Z`).
    pub changed: String,
    /// Operator who made the change (no spaces).
    pub by: String,
    /// `install`, `operator` or `forced` (no spaces).
    pub basis: String,
    /// Free text, at most 200 characters, no control characters.
    pub reason: String,
}

impl Annotation {
    /// Parses an annotation line (`#@ changed=… by=… basis=… reason=…`, no newline).
    /// Returns `None` for anything else, including tombstones and malformed fields.
    pub fn parse(line: &str) -> Option<Self> {
        let [changed, by, basis, reason] =
            parse_audit_fields(line.strip_prefix(ANNOTATION_PREFIX)?)?;
        Some(Self {
            changed: changed.to_string(),
            by: by.to_string(),
            basis: basis.to_string(),
            reason: reason.to_string(),
        })
    }

    /// Renders the annotation line, without a trailing newline. Inverse of [`parse`](Self::parse).
    pub fn render(&self) -> String {
        format!(
            "#@ changed={} by={} basis={} reason={}",
            self.changed, self.by, self.basis, self.reason
        )
    }

    /// True when every field would survive [`parse`](Self::parse) of the rendered line.
    pub fn is_valid(&self) -> bool {
        is_timestamp(&self.changed)
            && is_token(&self.by)
            && is_token(&self.basis)
            && is_reason(&self.reason)
    }
}

/// Audit record left at the end of the file when an item is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub class: DeviceClass,
    /// Key of the removed item (arbitrary text; escaped in the file).
    pub key: String,
    /// See [`Annotation::changed`].
    pub changed: String,
    /// See [`Annotation::by`].
    pub by: String,
    /// See [`Annotation::basis`].
    pub basis: String,
    /// See [`Annotation::reason`].
    pub reason: String,
}

impl Tombstone {
    fn from_annotation(class: DeviceClass, key: &str, ann: Annotation) -> Self {
        Self {
            class,
            key: key.to_string(),
            changed: ann.changed,
            by: ann.by,
            basis: ann.basis,
            reason: ann.reason,
        }
    }

    /// The tombstone's audit fields as an [`Annotation`].
    pub fn annotation(&self) -> Annotation {
        Annotation {
            changed: self.changed.clone(),
            by: self.by.clone(),
            basis: self.basis.clone(),
            reason: self.reason.clone(),
        }
    }

    fn render(&self) -> String {
        let mut line = format!("{TOMBSTONE_PREFIX}class={} key=", self.class);
        escape_into(&mut line, &self.key, true);
        let _ = write!(
            line,
            " changed={} by={} basis={} reason={}",
            self.changed, self.by, self.basis, self.reason
        );
        line
    }

    fn parse(line: &str) -> Result<Self, String> {
        let rest = line
            .strip_prefix(TOMBSTONE_PREFIX)
            .and_then(|r| r.strip_prefix("class="))
            .ok_or("malformed tombstone")?;
        let (class, rest) = rest.split_once(' ').ok_or("malformed tombstone")?;
        let class = DeviceClass::parse(class).ok_or_else(|| unknown_class(class))?;
        let (key, rest) = take_field(rest, "key=").ok_or("malformed tombstone")?;
        let key = decode_bare(key)?;
        check_key(&key)?;
        let [changed, by, basis, reason] =
            parse_audit_fields(rest).ok_or("malformed tombstone audit fields")?;
        Ok(Self {
            class,
            key,
            changed: changed.to_string(),
            by: by.to_string(),
            basis: basis.to_string(),
            reason: reason.to_string(),
        })
    }
}

/// Why a baseline text was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineError {
    /// 1-based line number.
    pub line: usize,
    pub message: String,
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for BaselineError {}

/// Why [`Baseline::load`] failed.
#[derive(Debug)]
pub enum LoadError {
    Io(io::Error),
    Parse(BaselineError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => e.fmt(f),
            Self::Parse(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for LoadError {}

fn unknown_class(name: &str) -> String {
    format!(
        "unknown class '{}' (expected usb, pci, dmi, block, net or cpu)",
        eyelid_common::util::escape_control(name)
    )
}

fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        Err("empty item key".to_string())
    } else if key.len() > DEVICE_MAX_KEY {
        Err(format!("item key longer than {DEVICE_MAX_KEY} bytes"))
    } else {
        Ok(())
    }
}

fn check_attr_name(name: &str) -> Result<(), String> {
    if !valid_attr_name(name) {
        Err(format!(
            "invalid attribute name (lowercase letters, digits and '_', at most {DEVICE_MAX_ATTR_NAME} bytes)"
        ))
    } else {
        Ok(())
    }
}

fn valid_attr_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= DEVICE_MAX_ATTR_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Appends `s` with the baseline escapes. `bare` (no surrounding quotes, no spaces allowed)
/// additionally escapes whitespace.
fn escape_into(out: &mut String, s: &str, bare: bool) {
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_deceptive_char(c) || (bare && c.is_whitespace()) => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
}

/// Reads one escape sequence (after the backslash).
fn unescape(it: &mut std::str::Chars<'_>) -> Result<char, String> {
    match it.next() {
        Some('\\') => Ok('\\'),
        Some('"') => Ok('"'),
        Some('n') => Ok('\n'),
        Some('r') => Ok('\r'),
        Some('t') => Ok('\t'),
        Some('u') => {
            if it.next() != Some('{') {
                return Err("bad escape: expected '{' after \\u".to_string());
            }
            let mut value = 0u32;
            let mut digits = 0;
            loop {
                match it.next() {
                    Some('}') if digits > 0 => break,
                    Some(c) if digits < 6 => {
                        let d = c.to_digit(16).ok_or("bad escape: not a hex digit")?;
                        value = value * 16 + d;
                        digits += 1;
                    }
                    _ => return Err("bad escape: malformed \\u{...}".to_string()),
                }
            }
            char::from_u32(value).ok_or_else(|| "bad escape: not a Unicode scalar".to_string())
        }
        Some(c) => Err(format!(
            "bad escape '\\{}'",
            eyelid_common::util::escape_control(&c.to_string())
        )),
        None => Err("bad escape at end of line".to_string()),
    }
}

/// Parses a double-quoted string at the start of `s`; returns it and the text after the
/// closing quote.
fn parse_quoted(s: &str) -> Result<(String, &str), String> {
    let body = s.strip_prefix('"').ok_or("expected a quoted string")?;
    let mut out = String::new();
    let mut it = body.chars();
    loop {
        match it.next() {
            None => return Err("unterminated string".to_string()),
            Some('"') => return Ok((out, it.as_str())),
            Some('\\') => out.push(unescape(&mut it)?),
            Some(c) if is_deceptive_char(c) => {
                return Err("unescaped control character in string".to_string());
            }
            Some(c) => out.push(c),
        }
    }
}

/// Decodes an unquoted escaped field (the tombstone key).
fn decode_bare(s: &str) -> Result<String, String> {
    let quoted = format!("\"{s}\"");
    let (value, rest) = parse_quoted(&quoted)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err("unescaped quote in field".to_string())
    }
}

/// True when only whitespace or a `#` comment follows.
fn only_comment(rest: &str) -> bool {
    let rest = rest.trim();
    rest.is_empty() || rest.starts_with('#')
}

fn parse_header(t: &str) -> Result<(DeviceClass, String), String> {
    let inner = t.strip_prefix('[').ok_or("malformed table header")?;
    let (class, rest) = inner.split_once('.').ok_or("malformed table header")?;
    let class = DeviceClass::parse(class).ok_or_else(|| unknown_class(class))?;
    let (key, rest) = parse_quoted(rest)?;
    let rest = rest
        .strip_prefix(']')
        .ok_or("malformed table header: expected ']'")?;
    if !only_comment(rest) {
        return Err("unexpected text after table header".to_string());
    }
    check_key(&key)?;
    Ok((class, key))
}

fn parse_attr(t: &str) -> Result<(String, String), String> {
    let (name, value) = t.split_once('=').ok_or("expected `name = \"value\"`")?;
    let name = name.trim();
    check_attr_name(name)?;
    let (value, rest) = parse_quoted(value.trim_start())?;
    if !only_comment(rest) {
        return Err("unexpected text after attribute value".to_string());
    }
    if value.len() > DEVICE_MAX_ATTR_VALUE {
        return Err(format!(
            "attribute value longer than {DEVICE_MAX_ATTR_VALUE} bytes"
        ));
    }
    Ok((name.to_string(), value))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    item: DeviceItem,
    annotation: Option<Annotation>,
}

/// An item under construction while parsing.
struct Building {
    class: DeviceClass,
    key: String,
    annotation: Option<Annotation>,
    attrs: Vec<(String, String)>,
}

/// Expected hardware: items by class and key, with their annotations and tombstones.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Baseline {
    /// Indexed by `DeviceClass as usize`.
    entries: [std::collections::BTreeMap<String, Entry>; 6],
    tombstones: [std::collections::BTreeMap<String, Tombstone>; 6],
}

pub(crate) fn clamp(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// `item` within the file's bounds: key and values truncated at character boundaries,
/// attributes beyond [`DEVICE_MAX_ATTRS`] and with non-canonical names dropped. Borrowed
/// unchanged when it already fits (the scanners only produce such items).
fn bounded(item: &DeviceItem) -> Cow<'_, DeviceItem> {
    let fits = !item.key.is_empty()
        && item.key.len() <= DEVICE_MAX_KEY
        && item.attrs.len() <= DEVICE_MAX_ATTRS
        && item
            .attrs
            .iter()
            .all(|(n, v)| valid_attr_name(n) && v.len() <= DEVICE_MAX_ATTR_VALUE);
    if fits {
        return Cow::Borrowed(item);
    }
    let key = match clamp(&item.key, DEVICE_MAX_KEY) {
        "" => "-",
        k => k,
    };
    let attrs = item
        .attrs
        .iter()
        .filter(|(n, _)| valid_attr_name(n))
        .take(DEVICE_MAX_ATTRS)
        .map(|(n, v)| (n.clone(), clamp(v, DEVICE_MAX_ATTR_VALUE).to_string()))
        .collect();
    Cow::Owned(DeviceItem::new(item.class, key, attrs))
}

impl Baseline {
    /// Parses baseline text.
    ///
    /// Strict: an unknown class, duplicate item, duplicate attribute, bad escape, overlong
    /// field, attribute outside a table, malformed `#@` line, or an annotation not directly
    /// above a table header is an error naming its line.
    pub fn parse(content: &str) -> Result<Self, BaselineError> {
        let mut baseline = Self::default();
        let mut pending: Option<(usize, Annotation)> = None;
        let mut cur: Option<Building> = None;
        let mut items = 0usize;
        let mut tombs = 0usize;
        for (idx, line) in content.lines().enumerate() {
            let n = idx + 1;
            let err = |message: String| BaselineError { line: n, message };
            if let Some((at, _)) = &pending {
                if line.starts_with("#@") || !line.trim_start().starts_with('[') {
                    return Err(BaselineError {
                        line: *at,
                        message: "annotation is not followed directly by an item header"
                            .to_string(),
                    });
                }
            }
            if line.starts_with("#@") {
                baseline.finish(cur.take());
                if line.starts_with(TOMBSTONE_PREFIX) {
                    let t = Tombstone::parse(line).map_err(err)?;
                    tombs += 1;
                    if tombs > MAX_ITEMS {
                        return Err(err(format!("more than {MAX_ITEMS} tombstones")));
                    }
                    if baseline.entries[t.class as usize].contains_key(&t.key) {
                        return Err(err("tombstone for a listed item".to_string()));
                    }
                    if baseline.tombstones[t.class as usize]
                        .insert(t.key.clone(), t)
                        .is_some()
                    {
                        return Err(err("duplicate tombstone".to_string()));
                    }
                } else {
                    let ann = Annotation::parse(line)
                        .ok_or_else(|| err("malformed annotation".to_string()))?;
                    pending = Some((n, ann));
                }
                continue;
            }
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if t.starts_with('[') {
                baseline.finish(cur.take());
                let (class, key) = parse_header(t).map_err(err)?;
                if baseline.entries[class as usize].contains_key(&key) {
                    return Err(err(format!(
                        "duplicate item {class} \"{}\"",
                        eyelid_common::util::escape_control(&key)
                    )));
                }
                if baseline.tombstones[class as usize].contains_key(&key) {
                    return Err(err("listed item has a tombstone".to_string()));
                }
                items += 1;
                if items > MAX_ITEMS {
                    return Err(err(format!("more than {MAX_ITEMS} items")));
                }
                cur = Some(Building {
                    class,
                    key,
                    annotation: pending.take().map(|(_, a)| a),
                    attrs: Vec::new(),
                });
                continue;
            }
            let Some(building) = cur.as_mut() else {
                return Err(err("attribute outside an item table".to_string()));
            };
            let (name, value) = parse_attr(t).map_err(err)?;
            if building.attrs.iter().any(|(n, _)| *n == name) {
                return Err(err(format!("duplicate attribute '{name}'")));
            }
            if building.attrs.len() >= DEVICE_MAX_ATTRS {
                return Err(err(format!(
                    "more than {DEVICE_MAX_ATTRS} attributes in one item"
                )));
            }
            building.attrs.push((name, value));
        }
        if let Some((at, _)) = pending {
            return Err(BaselineError {
                line: at,
                message: "annotation is not followed directly by an item header".to_string(),
            });
        }
        baseline.finish(cur.take());
        Ok(baseline)
    }

    fn finish(&mut self, building: Option<Building>) {
        if let Some(b) = building {
            self.entries[b.class as usize].insert(
                b.key.clone(),
                Entry {
                    item: DeviceItem::new(b.class, b.key, b.attrs),
                    annotation: b.annotation,
                },
            );
        }
    }

    /// Reads and parses the baseline file (at most [`MAX_FILE_BYTES`]).
    pub fn load(path: &Path) -> Result<Self, LoadError> {
        let mut text = String::new();
        File::open(path)
            .and_then(|f| f.take(MAX_FILE_BYTES + 1).read_to_string(&mut text))
            .map_err(LoadError::Io)?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err(LoadError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("baseline file larger than {MAX_FILE_BYTES} bytes"),
            )));
        }
        Self::parse(&text).map_err(LoadError::Parse)
    }

    /// Renders the baseline: classes in wire order, items sorted by key, then tombstones.
    /// `parse(render(b)) == b`.
    pub fn render(&self) -> String {
        let mut out = String::from(HEADER);
        for class in DeviceClass::ALL {
            for (key, entry) in &self.entries[class as usize] {
                out.push('\n');
                if let Some(ann) = &entry.annotation {
                    out.push_str(&ann.render());
                    out.push('\n');
                }
                let _ = write!(out, "[{class}.\"");
                escape_into(&mut out, key, false);
                out.push_str("\"]\n");
                for (name, value) in &entry.item.attrs {
                    let _ = write!(out, "{name} = \"");
                    escape_into(&mut out, value, false);
                    out.push_str("\"\n");
                }
            }
        }
        let mut first = true;
        for class in DeviceClass::ALL {
            for tomb in self.tombstones[class as usize].values() {
                if std::mem::take(&mut first) {
                    out.push('\n');
                }
                out.push_str(&tomb.render());
                out.push('\n');
            }
        }
        out
    }

    /// A baseline of `inv` where every item carries `ann` (installer, `accept --all`).
    ///
    /// # Panics
    /// When `ann` fails [`Annotation::is_valid`].
    pub fn from_inventory(inv: &[(DeviceClass, Vec<DeviceItem>)], ann: Annotation) -> Self {
        let mut baseline = Self::default();
        for (class, items) in inv {
            for item in items.iter().filter(|i| i.class == *class) {
                baseline.accept(item.clone(), ann.clone());
            }
        }
        baseline
    }

    /// The item `(class, key)`.
    pub fn get(&self, class: DeviceClass, key: &str) -> Option<&DeviceItem> {
        self.entries[class as usize]
            .get(clamp(key, DEVICE_MAX_KEY))
            .map(|e| &e.item)
    }

    /// The items of `class`, sorted by key.
    pub fn items(&self, class: DeviceClass) -> impl Iterator<Item = &DeviceItem> {
        self.entries[class as usize].values().map(|e| &e.item)
    }

    /// Number of items over all classes.
    pub fn len(&self) -> usize {
        self.entries.iter().map(|m| m.len()).sum()
    }

    /// True when the baseline lists no item.
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(|m| m.is_empty())
    }

    /// Annotation of the item `(class, key)`, if it has one.
    pub fn annotation(&self, class: DeviceClass, key: &str) -> Option<&Annotation> {
        self.entries[class as usize]
            .get(clamp(key, DEVICE_MAX_KEY))?
            .annotation
            .as_ref()
    }

    /// Tombstone left by the removal of `(class, key)`.
    pub fn tombstone(&self, class: DeviceClass, key: &str) -> Option<&Tombstone> {
        self.tombstones[class as usize].get(clamp(key, DEVICE_MAX_KEY))
    }

    /// Adds or replaces `item` with annotation `ann`, dropping a tombstone for its key. The
    /// item is first brought within the file bounds, exactly as [`compare`] does with the
    /// scanned items.
    ///
    /// # Panics
    /// When `ann` fails [`Annotation::is_valid`]: an unvalidated field could forge extra
    /// lines or disguise the audit record, so callers must check first.
    pub fn accept(&mut self, item: DeviceItem, ann: Annotation) {
        assert!(ann.is_valid(), "baseline annotation failed validation");
        let item = bounded(&item).into_owned();
        let class = item.class as usize;
        self.tombstones[class].remove(&item.key);
        self.entries[class].insert(
            item.key.clone(),
            Entry {
                item,
                annotation: Some(ann),
            },
        );
    }

    /// Drops `(class, key)` and records a tombstone from `ann`. Returns `false` (leaving the
    /// baseline untouched) when the item is not listed.
    ///
    /// # Panics
    /// When `ann` fails [`Annotation::is_valid`].
    pub fn remove(&mut self, class: DeviceClass, key: &str, ann: Annotation) -> bool {
        assert!(ann.is_valid(), "baseline annotation failed validation");
        let key = clamp(key, DEVICE_MAX_KEY);
        if self.entries[class as usize].remove(key).is_none() {
            return false;
        }
        self.tombstones[class as usize]
            .insert(key.to_string(), Tombstone::from_annotation(class, key, ann));
        true
    }

    /// First 16 hex characters of the BLAKE3 digest of the file bytes, for notices.
    pub fn fingerprint_hex(content: &str) -> String {
        let mut hex = hex_encode_32(blake3::hash(content.as_bytes()).as_bytes());
        hex.truncate(16);
        hex
    }
}

/// One item's difference between the baseline and the current inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemDiff {
    Added(DeviceItem),
    Removed(DeviceItem),
    Changed { old: DeviceItem, new: DeviceItem },
}

impl ItemDiff {
    /// `added`, `removed` or `changed`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Added(_) => "added",
            Self::Removed(_) => "removed",
            Self::Changed { .. } => "changed",
        }
    }

    /// The item the diff is about (the new one for a change).
    pub fn item(&self) -> &DeviceItem {
        match self {
            Self::Added(i) | Self::Removed(i) => i,
            Self::Changed { new, .. } => new,
        }
    }
}

/// True for hardware that is expected to come and go: every USB device, removable or
/// USB-attached disks, USB network adapters.
fn removal_suppressed(item: &DeviceItem) -> bool {
    match item.class {
        DeviceClass::Usb => true,
        DeviceClass::Block => {
            item.attr("removable") == Some("1") || item.attr("transport") == Some("usb")
        }
        DeviceClass::Net => item.attr("bus") == Some("usb"),
        _ => false,
    }
}

/// Differences of `current` (the scanned items of `class`) from the baseline, sorted by key.
/// Items of other classes in `current` are ignored; of several items with one key the first
/// counts. A baseline item that is gone is not reported when it is removable hardware.
pub fn compare(baseline: &Baseline, class: DeviceClass, current: &[DeviceItem]) -> Vec<ItemDiff> {
    let mut cur: Vec<Cow<'_, DeviceItem>> = current
        .iter()
        .filter(|i| i.class == class)
        .map(bounded)
        .collect();
    cur.sort_by(|a, b| a.key.cmp(&b.key));
    cur.dedup_by(|later, first| later.key == first.key);
    let mut diffs = Vec::new();
    for item in &cur {
        match baseline.get(class, &item.key) {
            None => diffs.push(ItemDiff::Added(item.as_ref().clone())),
            Some(old) if old != item.as_ref() => diffs.push(ItemDiff::Changed {
                old: old.clone(),
                new: item.as_ref().clone(),
            }),
            Some(_) => {}
        }
    }
    for old in baseline.items(class) {
        if cur
            .binary_search_by(|c| c.key.as_str().cmp(&old.key))
            .is_err()
            && !removal_suppressed(old)
        {
            diffs.push(ItemDiff::Removed(old.clone()));
        }
    }
    diffs.sort_by(|a, b| a.item().key.cmp(&b.item().key));
    diffs
}

/// Names of the attributes whose value differs between `old` and `new` (including attributes
/// present in only one), sorted.
pub fn changed_attrs<'a>(old: &'a DeviceItem, new: &'a DeviceItem) -> Vec<&'a str> {
    let names: BTreeSet<&str> = old
        .attrs
        .iter()
        .chain(&new.attrs)
        .map(|(n, _)| n.as_str())
        .collect();
    names
        .into_iter()
        .filter(|n| old.attr(n) != new.attr(n))
        .collect()
}

/// One item's difference between two loads of the baseline file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineChange {
    pub class: DeviceClass,
    pub key: String,
    /// The item in the old baseline (`None` when added).
    pub old: Option<DeviceItem>,
    /// The item in the new baseline (`None` when removed).
    pub new: Option<DeviceItem>,
    /// The new baseline's annotation, when it is new for this change (differs from the old
    /// one and is stamped later).
    pub annotation: Option<Annotation>,
    /// The new baseline's tombstone, when it is new for this change.
    pub tombstone: Option<Tombstone>,
    /// Set when the change carries no fresh audit record: a hand edit.
    pub note: Option<&'static str>,
}

/// Item-level differences from `old` to `new`, sorted by class then key. Annotation-only
/// changes are not reported.
pub fn diff_baselines(old: &Baseline, new: &Baseline) -> Vec<BaselineChange> {
    let mut changes = Vec::new();
    for class in DeviceClass::ALL {
        let (o, n) = (&old.entries[class as usize], &new.entries[class as usize]);
        let keys: BTreeSet<&String> = o.keys().chain(n.keys()).collect();
        for key in keys {
            let (oe, ne) = (o.get(key), n.get(key));
            if oe.map(|e| &e.item) == ne.map(|e| &e.item) {
                continue;
            }
            let (annotation, tombstone, note) = match ne {
                Some(ne) => {
                    let old_ann = oe.and_then(|e| e.annotation.as_ref());
                    let fresh = ne
                        .annotation
                        .as_ref()
                        .filter(|a| {
                            Some(*a) != old_ann && old_ann.is_none_or(|o| a.changed > o.changed)
                        })
                        .cloned();
                    let note = fresh
                        .is_none()
                        .then_some("changed without a new annotation");
                    (fresh, None, note)
                }
                None => {
                    let fresh = new.tombstones[class as usize]
                        .get(key)
                        .filter(|t| Some(*t) != old.tombstones[class as usize].get(key))
                        .cloned();
                    let note = fresh.is_none().then_some("removed without a new tombstone");
                    (None, fresh, note)
                }
            };
            changes.push(BaselineChange {
                class,
                key: key.clone(),
                old: oe.map(|e| e.item.clone()),
                new: ne.map(|e| e.item.clone()),
                annotation,
                tombstone,
                note,
            });
        }
    }
    changes
}

#[cfg(test)]
mod tests;
