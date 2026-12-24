//! Integrity manifest: the expected BLAKE3 digest of each listed binary path.
//!
//! Same `<blake3-hash>  <path>` format as the whitelist (see `eyelidd --hash`). Unlike the
//! whitelist, a listed path whose binary hashes differently is a finding, not a suppression.
//!
//! Changes made through `eyelidd manifest` are audited with `#@ ` annotation lines that
//! immediately precede the entry they describe (see [`Annotation`]); removals leave a
//! [`Tombstone`] line. Plain parsers treat `#@` lines as comments.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use eyelid_common::util::{hex_encode_32, is_deceptive_char};

use crate::checksum::parse_checksum_line;

const ANNOTATION_PREFIX: &str = "#@ ";
const TOMBSTONE_PREFIX: &str = "#@ removed path=";
const MAX_REASON_CHARS: usize = 200;

/// Audit record attached to a manifest entry: `#@ changed=… by=… basis=… reason=…`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    /// UTC timestamp, RFC 3339 with seconds (`2026-12-24T15:04:05Z`).
    pub changed: String,
    /// Operator who made the change (no spaces).
    pub by: String,
    /// `dpkg:<pkg>`, `rpm:<nvr>`, `portage:<cat>/<pf>`, `forced` or `initial` (no spaces).
    pub basis: String,
    /// Free text, at most 200 characters, no control characters.
    pub reason: String,
}

/// Audit record left at the end of the file when an entry is removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    /// Absolute path of the removed entry (no spaces).
    pub path: String,
    /// See [`Annotation::changed`].
    pub changed: String,
    /// See [`Annotation::by`].
    pub by: String,
    /// See [`Annotation::basis`].
    pub basis: String,
    /// See [`Annotation::reason`].
    pub reason: String,
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || is_deceptive_char(c))
}

fn is_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 {
        return false;
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        b[r].iter().try_fold(0u32, |acc, &c| {
            c.is_ascii_digit().then(|| acc * 10 + u32::from(c - b'0'))
        })
    };
    b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && digits(0..4).is_some()
        && digits(5..7).is_some_and(|m| (1..=12).contains(&m))
        && digits(8..10).is_some_and(|d| (1..=31).contains(&d))
        && digits(11..13).is_some_and(|h| h < 24)
        && digits(14..16).is_some_and(|m| m < 60)
        && digits(17..19).is_some_and(|s| s < 60)
}

fn is_reason(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_REASON_CHARS && !s.chars().any(is_deceptive_char)
}

/// Takes `key<value>` off the front of `s`, where the value ends at the first space.
fn take_field<'a>(s: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    s.strip_prefix(key)?.split_once(' ')
}

/// Parses `changed=… by=… basis=… reason=…` into its four validated fields.
fn parse_fields(s: &str) -> Option<[&str; 4]> {
    let (changed, s) = take_field(s, "changed=")?;
    let (by, s) = take_field(s, "by=")?;
    let (basis, s) = take_field(s, "basis=")?;
    let reason = s.strip_prefix("reason=")?;
    (is_timestamp(changed) && is_token(by) && is_token(basis) && is_reason(reason))
        .then_some([changed, by, basis, reason])
}

impl Annotation {
    /// Parses an annotation line (`#@ changed=… by=… basis=… reason=…`, no newline).
    /// Returns `None` for anything else, including tombstones and malformed fields.
    pub fn parse(line: &str) -> Option<Self> {
        let [changed, by, basis, reason] = parse_fields(line.strip_prefix(ANNOTATION_PREFIX)?)?;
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

    /// True when the change was checked against a package database.
    pub fn is_verified(&self) -> bool {
        is_verified_basis(&self.basis)
    }

    /// True when every field would survive [`parse`](Self::parse) of the rendered line:
    /// well-formed timestamp, no-space tokens, and a bounded reason, none containing
    /// control, bidi or zero-width characters. Check before writing an annotation.
    pub fn is_valid(&self) -> bool {
        is_timestamp(&self.changed)
            && is_token(&self.by)
            && is_token(&self.basis)
            && is_reason(&self.reason)
    }
}

fn is_verified_basis(basis: &str) -> bool {
    ["dpkg:", "rpm:", "portage:"]
        .iter()
        .any(|p| basis.starts_with(p))
}

impl Tombstone {
    /// Parses a tombstone line (`#@ removed path=… changed=… by=… basis=… reason=…`).
    pub fn parse(line: &str) -> Option<Self> {
        let (path, rest) = line.strip_prefix(TOMBSTONE_PREFIX)?.split_once(' ')?;
        let [changed, by, basis, reason] = parse_fields(rest)?;
        is_token(path).then(|| Self {
            path: path.to_string(),
            changed: changed.to_string(),
            by: by.to_string(),
            basis: basis.to_string(),
            reason: reason.to_string(),
        })
    }

    /// Renders the tombstone line, without a trailing newline. Inverse of [`parse`](Self::parse).
    pub fn render(&self) -> String {
        format!(
            "{TOMBSTONE_PREFIX}{} changed={} by={} basis={} reason={}",
            self.path, self.changed, self.by, self.basis, self.reason
        )
    }

    /// True when the removal was checked against a package database.
    pub fn is_verified(&self) -> bool {
        is_verified_basis(&self.basis)
    }

    /// See [`Annotation::is_valid`]; additionally the path must be a no-space token.
    pub fn is_valid(&self) -> bool {
        is_token(&self.path)
            && is_timestamp(&self.changed)
            && is_token(&self.by)
            && is_token(&self.basis)
            && is_reason(&self.reason)
    }
}

/// One literal entry's difference between two manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestChange {
    pub path: PathBuf,
    /// Digest in the old manifest (`None` when the entry was added).
    pub old: Option<[u8; 32]>,
    /// Digest in the new manifest (`None` when the entry was removed).
    pub new: Option<[u8; 32]>,
}

#[derive(Debug, Clone)]
struct Entry {
    digest: [u8; 32],
    annotation: Option<Annotation>,
}

/// Expected digests keyed by literal and canonicalized path.
#[derive(Debug, Default, Clone)]
pub struct Manifest {
    by_path: HashMap<PathBuf, [u8; 32]>,
    /// Literal entry paths only (no canonical aliases), with their annotations.
    literal: HashMap<PathBuf, Entry>,
    /// Latest tombstone per removed path.
    tombstones: HashMap<PathBuf, Tombstone>,
    /// Number of parsed lines (the map also holds canonical aliases).
    entries: usize,
}

impl Manifest {
    /// Loads a manifest file. Returns the manifest or the I/O error.
    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        Ok(Self::parse(&fs::read_to_string(path)?))
    }

    /// Parses manifest text; each valid line registers its literal path and, when different,
    /// its canonical path. Invalid lines and `#` comments are ignored. An `#@` annotation
    /// applies only to the entry on the very next line.
    pub fn parse(content: &str) -> Self {
        let mut manifest = Self::default();
        let mut pending: Option<Annotation> = None;
        // Canonical aliases only fill paths no line lists literally, whatever the line order.
        let mut aliases: HashMap<PathBuf, [u8; 32]> = HashMap::new();
        for line in content.lines() {
            if let Some((hash, path)) = parse_checksum_line(line) {
                let path = PathBuf::from(path);
                if let Ok(canonical) = fs::canonicalize(&path) {
                    if canonical != path {
                        aliases.entry(canonical).or_insert(hash);
                    }
                }
                manifest.by_path.insert(path.clone(), hash);
                manifest.literal.insert(
                    path,
                    Entry {
                        digest: hash,
                        annotation: pending.take(),
                    },
                );
                manifest.entries += 1;
                continue;
            }
            pending = Annotation::parse(line);
            if let Some(tomb) = Tombstone::parse(line) {
                manifest.tombstones.insert(PathBuf::from(&tomb.path), tomb);
            }
        }
        for (alias, hash) in aliases {
            manifest.by_path.entry(alias).or_insert(hash);
        }
        manifest
    }

    /// Looks `path` up verbatim. Returns the stored path and its expected digest.
    pub fn get(&self, path: &str) -> Option<(&Path, &[u8; 32])> {
        self.by_path
            .get_key_value(Path::new(path))
            .map(|(p, h)| (p.as_path(), h))
    }

    /// Looks `path` up after resolving symlinks. Costs a syscall; call only after [`get`](Self::get) missed.
    pub fn get_canonical(&self, path: &str) -> Option<(&Path, &[u8; 32])> {
        let canonical = fs::canonicalize(path).ok()?;
        self.by_path
            .get_key_value(&canonical)
            .map(|(p, h)| (p.as_path(), h))
    }

    /// Annotation of the literal entry `path`, if it has one.
    pub fn annotation(&self, path: &Path) -> Option<&Annotation> {
        self.literal.get(path)?.annotation.as_ref()
    }

    /// Latest tombstone recorded for `path`.
    pub fn tombstone(&self, path: &Path) -> Option<&Tombstone> {
        self.tombstones.get(path)
    }

    /// Number of manifest lines parsed.
    pub fn len(&self) -> usize {
        self.entries
    }

    /// True when no line was parsed.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// Literal-entry differences from `old` to `new`, sorted by path. Canonical aliases are
    /// never reported.
    pub fn diff(old: &Manifest, new: &Manifest) -> Vec<ManifestChange> {
        let paths: BTreeSet<&PathBuf> = old.literal.keys().chain(new.literal.keys()).collect();
        paths
            .into_iter()
            .filter_map(|path| {
                let o = old.literal.get(path).map(|e| e.digest);
                let n = new.literal.get(path).map(|e| e.digest);
                (o != n).then(|| ManifestChange {
                    path: path.clone(),
                    old: o,
                    new: n,
                })
            })
            .collect()
    }

    /// First 16 hex characters of the BLAKE3 digest of the manifest bytes, for notices.
    pub fn fingerprint_hex(content: &str) -> String {
        let mut hex = hex_encode_32(blake3::hash(content.as_bytes()).as_bytes());
        hex.truncate(16);
        hex
    }
}

/// Line-preserving manifest editor: every line it does not touch is kept byte-identical.
#[derive(Debug, Clone, Default)]
pub struct ManifestDoc {
    lines: Vec<String>,
}

impl ManifestDoc {
    /// Splits `content` into lines. Trailing empty lines are dropped so that
    /// [`render`](Self::render) ends with exactly one newline.
    pub fn parse(content: &str) -> Self {
        let mut lines: Vec<String> = content.lines().map(str::to_string).collect();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        Self { lines }
    }

    /// Index of the last entry line for `path` (the one the runtime honors).
    fn entry_index(&self, path: &str) -> Option<usize> {
        self.lines
            .iter()
            .rposition(|l| parse_checksum_line(l).is_some_and(|(_, p)| p == path))
    }

    /// Expected digest of `path`.
    pub fn get(&self, path: &str) -> Option<[u8; 32]> {
        let i = self.entry_index(path)?;
        parse_checksum_line(&self.lines[i]).map(|(h, _)| h)
    }

    /// Literal entry paths in file order.
    pub fn paths(&self) -> Vec<String> {
        self.lines
            .iter()
            .filter_map(|l| parse_checksum_line(l).map(|(_, p)| p.to_string()))
            .collect()
    }

    fn has_annotation_before(&self, i: usize) -> bool {
        i > 0 && Annotation::parse(&self.lines[i - 1]).is_some()
    }

    /// Sets the digest of `path`, replacing its entry line and preceding annotation in place,
    /// or appending `annotation` + entry after the last entry when `path` is absent.
    ///
    /// # Panics
    /// When `ann` or `path` fails validation ([`Annotation::is_valid`]): an unvalidated field
    /// could forge extra lines or disguise the audit record, so callers must check first.
    pub fn set(&mut self, path: &str, digest: [u8; 32], ann: Annotation) {
        assert!(
            ann.is_valid() && is_token(path),
            "manifest annotation or path failed validation"
        );
        let entry = format!("{}  {path}", hex_encode_32(&digest));
        let new = [ann.render(), entry];
        match self.entry_index(path) {
            Some(i) => {
                let start = if self.has_annotation_before(i) {
                    i - 1
                } else {
                    i
                };
                self.lines.splice(start..=i, new);
            }
            None => {
                let at = match self
                    .lines
                    .iter()
                    .rposition(|l| parse_checksum_line(l).is_some())
                {
                    Some(last) => last + 1,
                    None => self
                        .lines
                        .iter()
                        .position(|l| Tombstone::parse(l).is_some())
                        .unwrap_or(self.lines.len()),
                };
                self.lines.splice(at..at, new);
            }
        }
    }

    /// Drops every entry line for `path` with its annotation and appends `tomb`. Returns
    /// `false` (leaving the document untouched) when `path` is not listed.
    ///
    /// # Panics
    /// When `tomb` fails [`Tombstone::is_valid`].
    pub fn remove(&mut self, path: &str, tomb: Tombstone) -> bool {
        assert!(tomb.is_valid(), "manifest tombstone failed validation");
        let Some(mut i) = self.entry_index(path) else {
            return false;
        };
        loop {
            let start = if self.has_annotation_before(i) {
                i - 1
            } else {
                i
            };
            self.lines.drain(start..=i);
            match self.entry_index(path) {
                Some(next) => i = next,
                None => break,
            }
        }
        self.lines.push(tomb.render());
        true
    }

    /// Renders the document; non-empty output ends with exactly one newline.
    pub fn render(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests;
