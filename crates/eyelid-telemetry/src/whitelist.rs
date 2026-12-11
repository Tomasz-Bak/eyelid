//! In-memory trusted binary whitelist with cryptographic hash verification.
//!
//! Parses `<blake3-hash>  <path>` checksum files (standard b3sum/sha256sum format),
//! enabling the telemetry pipeline to suppress high-frequency trusted background
//! processes (such as clock widgets running `sleep 1`) while alerting on unauthorized
//! or modified binaries.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

#[derive(Debug, Default)]
struct WhitelistInner {
    /// Literal and canonicalized rule paths -> expected BLAKE3 digest.
    by_path: HashMap<PathBuf, [u8; 32]>,
    /// Every digest that appears in any rule; checked first so untrusted binaries never touch the filesystem.
    hashes: HashSet<[u8; 32]>,
}

/// Thread-safe in-memory store of trusted binaries and their expected BLAKE3 digests.
#[derive(Debug, Default)]
pub struct Whitelist {
    inner: RwLock<WhitelistInner>,
}

impl Whitelist {
    /// Creates an empty binary whitelist.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(WhitelistInner::default()),
        }
    }

    /// Loads whitelist rules from a file in `<hash>  <path>` format.
    /// Returns the number of successfully parsed and registered entries.
    pub fn load_from_file(&self, path: &Path) -> std::io::Result<usize> {
        let content = fs::read_to_string(path)?;
        Ok(self.load_from_str(&content))
    }

    /// Parses whitelist lines from a string. Lines can be formatted as:
    /// `<hash>  <path>` or `<hash> *<path>` or `<hash> <path>`.
    /// Comments beginning with `#` and empty lines are ignored.
    pub fn load_from_str(&self, content: &str) -> usize {
        let mut count = 0;
        let mut new_inner = WhitelistInner::default();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // Strip any trailing inline comments (preceded by ASCII whitespace)
            let bytes = line.as_bytes();
            let effective_line = if let Some(i) = (1..bytes.len())
                .find(|&i| bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace())
            {
                line[..i].trim()
            } else {
                line
            };

            let mut parts = effective_line.split_whitespace();
            let Some(hash_str) = parts.next() else {
                continue;
            };
            let Some(hash) = eyelid_common::util::hex_decode_32(hash_str) else {
                continue;
            };

            // Path is the remainder of the line after the hash
            let rest = effective_line[hash_str.len()..].trim_start();
            let path_str = rest.strip_prefix('*').map_or(rest, str::trim_start);
            if path_str.is_empty() {
                continue;
            }

            let path_buf = PathBuf::from(path_str);
            if let Ok(canonical) = fs::canonicalize(&path_buf) {
                if canonical != path_buf {
                    new_inner.by_path.insert(canonical, hash);
                }
            }
            new_inner.by_path.insert(path_buf, hash);
            new_inner.hashes.insert(hash);
            count += 1;
        }

        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = new_inner;
        count
    }

    /// Checks if a given path and BLAKE3 hash match an entry in the whitelist.
    pub fn is_trusted(&self, path: &str, hash: &[u8; 32]) -> bool {
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        if !inner.hashes.contains(hash) {
            return false;
        }
        let p = Path::new(path);
        let expected = inner
            .by_path
            .get(p)
            .or_else(|| fs::canonicalize(p).ok().and_then(|canonical| inner.by_path.get(&canonical)));
        expected == Some(hash)
    }

    /// Checks if a given path and hex-encoded BLAKE3 hash match an entry in the whitelist.
    pub fn is_trusted_hex(&self, path: &str, hash_hex: &str) -> bool {
        eyelid_common::util::hex_decode_32(hash_hex).is_some_and(|hash| self.is_trusted(path, &hash))
    }

    /// Clears all whitelist entries.
    pub fn clear(&self) {
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
        inner.by_path.clear();
        inner.hashes.clear();
    }

    /// Returns the number of whitelisted binary paths.
    pub fn len(&self) -> usize {
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        inner.by_path.len()
    }

    /// Returns true if no binaries are whitelisted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
