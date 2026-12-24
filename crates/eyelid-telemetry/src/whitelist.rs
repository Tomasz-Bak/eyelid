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

use crate::checksum::parse_checksum_lines;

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

        for (hash, path_buf) in parse_checksum_lines(content) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::util::hex_encode_32;

    fn h(b: u8) -> [u8; 32] {
        [b; 32]
    }

    fn rule(hash: [u8; 32], path: &str) -> String {
        format!("{}  {}\n", hex_encode_32(&hash), path)
    }

    /// Unique scratch directory removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("eyelid-wl-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn exact_path_and_hash_match() {
        let wl = Whitelist::new();
        assert!(wl.is_empty());
        assert_eq!(wl.load_from_str(&rule(h(1), "/nonexistent/eyelid-a")), 1);
        assert!(wl.is_trusted("/nonexistent/eyelid-a", &h(1)));
        assert_eq!(wl.len(), 1);
        assert!(!wl.is_empty());
    }

    #[test]
    fn wrong_hash_wrong_path_or_unlisted_hash_is_untrusted() {
        let wl = Whitelist::new();
        wl.load_from_str(&(rule(h(1), "/nonexistent/eyelid-a") + &rule(h(2), "/nonexistent/eyelid-b")));
        // Listed hash on the other rule's path.
        assert!(!wl.is_trusted("/nonexistent/eyelid-a", &h(2)));
        assert!(!wl.is_trusted("/nonexistent/eyelid-b", &h(1)));
        // Hash not in any rule.
        assert!(!wl.is_trusted("/nonexistent/eyelid-a", &h(3)));
        // Path not in any rule, even with a listed hash.
        assert!(!wl.is_trusted("/nonexistent/eyelid-c", &h(1)));
        // No glob/prefix semantics: only exact paths match.
        assert!(!wl.is_trusted("/nonexistent/eyelid-a/extra", &h(1)));
        assert!(!wl.is_trusted("/nonexistent/eyelid-", &h(1)));
        assert!(!wl.is_trusted("/nonexistent/*", &h(1)));
    }

    #[test]
    fn same_hash_on_two_paths_does_not_cross_trust() {
        let wl = Whitelist::new();
        wl.load_from_str(&rule(h(1), "/nonexistent/x"));
        assert!(!wl.is_trusted("/nonexistent/y", &h(1)));
    }

    #[test]
    fn invalid_lines_are_skipped_and_counted_out() {
        let wl = Whitelist::new();
        let content = format!(
            "# comment\n\nnot-a-hash  /bin/x\n{}{}abcd  /bin/short\n{}\n",
            rule(h(1), "/nonexistent/ok"),
            "# trailing\n",
            hex_encode_32(&h(2)), // hash without a path
        );
        assert_eq!(wl.load_from_str(&content), 1);
        assert!(wl.is_trusted("/nonexistent/ok", &h(1)));
        assert!(!wl.is_trusted("/bin/x", &h(2)));
    }

    #[test]
    fn reload_replaces_previous_rules() {
        let wl = Whitelist::new();
        wl.load_from_str(&rule(h(1), "/nonexistent/old"));
        assert_eq!(wl.load_from_str(&rule(h(2), "/nonexistent/new")), 1);
        assert!(!wl.is_trusted("/nonexistent/old", &h(1)));
        assert!(wl.is_trusted("/nonexistent/new", &h(2)));
        // Reloading with nothing valid empties the list.
        assert_eq!(wl.load_from_str("# nothing\n"), 0);
        assert!(wl.is_empty());
        assert!(!wl.is_trusted("/nonexistent/new", &h(2)));
    }

    #[test]
    fn clear_removes_everything() {
        let wl = Whitelist::new();
        wl.load_from_str(&rule(h(1), "/nonexistent/a"));
        wl.clear();
        assert!(wl.is_empty());
        assert!(!wl.is_trusted("/nonexistent/a", &h(1)));
    }

    #[test]
    fn duplicate_rule_paths_last_wins() {
        let wl = Whitelist::new();
        let n = wl.load_from_str(&(rule(h(1), "/nonexistent/d") + &rule(h(2), "/nonexistent/d")));
        assert_eq!(n, 2);
        assert_eq!(wl.len(), 1);
        assert!(!wl.is_trusted("/nonexistent/d", &h(1)));
        assert!(wl.is_trusted("/nonexistent/d", &h(2)));
    }

    #[test]
    fn load_from_file_reports_count_and_io_errors() {
        let dir = TempDir::new("file");
        let list = dir.0.join("list");
        fs::write(&list, rule(h(5), "/nonexistent/f")).unwrap();
        let wl = Whitelist::new();
        assert_eq!(wl.load_from_file(&list).unwrap(), 1);
        assert!(wl.is_trusted("/nonexistent/f", &h(5)));
        assert!(wl.load_from_file(&dir.0.join("missing")).is_err());
        // A failed load leaves existing rules intact.
        assert!(wl.is_trusted("/nonexistent/f", &h(5)));
    }

    #[test]
    fn symlink_and_canonical_paths_are_equivalent() {
        let dir = TempDir::new("link");
        let real = dir.0.join("real");
        let link = dir.0.join("link");
        fs::write(&real, b"x").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let canonical = fs::canonicalize(&real).unwrap();

        // Rule names the symlink: its canonical target is trusted too.
        let wl = Whitelist::new();
        wl.load_from_str(&rule(h(7), link.to_str().unwrap()));
        assert_eq!(wl.len(), 2);
        assert!(wl.is_trusted(link.to_str().unwrap(), &h(7)));
        assert!(wl.is_trusted(canonical.to_str().unwrap(), &h(7)));

        // Rule names the real file: a lookup through the symlink canonicalizes to it.
        wl.load_from_str(&rule(h(8), canonical.to_str().unwrap()));
        assert!(wl.is_trusted(link.to_str().unwrap(), &h(8)));
        assert!(!wl.is_trusted(link.to_str().unwrap(), &h(7)));
    }
}
