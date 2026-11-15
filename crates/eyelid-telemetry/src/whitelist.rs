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
            let hash_str = match parts.next() {
                Some(h) => h,
                None => continue,
            };
            let hash = match eyelid_common::util::hex_decode_32(hash_str) {
                Some(h) => h,
                None => continue,
            };

            // Path is the remainder of the line after the hash
            let rest = effective_line[hash_str.len()..].trim_start();
            let path_str = if let Some(stripped) = rest.strip_prefix('*') {
                stripped.trim_start()
            } else {
                rest
            };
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
        if let Some(expected_hash) = inner.by_path.get(p) {
            return expected_hash == hash;
        }
        if let Ok(canonical) = fs::canonicalize(p) {
            if let Some(expected_hash) = inner.by_path.get(&canonical) {
                return expected_hash == hash;
            }
        }
        false
    }

    /// Checks if a given path and hex-encoded BLAKE3 hash match an entry in the whitelist.
    pub fn is_trusted_hex(&self, path: &str, hash_hex: &str) -> bool {
        match eyelid_common::util::hex_decode_32(hash_hex) {
            Some(hash) => self.is_trusted(path, &hash),
            None => false,
        }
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
    use crate::test_support::{unique_temp_path, TempTestFile};

    const SAMPLE_WHITELIST: &str = "\
# System trusted binaries
7f1e0a5c3c65bb804672ca5f3cf75a2f4f61c5ce3a5e06fc17299099e9775ac1  /opt/eyelid-test/a
021627e143adbbafcaa078b43f535671688df36962befe103086188adb69ae36 */opt/eyelid-test/b
# Inline comment test
4f9b8c5a2789d6e812f6c91a3b5c7d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c  /opt/eyelid-test/c # safe utility
";

    #[test]
    fn test_whitelist_parsing_and_lookup() {
        let wl = Whitelist::new();
        let loaded = wl.load_from_str(SAMPLE_WHITELIST);
        assert_eq!(loaded, 3);
        assert!(wl.len() >= 3);
        assert!(!wl.is_empty());

        // Test valid lookup
        assert!(wl.is_trusted_hex(
            "/opt/eyelid-test/a",
            "7f1e0a5c3c65bb804672ca5f3cf75a2f4f61c5ce3a5e06fc17299099e9775ac1"
        ));
        assert!(wl.is_trusted_hex(
            "/opt/eyelid-test/b",
            "021627e143adbbafcaa078b43f535671688df36962befe103086188adb69ae36"
        ));
        assert!(wl.is_trusted_hex(
            "/opt/eyelid-test/c",
            "4f9b8c5a2789d6e812f6c91a3b5c7d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c"
        ));

        // Test modified hash (tampered binary)
        assert!(!wl.is_trusted_hex(
            "/opt/eyelid-test/a",
            "0000000000000000000000000000000000000000000000000000000000000000"
        ));

        // Test untrusted path
        assert!(!wl.is_trusted_hex(
            "/opt/eyelid-test/malware",
            "7f1e0a5c3c65bb804672ca5f3cf75a2f4f61c5ce3a5e06fc17299099e9775ac1"
        ));
    }

    #[test]
    fn test_whitelist_clear_and_reload() {
        let wl = Whitelist::new();
        wl.load_from_str(SAMPLE_WHITELIST);
        assert!(wl.len() >= 3);
        wl.clear();
        assert_eq!(wl.len(), 0);
        assert!(wl.is_empty());
        assert!(!wl.is_trusted_hex(
            "/opt/eyelid-test/a",
            "7f1e0a5c3c65bb804672ca5f3cf75a2f4f61c5ce3a5e06fc17299099e9775ac1"
        ));
    }

    #[test]
    fn test_symlinked_path_matches_canonical_entry() {
        let tmp_dir = unique_temp_path("wl", "");
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let real = tmp_dir.join("real");
        let link = tmp_dir.join("link");
        std::fs::write(&real, b"binary").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let hash_bytes = [0xab; 32];
        let hash_hex = "ab".repeat(32);
        let real_str = real.to_str().unwrap();
        let link_str = link.to_str().unwrap();

        let wl = Whitelist::new();
        wl.load_from_str(&format!("{hash_hex}  {real_str}"));
        assert!(wl.is_trusted(link_str, &hash_bytes));
        assert!(!wl.is_trusted(link_str, &[0xcd; 32]));

        wl.load_from_str(&format!("{hash_hex}  {link_str}"));
        assert!(wl.is_trusted(real_str, &hash_bytes));

        std::fs::remove_dir_all(&tmp_dir).ok();
    }

    #[test]
    fn test_hash_in_path_kept() {
        let wl = Whitelist::new();
        let hash_hex = "ab".repeat(32);
        let count = wl.load_from_str(&format!("{hash_hex}  /opt/c#/app # note\n"));
        assert_eq!(count, 1);
        assert!(wl.is_trusted_hex("/opt/c#/app", &hash_hex));

        // Inline comment lacking space after '#' (e.g. #note) must also be stripped
        let wl2 = Whitelist::new();
        let hash_hex2 = "cd".repeat(32);
        let count2 = wl2.load_from_str(&format!("{hash_hex2}  /opt/c#/app #note\n"));
        assert_eq!(count2, 1);
        assert!(wl2.is_trusted_hex("/opt/c#/app", &hash_hex2));
    }

    #[test]
    fn test_load_from_file_ok_and_missing() {
        let content = format!(
            "{}  /opt/eyelid-test/entry1\n{}  /opt/eyelid-test/entry2\n",
            "aa".repeat(32),
            "bb".repeat(32)
        );
        let temp = TempTestFile::new("wl_file_test", content.as_bytes());

        let wl = Whitelist::new();
        let count = wl.load_from_file(&temp.path).expect("load from file should succeed");
        assert_eq!(count, 2);
        assert_eq!(wl.len(), 2);
        assert!(wl.is_trusted_hex("/opt/eyelid-test/entry1", &"aa".repeat(32)));
        assert!(wl.is_trusted_hex("/opt/eyelid-test/entry2", &"bb".repeat(32)));

        let missing = unique_temp_path("missing", ".tmp");
        assert!(wl.load_from_file(&missing).is_err());
    }

    #[test]
    fn test_malformed_lines_ignored() {
        let malformed = format!(
            "1234abcd  /opt/eyelid-test/short\n\
             {}  /opt/eyelid-test/nonhex\n\
             {}   \n\
                \t   \n",
            "zz".repeat(32),
            "aa".repeat(32)
        );

        let wl = Whitelist::new();
        let count = wl.load_from_str(&malformed);
        assert_eq!(count, 0);
        assert!(wl.is_empty());
        assert_eq!(wl.len(), 0);
    }

    #[test]
    fn test_is_trusted_hex_rejects_malformed_hash() {
        let rule = format!("{}  /opt/eyelid-test/a\n", "ab".repeat(32));
        let wl = Whitelist::new();
        let count = wl.load_from_str(&rule);
        assert_eq!(count, 1);
        assert!(wl.is_trusted_hex("/opt/eyelid-test/a", &"ab".repeat(32)));

        assert!(!wl.is_trusted_hex("/opt/eyelid-test/a", ""));
        assert!(!wl.is_trusted_hex("/opt/eyelid-test/a", "abab"));
        assert!(!wl.is_trusted_hex("/opt/eyelid-test/a", &"a".repeat(63)));
        assert!(!wl.is_trusted_hex("/opt/eyelid-test/a", &"a".repeat(65)));
        assert!(!wl.is_trusted_hex("/opt/eyelid-test/a", &"zz".repeat(32)));
    }
}
