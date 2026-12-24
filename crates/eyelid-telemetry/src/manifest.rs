//! Integrity manifest: the expected BLAKE3 digest of each listed binary path.
//!
//! Same `<blake3-hash>  <path>` format as the whitelist (see `eyelidd --hash`). Unlike the
//! whitelist, a listed path whose binary hashes differently is a finding, not a suppression.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::checksum::parse_checksum_lines;

/// Expected digests keyed by literal and canonicalized path.
#[derive(Debug, Default, Clone)]
pub struct Manifest {
    by_path: HashMap<PathBuf, [u8; 32]>,
    /// Number of parsed lines (the map also holds canonical aliases).
    entries: usize,
}

impl Manifest {
    /// Loads a manifest file. Returns the manifest or the I/O error.
    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        Ok(Self::parse(&fs::read_to_string(path)?))
    }

    /// Parses manifest text; each valid line registers its literal path and, when different,
    /// its canonical path. Invalid lines and `#` comments are ignored.
    pub fn parse(content: &str) -> Self {
        let mut manifest = Self::default();
        for (hash, path) in parse_checksum_lines(content) {
            if let Ok(canonical) = fs::canonicalize(&path) {
                if canonical != path {
                    manifest.by_path.insert(canonical, hash);
                }
            }
            manifest.by_path.insert(path, hash);
            manifest.entries += 1;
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

    /// Number of manifest lines parsed.
    pub fn len(&self) -> usize {
        self.entries
    }

    /// True when no line was parsed.
    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("eyelid-manifest-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_lines_and_skips_junk() {
        let m = Manifest::parse(&format!(
            "# header\n{H1}  /usr/bin/a\n{H2} */usr/bin/b # c\nnot a line\n"
        ));
        assert_eq!(m.len(), 2);
        assert_eq!(m.get("/usr/bin/a").unwrap().1, &[0x11; 32]);
        assert_eq!(m.get("/usr/bin/b").unwrap().1, &[0x22; 32]);
        assert!(m.get("/usr/bin/c").is_none());
    }

    #[test]
    fn registers_the_canonical_path_of_a_symlink() {
        let dir = scratch("canon");
        let real = dir.join("real");
        let link = dir.join("link");
        fs::write(&real, b"x").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let m = Manifest::parse(&format!("{H1}  {}\n", link.display()));
        assert_eq!(m.len(), 1);
        assert_eq!(m.get(link.to_str().unwrap()).unwrap().1, &[0x11; 32]);
        // The target was never named, but resolves to the listed link's canonical path.
        let canonical = fs::canonicalize(&real).unwrap();
        assert_eq!(m.get(canonical.to_str().unwrap()).unwrap().1, &[0x11; 32]);
        let (stored, digest) = m.get_canonical(link.to_str().unwrap()).unwrap();
        assert_eq!((stored, digest), (canonical.as_path(), &[0x11; 32]));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_from_file_reports_unreadable_files() {
        assert!(Manifest::load_from_file(Path::new("/nonexistent/eyelid-manifest")).is_err());
    }
}
