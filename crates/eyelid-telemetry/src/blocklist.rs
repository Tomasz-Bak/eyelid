//! Domain blocklist for the `dns_blocklist` rule: one domain per line, `#` comments.
//!
//! A query matches when its name equals a listed domain or is a subdomain of one (label
//! boundary), case-insensitively, with any trailing dot ignored on both sides.

use std::collections::HashSet;
use std::path::Path;

/// Listed domains, lowercased and without a trailing dot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Blocklist {
    domains: HashSet<String>,
    /// Lines that were neither blank, a comment nor a valid domain.
    skipped: usize,
}

impl Blocklist {
    /// Loads a blocklist file. An empty file is a valid, empty list.
    pub fn load_from_file(path: &Path) -> std::io::Result<Self> {
        Ok(Self::parse(&std::fs::read_to_string(path)?))
    }

    /// Parses blocklist text. Invalid entries (whitespace inside, empty labels, over 253
    /// characters) are skipped and counted in [`Blocklist::skipped`].
    pub fn parse(content: &str) -> Self {
        let mut list = Self::default();
        for line in content.lines() {
            let entry = line.split('#').next().unwrap_or("").trim();
            if entry.is_empty() {
                continue;
            }
            match normalize(entry) {
                Some(d) => {
                    list.domains.insert(d);
                }
                None => list.skipped += 1,
            }
        }
        list
    }

    /// The listed domain `name` falls under, if any: `name` itself or its nearest listed parent.
    pub fn matches(&self, name: &str) -> Option<&str> {
        if self.domains.is_empty() {
            return None;
        }
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let mut rest = name.as_str();
        loop {
            if let Some(hit) = self.domains.get(rest) {
                return Some(hit.as_str());
            }
            rest = rest.split_once('.')?.1;
        }
    }

    /// Number of listed domains.
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    /// True when no domain is listed.
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Number of invalid lines skipped while parsing.
    pub fn skipped(&self) -> usize {
        self.skipped
    }
}

/// Lowercased domain without a trailing dot, or `None` when it is not a plausible name.
fn normalize(entry: &str) -> Option<String> {
    let d = entry
        .strip_suffix('.')
        .unwrap_or(entry)
        .to_ascii_lowercase();
    let valid = !d.is_empty()
        && d.len() <= 253
        && !d.chars().any(|c| c.is_whitespace() || c.is_control())
        && d.split('.')
            .all(|label| !label.is_empty() && label.len() <= 63);
    valid.then_some(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handles_comments_blanks_case_and_trailing_dots() {
        let list = Blocklist::parse("# header\n\n  Evil.COM.  \nbad.net # inline\n   \n#x.org\n");
        assert_eq!(list.len(), 2);
        assert_eq!(list.skipped(), 0);
        assert_eq!(list.matches("evil.com"), Some("evil.com"));
        assert_eq!(list.matches("bad.net"), Some("bad.net"));
        assert_eq!(list.matches("x.org"), None);
    }

    #[test]
    fn parse_counts_invalid_entries() {
        let list = Blocklist::parse("ok.com\nbad domain.com\na..b\n.leading.com\n..\nfine.org\n");
        assert_eq!(list.len(), 2);
        assert_eq!(list.skipped(), 4);
        let long = format!("{}.com", "a".repeat(64));
        assert_eq!(Blocklist::parse(&long).skipped(), 1);
    }

    #[test]
    fn empty_input_is_valid_and_matches_nothing() {
        let list = Blocklist::parse("# only comments\n");
        assert!(list.is_empty());
        assert_eq!(list.skipped(), 0);
        assert_eq!(list.matches("example.com"), None);
    }

    #[test]
    fn matches_exact_subdomain_and_respects_label_boundary() {
        let list = Blocklist::parse("example.com\n");
        assert_eq!(list.matches("example.com"), Some("example.com"));
        assert_eq!(list.matches("EXAMPLE.com."), Some("example.com"));
        assert_eq!(list.matches("a.b.example.com"), Some("example.com"));
        assert_eq!(list.matches("evilexample.com"), None);
        assert_eq!(list.matches("example.com.evil.org"), None);
        assert_eq!(list.matches("com"), None);
        assert_eq!(list.matches(""), None);
    }

    #[test]
    fn parent_and_child_listing_report_nearest_entry() {
        let list = Blocklist::parse("example.com\nads.example.com\n");
        assert_eq!(list.matches("x.ads.example.com"), Some("ads.example.com"));
        assert_eq!(list.matches("ads.example.com"), Some("ads.example.com"));
        assert_eq!(list.matches("www.example.com"), Some("example.com"));
        let child_only = Blocklist::parse("ads.example.com\n");
        assert_eq!(child_only.matches("example.com"), None);
    }

    #[test]
    fn load_from_file_reads_and_reports_missing() {
        let dir = std::env::temp_dir().join(format!("eyelid-blocklist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list.txt");
        std::fs::write(&path, "evil.com\n").unwrap();
        assert_eq!(
            Blocklist::load_from_file(&path)
                .unwrap()
                .matches("a.evil.com"),
            Some("evil.com")
        );
        std::fs::write(&path, "").unwrap();
        assert!(Blocklist::load_from_file(&path).unwrap().is_empty());
        assert!(Blocklist::load_from_file(&dir.join("missing.txt")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
