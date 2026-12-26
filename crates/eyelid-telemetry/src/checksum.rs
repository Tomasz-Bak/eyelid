//! Shared parser for `<blake3-hash>  <path>` checksum files (b3sum format), used by the
//! whitelist and the integrity manifest.

use std::path::PathBuf;

/// Parses one checksum line: `<hash>  <path>`, `<hash> *<path>` or `<hash> <path>`.
///
/// Returns `None` for empty lines, comment lines (`#`), lines whose first field is not 64 hex
/// characters, and lines without a path. A trailing inline comment (`#` preceded by whitespace)
/// is dropped.
pub(crate) fn parse_checksum_line(line: &str) -> Option<([u8; 32], &str)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let bytes = line.as_bytes();
    let effective =
        match (1..bytes.len()).find(|&i| bytes[i] == b'#' && bytes[i - 1].is_ascii_whitespace()) {
            Some(i) => line[..i].trim(),
            None => line,
        };
    let hash_str = effective.split_whitespace().next()?;
    let hash = eyelid_common::util::hex_decode_32(hash_str)?;
    // The path is the remainder of the line after the hash.
    let rest = effective[hash_str.len()..].trim_start();
    let path = rest.strip_prefix('*').map_or(rest, str::trim_start);
    (!path.is_empty()).then_some((hash, path))
}

/// Parses every valid line of `content`, yielding the digest and the path as a `PathBuf`.
pub(crate) fn parse_checksum_lines(
    content: &str,
) -> impl Iterator<Item = ([u8; 32], PathBuf)> + '_ {
    content
        .lines()
        .filter_map(parse_checksum_line)
        .map(|(hash, path)| (hash, PathBuf::from(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    #[test]
    fn accepts_the_three_separator_forms_and_inline_comments() {
        for line in [
            format!("{HASH}  /bin/ls"),
            format!("{HASH} *\t/bin/ls"),
            format!("{HASH} /bin/ls # note"),
        ] {
            let (hash, path) = parse_checksum_line(&line).unwrap();
            let mut want = [0u8; 32];
            want[31] = 1;
            assert_eq!(hash, want);
            assert_eq!(path, "/bin/ls");
        }
    }

    #[test]
    fn rejects_comments_short_hashes_and_missing_paths() {
        assert!(parse_checksum_line("# comment").is_none());
        assert!(parse_checksum_line("abc  /bin/ls").is_none());
        assert!(parse_checksum_line(HASH).is_none());
        assert!(parse_checksum_line("").is_none());
    }
}
