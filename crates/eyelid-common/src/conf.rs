//! Line helpers for the flat TOML subset Eyelid's configuration files use (`key = value` under
//! `[section]` headers): shared by `eyelid.toml`, `rules.toml` and `notify.toml`.
//!
//! It also holds the validators for the `#@ changed=… by=… basis=… reason=…` audit
//! annotations that the manifest and the hardware baseline write above the entry they describe.

use crate::util::is_deceptive_char;

/// Longest annotation `reason`, in characters.
pub const MAX_REASON_CHARS: usize = 200;

/// True for a non-empty field without whitespace, control, bidi or zero-width characters.
pub fn is_token(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || is_deceptive_char(c))
}

/// True for an RFC 3339 UTC timestamp with seconds (`2026-12-24T15:04:05Z`).
pub fn is_timestamp(s: &str) -> bool {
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

/// True for a non-empty free-text reason of at most [`MAX_REASON_CHARS`] characters without
/// control, bidi or zero-width characters.
pub fn is_reason(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= MAX_REASON_CHARS && !s.chars().any(is_deceptive_char)
}

/// Takes `key<value>` off the front of `s`, where the value ends at the first space.
pub fn take_field<'a>(s: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    s.strip_prefix(key)?.split_once(' ')
}

/// Parses `changed=… by=… basis=… reason=…` into its four validated fields.
pub fn parse_audit_fields(s: &str) -> Option<[&str; 4]> {
    let (changed, s) = take_field(s, "changed=")?;
    let (by, s) = take_field(s, "by=")?;
    let (basis, s) = take_field(s, "basis=")?;
    let reason = s.strip_prefix("reason=")?;
    (is_timestamp(changed) && is_token(by) && is_token(basis) && is_reason(reason))
        .then_some([changed, by, basis, reason])
}

/// Cuts a `#` comment off `s`, ignoring `#` inside single- or double-quoted strings.
pub fn strip_inline_comment(s: &str) -> &str {
    let mut in_quote = false;
    let mut quote_char = ' ';
    for (i, c) in s.char_indices() {
        if c == '"' || c == '\'' {
            if !in_quote {
                in_quote = true;
                quote_char = c;
            } else if c == quote_char {
                in_quote = false;
            }
        } else if c == '#' && !in_quote {
            return &s[..i];
        }
    }
    s
}

/// Trims `s` and removes one pair of matching surrounding quotes.
pub fn unquote(s: &str) -> &str {
    let s = s.trim();
    if ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
        && s.len() >= 2
    {
        return &s[1..s.len() - 1];
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_outside_quotes_are_cut_and_quotes_removed() {
        assert_eq!(strip_inline_comment("a = \"x # y\" # z"), "a = \"x # y\" ");
        assert_eq!(strip_inline_comment("# all"), "");
        assert_eq!(unquote(" \"v\" "), "v");
        assert_eq!(unquote("'v'"), "v");
        assert_eq!(unquote("\""), "\"");
        assert_eq!(unquote("bare"), "bare");
    }
}
