//! Placeholder-aware formatting shared by the text renderings.

use std::borrow::Cow;

use eyelid_common::util::{escape_control, format_utc};

pub(crate) fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

/// A comm or path from the log with control characters escaped, `?` when absent.
pub(crate) fn or_q(v: &Option<String>) -> Cow<'_, str> {
    v.as_deref().map_or(Cow::Borrowed("?"), escape_control)
}

pub(crate) fn ts_or_q(v: Option<u64>) -> String {
    v.map_or_else(|| "?".to_owned(), format_utc)
}

pub(crate) fn end_or_running(v: Option<u64>) -> String {
    v.map_or_else(|| "running".to_owned(), format_utc)
}

/// First 8 characters of an id or hash (the whole string when shorter), `?` when absent.
pub(crate) fn short_id(v: Option<&str>) -> &str {
    v.map_or("?", |s| s.get(..8).unwrap_or(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_for_absent_values() {
        assert_eq!(opt::<u32>(None), "?");
        assert_eq!(opt(Some(-3)), "-3");
        assert_eq!(opt(Some(0u64)), "0", "zero is a value, not a placeholder");
        assert_eq!(or_q(&None), "?");
        assert_eq!(or_q(&Some(String::new())), "", "an empty string is present");
        assert_eq!(or_q(&Some("x".into())), "x");
        assert_eq!(or_q(&Some("a\x1b[2J\nb".into())), "a\\x1b[2J\\x0ab");
        assert_eq!(ts_or_q(None), "?");
        assert_eq!(end_or_running(None), "running");
    }

    #[test]
    fn timestamps_render_as_utc_with_millis() {
        assert_eq!(ts_or_q(Some(0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            end_or_running(Some(1_709_164_800_123_999_999)),
            "2024-02-29T00:00:00.123Z"
        );
    }

    #[test]
    fn short_id_truncates_to_eight_characters() {
        assert_eq!(short_id(None), "?");
        assert_eq!(short_id(Some("")), "");
        assert_eq!(short_id(Some("abc")), "abc");
        assert_eq!(short_id(Some("12345678")), "12345678");
        assert_eq!(short_id(Some("123456789abc")), "12345678");
        // A cut inside a multi-byte character must not panic; the string is kept whole.
        assert_eq!(
            short_id(Some("a\u{e9}\u{e9}\u{e9}\u{e9}")),
            "a\u{e9}\u{e9}\u{e9}\u{e9}"
        );
        assert_eq!(
            short_id(Some("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}")),
            "\u{e9}\u{e9}\u{e9}\u{e9}"
        );
    }
}
