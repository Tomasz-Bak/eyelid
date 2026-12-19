//! Placeholder-aware formatting shared by the text renderings.

use eyelid_common::util::format_utc;

pub(crate) fn opt<T: ToString>(v: Option<T>) -> String {
    v.map_or_else(|| "?".to_owned(), |v| v.to_string())
}

pub(crate) fn or_q(v: &Option<String>) -> &str {
    v.as_deref().unwrap_or("?")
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
