//! Common timing and encoding utilities.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

/// Number of nanoseconds in one second.
pub const NANOS_PER_SEC: u64 = 1_000_000_000;
/// Number of nanoseconds in one millisecond.
pub const NANOS_PER_MILLI: u64 = 1_000_000;

/// Returns current epoch time in nanoseconds.
pub fn now_epoch_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

/// Escapes control characters (U+0000..U+001F, U+007F..U+009F) as `\xNN` for text output.
///
/// Comms, paths and DNS names in records come from the monitored host; printed raw they could
/// inject terminal escapes or fake lines. Borrows `s` unchanged when it has no control character.
pub fn escape_control(s: &str) -> Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            let _ = write!(out, "\\x{:02x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Like [`escape_control`], but also escapes every [`is_deceptive_char`] (bidirectional
/// overrides, zero-width and format characters, separators): `\xNN` below U+0100, else
/// `\u{NNNN}`. For text that a device or another untrusted party chose (USB strings).
pub fn escape_untrusted(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_deceptive_char) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if !is_deceptive_char(c) {
            out.push(c);
        } else if u32::from(c) < 0x100 {
            let _ = write!(out, "\\x{:02x}", u32::from(c));
        } else {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        }
    }
    Cow::Owned(out)
}

/// True for characters that change how text displays without being visible: control
/// characters, bidirectional overrides and isolates, zero-width and other format characters,
/// and line/paragraph separators. Free text that ends up in alerts (a manifest change reason)
/// must not contain them, or it can disguise what an operator reads.
pub fn is_deceptive_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

/// Encodes a 32-byte array into a 64-character lowercase hex string.
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX_CHARS[(b >> 4) as usize] as char);
        out.push(HEX_CHARS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns true when the lowercase hex form of `hash` starts with `prefix`
/// (compared case-insensitively). An empty prefix matches; a prefix containing
/// non-hex characters or longer than 64 characters never matches.
pub fn hex_prefix_matches(hash: &[u8; 32], prefix: &str) -> bool {
    const HEX_CHARS: &[u8; 16] = b"0123456789abcdef";
    let p = prefix.as_bytes();
    if p.len() > 64 {
        return false;
    }
    p.iter().enumerate().all(|(i, &c)| {
        let b = hash[i / 2];
        let nibble = if i % 2 == 0 { b >> 4 } else { b & 0x0f };
        HEX_CHARS[nibble as usize] == c.to_ascii_lowercase()
    })
}

/// Decodes a 64-character hex string (case-insensitive) into a 32-byte array.
pub fn hex_decode_32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let hex_val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut bytes = [0u8; 32];
    for (out, pair) in bytes.iter_mut().zip(b.as_chunks::<2>().0) {
        *out = (hex_val(pair[0])? << 4) | hex_val(pair[1])?;
    }
    Some(bytes)
}

/// Inverse of `days_from_civil`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Formats epoch nanoseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC).
pub fn format_utc(ns: u64) -> String {
    let secs = ns / NANOS_PER_SEC;
    let ms = (ns % NANOS_PER_SEC) / NANOS_PER_MILLI;
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0] = 0xab;
        h[1] = 0xcd;
        h[31] = 0x0f;
        h
    }

    #[test]
    fn escape_control_escapes_c0_del_and_c1_only() {
        assert!(matches!(
            escape_control("/usr/bin/zé ✓"),
            Cow::Borrowed("/usr/bin/zé ✓")
        ));
        assert_eq!(
            escape_control("a\x1b[2J\nb\0\t\r"),
            "a\\x1b[2J\\x0ab\\x00\\x09\\x0d"
        );
        assert_eq!(
            escape_control("\x7f\u{85}\u{9b}\u{a0}"),
            "\\x7f\\x85\\x9b\u{a0}"
        );
        assert_eq!(escape_control(""), "");
    }

    #[test]
    fn escape_untrusted_escapes_controls_and_deceptive_chars() {
        assert!(matches!(escape_untrusted("Kingston ✓"), Cow::Borrowed(_)));
        assert_eq!(
            escape_untrusted("evil\u{202E}gpj.exe\x1b\u{200B}"),
            "evil\\u{202e}gpj.exe\\x1b\\u{200b}"
        );
        assert_eq!(escape_untrusted("\u{ad}\u{85}"), "\\xad\\x85");
    }

    #[test]
    fn deceptive_chars_cover_bidi_zero_width_and_separators_only() {
        for c in [
            '\u{202E}', '\u{2066}', '\u{200B}', '\u{200D}', '\u{FEFF}', '\u{2028}', '\u{00AD}',
            '\n', '\u{85}',
        ] {
            assert!(is_deceptive_char(c), "{c:?}");
        }
        for c in ['a', ' ', 'é', '✓', '\u{00A0}', '-', '漢'] {
            assert!(!is_deceptive_char(c), "{c:?}");
        }
    }

    #[test]
    fn prefix_matches_case_insensitive() {
        let h = sample();
        assert!(hex_prefix_matches(&h, ""));
        assert!(hex_prefix_matches(&h, "a"));
        assert!(hex_prefix_matches(&h, "ABCd"));
        assert!(hex_prefix_matches(&h, "abc"));
        assert!(!hex_prefix_matches(&h, "abd"));
        assert!(!hex_prefix_matches(&h, "bcd"));
    }

    #[test]
    fn prefix_full_and_invalid() {
        let h = sample();
        let full = hex_encode_32(&h);
        assert!(hex_prefix_matches(&h, &full));
        assert!(hex_prefix_matches(&h, &full.to_uppercase()));
        assert!(!hex_prefix_matches(&h, &format!("{full}0")));
        assert!(!hex_prefix_matches(&h, "xyz"));
        assert!(!hex_prefix_matches(&h, "ab cd"));
        assert!(!hex_prefix_matches(&h, "é"));
    }
}
