//! Common timing and encoding utilities.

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
