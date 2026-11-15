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
    let mut out = vec![0u8; 64];
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_CHARS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_CHARS[(b & 0x0f) as usize];
    }
    String::from_utf8(out).expect("hex chars are valid ASCII")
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
    for i in 0..32 {
        let high = hex_val(b[i * 2])?;
        let low = hex_val(b[i * 2 + 1])?;
        bytes[i] = (high << 4) | low;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip() {
        let original = [0xab; 32];
        let encoded = hex_encode_32(&original);
        assert_eq!(encoded, "abababababababababababababababababababababababababababababababab");
        let decoded = hex_decode_32(&encoded).expect("valid hex decode");
        assert_eq!(decoded, original);

        let uppercase = "AB".repeat(32);
        let decoded_upper = hex_decode_32(&uppercase).expect("valid uppercase hex decode");
        assert_eq!(decoded_upper, original);

        for chunk in 0..8u8 {
            let mut bytes = [0u8; 32];
            for i in 0..32u8 {
                bytes[i as usize] = chunk * 32 + i;
            }
            let enc = hex_encode_32(&bytes);
            let dec = hex_decode_32(&enc).expect("valid hex roundtrip");
            assert_eq!(dec, bytes);
        }
    }

    #[test]
    fn test_now_epoch_ns_nonzero() {
        let ts = now_epoch_ns();
        assert!(ts > 1_000_000_000_000_000_000);
    }

    #[test]
    fn test_hex_decode_digits() {
        let hex = "0123456789012345678901234567890123456789012345678901234567890123";
        let decoded = hex_decode_32(hex).expect("valid decimal digit hex decode");
        assert_eq!(decoded[0], 0x01);
        assert_eq!(decoded[1], 0x23);
        assert_eq!(decoded[2], 0x45);
        assert_eq!(decoded[3], 0x67);
        assert_eq!(decoded[4], 0x89);
    }

    #[test]
    fn test_hex_decode_rejects() {
        let short = "ab".repeat(31) + "a"; // 63 chars
        assert!(hex_decode_32(&short).is_none());

        let long = "ab".repeat(32) + "a"; // 65 chars
        assert!(hex_decode_32(&long).is_none());

        let invalid_char = "ab".repeat(31) + "ag"; // 64 chars, 'g' is invalid
        assert!(hex_decode_32(&invalid_char).is_none());
    }
}
