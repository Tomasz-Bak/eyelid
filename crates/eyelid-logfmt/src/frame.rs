//! Frame header and seal trailer (plan section 3.1).
//!
//! A frame is `header (24) ‖ payload (len) ‖ link (16)`. The chain link itself is computed
//! by `chain.rs`; this module only knows the layout.

use std::fmt;

use crate::codec::{Dec, DecodeError, Enc};
use crate::kind::FrameKind;

/// First two bytes of every frame.
pub const MAGIC: [u8; 2] = [0xE7, 0x1D];
/// Format version written to and required in the header.
pub const VERSION: u8 = 1;
/// Size of the frame header.
pub const HEADER_LEN: usize = 24;
/// Size of the chain link that follows the payload.
pub const LINK_LEN: usize = 16;
/// Largest accepted payload.
pub const MAX_PAYLOAD: usize = 65536;
/// Largest whole frame: header, payload and link.
pub const MAX_FRAME: usize = HEADER_LEN + MAX_PAYLOAD + LINK_LEN;
/// Size of the seal MAC.
pub const SEAL_MAC_LEN: usize = 32;
/// Encoded size of an unsealed trailer.
pub const UNSEALED_TRAILER_LEN: usize = 1;
/// Encoded size of a sealed trailer: flag, epoch, MAC.
pub const SEALED_TRAILER_LEN: usize = 1 + 8 + SEAL_MAC_LEN;

/// Decoded frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: FrameKind,
    /// Payload length in bytes.
    pub len: u32,
    /// Epoch nanoseconds; equals the body's `timestamp_ns`.
    pub ts: u64,
    /// 0 for `SegmentStart`, +1 per frame within a segment.
    pub seq: u64,
}

/// Why a header was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// Fewer than `HEADER_LEN` bytes.
    Short,
    /// The magic bytes do not match.
    BadMagic,
    /// An unsupported version byte.
    BadVersion(u8),
    /// An unknown kind byte.
    BadKind(u8),
    /// `len` is 0 or above `MAX_PAYLOAD`.
    BadLen(u32),
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short => f.write_str("header too short"),
            Self::BadMagic => f.write_str("bad magic"),
            Self::BadVersion(v) => write!(f, "unsupported version {v}"),
            Self::BadKind(k) => write!(f, "unknown frame kind {k}"),
            Self::BadLen(n) => write!(f, "invalid payload length {n}"),
        }
    }
}

impl std::error::Error for HeaderError {}

/// Appends the 24 header bytes for `h`.
pub fn encode_header(h: &Header, out: &mut Vec<u8>) {
    out.extend_from_slice(&MAGIC);
    out.push(VERSION);
    out.push(h.kind as u8);
    out.extend_from_slice(&h.len.to_le_bytes());
    out.extend_from_slice(&h.ts.to_le_bytes());
    out.extend_from_slice(&h.seq.to_le_bytes());
}

/// Parses the header at the front of `buf` (which may be longer). Checks magic, version,
/// kind, and `0 < len <= MAX_PAYLOAD`.
pub fn parse_header(buf: &[u8]) -> Result<Header, HeaderError> {
    let Some(h) = buf.first_chunk::<HEADER_LEN>() else {
        return Err(HeaderError::Short);
    };
    if h[0..2] != MAGIC {
        return Err(HeaderError::BadMagic);
    }
    if h[2] != VERSION {
        return Err(HeaderError::BadVersion(h[2]));
    }
    let kind = FrameKind::try_from(h[3]).map_err(HeaderError::BadKind)?;
    let len = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
    if len == 0 || len as usize > MAX_PAYLOAD {
        return Err(HeaderError::BadLen(len));
    }
    let ts = u64::from_le_bytes([h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]]);
    let seq = u64::from_le_bytes([h[16], h[17], h[18], h[19], h[20], h[21], h[22], h[23]]);
    Ok(Header { kind, len, ts, seq })
}

/// The seal trailer that ends the payload of `Heartbeat`, `Shutdown` and `SegmentEnd`.
///
/// When `Sealed`, the MAC covers `previous chain state ‖ header ‖ payload[..len - 32]`, i.e.
/// everything in the payload before the MAC itself (the `sealed` byte and the epoch included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealTrailer {
    /// No key was available.
    Unsealed,
    /// Sealed with the key of `epoch`.
    Sealed { epoch: u64, mac: [u8; SEAL_MAC_LEN] },
}

impl SealTrailer {
    /// Encoded size of this trailer.
    pub const fn encoded_len(&self) -> usize {
        match self {
            Self::Unsealed => UNSEALED_TRAILER_LEN,
            Self::Sealed { .. } => SEALED_TRAILER_LEN,
        }
    }
}

/// Appends `t`: `sealed u8 (0|1)`, then `epoch u64` and the 32-byte MAC when sealed.
pub fn encode_seal_trailer(t: &SealTrailer, out: &mut Vec<u8>) {
    let mut e = Enc::new(out);
    match t {
        SealTrailer::Unsealed => e.put_u8(0),
        SealTrailer::Sealed { epoch, mac } => {
            e.put_u8(1);
            e.put_u64(*epoch);
            e.put_bytes(mac);
        }
    }
}

/// Reads a seal trailer from the cursor.
pub fn decode_seal_trailer(d: &mut Dec<'_>) -> Result<SealTrailer, DecodeError> {
    match d.get_u8()? {
        0 => Ok(SealTrailer::Unsealed),
        1 => {
            let epoch = d.get_u64()?;
            let mac = d.get_array::<SEAL_MAC_LEN>()?;
            Ok(SealTrailer::Sealed { epoch, mac })
        }
        _ => Err(DecodeError::BadEnum { field: "sealed" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            kind: FrameKind::Heartbeat,
            len: 42,
            ts: 0x0102_0304_0506_0708,
            seq: 9,
        }
    }

    fn bytes(h: &Header) -> Vec<u8> {
        let mut v = Vec::new();
        encode_header(h, &mut v);
        v
    }

    #[test]
    fn header_round_trip_and_layout() {
        let h = sample();
        let b = bytes(&h);
        assert_eq!(b.len(), HEADER_LEN);
        assert_eq!(&b[..4], &[0xE7, 0x1D, 1, 7]);
        assert_eq!(&b[4..8], &42u32.to_le_bytes());
        assert_eq!(&b[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&b[16..24], &9u64.to_le_bytes());
        assert_eq!(parse_header(&b), Ok(h));
        // Bytes after the header are ignored.
        let mut longer = b.clone();
        longer.extend_from_slice(&[0xFF; 10]);
        assert_eq!(parse_header(&longer), Ok(h));
    }

    #[test]
    fn header_rejections() {
        let good = bytes(&sample());
        assert_eq!(
            parse_header(&good[..HEADER_LEN - 1]),
            Err(HeaderError::Short)
        );
        assert_eq!(parse_header(&[]), Err(HeaderError::Short));

        let mut b = good.clone();
        b[0] ^= 1;
        assert_eq!(parse_header(&b), Err(HeaderError::BadMagic));
        let mut b = good.clone();
        b[1] ^= 1;
        assert_eq!(parse_header(&b), Err(HeaderError::BadMagic));
        let mut b = good.clone();
        b[2] = 2;
        assert_eq!(parse_header(&b), Err(HeaderError::BadVersion(2)));
        let mut b = good.clone();
        b[3] = 17;
        assert_eq!(parse_header(&b), Err(HeaderError::BadKind(17)));

        for bad_len in [0u32, MAX_PAYLOAD as u32 + 1, u32::MAX] {
            let mut h = sample();
            h.len = bad_len;
            assert_eq!(parse_header(&bytes(&h)), Err(HeaderError::BadLen(bad_len)));
        }
        for ok_len in [1u32, MAX_PAYLOAD as u32] {
            let mut h = sample();
            h.len = ok_len;
            assert_eq!(parse_header(&bytes(&h)), Ok(h));
        }
    }

    #[test]
    fn seal_trailer_round_trip() {
        let sealed = SealTrailer::Sealed {
            epoch: 7,
            mac: [0xAA; 32],
        };
        for t in [SealTrailer::Unsealed, sealed] {
            let mut v = Vec::new();
            encode_seal_trailer(&t, &mut v);
            assert_eq!(v.len(), t.encoded_len());
            assert_eq!(v[0], matches!(t, SealTrailer::Sealed { .. }) as u8);
            let mut d = Dec::new(&v);
            assert_eq!(decode_seal_trailer(&mut d), Ok(t));
            assert_eq!(d.finish(), Ok(()));
        }
        let mut v = Vec::new();
        encode_seal_trailer(&sealed, &mut v);
        assert_eq!(
            &v[..9],
            &[1, 7, 0, 0, 0, 0, 0, 0, 0],
            "flag, then epoch little-endian"
        );
        assert_eq!(&v[9..], &[0xAA; 32]);
        assert_eq!(
            decode_seal_trailer(&mut Dec::new(&[2])),
            Err(DecodeError::BadEnum { field: "sealed" })
        );
        assert_eq!(
            decode_seal_trailer(&mut Dec::new(&[1, 0, 0])),
            Err(DecodeError::Short)
        );
    }
}
