//! Primitive encoding and total decoding (plan section 3.3). All integers are little-endian.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Longest string the encoder writes; the decoder rejects anything longer.
pub const MAX_STR: usize = 16384;

/// Why a payload failed to decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The payload ended before a field was complete.
    Short,
    /// Bytes remain after the last field.
    Trailing,
    /// A string is not valid UTF-8.
    BadUtf8,
    /// A string length exceeds `MAX_STR`.
    StrTooLong,
    /// An address tag is neither 4 nor 6.
    BadIpTag,
    /// A flags byte has an undefined bit set.
    BadFlags,
    /// An enum byte has no defined meaning.
    BadEnum { field: &'static str },
    /// Any other semantic violation.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short => f.write_str("payload too short"),
            Self::Trailing => f.write_str("trailing bytes after last field"),
            Self::BadUtf8 => f.write_str("string is not valid UTF-8"),
            Self::StrTooLong => f.write_str("string longer than the maximum"),
            Self::BadIpTag => f.write_str("bad address tag"),
            Self::BadFlags => f.write_str("undefined flag bit set"),
            Self::BadEnum { field } => write!(f, "invalid value for {field}"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Appends primitives to a byte vector. Encoding is infallible.
pub struct Enc<'a>(pub &'a mut Vec<u8>);

impl<'a> Enc<'a> {
    /// Wraps `out`; bytes are appended.
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        Self(out)
    }

    /// Appends one byte.
    pub fn put_u8(&mut self, v: u8) {
        self.0.push(v);
    }

    /// Appends a `u16`.
    pub fn put_u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a `u32`.
    pub fn put_u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a `u64`.
    pub fn put_u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends an `i32`.
    pub fn put_i32(&mut self, v: i32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }

    /// Appends a string as `u16` length plus UTF-8, truncated at a char boundary to `MAX_STR`.
    pub fn put_str(&mut self, s: &str) {
        self.put_str_max(s, MAX_STR);
    }

    /// Like [`Enc::put_str`], truncated to `max` bytes (`max <= MAX_STR`).
    pub fn put_str_max(&mut self, s: &str, max: usize) {
        let mut n = s.len().min(max).min(MAX_STR);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        self.put_u16(n as u16);
        self.0.extend_from_slice(&s.as_bytes()[..n]);
    }

    /// Appends an address: tag 4 or 6, then the octets.
    pub fn put_ip(&mut self, ip: &IpAddr) {
        match ip {
            IpAddr::V4(a) => {
                self.put_u8(4);
                self.0.extend_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                self.put_u8(6);
                self.0.extend_from_slice(&a.octets());
            }
        }
    }

    /// Appends an address and a port. IPv6 flowinfo and scope id are not stored.
    pub fn put_sockaddr(&mut self, sa: &SocketAddr) {
        self.put_ip(&sa.ip());
        self.put_u16(sa.port());
    }

    /// Appends raw bytes.
    pub fn put_bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
}

/// Bounds-checked read cursor over a payload.
pub struct Dec<'a> {
    buf: &'a [u8],
}

impl<'a> Dec<'a> {
    /// Starts reading at the front of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Bytes not consumed yet.
    pub fn remaining(&self) -> usize {
        self.buf.len()
    }

    /// Takes the next `n` bytes.
    pub fn get_bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.buf.len() < n {
            return Err(DecodeError::Short);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    /// Takes the next `N` bytes as an array.
    pub fn get_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.get_bytes(N)?);
        Ok(a)
    }

    /// Reads one byte.
    pub fn get_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.get_array::<1>()?[0])
    }

    /// Reads a `u16`.
    pub fn get_u16(&mut self) -> Result<u16, DecodeError> {
        Ok(u16::from_le_bytes(self.get_array()?))
    }

    /// Reads a `u32`.
    pub fn get_u32(&mut self) -> Result<u32, DecodeError> {
        Ok(u32::from_le_bytes(self.get_array()?))
    }

    /// Reads a `u64`.
    pub fn get_u64(&mut self) -> Result<u64, DecodeError> {
        Ok(u64::from_le_bytes(self.get_array()?))
    }

    /// Reads an `i32`.
    pub fn get_i32(&mut self) -> Result<i32, DecodeError> {
        Ok(i32::from_le_bytes(self.get_array()?))
    }

    /// Reads a length-prefixed UTF-8 string.
    pub fn get_str(&mut self) -> Result<String, DecodeError> {
        let n = self.get_u16()? as usize;
        if n > MAX_STR {
            return Err(DecodeError::StrTooLong);
        }
        let bytes = self.get_bytes(n)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| DecodeError::BadUtf8)
    }

    /// Reads a tagged address.
    pub fn get_ip(&mut self) -> Result<IpAddr, DecodeError> {
        match self.get_u8()? {
            4 => Ok(IpAddr::V4(Ipv4Addr::from(self.get_array::<4>()?))),
            6 => Ok(IpAddr::V6(Ipv6Addr::from(self.get_array::<16>()?))),
            _ => Err(DecodeError::BadIpTag),
        }
    }

    /// Reads an address and a port.
    pub fn get_sockaddr(&mut self) -> Result<SocketAddr, DecodeError> {
        let ip = self.get_ip()?;
        Ok(SocketAddr::new(ip, self.get_u16()?))
    }

    /// Succeeds only when every byte was consumed.
    pub fn finish(self) -> Result<(), DecodeError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::Trailing)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn primitives_round_trip_little_endian() {
        let mut out = Vec::new();
        let mut e = Enc::new(&mut out);
        e.put_u8(0xAB);
        e.put_u16(0x0102);
        e.put_u32(0x0304_0506);
        e.put_u64(u64::MAX - 1);
        e.put_i32(i32::MIN);
        assert_eq!(
            out,
            [
                0xAB, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                0xFF, 0x00, 0x00, 0x00, 0x80
            ]
        );
        let mut d = Dec::new(&out);
        assert_eq!(d.get_u8(), Ok(0xAB));
        assert_eq!(d.get_u16(), Ok(0x0102));
        assert_eq!(d.get_u32(), Ok(0x0304_0506));
        assert_eq!(d.get_u64(), Ok(u64::MAX - 1));
        assert_eq!(d.get_i32(), Ok(i32::MIN));
        assert_eq!(d.finish(), Ok(()));
    }

    #[test]
    fn str_truncates_at_char_boundary() {
        // 'é' is 2 bytes; the leading 'a' puts MAX_STR in the middle of a char.
        let s = format!("a{}", "é".repeat(MAX_STR));
        let mut out = Vec::new();
        Enc::new(&mut out).put_str(&s);
        let mut d = Dec::new(&out);
        let got = d.get_str().unwrap();
        assert_eq!(got.len(), MAX_STR - 1, "cut must not split the final char");
        assert!(s.starts_with(&got));
        assert_eq!(d.finish(), Ok(()));

        let exact = "x".repeat(MAX_STR);
        let mut out = Vec::new();
        Enc::new(&mut out).put_str(&exact);
        assert_eq!(Dec::new(&out).get_str().unwrap(), exact);
        let mut out = Vec::new();
        Enc::new(&mut out).put_str("");
        assert_eq!(Dec::new(&out).get_str().unwrap(), "");
    }

    #[test]
    fn str_rejections() {
        let mut out = Vec::new();
        let mut e = Enc::new(&mut out);
        e.put_u16(MAX_STR as u16 + 1);
        e.put_bytes(&vec![b'a'; MAX_STR + 1]);
        assert_eq!(Dec::new(&out).get_str(), Err(DecodeError::StrTooLong));
        assert_eq!(
            Dec::new(&[2, 0, 0xFF, 0xFE]).get_str(),
            Err(DecodeError::BadUtf8)
        );
        assert_eq!(Dec::new(&[5, 0, b'a']).get_str(), Err(DecodeError::Short));
    }

    #[test]
    fn ip_and_sockaddr() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let sa: SocketAddr = "[2001:db8::2]:853".parse().unwrap();
        let mut out = Vec::new();
        let mut e = Enc::new(&mut out);
        e.put_ip(&v4);
        e.put_ip(&v6);
        e.put_sockaddr(&sa);
        assert_eq!(out.len(), 5 + 17 + 17 + 2);
        let mut d = Dec::new(&out);
        assert_eq!(d.get_ip(), Ok(v4));
        assert_eq!(d.get_ip(), Ok(v6));
        assert_eq!(d.get_sockaddr(), Ok(sa));
        assert_eq!(d.finish(), Ok(()));
        assert_eq!(
            Dec::new(&[5, 0, 0, 0, 0]).get_ip(),
            Err(DecodeError::BadIpTag)
        );
        assert_eq!(Dec::new(&[6, 0, 0, 0, 0]).get_ip(), Err(DecodeError::Short));
    }

    #[test]
    fn finish_reports_trailing() {
        let mut d = Dec::new(&[1, 2]);
        assert_eq!(d.get_u8(), Ok(1));
        assert_eq!(d.finish(), Err(DecodeError::Trailing));
        assert_eq!(Dec::new(&[]).get_u8(), Err(DecodeError::Short));
        assert_eq!(
            Dec::new(&[1, 2, 3]).get_array::<4>(),
            Err(DecodeError::Short)
        );
    }
}
