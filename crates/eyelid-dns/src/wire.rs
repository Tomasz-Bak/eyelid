//! RFC 1035 DNS wire protocol parser.
//!
//! Provides zero-dependency parsing of DNS headers, questions and answer addresses, plus a
//! query builder.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use eyelid_common::proto::{QTYPE_A, QTYPE_AAAA};

/// Minimum valid DNS header size in bytes.
pub const DNS_HEADER_LEN: usize = 12;

/// Standard DNS Query Classes.
pub const QCLASS_IN: u16 = 1;

/// DNS Response Codes (RCODE).
pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// Mask indicating an RFC 1035 label compression pointer (top two bits set: 0xC0).
pub const LABEL_POINTER_MASK: u8 = 0xC0;

/// Maximum allowed length of a single DNS domain label (RFC 1035).
pub const MAX_LABEL_LEN: usize = 63;

/// Maximum allowed length of a fully-qualified domain name (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Length in bytes of the question section trailer (2-byte QTYPE + 2-byte QCLASS).
pub const QUESTION_TRAILER_LEN: usize = 4;

/// Fixed-length portion of a DNS resource record header before RDLENGTH and RDATA (RFC 1035).
pub const RR_FIXED_LEN: usize = 10;

/// Errors encountered while parsing DNS wire datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    /// Datagram is shorter than the 12-byte DNS header.
    PacketTooShort,
    /// Packet is marked as a response (QR = 1), not a query.
    NotAQuery,
    /// Packet contains zero questions (QDCOUNT = 0).
    NoQuestions,
    /// Packet contains multiple questions (QDCOUNT > 1) which is unsupported.
    MultipleQuestionsNotSupported,
    /// A domain label exceeds the 63-byte RFC 1035 limit.
    LabelTooLong,
    /// Question section contains a compression pointer (0xC0), forbidden in queries.
    CompressionInQuestion,
    /// Total domain name exceeds the 253-character RFC 1035 limit.
    DomainTooLong,
    /// Label bytes are not valid UTF-8/ASCII.
    InvalidLabelEncoding,
    /// Unexpected end of datagram while parsing labels or question metadata.
    TruncatedPacket,
}

impl fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooShort => write!(f, "datagram shorter than 12-byte DNS header"),
            Self::NotAQuery => write!(f, "DNS packet QR flag indicates a response, not a query"),
            Self::NoQuestions => write!(f, "DNS packet contains no questions (QDCOUNT = 0)"),
            Self::MultipleQuestionsNotSupported => {
                write!(f, "DNS packet has multiple questions (QDCOUNT > 1)")
            }
            Self::LabelTooLong => write!(f, "DNS domain label exceeds 63 bytes"),
            Self::CompressionInQuestion => {
                write!(f, "compression pointer encountered in DNS question section")
            }
            Self::DomainTooLong => write!(f, "full domain name exceeds 253 bytes"),
            Self::InvalidLabelEncoding => write!(f, "invalid character encoding in domain label"),
            Self::TruncatedPacket => write!(f, "unexpected end of packet while parsing question"),
        }
    }
}

impl std::error::Error for DnsWireError {}

/// Parsed 12-byte RFC 1035 DNS Header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsHeader {
    /// 16-bit transaction identifier assigned by the query client.
    pub id: u16,
    /// Query (false) or Response (true).
    pub qr: bool,
    /// 4-bit operation code (0 = standard query).
    pub opcode: u8,
    /// Authoritative Answer flag.
    pub aa: bool,
    /// Truncation flag.
    pub tc: bool,
    /// Recursion Desired flag.
    pub rd: bool,
    /// Recursion Available flag.
    pub ra: bool,
    /// 3-bit reserved field (should be 0).
    pub z: u8,
    /// 4-bit response code.
    pub rcode: u8,
    /// Number of entries in Question section.
    pub qdcount: u16,
    /// Number of resource records in Answer section.
    pub ancount: u16,
    /// Number of name server resource records in Authority section.
    pub nscount: u16,
    /// Number of resource records in Additional records section.
    pub arcount: u16,
}

/// Parsed RFC 1035 DNS Question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Lowercase normalized domain name without trailing dot (e.g., "api.example.com").
    pub domain: String,
    /// 16-bit query type (e.g. 1 = A, 28 = AAAA).
    pub qtype: u16,
    /// 16-bit query class (typically 1 = IN).
    pub qclass: u16,
    /// Total byte length of this Question section in the raw packet.
    pub question_bytes_len: usize,
}

/// Packs RFC 1035 16-bit flags.
#[allow(clippy::too_many_arguments)]
pub const fn pack_flags(
    qr: bool,
    opcode: u8,
    aa: bool,
    tc: bool,
    rd: bool,
    ra: bool,
    z: u8,
    rcode: u8,
) -> u16 {
    let mut flags = 0u16;
    if qr {
        flags |= 1 << 15;
    }
    flags |= ((opcode as u16) & 0x0F) << 11;
    if aa {
        flags |= 1 << 10;
    }
    if tc {
        flags |= 1 << 9;
    }
    if rd {
        flags |= 1 << 8;
    }
    if ra {
        flags |= 1 << 7;
    }
    flags |= ((z as u16) & 0x07) << 4;
    flags |= (rcode as u16) & 0x0F;
    flags
}

/// Unpacks RFC 1035 16-bit flags.
pub const fn unpack_flags(flags: u16) -> (bool, u8, bool, bool, bool, bool, u8, u8) {
    let qr = (flags & (1 << 15)) != 0;
    let opcode = ((flags >> 11) & 0x0F) as u8;
    let aa = (flags & (1 << 10)) != 0;
    let tc = (flags & (1 << 9)) != 0;
    let rd = (flags & (1 << 8)) != 0;
    let ra = (flags & (1 << 7)) != 0;
    let z = ((flags >> 4) & 0x07) as u8;
    let rcode = (flags & 0x0F) as u8;
    (qr, opcode, aa, tc, rd, ra, z, rcode)
}

/// Reads the big-endian `u16` at `offset`; the caller has already bounds-checked it.
fn be16(packet: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([packet[offset], packet[offset + 1]])
}

/// Parses the 12-byte header from the beginning of a DNS packet.
pub fn parse_header(packet: &[u8]) -> Result<DnsHeader, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::PacketTooShort);
    }

    let (qr, opcode, aa, tc, rd, ra, z, rcode) = unpack_flags(be16(packet, 2));

    Ok(DnsHeader {
        id: be16(packet, 0),
        qr,
        opcode,
        aa,
        tc,
        rd,
        ra,
        z,
        rcode,
        qdcount: be16(packet, 4),
        ancount: be16(packet, 6),
        nscount: be16(packet, 8),
        arcount: be16(packet, 10),
    })
}

/// Parses the Question section starting at `offset` (usually offset 12).
pub fn parse_question(packet: &[u8], offset: usize) -> Result<DnsQuestion, DnsWireError> {
    let mut curr = offset;
    let mut domain = String::new();

    loop {
        let &len = packet.get(curr).ok_or(DnsWireError::TruncatedPacket)?;
        curr += 1;
        if len == 0 {
            break;
        }
        if len & LABEL_POINTER_MASK == LABEL_POINTER_MASK {
            return Err(DnsWireError::CompressionInQuestion);
        }
        let len = len as usize;
        if len > MAX_LABEL_LEN {
            return Err(DnsWireError::LabelTooLong);
        }

        let label = packet.get(curr..curr + len).ok_or(DnsWireError::TruncatedPacket)?;
        let label = std::str::from_utf8(label).map_err(|_| DnsWireError::InvalidLabelEncoding)?;
        if !domain.is_empty() {
            domain.push('.');
        }
        domain.push_str(label);
        curr += len;
    }

    if domain.is_empty() {
        domain.push('.');
    } else {
        domain.make_ascii_lowercase();
    }
    if domain.len() > MAX_DOMAIN_LEN {
        return Err(DnsWireError::DomainTooLong);
    }

    // QTYPE (2 bytes) and QCLASS (2 bytes) follow the labels.
    if packet.len() < curr + QUESTION_TRAILER_LEN {
        return Err(DnsWireError::TruncatedPacket);
    }
    let qtype = be16(packet, curr);
    let qclass = be16(packet, curr + 2);
    curr += QUESTION_TRAILER_LEN;

    Ok(DnsQuestion {
        domain,
        qtype,
        qclass,
        question_bytes_len: curr - offset,
    })
}

/// Parses a standard DNS query datagram (header + first question).
pub fn parse_query(packet: &[u8]) -> Result<(DnsHeader, DnsQuestion), DnsWireError> {
    let header = parse_header(packet)?;

    if header.qr {
        return Err(DnsWireError::NotAQuery);
    }

    if header.qdcount == 0 {
        return Err(DnsWireError::NoQuestions);
    }

    if header.qdcount > 1 {
        return Err(DnsWireError::MultipleQuestionsNotSupported);
    }

    let question = parse_question(packet, DNS_HEADER_LEN)?;
    Ok((header, question))
}

/// Skips a DNS name starting at `offset`, handling both uncompressed labels and compression pointers.
/// Returns the offset immediately after the name, or `None` if malformed or truncated.
fn skip_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let &b = packet.get(offset)?;
        match b & LABEL_POINTER_MASK {
            0 if b == 0 => return Some(offset + 1),
            0 => {
                offset += 1 + b as usize;
                if offset > packet.len() {
                    return None;
                }
            }
            LABEL_POINTER_MASK => return (offset + 2 <= packet.len()).then_some(offset + 2),
            _ => return None,
        }
    }
}

/// Extracts IN-class A/AAAA addresses from the Answer section of a DNS response.
/// Best-effort: returns addresses parsed before any malformation; empty for non-responses.
pub fn parse_answer_addrs(packet: &[u8]) -> Vec<IpAddr> {
    let mut addrs = Vec::new();
    let Ok(header) = parse_header(packet) else {
        return addrs;
    };
    if !header.qr || header.rcode != RCODE_NOERROR {
        return addrs;
    }

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..header.qdcount {
        match skip_name(packet, offset) {
            Some(o) if packet.len() - o >= QUESTION_TRAILER_LEN => offset = o + QUESTION_TRAILER_LEN,
            _ => return addrs,
        }
    }

    for _ in 0..header.ancount {
        let Some(o) = skip_name(packet, offset) else {
            break;
        };
        if packet.len() - o < RR_FIXED_LEN {
            break;
        }
        let rtype = be16(packet, o);
        let rclass = be16(packet, o + 2);
        let rdlength = be16(packet, o + 8) as usize;
        let rdata = o + RR_FIXED_LEN;
        let Some(rdata_bytes) = packet.get(rdata..rdata + rdlength) else {
            break;
        };

        if rclass == QCLASS_IN {
            if rtype == QTYPE_A {
                if let Ok(octets) = <[u8; 4]>::try_from(rdata_bytes) {
                    addrs.push(IpAddr::V4(Ipv4Addr::from(octets)));
                }
            } else if rtype == QTYPE_AAAA {
                if let Ok(octets) = <[u8; 16]>::try_from(rdata_bytes) {
                    addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
        }

        offset = rdata + rdlength;
    }

    addrs
}

/// Synthesizes a raw DNS query packet.
pub fn build_query(id: u16, domain: &str, qtype: u16, rd: bool) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    let flags = pack_flags(false, 0, false, false, rd, false, 0, 0);

    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    let domain = domain.trim().trim_end_matches('.');
    if !domain.is_empty() {
        for label in domain.split('.') {
            buf.push(label.len() as u8);
            buf.extend_from_slice(label.as_bytes());
        }
    }
    buf.push(0x00); // null terminator

    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    buf
}
