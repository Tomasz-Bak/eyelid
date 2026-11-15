//! RFC 1035 DNS wire protocol parser and response synthesizer.
//!
//! Provides zero-dependency parsing of DNS headers and questions, as well as
//! synthesis of NXDOMAIN, Sinkhole, and error responses.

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

/// Standard compression pointer referencing the Question section at offset 12 (0xC00C).
pub const QNAME_PTR: [u8; 2] = [0xC0, 0x0C];

/// QR bit mask in DNS header byte 2 (flags high byte): 1 = response, 0 = query (RFC 1035).
const QR_BIT: u8 = 0x80;

/// Returns true if the packet is at least a full DNS header and its QR flag indicates a response.
pub fn is_response(packet: &[u8]) -> bool {
    packet.len() >= DNS_HEADER_LEN && packet[2] & QR_BIT != 0
}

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

/// Parses the 12-byte header from the beginning of a DNS packet.
pub fn parse_header(packet: &[u8]) -> Result<DnsHeader, DnsWireError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::PacketTooShort);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags_raw = u16::from_be_bytes([packet[2], packet[3]]);
    let (qr, opcode, aa, tc, rd, ra, z, rcode) = unpack_flags(flags_raw);

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    Ok(DnsHeader {
        id,
        qr,
        opcode,
        aa,
        tc,
        rd,
        ra,
        z,
        rcode,
        qdcount,
        ancount,
        nscount,
        arcount,
    })
}

/// Parses the Question section starting at `offset` (usually offset 12).
pub fn parse_question(packet: &[u8], offset: usize) -> Result<DnsQuestion, DnsWireError> {
    if offset >= packet.len() {
        return Err(DnsWireError::TruncatedPacket);
    }

    let mut curr = offset;
    let mut labels = Vec::new();

    loop {
        if curr >= packet.len() {
            return Err(DnsWireError::TruncatedPacket);
        }

        let len = packet[curr] as usize;
        if len == 0 {
            curr += 1;
            break;
        }

        // Pointer / compression check (0xC0) or label length check
        if (len as u8) & LABEL_POINTER_MASK == LABEL_POINTER_MASK {
            return Err(DnsWireError::CompressionInQuestion);
        } else if len > MAX_LABEL_LEN {
            return Err(DnsWireError::LabelTooLong);
        }

        curr += 1;
        if curr + len > packet.len() {
            return Err(DnsWireError::TruncatedPacket);
        }

        let label_slice = &packet[curr..curr + len];
        let label_str = std::str::from_utf8(label_slice)
            .map_err(|_| DnsWireError::InvalidLabelEncoding)?;

        labels.push(label_str.to_ascii_lowercase());
        curr += len;
    }

    let domain = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };

    if domain.len() > MAX_DOMAIN_LEN {
        return Err(DnsWireError::DomainTooLong);
    }

    // Must have 4 bytes after labels for QTYPE (2 bytes) and QCLASS (2 bytes)
    if curr + QUESTION_TRAILER_LEN > packet.len() {
        return Err(DnsWireError::TruncatedPacket);
    }

    let qtype = u16::from_be_bytes([packet[curr], packet[curr + 1]]);
    let qclass = u16::from_be_bytes([packet[curr + 2], packet[curr + 3]]);
    curr += QUESTION_TRAILER_LEN;

    let question_bytes_len = curr - offset;

    Ok(DnsQuestion {
        domain,
        qtype,
        qclass,
        question_bytes_len,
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
        if offset >= packet.len() {
            return None;
        }
        let b = packet[offset];
        if b == 0 {
            return Some(offset + 1);
        }
        if (b & LABEL_POINTER_MASK) == LABEL_POINTER_MASK {
            return if offset + 2 <= packet.len() {
                Some(offset + 2)
            } else {
                None
            };
        }
        if (b & LABEL_POINTER_MASK) != 0 {
            return None;
        }
        let len = b as usize;
        if offset + 1 + len > packet.len() {
            return None;
        }
        offset += 1 + len;
    }
}

/// Extracts IN-class A/AAAA addresses from the Answer section of a DNS response.
/// Best-effort: returns addresses parsed before any malformation; empty for non-responses.
pub fn parse_answer_addrs(packet: &[u8]) -> Vec<IpAddr> {
    let header = match parse_header(packet) {
        Ok(h) => h,
        Err(_) => return Vec::new(),
    };

    if !header.qr || header.rcode != RCODE_NOERROR {
        return Vec::new();
    }

    let mut offset = DNS_HEADER_LEN;
    for _ in 0..header.qdcount {
        offset = match skip_name(packet, offset) {
            Some(o) => o,
            None => return Vec::new(),
        };
        if packet.len() - offset < QUESTION_TRAILER_LEN {
            return Vec::new();
        }
        offset += QUESTION_TRAILER_LEN;
    }

    let mut addrs = Vec::new();
    for _ in 0..header.ancount {
        offset = match skip_name(packet, offset) {
            Some(o) => o,
            None => return addrs,
        };

        if packet.len() - offset < RR_FIXED_LEN {
            return addrs;
        }

        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += RR_FIXED_LEN;

        if packet.len() - offset < rdlength {
            return addrs;
        }

        if rclass == QCLASS_IN {
            if rtype == QTYPE_A && rdlength == 4 {
                let octets: [u8; 4] = packet[offset..offset + 4].try_into().unwrap();
                addrs.push(IpAddr::V4(Ipv4Addr::from(octets)));
            } else if rtype == QTYPE_AAAA && rdlength == 16 {
                let octets: [u8; 16] = packet[offset..offset + 16].try_into().unwrap();
                addrs.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }

        offset += rdlength;
    }

    addrs
}

/// Synthesizes a raw DNS query packet for testing and client requests.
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

/// Appends a 12-byte DNS header with NSCOUNT=0 and ARCOUNT=0 to the buffer.
fn push_header(buf: &mut Vec<u8>, id: u16, flags: u16, qdcount: u16, ancount: u16) {
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&qdcount.to_be_bytes());
    buf.extend_from_slice(&ancount.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
}

/// Builds an RFC 1035 NXDOMAIN response packet mirroring the original query question.
pub fn build_nxdomain_response(
    query_packet: &[u8],
    question_len: usize,
) -> Result<Vec<u8>, DnsWireError> {
    if query_packet.len() < DNS_HEADER_LEN + question_len {
        return Err(DnsWireError::TruncatedPacket);
    }

    let id = u16::from_be_bytes([query_packet[0], query_packet[1]]);
    let orig_flags = u16::from_be_bytes([query_packet[2], query_packet[3]]);
    let (_, opcode, _, _, rd, _, _, _) = unpack_flags(orig_flags);

    // Response Flags: QR=1, AA=1, RD=mirrored, RA=1, RCODE=3 (NXDOMAIN)
    let flags = pack_flags(true, opcode, true, false, rd, true, 0, RCODE_NXDOMAIN);

    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + question_len);
    push_header(&mut resp, id, flags, 1, 0);
    resp.extend_from_slice(&query_packet[DNS_HEADER_LEN..DNS_HEADER_LEN + question_len]);

    Ok(resp)
}

/// Builds an RFC 1035 Sinkhole response packet returning a sinkhole IP address (default 0.0.0.0 / ::).
pub fn build_sinkhole_response(
    query_packet: &[u8],
    question_len: usize,
    qtype: u16,
    ttl: u32,
) -> Result<Vec<u8>, DnsWireError> {
    build_sinkhole_response_with_ip(
        query_packet,
        question_len,
        qtype,
        ttl,
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv6Addr::UNSPECIFIED,
    )
}

/// Builds an RFC 1035 Sinkhole response packet with specified IPv4 and IPv6 sinkhole addresses.
pub fn build_sinkhole_response_with_ip(
    query_packet: &[u8],
    question_len: usize,
    qtype: u16,
    ttl: u32,
    sinkhole_ipv4: Ipv4Addr,
    sinkhole_ipv6: Ipv6Addr,
) -> Result<Vec<u8>, DnsWireError> {
    if query_packet.len() < DNS_HEADER_LEN + question_len {
        return Err(DnsWireError::TruncatedPacket);
    }

    let id = u16::from_be_bytes([query_packet[0], query_packet[1]]);
    let orig_flags = u16::from_be_bytes([query_packet[2], query_packet[3]]);
    let (_, opcode, _, _, rd, _, _, _) = unpack_flags(orig_flags);

    let has_answer = qtype == QTYPE_A || qtype == QTYPE_AAAA;
    let ancount: u16 = if has_answer { 1 } else { 0 };

    // Flags: QR=1, AA=1, RD=mirrored, RA=1, RCODE=0 (NOERROR)
    let flags = pack_flags(true, opcode, true, false, rd, true, 0, RCODE_NOERROR);

    let answer_len = if qtype == QTYPE_A {
        QNAME_PTR.len() + RR_FIXED_LEN + 4
    } else if qtype == QTYPE_AAAA {
        QNAME_PTR.len() + RR_FIXED_LEN + 16
    } else {
        0
    };

    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + question_len + answer_len);
    push_header(&mut resp, id, flags, 1, ancount);
    resp.extend_from_slice(&query_packet[DNS_HEADER_LEN..DNS_HEADER_LEN + question_len]);

    if qtype == QTYPE_A {
        // Name pointer 0xC00C -> offset 12 (Question domain)
        resp.extend_from_slice(&QNAME_PTR);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
        resp.extend_from_slice(&sinkhole_ipv4.octets());
    } else if qtype == QTYPE_AAAA {
        resp.extend_from_slice(&QNAME_PTR);
        resp.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&ttl.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH = 16
        resp.extend_from_slice(&sinkhole_ipv6.octets());
    }

    Ok(resp)
}

/// Builds an RFC 1035 SERVFAIL (RCODE=2) response packet.
pub fn build_servfail_response(query_packet: &[u8]) -> Result<Vec<u8>, DnsWireError> {
    if query_packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::PacketTooShort);
    }

    let id = u16::from_be_bytes([query_packet[0], query_packet[1]]);
    let orig_flags = u16::from_be_bytes([query_packet[2], query_packet[3]]);
    let (_, opcode, _, _, rd, _, _, _) = unpack_flags(orig_flags);

    let flags = pack_flags(true, opcode, false, false, rd, true, 0, RCODE_SERVFAIL);

    let mut resp = Vec::with_capacity(query_packet.len());

    // Try to mirror question if valid
    if let Ok((_, question)) = parse_query(query_packet) {
        push_header(&mut resp, id, flags, 1, 0);
        resp.extend_from_slice(&query_packet[DNS_HEADER_LEN..DNS_HEADER_LEN + question.question_bytes_len]);
    } else {
        push_header(&mut resp, id, flags, 0, 0);
    }

    Ok(resp)
}

/// Builds an RFC 1035 FORMERR (RCODE=1) response packet.
pub fn build_formerr_response(query_packet: &[u8]) -> Result<Vec<u8>, DnsWireError> {
    let id = if query_packet.len() >= 2 {
        u16::from_be_bytes([query_packet[0], query_packet[1]])
    } else {
        0
    };

    let flags = pack_flags(true, 0, false, false, false, true, 0, RCODE_FORMERR);

    let mut resp = Vec::with_capacity(DNS_HEADER_LEN);
    push_header(&mut resp, id, flags, 0, 0);

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::proto::*;

    #[test]
    fn test_parse_and_build_query() {
        let query_bytes = build_query(0x1234, "www.google.com", QTYPE_A, true);
        assert!(query_bytes.len() >= DNS_HEADER_LEN);

        let (header, question) = parse_query(&query_bytes).expect("query should parse cleanly");
        assert_eq!(header.id, 0x1234);
        assert!(!header.qr);
        assert_eq!(header.opcode, 0);
        assert!(header.rd);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 0);

        assert_eq!(question.domain, "www.google.com");
        assert_eq!(question.qtype, QTYPE_A);
        assert_eq!(question.qclass, QCLASS_IN);
    }

    #[test]
    fn test_case_insensitive_domain_parsing() {
        let query_bytes = build_query(0x5678, "API.SubDomain.Example.COM", QTYPE_AAAA, false);
        let (_, question) = parse_query(&query_bytes).expect("query should parse");
        assert_eq!(question.domain, "api.subdomain.example.com");
        assert_eq!(question.qtype, QTYPE_AAAA);
    }

    #[test]
    fn test_nxdomain_synthesis() {
        let query_bytes = build_query(0xAABB, "malware.evil.com", QTYPE_A, true);
        let (_, question) = parse_query(&query_bytes).expect("valid query");

        let resp_bytes = build_nxdomain_response(&query_bytes, question.question_bytes_len)
            .expect("nxdomain builder should succeed");

        let header = parse_header(&resp_bytes).expect("header parse");
        assert_eq!(header.id, 0xAABB);
        assert!(header.qr); // Response
        assert!(header.aa); // Authoritative
        assert!(header.ra); // Recursion Available
        assert!(header.rd); // Recursion Desired (mirrored)
        assert_eq!(header.rcode, RCODE_NXDOMAIN);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 0);

        // Parse question from response
        let resp_question = parse_question(&resp_bytes, DNS_HEADER_LEN).expect("question parse");
        assert_eq!(resp_question.domain, "malware.evil.com");
        assert_eq!(resp_question.qtype, QTYPE_A);
    }

    #[test]
    fn test_sinkhole_synthesis_ipv4() {
        let query_bytes = build_query(0xCAFE, "adservice.tracker.org", QTYPE_A, true);
        let (_, question) = parse_query(&query_bytes).expect("valid query");

        let resp_bytes = build_sinkhole_response(&query_bytes, question.question_bytes_len, question.qtype, 300)
            .expect("sinkhole builder should succeed");

        let header = parse_header(&resp_bytes).expect("header parse");
        assert_eq!(header.id, 0xCAFE);
        assert!(header.qr);
        assert_eq!(header.rcode, RCODE_NOERROR);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 1);

        // Check Answer section bytes at the end
        // Last 4 bytes of IPv4 answer record should be 0.0.0.0
        let len = resp_bytes.len();
        assert_eq!(&resp_bytes[len - 4..len], &[0, 0, 0, 0]);

        // Pointer at start of answer record should be 0xC00C
        let answer_start = DNS_HEADER_LEN + question.question_bytes_len;
        assert_eq!(&resp_bytes[answer_start..answer_start + 2], &QNAME_PTR);
    }

    #[test]
    fn test_sinkhole_synthesis_ipv6() {
        let query_bytes = build_query(0xBEEF, "tracker6.org", QTYPE_AAAA, true);
        let (_, question) = parse_query(&query_bytes).expect("valid query");

        let resp_bytes = build_sinkhole_response(&query_bytes, question.question_bytes_len, question.qtype, 300)
            .expect("sinkhole builder should succeed");

        let header = parse_header(&resp_bytes).expect("header parse");
        assert_eq!(header.id, 0xBEEF);
        assert!(header.qr);
        assert_eq!(header.rcode, RCODE_NOERROR);
        assert_eq!(header.ancount, 1);

        // Last 16 bytes should be 0 (::)
        let len = resp_bytes.len();
        assert_eq!(&resp_bytes[len - 16..len], &[0u8; 16]);
    }

    #[test]
    fn test_sinkhole_non_ip_query() {
        // Query for TXT record
        let query_bytes = build_query(0x1122, "example.com", QTYPE_TXT, true);
        let (_, question) = parse_query(&query_bytes).expect("valid query");

        let resp_bytes = build_sinkhole_response(&query_bytes, question.question_bytes_len, question.qtype, 300)
            .expect("sinkhole builder should succeed");

        let header = parse_header(&resp_bytes).expect("header parse");
        assert_eq!(header.rcode, RCODE_NOERROR);
        assert_eq!(header.ancount, 0); // NODATA
    }

    #[test]
    fn test_reject_short_packet() {
        let short = [0u8; 8];
        assert_eq!(parse_query(&short), Err(DnsWireError::PacketTooShort));
    }

    #[test]
    fn test_reject_response_packet_as_query() {
        // QR = 1
        let mut query = build_query(0x1234, "example.com", QTYPE_A, true);
        query[2] |= 0x80; // set QR bit
        assert_eq!(parse_query(&query), Err(DnsWireError::NotAQuery));
    }

    #[test]
    fn test_reject_compressed_question() {
        let mut query = build_query(0x1234, "example.com", QTYPE_A, true);
        // Replace label length with 0xC0 pointer
        query[12] = 0xC0;
        assert_eq!(parse_query(&query), Err(DnsWireError::CompressionInQuestion));
    }

    #[test]
    fn test_servfail_and_formerr() {
        let query_bytes = build_query(0x7777, "servfail.test", QTYPE_A, true);
        let sf = build_servfail_response(&query_bytes).expect("servfail response");
        let sf_hdr = parse_header(&sf).expect("sf header");
        assert_eq!(sf_hdr.id, 0x7777);
        assert_eq!(sf_hdr.rcode, RCODE_SERVFAIL);

        let fe = build_formerr_response(&query_bytes).expect("formerr response");
        let fe_hdr = parse_header(&fe).expect("fe header");
        assert_eq!(fe_hdr.id, 0x7777);
        assert_eq!(fe_hdr.rcode, RCODE_FORMERR);
    }

    fn build_cname_a_aaaa_response() -> (Vec<u8>, IpAddr, IpAddr) {
        let mut pkt = Vec::new();
        let id: u16 = 0x1234;
        let flags = pack_flags(true, 0, false, false, true, true, 0, RCODE_NOERROR);
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&3u16.to_be_bytes()); // ANCOUNT = 3
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

        // Question: www.example.com IN A at offset 12
        pkt.push(3);
        pkt.extend_from_slice(b"www");
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        // 1. CNAME record: name pointer 0xC00C, rdata label sequence ending in pointer
        pkt.extend_from_slice(&QNAME_PTR);
        pkt.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        let cname_rdata = [3, b'c', b'd', b'n', 0xC0, 0x10];
        pkt.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&cname_rdata);

        // 2. A record: 93.184.215.14 with name pointer 0xC00C
        let v4 = IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14));
        pkt.extend_from_slice(&QNAME_PTR);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[93, 184, 215, 14]);

        // 3. AAAA record: 2606:2800:21f:cb07:6820:80da:af6b:8b2c
        let v6_addr = Ipv6Addr::new(0x2606, 0x2800, 0x021f, 0xcb07, 0x6820, 0x80da, 0xaf6b, 0x8b2c);
        let v6 = IpAddr::V6(v6_addr);
        pkt.extend_from_slice(&QNAME_PTR);
        pkt.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&v6_addr.octets());

        (pkt, v4, v6)
    }

    #[test]
    fn test_parse_answer_addrs_cname_a_aaaa() {
        let (pkt, v4, v6) = build_cname_a_aaaa_response();
        let addrs = parse_answer_addrs(&pkt);
        assert_eq!(addrs, vec![v4, v6]);
    }

    #[test]
    fn test_parse_answer_addrs_rejects_query_and_errors() {
        let query = build_query(0x1001, "example.com", QTYPE_A, true);
        assert!(parse_answer_addrs(&query).is_empty());

        let q_len = parse_query(&query).unwrap().1.question_bytes_len;
        let nxdomain = build_nxdomain_response(&query, q_len).unwrap();
        assert!(parse_answer_addrs(&nxdomain).is_empty());
    }

    #[test]
    fn test_parse_answer_addrs_truncated_keeps_prefix() {
        let (pkt, v4, _) = build_cname_a_aaaa_response();
        let truncated = &pkt[..pkt.len() - 8];
        let addrs = parse_answer_addrs(truncated);
        assert_eq!(addrs, vec![v4]);
    }

    #[test]
    fn test_label_length_64_is_label_too_long() {
        let mut pkt = Vec::new();
        let flags = pack_flags(false, 0, false, false, true, false, 0, 0);
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

        // 64-byte label
        let mut label_64_pkt = pkt.clone();
        label_64_pkt.push(64);
        label_64_pkt.extend_from_slice(&[b'a'; 64]);
        label_64_pkt.push(0); // root label
        label_64_pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        label_64_pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        assert_eq!(parse_query(&label_64_pkt), Err(DnsWireError::LabelTooLong));

        // Compression pointer in question section (0xC0, 0x0C)
        let mut ptr_pkt = pkt.clone();
        ptr_pkt.extend_from_slice(&[0xC0, 0x0C]);
        ptr_pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        ptr_pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        assert_eq!(
            parse_query(&ptr_pkt),
            Err(DnsWireError::CompressionInQuestion)
        );
    }

    #[test]
    fn test_parse_query_zero_questions() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x1111, 0, 0, 0);
        assert_eq!(parse_query(&pkt), Err(DnsWireError::NoQuestions));
    }

    #[test]
    fn test_parse_query_multiple_questions() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x2222, 0, 2, 0);
        pkt.push(3);
        pkt.extend_from_slice(b"foo");
        pkt.push(0);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.push(3);
        pkt.extend_from_slice(b"bar");
        pkt.push(0);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        assert_eq!(
            parse_query(&pkt),
            Err(DnsWireError::MultipleQuestionsNotSupported)
        );
    }

    #[test]
    fn test_parse_question_truncated_label() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x3333, 0, 1, 0);
        pkt.push(10);
        pkt.push(b'a');
        assert_eq!(parse_query(&pkt), Err(DnsWireError::TruncatedPacket));
    }

    #[test]
    fn test_parse_question_invalid_utf8_label() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x4444, 0, 1, 0);
        pkt.extend_from_slice(&[0x02, 0xFF, 0xFE, 0x00]);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        assert_eq!(parse_query(&pkt), Err(DnsWireError::InvalidLabelEncoding));
    }

    #[test]
    fn test_parse_question_domain_length_boundary() {
        let build_domain_pkt = |l4_len: usize| {
            let mut pkt = Vec::new();
            push_header(&mut pkt, 0x5555, 0, 1, 0);
            for len in [63, 63, 63, l4_len] {
                pkt.push(len as u8);
                pkt.extend_from_slice(&vec![b'a'; len]);
            }
            pkt.push(0);
            pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
            pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
            pkt
        };

        // 63 + 63 + 63 + 61 = 250 chars + 3 dots = 253 chars
        let pkt_253 = build_domain_pkt(61);
        let (_, q_253) = parse_query(&pkt_253).expect("253-byte domain should be allowed");
        assert_eq!(q_253.domain.len(), 253);

        // 63 + 63 + 63 + 62 = 251 chars + 3 dots = 254 chars
        let pkt_254 = build_domain_pkt(62);
        assert_eq!(parse_query(&pkt_254), Err(DnsWireError::DomainTooLong));
    }

    #[test]
    fn test_parse_question_truncated_trailer() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x6666, 0, 1, 0);
        pkt.push(3);
        pkt.extend_from_slice(b"foo");
        pkt.push(0);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());

        assert_eq!(parse_query(&pkt), Err(DnsWireError::TruncatedPacket));
    }

    #[test]
    fn test_parse_question_root_domain() {
        let mut pkt = Vec::new();
        push_header(&mut pkt, 0x7777, 0, 1, 0);
        pkt.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);

        let (_, question) = parse_query(&pkt).expect("root domain query should parse");
        assert_eq!(question.domain, ".");
        assert_eq!(question.qtype, QTYPE_A);
        assert_eq!(question.qclass, QCLASS_IN);
    }

    #[test]
    fn test_parse_answer_addrs_skips_bad_rdlength() {
        let mut pkt = Vec::new();
        let flags = pack_flags(true, 0, false, false, true, true, 0, RCODE_NOERROR);
        push_header(&mut pkt, 0x8888, flags, 1, 2);

        // Question: example.com IN A
        pkt.push(7);
        pkt.extend_from_slice(b"example");
        pkt.push(3);
        pkt.extend_from_slice(b"com");
        pkt.push(0);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());

        // RR 1: A record with invalid rdlength = 2
        pkt.extend_from_slice(&QNAME_PTR);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&2u16.to_be_bytes());
        pkt.extend_from_slice(&[1, 2]);

        // RR 2: Valid A record with rdlength = 4 (192.0.2.1)
        pkt.extend_from_slice(&QNAME_PTR);
        pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[192, 0, 2, 1]);

        let addrs = parse_answer_addrs(&pkt);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    }

    #[test]
    fn test_build_responses_reject_truncated_query() {
        let q = build_query(0x9999, "example.com", QTYPE_A, true);
        let (_, question) = parse_query(&q).expect("query should parse");
        let qlen = question.question_bytes_len;

        assert_eq!(
            build_nxdomain_response(&q[..14], qlen),
            Err(DnsWireError::TruncatedPacket)
        );
        assert_eq!(
            build_sinkhole_response(&q[..14], qlen, QTYPE_A, 300),
            Err(DnsWireError::TruncatedPacket)
        );
    }

    #[test]
    fn test_formerr_from_empty_packet() {
        let resp = build_formerr_response(&[]).expect("empty packet formerr should succeed");
        assert_eq!(resp.len(), DNS_HEADER_LEN);

        let header = parse_header(&resp).expect("parse header");
        assert_eq!(header.id, 0);
        assert!(header.qr);
        assert_eq!(header.rcode, RCODE_FORMERR);
        assert_eq!(header.qdcount, 0);
        assert_eq!(header.ancount, 0);
    }

    #[test]
    fn test_servfail_header_only_for_unparseable_query() {
        // Case 1: 12 bytes with id 0x8888 and qdcount 0
        let mut pkt1 = [0u8; DNS_HEADER_LEN];
        pkt1[0..2].copy_from_slice(&0x8888u16.to_be_bytes());
        let resp1 = build_servfail_response(&pkt1).expect("servfail response for qdcount 0");
        assert_eq!(resp1.len(), DNS_HEADER_LEN);
        let hdr1 = parse_header(&resp1).expect("parse header");
        assert_eq!(hdr1.id, 0x8888);
        assert_eq!(hdr1.rcode, RCODE_SERVFAIL);
        assert_eq!(hdr1.qdcount, 0);
        assert_eq!(hdr1.ancount, 0);
        assert!(hdr1.qr);

        // Case 2: build_query(0x9999, "x.test", QTYPE_A, true) with byte 2 |= 0x80
        let mut pkt2 = build_query(0x9999, "x.test", QTYPE_A, true);
        pkt2[2] |= 0x80;
        let resp2 = build_servfail_response(&pkt2).expect("servfail response for QR set");
        assert_eq!(resp2.len(), DNS_HEADER_LEN);
        let hdr2 = parse_header(&resp2).expect("parse header");
        assert_eq!(hdr2.id, 0x9999);
        assert_eq!(hdr2.rcode, RCODE_SERVFAIL);
        assert_eq!(hdr2.qdcount, 0);
        assert_eq!(hdr2.ancount, 0);
        assert!(hdr2.qr);
    }

    #[test]
    fn test_pack_flags_opcode() {
        let flags = pack_flags(false, 1, false, false, false, false, 0, 0);
        assert_eq!(flags, 1 << 11);
    }

    #[test]
    fn test_pack_flags_tc() {
        let flags = pack_flags(false, 0, false, true, false, false, 0, 0);
        assert_eq!(flags, 1 << 9);
    }

    #[test]
    fn test_pack_flags_z() {
        let flags_0 = pack_flags(false, 0, false, false, false, false, 0, 0);
        assert_eq!(flags_0, 0);
        let flags_5 = pack_flags(false, 0, false, false, false, false, 5, 0);
        assert_eq!(flags_5, 5 << 4);
    }

    #[test]
    fn test_unpack_flags_opcode() {
        let (_qr, opcode, _aa, _tc, _rd, _ra, _z, _rcode) = unpack_flags(2 << 11);
        assert_eq!(opcode, 2);
    }

    #[test]
    fn test_unpack_flags_aa() {
        let (_qr, _opcode, aa_0, _tc, _rd, _ra, _z, _rcode) = unpack_flags(0);
        assert!(!aa_0);
        let (_qr, _opcode, aa_1, _tc, _rd, _ra, _z, _rcode) = unpack_flags(1 << 10);
        assert!(aa_1);
    }

    #[test]
    fn test_unpack_flags_tc() {
        let (_qr, _opcode, _aa, tc_0, _rd, _ra, _z, _rcode) = unpack_flags(0);
        assert!(!tc_0);
        let (_qr, _opcode, _aa, tc_1, _rd, _ra, _z, _rcode) = unpack_flags(1 << 9);
        assert!(tc_1);
    }

    #[test]
    fn test_unpack_flags_rd() {
        let (_qr, _opcode, _aa, _tc, rd_0, _ra, _z, _rcode) = unpack_flags(0);
        assert!(!rd_0);
        let (_qr, _opcode, _aa, _tc, rd_1, _ra, _z, _rcode) = unpack_flags(1 << 8);
        assert!(rd_1);
    }

    #[test]
    fn test_unpack_flags_ra() {
        let (_qr, _opcode, _aa, _tc, _rd, ra_0, _z, _rcode) = unpack_flags(0);
        assert!(!ra_0);
        let (_qr, _opcode, _aa, _tc, _rd, ra_1, _z, _rcode) = unpack_flags(1 << 7);
        assert!(ra_1);
    }

    #[test]
    fn test_unpack_flags_z() {
        let (_qr, _opcode, _aa, _tc, _rd, _ra, z_0, _rcode) = unpack_flags(0);
        assert_eq!(z_0, 0);
        let (_qr, _opcode, _aa, _tc, _rd, _ra, z_3, _rcode) = unpack_flags(3 << 4);
        assert_eq!(z_3, 3);
    }

    #[test]
    fn test_skip_name_reserved_pointer_bits() {
        assert_eq!(skip_name(&[0x80, 0x00], 0), None);
        assert_eq!(skip_name(&[0x40, 0x00], 0), None);
    }

    #[test]
    fn test_skip_name_truncated_pointer() {
        assert_eq!(skip_name(&[0xC0], 0), None);
        assert_eq!(skip_name(&[3, b'w', b'w', b'w', 0xC0], 4), None);
    }

    #[test]
    fn test_skip_name_truncated_uncompressed_label() {
        assert_eq!(skip_name(&[3, b'f', b'o', b'o', 0], 0), Some(5));
        assert_eq!(skip_name(&[0, 0, 0, 2, b'h', b'i', 0], 3), Some(7));
        assert_eq!(skip_name(&[10, b'a', b'b'], 0), None);
        assert_eq!(skip_name(&[3, b'a', b'b'], 0), None);
    }

    #[test]
    fn test_skip_name_uncompressed_label_at_eof() {
        assert_eq!(skip_name(&[3, b'f', b'o', b'o'], 0), None);
        assert_eq!(skip_name(&[1, b'a'], 0), None);
    }

    #[test]
    fn test_parse_answer_addrs_error_rcode_with_answers_ignored() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_A, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x02; // RCODE=SERVFAIL (2)
        pkt[6] = 0x00; // ANCOUNT = 1
        pkt[7] = 0x01;
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLength 4
            1, 2, 3, 4, // IP 1.2.3.4
        ]);
        let addrs = parse_answer_addrs(&pkt);
        assert!(addrs.is_empty(), "non-NOERROR rcode must return empty addrs");
    }

    #[test]
    fn test_parse_answer_addrs_truncated_question_trailer() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_A, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x00; // RCODE=NOERROR
        // Truncate by 2 bytes so question trailer (4 bytes) only has 2 bytes remaining
        pkt.truncate(pkt.len() - 2);
        let addrs = parse_answer_addrs(&pkt);
        assert!(addrs.is_empty(), "truncated question trailer must return empty addrs");
    }

    #[test]
    fn test_parse_answer_addrs_truncated_rr_header() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_A, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x00; // RCODE=NOERROR
        pkt[6] = 0x00; // ANCOUNT = 1
        pkt[7] = 0x01;
        // Append pointer + only 2 bytes of RR header (needs 10 bytes: type, class, ttl, rdlength)
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01]);
        let addrs = parse_answer_addrs(&pkt);
        assert!(addrs.is_empty(), "truncated RR header must return empty addrs without panicking");
    }

    #[test]
    fn test_parse_answer_addrs_skips_bad_aaaa_rdlength() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_AAAA, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x00; // RCODE=NOERROR
        pkt[6] = 0x00; // ANCOUNT = 2
        pkt[7] = 0x02;
        // First answer: AAAA with corrupted rdlength = 4 (should be 16)
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer
            0x00, 0x1C, // Type AAAA (28)
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLength 4 (corrupted!)
            1, 2, 3, 4, // 4 bytes of data
        ]);
        // Second answer: valid A record
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer
            0x00, 0x01, // Type A (1)
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLength 4
            9, 9, 9, 9, // IP 9.9.9.9
        ]);
        let addrs = parse_answer_addrs(&pkt);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]);
    }

    #[test]
    fn test_skip_name_nonzero_offset_valid_label() {
        assert_eq!(skip_name(&[0, 3, b'a', b'b', b'c', 0], 1), Some(6));
        assert_eq!(skip_name(&[0, 4, b'a', b'b', b'c', b'd', 0], 1), Some(7));
        assert_eq!(skip_name(&[0, 0, 3, b'a', b'b', b'c', 0], 2), Some(7));
    }

    #[test]
    fn test_skip_name_exact_buffer_length() {
        assert_eq!(skip_name(&[1, b'a', 0], 0), Some(3));
    }

    #[test]
    fn test_parse_answer_addrs_exact_question_trailer() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_A, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x00; // RCODE=NOERROR
        let addrs = parse_answer_addrs(&pkt);
        assert!(addrs.is_empty(), "response with no answers must return empty addrs");
    }

    #[test]
    fn test_parse_answer_addrs_exact_rr_length() {
        let mut pkt = build_query(0x1234, "example.com", QTYPE_A, false);
        pkt[2] = 0x80; // QR=1
        pkt[3] = 0x00; // RCODE=NOERROR
        pkt[6] = 0x00; // ANCOUNT = 1
        pkt[7] = 0x01;
        pkt.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer
            0x00, 0x01, // Type A
            0x00, 0x01, // Class IN
            0x00, 0x00, 0x00, 0x3C, // TTL 60
            0x00, 0x04, // RDLength 4
            192, 0, 2, 1, // IP 192.0.2.1
        ]);
        let addrs = parse_answer_addrs(&pkt);
        assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]);
    }
}
