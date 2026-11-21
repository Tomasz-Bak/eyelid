//! Minimal IPv4/IPv6 + UDP decoding for captured DNS datagrams.
//!
//! The capture socket is `SOCK_DGRAM`, so a packet starts at the IP header (the kernel strips
//! the link-layer header). Decoding never allocates and rejects anything it cannot fully
//! account for: fragments, IPv6 extension headers and truncated headers all yield `None`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const IPPROTO_UDP: u8 = 17;
const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;

/// A UDP datagram located inside a captured packet.
#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: &'a [u8],
}

/// Decodes the UDP datagram in `l3`, a packet that starts at the IP header.
pub fn decode_udp(l3: &[u8]) -> Option<Datagram<'_>> {
    match l3.first()? >> 4 {
        4 => decode_v4(l3),
        6 => decode_v6(l3),
        _ => None,
    }
}

fn decode_v4(p: &[u8]) -> Option<Datagram<'_>> {
    if p.len() < IPV4_MIN_HEADER || p[9] != IPPROTO_UDP {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER || p.len() < ihl + UDP_HEADER {
        return None;
    }
    // Only an unfragmented datagram carries a UDP header and the whole DNS message: reject
    // "more fragments" (0x2000) and any non-zero fragment offset (0x1fff).
    if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    // Total length is 0 on some offloaded packets; fall back to what was captured.
    let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let end = if (ihl + UDP_HEADER..=p.len()).contains(&total) { total } else { p.len() };
    let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19]));
    udp(&p[ihl..end], src, dst)
}

fn decode_v6(p: &[u8]) -> Option<Datagram<'_>> {
    if p.len() < IPV6_HEADER + UDP_HEADER || p[6] != IPPROTO_UDP {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    let end = if (UDP_HEADER..=p.len() - IPV6_HEADER).contains(&payload_len) {
        IPV6_HEADER + payload_len
    } else {
        p.len()
    };
    let addr = |at: usize| -> IpAddr {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&p[at..at + 16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    };
    udp(&p[IPV6_HEADER..end], addr(8), addr(24))
}

fn udp(seg: &[u8], src: IpAddr, dst: IpAddr) -> Option<Datagram<'_>> {
    if seg.len() < UDP_HEADER {
        return None;
    }
    let sport = u16::from_be_bytes([seg[0], seg[1]]);
    let dport = u16::from_be_bytes([seg[2], seg[3]]);
    let len = usize::from(u16::from_be_bytes([seg[4], seg[5]]));
    if len < UDP_HEADER {
        return None;
    }
    let end = len.min(seg.len());
    Some(Datagram {
        src: SocketAddr::new(src, sport),
        dst: SocketAddr::new(dst, dport),
        payload: &seg[UDP_HEADER..end],
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Packet builders shared by the decoder, filter and observer tests.

    use std::net::{IpAddr, SocketAddr};

    pub fn udp_segment(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut s = Vec::new();
        s.extend_from_slice(&sport.to_be_bytes());
        s.extend_from_slice(&dport.to_be_bytes());
        s.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        s.extend_from_slice(&[0, 0]); // checksum (unchecked)
        s.extend_from_slice(payload);
        s
    }

    /// IPv4 packet with `ihl_words` header words (5 = no options) and the given flags/offset field.
    pub fn v4_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8], ihl_words: u8, frag: u16, proto: u8) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else { panic!("v4 only") };
        let seg = udp_segment(src.port(), dst.port(), payload);
        let hdr = usize::from(ihl_words) * 4;
        let mut p = vec![0u8; hdr];
        p[0] = 0x40 | ihl_words;
        p[2..4].copy_from_slice(&((hdr + seg.len()) as u16).to_be_bytes());
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p.extend_from_slice(&seg);
        p
    }

    pub fn v6_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8], next_header: u8) -> Vec<u8> {
        let (IpAddr::V6(s), IpAddr::V6(d)) = (src.ip(), dst.ip()) else { panic!("v6 only") };
        let seg = udp_segment(src.port(), dst.port(), payload);
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(seg.len() as u16).to_be_bytes());
        p[6] = next_header;
        p[7] = 64;
        p[8..24].copy_from_slice(&s.octets());
        p[24..40].copy_from_slice(&d.octets());
        p.extend_from_slice(&seg);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_decode_v4_extracts_endpoints_and_payload() {
        let pkt = v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"dns-bytes", 5, 0, 17);
        let d = decode_udp(&pkt).expect("udp datagram");
        assert_eq!(d.src, sa("10.0.0.2:40000"));
        assert_eq!(d.dst, sa("10.0.0.1:53"));
        assert_eq!(d.payload, b"dns-bytes");
    }

    #[test]
    fn test_decode_v4_honors_ip_options_length() {
        let pkt = v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 7, 0, 17); // 28-byte header
        assert_eq!(decode_udp(&pkt).unwrap().payload, b"abc");
    }

    #[test]
    fn test_decode_v4_rejects_fragments_other_protocols_and_truncation() {
        let ok = v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0, 17);
        assert!(decode_udp(&ok).is_some());
        // "more fragments" set, and a non-zero fragment offset.
        assert!(decode_udp(&v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0x2000, 17)).is_none());
        assert!(decode_udp(&v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0x0010, 17)).is_none());
        // Don't-fragment alone is fine.
        assert!(decode_udp(&v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0x4000, 17)).is_some());
        // TCP is not UDP.
        assert!(decode_udp(&v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0, 6)).is_none());
        // Truncated inside the UDP header, inside the IP header, and empty.
        assert!(decode_udp(&ok[..ok.len() - 3 - 4]).is_none());
        assert!(decode_udp(&ok[..15]).is_none());
        assert!(decode_udp(&[]).is_none());
        // IHL below the minimum.
        let mut bad = ok.clone();
        bad[0] = 0x44;
        assert!(decode_udp(&bad).is_none());
    }

    #[test]
    fn test_decode_v4_clamps_payload_to_udp_length_and_tolerates_zero_total_length() {
        let mut pkt = v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abcdef", 5, 0, 17);
        pkt.extend_from_slice(b"trailer"); // Ethernet padding after the datagram
        assert_eq!(decode_udp(&pkt).unwrap().payload, b"abcdef");
        pkt[2] = 0;
        pkt[3] = 0; // offloaded packet: total length unset
        assert_eq!(decode_udp(&pkt).unwrap().payload, b"abcdef");
    }

    #[test]
    fn test_decode_v6_extracts_endpoints_and_rejects_extension_headers() {
        let pkt = v6_packet(sa("[fd00::2]:41000"), sa("[fd00::1]:53"), b"hello", 17);
        let d = decode_udp(&pkt).expect("udp datagram");
        assert_eq!(d.src, sa("[fd00::2]:41000"));
        assert_eq!(d.dst, sa("[fd00::1]:53"));
        assert_eq!(d.payload, b"hello");
        assert!(decode_udp(&v6_packet(sa("[fd00::2]:1"), sa("[fd00::1]:53"), b"x", 44)).is_none(), "fragment header");
        assert!(decode_udp(&pkt[..44]).is_none(), "truncated");
    }

    #[test]
    fn test_decode_rejects_udp_length_below_header_and_unknown_versions() {
        let mut pkt = v4_packet(sa("10.0.0.2:1"), sa("10.0.0.1:53"), b"abc", 5, 0, 17);
        pkt[20 + 4] = 0;
        pkt[20 + 5] = 4; // UDP length 4 < 8
        assert!(decode_udp(&pkt).is_none());
        assert!(decode_udp(&[0x10; 40]).is_none());
    }
}
