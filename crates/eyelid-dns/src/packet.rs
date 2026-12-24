//! Minimal IPv4/IPv6 + UDP decoding for captured DNS datagrams.
//!
//! The capture socket is `SOCK_DGRAM`, so a packet starts at the IP header (the kernel strips
//! the link-layer header). Decoding never allocates and rejects anything it cannot fully
//! account for: fragments, IPv6 extension headers and truncated headers all yield `None`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use eyelid_common::proto::IPPROTO_UDP;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;

fn be16(p: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([p[at], p[at + 1]]))
}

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
    if be16(p, 6) & 0x3fff != 0 {
        return None;
    }
    // Total length is 0 on some offloaded packets; fall back to what was captured.
    let total = be16(p, 2);
    let end = if (ihl + UDP_HEADER..=p.len()).contains(&total) {
        total
    } else {
        p.len()
    };
    let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19]));
    udp(&p[ihl..end], src, dst)
}

fn decode_v6(p: &[u8]) -> Option<Datagram<'_>> {
    if p.len() < IPV6_HEADER + UDP_HEADER || p[6] != IPPROTO_UDP {
        return None;
    }
    let payload_len = be16(p, 4);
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
    let len = be16(seg, 4);
    if len < UDP_HEADER {
        return None;
    }
    let end = len.min(seg.len());
    Some(Datagram {
        src: SocketAddr::new(src, be16(seg, 0) as u16),
        dst: SocketAddr::new(dst, be16(seg, 2) as u16),
        payload: &seg[UDP_HEADER..end],
    })
}

#[cfg(test)]
mod tests;
