use super::*;

const SRC4: [u8; 4] = [10, 0, 0, 2];
const DST4: [u8; 4] = [10, 0, 0, 1];

/// IPv4 header (IHL words), protocol, flags/fragment field and total-length override.
fn ipv4(ihl_words: u8, proto: u8, frag: u16, total: Option<u16>, body: &[u8]) -> Vec<u8> {
    let hlen = usize::from(ihl_words) * 4;
    let mut p = vec![0u8; hlen];
    p[0] = 0x40 | ihl_words;
    let t = total.unwrap_or((hlen + body.len()) as u16);
    p[2..4].copy_from_slice(&t.to_be_bytes());
    p[6..8].copy_from_slice(&frag.to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&SRC4);
    p[16..20].copy_from_slice(&DST4);
    p.extend_from_slice(body);
    p
}

/// UDP header with `len` in its length field (defaults to the true length) plus payload.
fn udp_seg(sport: u16, dport: u16, len: Option<u16>, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&len.unwrap_or((8 + payload.len()) as u16).to_be_bytes());
    s.extend_from_slice(&[0, 0]);
    s.extend_from_slice(payload);
    s
}

fn ipv6(next: u8, plen: Option<u16>, body: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&plen.unwrap_or(body.len() as u16).to_be_bytes());
    p[6] = next;
    p[7] = 64;
    p[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
    p[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53).octets());
    p.extend_from_slice(body);
    p
}

#[test]
fn ipv4_udp_round_trip() {
    let pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(40000, 53, None, b"hello"));
    let d = decode_udp(&pkt).unwrap();
    assert_eq!(
        d.src,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(SRC4)), 40000)
    );
    assert_eq!(d.dst, SocketAddr::new(IpAddr::V4(Ipv4Addr::from(DST4)), 53));
    assert_eq!(d.payload, b"hello");
}

#[test]
fn ipv4_options_shift_the_udp_header() {
    // IHL 7 = 28 bytes of header; option bytes are junk that must be skipped.
    let mut pkt = ipv4(7, IPPROTO_UDP, 0, None, &udp_seg(1, 53, None, b"xy"));
    pkt[20..28].copy_from_slice(&[0xFF; 8]);
    let d = decode_udp(&pkt).unwrap();
    assert_eq!(d.dst.port(), 53);
    assert_eq!(d.payload, b"xy");
}

#[test]
fn ipv4_rejects_bad_headers() {
    let seg = udp_seg(1, 53, None, b"q");
    // IHL below 5.
    for ihl in [0u8, 1, 4] {
        let mut p = ipv4(5, IPPROTO_UDP, 0, None, &seg);
        p[0] = 0x40 | ihl;
        assert!(decode_udp(&p).is_none(), "ihl {ihl}");
    }
    // IHL claims more header than was captured.
    let mut p = ipv4(5, IPPROTO_UDP, 0, None, &seg);
    p[0] = 0x4F;
    assert!(decode_udp(&p).is_none());
    // Not UDP: TCP (6) and ICMP (1).
    assert!(decode_udp(&ipv4(5, 6, 0, None, &seg)).is_none());
    assert!(decode_udp(&ipv4(5, 1, 0, None, &seg)).is_none());
    // Shorter than a minimal header.
    assert!(decode_udp(&ipv4(5, IPPROTO_UDP, 0, None, &seg)[..19]).is_none());
    // Header present but UDP header truncated by one byte.
    let p = ipv4(5, IPPROTO_UDP, 0, None, &seg[..7]);
    assert!(decode_udp(&p).is_none());
}

#[test]
fn ipv4_fragments_are_rejected_but_df_is_not() {
    let seg = udp_seg(1, 53, None, b"q");
    assert!(
        decode_udp(&ipv4(5, IPPROTO_UDP, 0x2000, None, &seg)).is_none(),
        "MF"
    );
    assert!(
        decode_udp(&ipv4(5, IPPROTO_UDP, 0x0001, None, &seg)).is_none(),
        "offset 1"
    );
    assert!(
        decode_udp(&ipv4(5, IPPROTO_UDP, 0x1FFF, None, &seg)).is_none(),
        "offset max"
    );
    assert!(
        decode_udp(&ipv4(5, IPPROTO_UDP, 0x4000, None, &seg)).is_some(),
        "DF"
    );
    assert!(
        decode_udp(&ipv4(5, IPPROTO_UDP, 0x8000, None, &seg)).is_some(),
        "reserved bit"
    );
}

#[test]
fn ipv4_total_length_trims_link_layer_padding() {
    let mut pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(1, 53, Some(100), b"abc"));
    pkt.extend_from_slice(&[0xEE; 20]); // Ethernet padding after the IP datagram
    assert_eq!(decode_udp(&pkt).unwrap().payload, b"abc");
}

#[test]
fn ipv4_bogus_total_length_falls_back_to_captured_length() {
    let seg = udp_seg(1, 53, None, b"abcd");
    // 0 (TSO/offload), smaller than headers, larger than captured.
    for total in [0u16, 10, 27, 5000] {
        let pkt = ipv4(5, IPPROTO_UDP, 0, Some(total), &seg);
        assert_eq!(decode_udp(&pkt).unwrap().payload, b"abcd", "total {total}");
    }
}

#[test]
fn udp_length_field_edge_cases() {
    // Shorter than the UDP header: invalid.
    for len in [0u16, 7] {
        let pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(1, 53, Some(len), b"abcd"));
        assert!(decode_udp(&pkt).is_none(), "len {len}");
    }
    // Exactly the header: empty payload.
    let pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(1, 53, Some(8), b"abcd"));
    assert_eq!(decode_udp(&pkt).unwrap().payload, b"");
    // Shorter than the data: payload truncated to the UDP length.
    let pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(1, 53, Some(10), b"abcd"));
    assert_eq!(decode_udp(&pkt).unwrap().payload, b"ab");
    // Longer than captured: clamp to what is there.
    let pkt = ipv4(
        5,
        IPPROTO_UDP,
        0,
        None,
        &udp_seg(1, 53, Some(9000), b"abcd"),
    );
    assert_eq!(decode_udp(&pkt).unwrap().payload, b"abcd");
}

#[test]
fn ipv4_ports_are_big_endian_full_range() {
    let pkt = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(0xFFFF, 0x0100, None, b""));
    let d = decode_udp(&pkt).unwrap();
    assert_eq!((d.src.port(), d.dst.port()), (65535, 256));
}

#[test]
fn ipv6_udp_round_trip() {
    let pkt = ipv6(IPPROTO_UDP, None, &udp_seg(5353, 53, None, b"v6"));
    let d = decode_udp(&pkt).unwrap();
    assert_eq!(
        d.src,
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 5353)
    );
    assert_eq!(
        d.dst,
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53)),
            53
        )
    );
    assert_eq!(d.payload, b"v6");
}

#[test]
fn ipv6_rejects_extension_headers_and_other_protocols() {
    let seg = udp_seg(1, 53, None, b"q");
    for next in [0u8, 43, 44, 60, 6, 58] {
        assert!(
            decode_udp(&ipv6(next, None, &seg)).is_none(),
            "next header {next}"
        );
    }
    // Too short for IPv6 + UDP headers.
    let p = ipv6(IPPROTO_UDP, None, &seg);
    assert!(decode_udp(&p[..47]).is_none());
    assert!(decode_udp(&p[..40]).is_none());
}

#[test]
fn ipv6_payload_length_handling() {
    let seg = udp_seg(1, 53, Some(100), b"abc");
    // Trailing bytes beyond payload length are ignored.
    let mut p = ipv6(IPPROTO_UDP, None, &seg);
    p.extend_from_slice(&[0xEE; 10]);
    assert_eq!(decode_udp(&p).unwrap().payload, b"abc");
    // Zero (jumbogram/offload) or oversized payload length: use the captured length.
    for plen in [0u16, 7, 9999] {
        let p = ipv6(IPPROTO_UDP, Some(plen), &udp_seg(1, 53, None, b"abc"));
        assert_eq!(decode_udp(&p).unwrap().payload, b"abc", "plen {plen}");
    }
    // Payload length exactly the UDP header: empty payload.
    // (the UDP length field says 11, so only the IPv6 payload length can trim it)
    let p = ipv6(IPPROTO_UDP, Some(8), &udp_seg(1, 53, None, b"abc"));
    assert_eq!(decode_udp(&p).unwrap().payload, b"");
}

#[test]
fn unknown_versions_and_empty_input() {
    assert!(decode_udp(&[]).is_none());
    for version in [0u8, 1, 3, 5, 7, 15] {
        let mut p = ipv4(5, IPPROTO_UDP, 0, None, &udp_seg(1, 53, None, b"q"));
        p[0] = (version << 4) | 5;
        assert!(decode_udp(&p).is_none(), "version {version}");
    }
}

#[test]
fn every_truncation_of_valid_packets_is_safe() {
    let seg = udp_seg(1, 53, None, b"payload");
    // IP header + 8-byte UDP header precede the payload.
    for (pkt, hdr) in [
        (ipv4(5, IPPROTO_UDP, 0, None, &seg), 28),
        (ipv6(IPPROTO_UDP, None, &seg), 48),
    ] {
        for cut in 0..=pkt.len() {
            assert_eq!(
                decode_udp(&pkt[..cut]).map(|d| d.payload),
                (cut >= hdr).then(|| &b"payload"[..cut - hdr]),
                "cut {cut}"
            );
        }
    }
}
