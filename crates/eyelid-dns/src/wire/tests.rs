use super::*;
use eyelid_common::proto::QTYPE_CNAME;

/// Encodes `name` as uncompressed labels with the terminating root label.
fn name(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in s.split('.').filter(|l| !l.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn header(id: u16, flags: u16, qd: u16, an: u16) -> Vec<u8> {
    let mut h = Vec::new();
    for v in [id, flags, qd, an, 0, 0] {
        h.extend_from_slice(&v.to_be_bytes());
    }
    h
}

fn query(domain: &str, qtype: u16) -> Vec<u8> {
    let mut p = header(0xabcd, 0x0100, 1, 0);
    p.extend(name(domain));
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&QCLASS_IN.to_be_bytes());
    p
}

/// Resource record with an explicit owner-name encoding.
fn rr(owner: &[u8], rtype: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
    let mut r = owner.to_vec();
    r.extend_from_slice(&rtype.to_be_bytes());
    r.extend_from_slice(&class.to_be_bytes());
    r.extend_from_slice(&300u32.to_be_bytes());
    r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    r.extend_from_slice(rdata);
    r
}

/// Response to a query for `domain` carrying `records`; the header claims `an` answers.
fn response(domain: &str, flags: u16, an: u16, records: &[Vec<u8>]) -> Vec<u8> {
    let mut p = header(0xabcd, flags, 1, an);
    p.extend(name(domain));
    p.extend_from_slice(&QTYPE_A.to_be_bytes());
    p.extend_from_slice(&QCLASS_IN.to_be_bytes());
    for r in records {
        p.extend_from_slice(r);
    }
    p
}

const PTR_TO_QNAME: [u8; 2] = [0xC0, 0x0C];

fn a_rr(ip: [u8; 4]) -> Vec<u8> {
    rr(&PTR_TO_QNAME, QTYPE_A, QCLASS_IN, &ip)
}

// ---- parse_header ----

#[test]
fn header_fields_are_decoded() {
    // id 0x1234, QR=1, TC=1, RD/RA, rcode 3, qd 1, an 258
    let mut p = header(0x1234, 0x8000 | 0x0200 | 0x0180 | 3, 1, 258);
    p.extend_from_slice(&[0; 4]);
    let h = parse_header(&p).unwrap();
    assert_eq!(
        h,
        DnsHeader {
            id: 0x1234,
            qr: true,
            tc: true,
            rcode: 3,
            qdcount: 1,
            ancount: 258
        }
    );
}

#[test]
fn header_flag_bits_do_not_bleed() {
    // Only opcode and RD set: neither QR nor TC, rcode 0.
    let h = parse_header(&header(1, 0x2900, 0, 0)).unwrap();
    assert!(!h.qr && !h.tc);
    assert_eq!(h.rcode, 0);
    // rcode is only the low 4 bits.
    assert_eq!(parse_header(&header(1, 0xFFFF, 0, 0)).unwrap().rcode, 15);
}

#[test]
fn header_length_boundary() {
    assert_eq!(parse_header(&[]), Err(DnsWireError::PacketTooShort));
    assert_eq!(parse_header(&[0; 11]), Err(DnsWireError::PacketTooShort));
    assert_eq!(
        parse_header(&[0; 12]),
        Ok(DnsHeader {
            id: 0,
            qr: false,
            tc: false,
            rcode: 0,
            qdcount: 0,
            ancount: 0
        })
    );
}

// ---- parse_question ----

#[test]
fn question_lowercases_and_reads_qtype() {
    let p = query("WwW.Example.COM", QTYPE_AAAA);
    let q = parse_question(&p, DNS_HEADER_LEN).unwrap();
    assert_eq!(
        q,
        DnsQuestion {
            domain: "www.example.com".into(),
            qtype: QTYPE_AAAA
        }
    );
}

#[test]
fn question_root_name_is_a_dot() {
    let q = parse_question(&query("", QTYPE_A), DNS_HEADER_LEN).unwrap();
    assert_eq!(q.domain, ".");
}

#[test]
fn question_honours_offset() {
    let mut p = vec![0xEE; 5];
    p.extend(name("a.b"));
    p.extend_from_slice(&[0, 28, 0, 1]);
    assert_eq!(parse_question(&p, 5).unwrap().domain, "a.b");
}

#[test]
fn question_label_length_limits() {
    let ok = "a".repeat(MAX_LABEL_LEN);
    assert_eq!(
        parse_question(&query(&ok, 1), DNS_HEADER_LEN)
            .unwrap()
            .domain,
        ok
    );

    // 64 is neither a valid label nor a pointer (0x40 prefix is reserved).
    let mut p = header(1, 0, 1, 0);
    p.push(64);
    p.extend(vec![b'a'; 64]);
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(
        parse_question(&p, DNS_HEADER_LEN),
        Err(DnsWireError::LabelTooLong)
    );

    // 0xBF is the largest non-pointer length byte.
    let mut p = header(1, 0, 1, 0);
    p.push(0xBF);
    p.extend(vec![b'a'; 0xBF]);
    p.extend_from_slice(&[0, 0, 1, 0, 1]);
    assert_eq!(
        parse_question(&p, DNS_HEADER_LEN),
        Err(DnsWireError::LabelTooLong)
    );
}

#[test]
fn question_domain_length_boundary() {
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 characters: allowed.
    let l = |n| "a".repeat(n);
    let ok = format!("{}.{}.{}.{}", l(63), l(63), l(63), l(61));
    assert_eq!(ok.len(), MAX_DOMAIN_LEN);
    assert_eq!(
        parse_question(&query(&ok, 1), DNS_HEADER_LEN)
            .unwrap()
            .domain,
        ok
    );

    let long = format!("{}.{}.{}.{}", l(63), l(63), l(63), l(62));
    assert_eq!(
        parse_question(&query(&long, 1), DNS_HEADER_LEN),
        Err(DnsWireError::DomainTooLong)
    );
}

#[test]
fn question_rejects_compression_pointer() {
    for first in [0xC0u8, 0xC1, 0xFF] {
        let mut p = header(1, 0, 1, 0);
        p.extend_from_slice(&[first, 0x0C, 0, 1, 0, 1]);
        assert_eq!(
            parse_question(&p, DNS_HEADER_LEN),
            Err(DnsWireError::CompressionInQuestion)
        );
    }
    // Pointer after a normal label is rejected too.
    let mut p = header(1, 0, 1, 0);
    p.extend_from_slice(&[1, b'a', 0xC0, 0x0C, 0, 1, 0, 1]);
    assert_eq!(
        parse_question(&p, DNS_HEADER_LEN),
        Err(DnsWireError::CompressionInQuestion)
    );
}

#[test]
fn question_rejects_non_utf8_label() {
    let mut p = header(1, 0, 1, 0);
    p.extend_from_slice(&[2, 0xFF, 0xFE, 0, 0, 1, 0, 1]);
    assert_eq!(
        parse_question(&p, DNS_HEADER_LEN),
        Err(DnsWireError::InvalidLabelEncoding)
    );
}

#[test]
fn question_truncation_points() {
    let full = query("example.com", QTYPE_A);
    // Every strict prefix that cuts into the name or the trailer is an error, never a panic.
    for cut in DNS_HEADER_LEN..full.len() {
        assert_eq!(
            parse_question(&full[..cut], DNS_HEADER_LEN),
            Err(DnsWireError::TruncatedPacket),
            "cut at {cut}"
        );
    }
    assert!(parse_question(&full, DNS_HEADER_LEN).is_ok());
    // Offset past the end of the packet.
    assert_eq!(
        parse_question(&full, full.len() + 10),
        Err(DnsWireError::TruncatedPacket)
    );
    // Label claims more bytes than remain.
    let mut p = header(1, 0, 1, 0);
    p.extend_from_slice(&[10, b'a', b'b']);
    assert_eq!(
        parse_question(&p, DNS_HEADER_LEN),
        Err(DnsWireError::TruncatedPacket)
    );
}

#[test]
fn question_trailer_may_be_exactly_four_bytes() {
    // Name terminated, QTYPE+QCLASS present, nothing else.
    let mut p = header(1, 0, 1, 0);
    p.extend(name("x"));
    p.extend_from_slice(&[0, 15, 0, 1]);
    assert_eq!(parse_question(&p, DNS_HEADER_LEN).unwrap().qtype, 15);
}

// ---- parse_query ----

#[test]
fn query_parses_header_and_question() {
    let (h, q) = parse_query(&query("example.org", QTYPE_CNAME)).unwrap();
    assert_eq!(h.id, 0xabcd);
    assert!(!h.qr);
    assert_eq!(q.domain, "example.org");
    assert_eq!(q.qtype, QTYPE_CNAME);
}

#[test]
fn query_rejection_order() {
    let mut resp = query("a.b", 1);
    resp[2] |= 0x80;
    assert_eq!(parse_query(&resp), Err(DnsWireError::NotAQuery));

    let mut none = query("a.b", 1);
    none[5] = 0;
    assert_eq!(parse_query(&none), Err(DnsWireError::NoQuestions));

    let mut two = query("a.b", 1);
    two[5] = 2;
    assert_eq!(
        parse_query(&two),
        Err(DnsWireError::MultipleQuestionsNotSupported)
    );

    assert_eq!(parse_query(&[0; 5]), Err(DnsWireError::PacketTooShort));

    // qdcount=1 but nothing follows the header.
    assert_eq!(
        parse_query(&header(1, 0, 1, 0)),
        Err(DnsWireError::TruncatedPacket)
    );

    // A response with qdcount 0 reports NotAQuery before NoQuestions.
    assert_eq!(
        parse_query(&header(1, 0x8000, 0, 0)),
        Err(DnsWireError::NotAQuery)
    );
}

#[test]
fn error_display_is_distinct_and_nonempty() {
    use std::collections::HashSet;
    let all = [
        DnsWireError::PacketTooShort,
        DnsWireError::NotAQuery,
        DnsWireError::NoQuestions,
        DnsWireError::MultipleQuestionsNotSupported,
        DnsWireError::LabelTooLong,
        DnsWireError::CompressionInQuestion,
        DnsWireError::DomainTooLong,
        DnsWireError::InvalidLabelEncoding,
        DnsWireError::TruncatedPacket,
    ];
    let texts: HashSet<String> = all.iter().map(|e| e.to_string()).collect();
    assert_eq!(texts.len(), all.len());
    assert!(texts.iter().all(|t| !t.is_empty()));
}

// ---- parse_answer_addrs ----

#[test]
fn answers_a_and_aaaa() {
    let v6: [u8; 16] = std::net::Ipv6Addr::LOCALHOST.octets();
    let p = response(
        "example.com",
        0x8180,
        2,
        &[
            a_rr([93, 184, 216, 34]),
            rr(&PTR_TO_QNAME, QTYPE_AAAA, QCLASS_IN, &v6),
        ],
    );
    assert_eq!(
        parse_answer_addrs(&p),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        ]
    );
}

#[test]
fn answers_skip_cname_and_keep_following_addresses() {
    let cname = rr(
        &PTR_TO_QNAME,
        QTYPE_CNAME,
        QCLASS_IN,
        &name("real.example.com"),
    );
    let p = response("example.com", 0x8180, 2, &[cname, a_rr([1, 2, 3, 4])]);
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
}

#[test]
fn answers_with_uncompressed_and_chained_owner_names() {
    // Owner is a full name, then a name ending in a pointer.
    let chained = vec![3, b'w', b'w', b'w', 0xC0, 0x0C];
    let r1 = rr(&name("example.com"), QTYPE_A, QCLASS_IN, &[9, 9, 9, 9]);
    let r2 = rr(&chained, QTYPE_A, QCLASS_IN, &[5, 6, 7, 8]);
    let p = response("example.com", 0x8180, 2, &[r1, r2]);
    assert_eq!(
        parse_answer_addrs(&p),
        vec![
            IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))
        ]
    );
}

#[test]
fn answers_ignore_wrong_class_and_wrong_rdlength() {
    let ch = rr(&PTR_TO_QNAME, QTYPE_A, 3, &[1, 1, 1, 1]);
    let short_a = rr(&PTR_TO_QNAME, QTYPE_A, QCLASS_IN, &[1, 1, 1]);
    let long_a = rr(&PTR_TO_QNAME, QTYPE_A, QCLASS_IN, &[1, 1, 1, 1, 1]);
    let short_aaaa = rr(&PTR_TO_QNAME, QTYPE_AAAA, QCLASS_IN, &[0; 4]);
    let good = a_rr([8, 8, 8, 8]);
    let p = response(
        "example.com",
        0x8180,
        5,
        &[ch, short_a, long_a, short_aaaa, good],
    );
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))]
    );
}

#[test]
fn answers_empty_unless_successful_response() {
    let rec = [a_rr([1, 2, 3, 4])];
    // Query (QR=0).
    assert!(parse_answer_addrs(&response("a.b", 0x0100, 1, &rec)).is_empty());
    // NXDOMAIN / SERVFAIL carrying records are not trusted.
    assert!(parse_answer_addrs(&response("a.b", 0x8183, 1, &rec)).is_empty());
    assert!(parse_answer_addrs(&response("a.b", 0x8182, 1, &rec)).is_empty());
    // Too short for a header.
    assert!(parse_answer_addrs(&[0x80; 11]).is_empty());
    assert!(parse_answer_addrs(&[]).is_empty());
}

#[test]
fn answers_count_larger_than_payload_keeps_parsed_prefix() {
    let p = response("example.com", 0x8180, 50, &[a_rr([1, 2, 3, 4])]);
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );
    // ancount = 65535 with no records at all.
    assert!(parse_answer_addrs(&response("example.com", 0x8180, u16::MAX, &[])).is_empty());
}

#[test]
fn answers_truncated_everywhere_never_panic_and_never_invent() {
    let v6 = std::net::Ipv6Addr::LOCALHOST.octets();
    let full = response(
        "example.com",
        0x8180,
        2,
        &[
            a_rr([1, 2, 3, 4]),
            rr(&PTR_TO_QNAME, QTYPE_AAAA, QCLASS_IN, &v6),
        ],
    );
    let complete = parse_answer_addrs(&full);
    assert_eq!(complete.len(), 2);
    for cut in 0..full.len() {
        let got = parse_answer_addrs(&full[..cut]);
        assert!(complete.starts_with(&got), "cut {cut}: {got:?}");
    }
}

#[test]
fn answers_rdata_truncated_by_one_byte_is_dropped() {
    let mut p = response("example.com", 0x8180, 1, &[a_rr([1, 2, 3, 4])]);
    p.pop();
    assert!(parse_answer_addrs(&p).is_empty());
}

#[test]
fn answers_question_section_larger_than_payload() {
    // qdcount of 3 but only one question present: bail out with nothing.
    let mut p = response("example.com", 0x8180, 1, &[a_rr([1, 2, 3, 4])]);
    p[5] = 3;
    assert!(parse_answer_addrs(&p).is_empty());
}

#[test]
fn answers_skip_multiple_questions() {
    let mut p = header(1, 0x8180, 2, 1);
    for d in ["a.com", "b.com"] {
        p.extend(name(d));
        p.extend_from_slice(&[0, 1, 0, 1]);
    }
    // Owner pointer to the first question name.
    p.extend(rr(&PTR_TO_QNAME, QTYPE_A, QCLASS_IN, &[4, 3, 2, 1]));
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(4, 3, 2, 1))]
    );
}

#[test]
fn answers_hostile_names_terminate() {
    // Self-referential pointer as owner name: never followed, so it just ends the name.
    let loop_ptr = [0xC0, 12 + 17 + 4]; // points at itself
    let p = response(
        "example.com",
        0x8180,
        1,
        &[rr(&loop_ptr, QTYPE_A, QCLASS_IN, &[1, 2, 3, 4])],
    );
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );

    // Out-of-range pointer target is irrelevant: pointers are skipped, not resolved.
    let far = [0xC0, 0xFF];
    let p = response(
        "example.com",
        0x8180,
        1,
        &[rr(&far, QTYPE_A, QCLASS_IN, &[1, 2, 3, 4])],
    );
    assert_eq!(
        parse_answer_addrs(&p),
        vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]
    );

    // Reserved label types 0x40/0x80 abort parsing.
    for bad in [0x40u8, 0x80, 0xBF] {
        let mut p = response("example.com", 0x8180, 1, &[]);
        p.extend_from_slice(&[bad, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
        // 0x40 prefix label would skip 64 bytes and run off the end; 0x80 is reserved.
        assert!(parse_answer_addrs(&p).is_empty(), "prefix {bad:#x}");
    }

    // Pointer split across the end of the packet.
    let mut p = response("example.com", 0x8180, 1, &[]);
    p.push(0xC0);
    assert!(parse_answer_addrs(&p).is_empty());

    // Label length running past the end.
    let mut p = response("example.com", 0x8180, 1, &[]);
    p.extend_from_slice(&[40, b'a']);
    assert!(parse_answer_addrs(&p).is_empty());

    // Question name that never terminates.
    let mut p = header(1, 0x8180, 1, 1);
    p.extend_from_slice(&[1, b'a', 1, b'b']);
    assert!(parse_answer_addrs(&p).is_empty());
}

#[test]
fn answers_label_length_exactly_to_end_of_packet() {
    // Label whose last byte is the last packet byte, no root label follows.
    let mut p = response("example.com", 0x8180, 1, &[]);
    p.extend_from_slice(&[2, b'a', b'b']);
    assert!(parse_answer_addrs(&p).is_empty());
}

#[test]
fn answers_question_without_room_for_trailer() {
    let mut p = header(1, 0x8180, 1, 0);
    p.extend(name("a.b"));
    p.extend_from_slice(&[0, 1, 0]); // 3-byte trailer
    assert!(parse_answer_addrs(&p).is_empty());
}
