use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn exec_event() -> ProcessEvent {
    ProcessEvent {
        pid: 42,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: "bash".into(),
        filename: "/usr/bin/bash".into(),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        timestamp_ns: 0,
    }
}

fn sock_event() -> SocketEvent {
    SocketEvent {
        pid: 7,
        protocol: proto::IPPROTO_TCP,
        family: proto::AF_INET,
        saddr: v4(10, 0, 0, 1),
        daddr: v4(93, 184, 216, 34),
        sport: 40000,
        dport: 443,
        old_state: proto::TCP_SYN_SENT,
        new_state: proto::TCP_ESTABLISHED,
        timestamp_ns: 0,
        remote_domain: None,
    }
}

fn dns_event() -> DnsEvent {
    DnsEvent {
        client_addr: "127.0.0.1:5000".parse().unwrap(),
        server_addr: "9.9.9.9:53".parse().unwrap(),
        client_pid: Some(9),
        client_comm: Some("curl".into()),
        domain: "example.com".into(),
        qtype: proto::QTYPE_AAAA,
        action: DnsAction::Observed,
        rcode: Some(0),
        latency_us: 1234,
        timestamp_ns: 0,
        answers: vec![],
        truncated: false,
        unsolicited: false,
    }
}

fn enc_event() -> EncryptedDnsEvent {
    EncryptedDnsEvent {
        pid: 5,
        comm: Some("firefox".into()),
        kind: EncryptedDnsKind::Doh,
        protocol: proto::IPPROTO_TCP,
        daddr: v4(1, 1, 1, 1),
        dport: 443,
        basis: EncryptedDnsBasis::KnownAddress,
        remote_domain: Some("cloudflare-dns.com".into()),
        timestamp_ns: 0,
    }
}

#[test]
fn format_time_is_utc_time_of_day_with_millis() {
    assert_eq!(format_time(0), "00:00:00.000");
    assert_eq!(format_time(999_999), "00:00:00.000");
    assert_eq!(format_time(1_000_000), "00:00:00.001");
    assert_eq!(format_time(3_661_123_456_789), "01:01:01.123");
    // Day boundary wraps; only the time of day is shown.
    assert_eq!(format_time(86_400_000_000_000 - 1_000_000), "23:59:59.999");
    assert_eq!(format_time(86_400_000_000_000), "00:00:00.000");
    // u64::MAX must not overflow: 18_446_744_073 s = 213_503 days + 23:34:33.
    assert_eq!(format_time(u64::MAX), "23:34:33.709");
}

#[test]
fn names_for_enums() {
    assert_eq!(EventType::ProcessExec.to_string(), "process_exec");
    assert_eq!(EventType::EncryptedDns.to_string(), "encrypted_dns");
    assert_eq!(DnsAction::Malformed.to_string(), "malformed");
    assert_eq!(DnsAction::Observed.to_string(), "observed");
    assert_eq!(EncryptedDnsKind::Doq.as_str(), "doq");
    assert_eq!(
        EncryptedDnsBasis::KnownHostname.to_string(),
        "known_hostname"
    );
}

#[test]
fn tcp_state_names_cover_every_kernel_state() {
    let expect = [
        (1, "ESTABLISHED"),
        (2, "SYN_SENT"),
        (3, "SYN_RECV"),
        (4, "FIN_WAIT1"),
        (5, "FIN_WAIT2"),
        (6, "TIME_WAIT"),
        (7, "CLOSE"),
        (8, "CLOSE_WAIT"),
        (9, "LAST_ACK"),
        (10, "LISTEN"),
        (11, "CLOSING"),
        (12, "NEW_SYN_RECV"),
        (0, "UNKNOWN"),
        (13, "UNKNOWN"),
        (255, "UNKNOWN"),
    ];
    for (code, name) in expect {
        assert_eq!(SocketEvent::tcp_state_name(code), name, "state {code}");
    }
}

#[test]
fn protocol_name_unknown() {
    let mut s = sock_event();
    assert_eq!(s.protocol_name(), "TCP");
    s.protocol = proto::IPPROTO_UDP;
    assert_eq!(s.protocol_name(), "UDP");
    s.protocol = 1;
    assert_eq!(s.protocol_name(), "UNKNOWN");
}

#[test]
fn qtype_and_rcode_names() {
    let mut d = dns_event();
    for (q, n) in [
        (1, "A"),
        (2, "NS"),
        (5, "CNAME"),
        (6, "SOA"),
        (12, "PTR"),
        (15, "MX"),
        (16, "TXT"),
        (28, "AAAA"),
        (255, "ANY"),
        (0, "UNKNOWN"),
        (65, "UNKNOWN"),
    ] {
        d.qtype = q;
        assert_eq!(d.qtype_name(), n, "qtype {q}");
    }
    for (r, n) in [
        (None, "NO-RESPONSE"),
        (Some(0), "NOERROR"),
        (Some(1), "FORMERR"),
        (Some(2), "SERVFAIL"),
        (Some(3), "NXDOMAIN"),
        (Some(4), "NOTIMP"),
        (Some(5), "REFUSED"),
        (Some(6), "OTHER"),
        (Some(255), "OTHER"),
    ] {
        d.rcode = r;
        assert_eq!(d.rcode_name(), n, "rcode {r:?}");
    }
}

#[test]
fn exit_event_new_has_no_duration() {
    let e = ProcessExitEvent::new(3, -1, 99);
    assert_eq!(
        e,
        ProcessExitEvent {
            pid: 3,
            exit_code: -1,
            duration_ms: None,
            timestamp_ns: 99
        }
    );
}

#[test]
fn exe_hash_hex_is_lowercase_64_chars() {
    let mut p = exec_event();
    assert_eq!(p.exe_hash_hex(), None);
    let mut h = [0u8; 32];
    h[0] = 0xAB;
    h[31] = 0x0F;
    p.exe_hash = Some(h);
    let hex = p.exe_hash_hex().unwrap();
    assert_eq!(hex, format!("ab{}0f", "00".repeat(30)));
}

#[test]
fn from_impls_pick_the_matching_variant_and_timestamp() {
    let mut p = exec_event();
    p.timestamp_ns = 1;
    let r: TelemetryRecord = p.into();
    assert_eq!(
        (r.event_type(), r.timestamp_ns()),
        (EventType::ProcessExec, 1)
    );

    let r: TelemetryRecord = ProcessExitEvent::new(1, 0, 2).into();
    assert_eq!(
        (r.event_type(), r.timestamp_ns()),
        (EventType::ProcessExit, 2)
    );

    let mut s = sock_event();
    s.timestamp_ns = 3;
    let r: TelemetryRecord = s.into();
    assert_eq!(
        (r.event_type(), r.timestamp_ns()),
        (EventType::SocketState, 3)
    );

    let mut d = dns_event();
    d.timestamp_ns = 4;
    let r: TelemetryRecord = d.into();
    assert_eq!((r.event_type(), r.timestamp_ns()), (EventType::DnsQuery, 4));

    let mut e = enc_event();
    e.timestamp_ns = 5;
    let r: TelemetryRecord = e.into();
    assert_eq!(
        (r.event_type(), r.timestamp_ns()),
        (EventType::EncryptedDns, 5)
    );
}

#[test]
fn exec_line_plain_with_hash_and_snapshot() {
    let mut p = exec_event();
    p.exe_hash = Some([0xAB; 32]);
    p.snapshot = true;
    let line = TelemetryRecord::from(p).format_plain();
    assert_eq!(
        line,
        "[00:00:00.000] [EXEC]      PID: 42     PPID: 1     COMM: bash         PATH: /usr/bin/bash [blake3:abababab...] [snapshot]"
    );
}

#[test]
fn exec_line_without_hash_has_no_suffix() {
    let line = TelemetryRecord::from(exec_event()).format_plain();
    assert!(line.ends_with("PATH: /usr/bin/bash"), "{line}");
}

#[test]
fn exit_line_with_and_without_duration() {
    let mut e = ProcessExitEvent::new(11, -9, 1_500_000_000);
    assert_eq!(
        TelemetryRecord::from(e.clone()).format_plain(),
        "[00:00:01.500] [EXIT]      PID: 11     EXIT_CODE: -9"
    );
    e.duration_ms = Some(250);
    assert!(TelemetryRecord::from(e)
        .format_plain()
        .ends_with("EXIT_CODE: -9  DURATION: 250ms"));
}

#[test]
fn socket_line_formats_v4_and_bracketed_v6() {
    let line = TelemetryRecord::from(sock_event()).format_plain();
    assert_eq!(
        line,
        "[00:00:00.000] [SOCK]      PID: 7      TCP 10.0.0.1:40000 -> 93.184.216.34:443 [SYN_SENT -> ESTABLISHED]"
    );
    let mut s = sock_event();
    s.saddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    s.daddr = IpAddr::V6("2001:db8::1".parse().unwrap());
    s.protocol = proto::IPPROTO_UDP;
    s.old_state = 99;
    let line = TelemetryRecord::from(s).format_plain();
    assert!(
        line.contains("UDP [::1]:40000 -> [2001:db8::1]:443 [UNKNOWN -> ESTABLISHED]"),
        "{line}"
    );
}

#[test]
fn dns_line_variants() {
    let line = TelemetryRecord::from(dns_event()).format_plain();
    assert_eq!(
        line,
        "[00:00:00.000] [DNS-SEEN]  PID: 9      COMM: curl  SRV: 9.9.9.9:53 Q: example.com (AAAA) -> NOERROR (1234µs)"
    );

    let mut d = dns_event();
    d.action = DnsAction::Malformed;
    d.client_pid = None;
    d.client_comm = None;
    d.rcode = None;
    d.truncated = true;
    d.unsolicited = true;
    let line = TelemetryRecord::from(d).format_plain();
    assert!(
        line.contains("[DNS-MALF]  PID: -      COMM: -     "),
        "{line}"
    );
    assert!(
        line.ends_with("-> NO-RESPONSE+TC (1234µs) [unsolicited]"),
        "{line}"
    );
}

#[test]
fn encrypted_dns_line_variants() {
    let line = TelemetryRecord::from(enc_event()).format_plain();
    assert_eq!(
        line,
        "[00:00:00.000] [DNS-ENC]   PID: 5      COMM: firefox DOH TCP -> 1.1.1.1:443 (cloudflare-dns.com) [known_address]"
    );
    let mut e = enc_event();
    e.pid = 0;
    e.comm = None;
    e.remote_domain = None;
    e.kind = EncryptedDnsKind::Doq;
    e.protocol = proto::IPPROTO_UDP;
    e.dport = 853;
    e.basis = EncryptedDnsBasis::Port;
    let line = TelemetryRecord::from(e).format_plain();
    assert!(
        line.contains("PID: -      COMM: -     DOQ UDP -> 1.1.1.1:853 (-) [port]"),
        "{line}"
    );
}

#[test]
fn ansi_wraps_only_the_tag_and_plain_strips_nothing_else() {
    let rec = TelemetryRecord::from(ProcessExitEvent::new(1, 0, 0));
    let ansi = rec.format_ansi();
    assert!(
        ansi.contains("\x1b[0;90m[EXIT]\x1b[0m      PID"),
        "{ansi:?}"
    );
    let stripped = ansi.replace("\x1b[0;90m", "").replace("\x1b[0m", "");
    assert_eq!(stripped, rec.format_plain());
    assert!(!rec.format_plain().contains('\x1b'));
    assert_eq!(rec.to_string(), rec.format_plain());
}

/// Comms, paths and DNS names are host-controlled: record lines (plain and ANSI, used by
/// `eyelid-log filter`, its reports and the daemon's stdout mode) must escape their control
/// characters, while the ANSI form still wraps only its own tag.
#[test]
fn record_lines_escape_host_controlled_names() {
    let mut p = exec_event();
    p.comm = "a\x1b[2J".into();
    p.filename = "/tmp/x\ny".into();
    let mut d = dns_event();
    d.client_comm = Some("c\u{9b}31m".into());
    d.domain = "ev\x07il.example".into();
    let mut e = enc_event();
    e.comm = Some("f\r".into());
    e.remote_domain = Some("dns\0.example".into());
    let recs: [TelemetryRecord; 3] = [p.into(), d.into(), e.into()];
    let expected = [
        "COMM: a\\x1b[2J     PATH: /tmp/x\\x0ay",
        "COMM: c\\x9b31m SRV: 9.9.9.9:53 Q: ev\\x07il.example (AAAA)",
        "COMM: f\\x0d DOH TCP -> 1.1.1.1:443 (dns\\x00.example)",
    ];
    for (rec, want) in recs.iter().zip(expected) {
        let plain = rec.format_plain();
        assert!(plain.contains(want), "{plain:?}");
        assert!(!plain.chars().any(char::is_control), "{plain:?}");
        let ansi = rec.format_ansi();
        assert_eq!(
            ansi.matches('\x1b').count(),
            2,
            "only the tag's SGR pair: {ansi:?}"
        );
        assert!(ansi.contains(want), "{ansi:?}");
    }
}

#[test]
fn ansi_codes_differ_per_record_kind() {
    let recs: Vec<TelemetryRecord> = vec![
        exec_event().into(),
        ProcessExitEvent::new(1, 0, 0).into(),
        sock_event().into(),
        dns_event().into(),
        enc_event().into(),
    ];
    let mut codes: Vec<String> = recs
        .iter()
        .map(|r| {
            let a = r.format_ansi();
            let start = a.find("\x1b[").unwrap();
            a[start..a.find('m').unwrap()].to_string()
        })
        .collect();
    codes.sort();
    codes.dedup();
    assert_eq!(codes.len(), 5);
}
