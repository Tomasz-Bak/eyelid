use super::*;

const OFFSET: u64 = 1_000;

fn put_u32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn exec_sample() -> Vec<u8> {
    let mut b = vec![0u8; PROCESS_EXEC_EVENT_LEN];
    put_u32(&mut b, 0, EVENT_TYPE_PROCESS_EXEC);
    put_u32(&mut b, 4, 100);
    put_u32(&mut b, 8, 1);
    put_u32(&mut b, 12, 1000);
    put_u32(&mut b, 16, 1001);
    put_u64(&mut b, 24, 5);
    b[32..36].copy_from_slice(b"bash");
    b[48..58].copy_from_slice(b"/bin/bash\0");
    b
}

fn exit_sample(raw: i32) -> Vec<u8> {
    let mut b = vec![0u8; PROCESS_EXIT_EVENT_LEN];
    put_u32(&mut b, 0, EVENT_TYPE_PROCESS_EXIT);
    put_u32(&mut b, 4, 42);
    put_u32(&mut b, 8, raw as u32);
    put_u64(&mut b, 16, 7);
    b
}

fn sock_sample(family: u8) -> Vec<u8> {
    let mut b = vec![0u8; SOCKET_EVENT_LEN];
    put_u32(&mut b, 0, EVENT_TYPE_SOCKET_STATE);
    put_u32(&mut b, 4, 9);
    b[8] = 6;
    b[9] = family;
    b[10] = 2;
    b[11] = 1;
    b[12..14].copy_from_slice(&40000u16.to_le_bytes());
    b[14..16].copy_from_slice(&443u16.to_le_bytes());
    put_u64(&mut b, 48, 11);
    b
}

#[test]
fn decodes_exec_event_fields_and_applies_offset() {
    let rec = decode_event(&exec_sample(), OFFSET).unwrap();
    assert_eq!(
        rec,
        TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 1000,
            gid: 1001,
            comm: "bash".into(),
            filename: "/bin/bash".into(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_005,
        })
    );
}

#[test]
fn exec_strings_use_full_field_when_not_nul_terminated_and_cut_at_first_nul() {
    let mut s = exec_sample();
    s[32..48].copy_from_slice(b"0123456789abcdef"); // comm fills all 16 bytes
    s[48..304].fill(b'x'); // filename fills all 256 bytes
    let TelemetryRecord::ProcessExec(e) = decode_event(&s, 0).unwrap() else {
        panic!()
    };
    assert_eq!(e.comm, "0123456789abcdef");
    assert_eq!(e.filename.len(), 256);

    let mut s = exec_sample();
    s[48..64].copy_from_slice(b"ab\0cd\0\0\0\0\0\0\0\0\0\0\0");
    let TelemetryRecord::ProcessExec(e) = decode_event(&s, 0).unwrap() else {
        panic!()
    };
    assert_eq!(e.filename, "ab", "bytes after the first NUL are ignored");
}

#[test]
fn exec_strings_with_invalid_utf8_are_lossy() {
    let mut s = exec_sample();
    s[32..36].copy_from_slice(&[b'a', 0xff, b'b', 0]);
    let TelemetryRecord::ProcessExec(e) = decode_event(&s, 0).unwrap() else {
        panic!()
    };
    assert_eq!(e.comm, "a\u{fffd}b");
}

#[test]
fn exec_ignores_trailing_bytes_but_rejects_short_buffers() {
    let mut long = exec_sample();
    long.extend_from_slice(&[0xaa; 40]);
    assert_eq!(decode_event(&long, 0), decode_event(&exec_sample(), 0));
    assert!(decode_event(&long, 0).is_some());
    assert!(decode_event(&exec_sample()[..PROCESS_EXEC_EVENT_LEN - 1], 0).is_none());
}

#[test]
fn timestamp_offset_wraps_instead_of_overflowing() {
    let mut s = exec_sample();
    put_u64(&mut s, 24, u64::MAX);
    let TelemetryRecord::ProcessExec(e) = decode_event(&s, 2).unwrap() else {
        panic!()
    };
    assert_eq!(e.timestamp_ns, 1);
}

#[test]
fn decodes_exit_event() {
    let rec = decode_event(&exit_sample(3 << 8), OFFSET).unwrap();
    assert_eq!(
        rec,
        TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 42,
            exit_code: 3,
            duration_ms: None,
            timestamp_ns: 1_007,
        })
    );
    // Signal death: SIGKILL -> 128 + 9.
    let TelemetryRecord::ProcessExit(e) = decode_event(&exit_sample(9), 0).unwrap() else {
        panic!()
    };
    assert_eq!(e.exit_code, 137);
    assert!(decode_event(&exit_sample(0)[..PROCESS_EXIT_EVENT_LEN - 1], 0).is_none());
}

#[test]
fn exit_status_decoding() {
    assert_eq!(decode_exit_status(0), 0);
    assert_eq!(decode_exit_status(1 << 8), 1);
    assert_eq!(decode_exit_status(255 << 8), 255);
    assert_eq!(
        decode_exit_status(0x1ff << 8),
        255,
        "only 8 exit bits are used"
    );
    assert_eq!(decode_exit_status(11), 139);
    assert_eq!(decode_exit_status(0x7f), 255);
    // Core-dump flag (0x80) does not alter the signal number.
    assert_eq!(decode_exit_status(0x80 | 6), 134);
    // Signal bits take precedence over a stray exit-code byte.
    assert_eq!(decode_exit_status((2 << 8) | 15), 143);
    assert_eq!(decode_exit_status(-1), 255);
}

#[test]
fn decodes_ipv4_socket_event() {
    let mut s = sock_sample(AF_INET);
    s[16..20].copy_from_slice(&[10, 0, 0, 1]);
    s[32..36].copy_from_slice(&[93, 184, 216, 34]);
    // Garbage in the unused tails must not leak into the address.
    s[20..32].fill(0xff);
    s[36..48].fill(0xee);
    let rec = decode_event(&s, OFFSET).unwrap();
    assert_eq!(
        rec,
        TelemetryRecord::SocketState(SocketEvent {
            pid: 9,
            protocol: 6,
            family: AF_INET,
            saddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            daddr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            sport: 40000,
            dport: 443,
            old_state: 2,
            new_state: 1,
            timestamp_ns: 1_011,
            remote_domain: None,
        })
    );
}

#[test]
fn decodes_ipv6_socket_event() {
    let mut s = sock_sample(AF_INET6);
    let src: Ipv6Addr = "fe80::1:2".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::ffff".parse().unwrap();
    s[16..32].copy_from_slice(&src.octets());
    s[32..48].copy_from_slice(&dst.octets());
    let TelemetryRecord::SocketState(e) = decode_event(&s, 0).unwrap() else {
        panic!()
    };
    assert_eq!(e.saddr, IpAddr::V6(src));
    assert_eq!(e.daddr, IpAddr::V6(dst));
    assert_eq!((e.sport, e.dport, e.timestamp_ns), (40000, 443, 11));
}

#[test]
fn socket_with_unknown_family_or_short_buffer_is_dropped() {
    assert!(decode_event(&sock_sample(0), 0).is_none());
    assert!(decode_event(&sock_sample(1), 0).is_none());
    assert!(decode_event(&sock_sample(AF_INET)[..SOCKET_EVENT_LEN - 1], 0).is_none());
    assert!(decode_event(&sock_sample(AF_INET6)[..SOCKET_EVENT_LEN - 1], 0).is_none());
}

#[test]
fn unknown_or_tiny_samples_are_dropped() {
    assert!(decode_event(&[], 0).is_none());
    assert!(decode_event(&[1, 0, 0], 0).is_none());
    for kind in [0u32, 4, 0x0100_0000, u32::MAX] {
        let mut s = exec_sample();
        put_u32(&mut s, 0, kind);
        assert!(decode_event(&s, 0).is_none(), "kind {kind}");
    }
    // Only the type word: every known type needs its full struct.
    for kind in [
        EVENT_TYPE_PROCESS_EXEC,
        EVENT_TYPE_PROCESS_EXIT,
        EVENT_TYPE_SOCKET_STATE,
    ] {
        assert!(decode_event(&kind.to_le_bytes(), 0).is_none());
    }
}

#[test]
fn event_type_dispatch_is_little_endian() {
    let mut s = exit_sample(0);
    s[0..4].copy_from_slice(&EVENT_TYPE_PROCESS_EXIT.to_be_bytes());
    assert!(decode_event(&s, 0).is_none());
}
