use super::*;
use crate::codec::MAX_STR;
use crate::frame::{encode_seal_trailer, MAX_PAYLOAD};

const TS: u64 = 1_700_000_000_123_456_789;
const UUID: &str = "0123abcd-4567-89ef-0123-456789abcdef";

fn v4(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn exec(full: bool, comm: &str, filename: &str) -> Body {
    Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
        pid: u32::MAX,
        ppid: 0,
        uid: 1000,
        gid: 100,
        comm: comm.into(),
        filename: filename.into(),
        exe_hash: full.then_some([0xA5; 32]),
        exe_path: full.then(|| "/usr/bin/real".to_string()),
        snapshot: full,
        timestamp_ns: TS,
    }))
}

fn dns(full: bool, answers: usize) -> Body {
    Body::Record(TelemetryRecord::DnsQuery(DnsEvent {
        client_addr: "10.0.0.2:5353".parse().unwrap(),
        server_addr: "[2001:db8::53]:53".parse().unwrap(),
        client_pid: full.then_some(77),
        client_comm: full.then(|| "curl".to_string()),
        domain: "example.com".into(),
        qtype: 28,
        action: if full {
            DnsAction::Malformed
        } else {
            DnsAction::Observed
        },
        rcode: full.then_some(3),
        latency_us: u64::MAX,
        timestamp_ns: TS,
        answers: (0..answers)
            .map(|i| {
                if i % 2 == 0 {
                    v4(&format!("192.0.2.{}", i % 250))
                } else {
                    v4(&format!("2001:db8::{:x}", i))
                }
            })
            .collect(),
        truncated: full,
        unsolicited: full,
    }))
}

fn samples() -> Vec<Body> {
    let mut v = vec![
        exec(false, "", ""),
        exec(true, "bash", "/bin/bash"),
        exec(true, &"c".repeat(MAX_STR), &"f".repeat(MAX_STR)),
        Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 1,
            exit_code: i32::MIN,
            duration_ms: None,
            timestamp_ns: TS,
        })),
        Body::Record(TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 1,
            exit_code: i32::MAX,
            duration_ms: Some(u64::MAX),
            timestamp_ns: TS,
        })),
        dns(false, 0),
        dns(true, 3),
        dns(true, 600),
    ];
    for (s, d, dom) in [
        ("10.1.2.3", "93.184.216.34", None),
        ("::1", "2001:db8::9", Some("a.example")),
    ] {
        v.push(Body::Record(TelemetryRecord::SocketState(SocketEvent {
            pid: 5,
            protocol: 6,
            family: if s == "::1" { 10 } else { 2 },
            saddr: v4(s),
            daddr: v4(d),
            sport: 65535,
            dport: 443,
            old_state: 2,
            new_state: 1,
            timestamp_ns: TS,
            remote_domain: dom.map(str::to_string),
        })));
    }
    for (full, kind, basis) in [
        (false, EncryptedDnsKind::Dot, EncryptedDnsBasis::Port),
        (true, EncryptedDnsKind::Doq, EncryptedDnsBasis::KnownAddress),
        (
            true,
            EncryptedDnsKind::Doh,
            EncryptedDnsBasis::KnownHostname,
        ),
    ] {
        v.push(Body::Record(TelemetryRecord::EncryptedDns(
            EncryptedDnsEvent {
                pid: 0,
                comm: full.then(|| "firefox".to_string()),
                kind,
                protocol: 6,
                daddr: v4(if full {
                    "2606:4700:4700::1111"
                } else {
                    "1.1.1.1"
                }),
                dport: 853,
                basis,
                remote_domain: full.then(|| "dns.google".to_string()),
                timestamp_ns: TS,
            },
        )));
    }
    v.extend([
        Body::Boot(Boot {
            timestamp_ns: TS,
            daemon_pid: 4242,
            version: "0.1.0".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal: None,
        }),
        Body::Boot(Boot {
            timestamp_ns: TS,
            daemon_pid: 4242,
            version: "0.1.0".into(),
            bpf: true,
            observe: true,
            boot_id: Some(UUID.into()),
            boot_time_ns: Some(u64::MAX),
            seal: Some(SealInfo {
                run: 9,
                prev_segment: 41,
                epoch_len_s: 900,
                epoch_start_ns: TS,
                fingerprint: [7; 16],
            }),
        }),
        Body::Shutdown(Shutdown {
            timestamp_ns: TS,
            boot_id: None,
        }),
        Body::Shutdown(Shutdown {
            timestamp_ns: TS,
            boot_id: Some(UUID.into()),
        }),
        Body::Heartbeat(Heartbeat {
            timestamp_ns: TS,
            beat: 1,
        }),
        Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            message: String::new(),
        }),
        Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            message: "x".repeat(MAX_STR),
        }),
        Body::Reload(Reload {
            timestamp_ns: TS,
            target: "whitelist".into(),
            rules: 12,
            elapsed_ms: u32::MAX,
            path: "/etc/eyelid/wl.txt".into(),
        }),
        Body::SegmentStart(SegmentStart {
            timestamp_ns: TS,
            segment: 1,
            prev: None,
            prev_unreadable: false,
        }),
        Body::SegmentStart(SegmentStart {
            timestamp_ns: TS,
            segment: 1,
            prev: None,
            prev_unreadable: true,
        }),
        Body::SegmentStart(SegmentStart {
            timestamp_ns: TS,
            segment: 8,
            prev: Some(PrevSegment {
                segment: 7,
                link: [3; 16],
                seq: u64::MAX,
                truncated: false,
            }),
            prev_unreadable: false,
        }),
        Body::SegmentStart(SegmentStart {
            timestamp_ns: TS,
            segment: 8,
            prev: Some(PrevSegment {
                segment: 7,
                link: [3; 16],
                seq: 5,
                truncated: true,
            }),
            prev_unreadable: false,
        }),
        Body::SegmentEnd(SegmentEnd {
            timestamp_ns: TS,
            next_segment: 9,
        }),
        Body::Retire(Retire {
            timestamp_ns: TS,
            segment: 2,
            bytes: 1 << 40,
            last_ts: TS,
            reason: RetireReason::RetainBytes,
        }),
        Body::Retire(Retire {
            timestamp_ns: TS,
            segment: 3,
            bytes: 0,
            last_ts: 0,
            reason: RetireReason::RetainAge,
        }),
    ]);
    for bits in 1..=255u8 {
        // All 8 ops individually and a spread of combinations.
        if bits.count_ones() == 1 || bits == 0xFF || bits == 0b0101_0101 {
            v.push(Body::LogTamper(LogTamper {
                timestamp_ns: TS,
                pid: 1,
                ops: TamperOps::from_bits(bits),
                comm: (bits % 2 == 0).then(|| "chattr".to_string()),
                path: "/var/log/eyelid/eyelidd-0000000001.elog".into(),
            }));
        }
    }
    for severity in Severity::ALL {
        let full = severity >= Severity::High;
        v.push(Body::Alert(Alert {
            timestamp_ns: TS,
            rule: "hash_mismatch".into(),
            severity,
            pid: full.then_some(4242),
            comm: full.then(|| "ls".to_string()),
            summary: "binary /usr/bin/ls does not match the manifest".into(),
            details: if full {
                vec![
                    ("path".into(), "/usr/bin/ls".into()),
                    ("expected".into(), "ab".repeat(32)),
                    ("actual".into(), "cd".repeat(32)),
                ]
            } else {
                Vec::new()
            },
        }));
    }
    v
}

/// Payload as it appears in a frame: body fields plus a trailer for sealing kinds.
fn wire(body: &Body, trailer: SealTrailer) -> Vec<u8> {
    let mut p = Vec::new();
    encode_payload(body, &mut p);
    if has_seal_trailer(body.kind()) {
        encode_seal_trailer(&trailer, &mut p);
    }
    p
}

#[test]
fn round_trip_every_sample() {
    let sealed = SealTrailer::Sealed {
        epoch: 12,
        mac: [9; 32],
    };
    for body in samples() {
        for trailer in [SealTrailer::Unsealed, sealed] {
            let p = wire(&body, trailer);
            assert!(!p.is_empty() && p.len() <= MAX_PAYLOAD);
            let (got, seal) = decode_payload(body.kind(), body.timestamp_ns(), &p)
                .unwrap_or_else(|e| panic!("{body:?}: {e}"));
            assert_eq!(got, body);
            assert_eq!(seal, has_seal_trailer(body.kind()).then_some(trailer));
        }
    }
}

#[test]
fn timestamp_comes_from_the_header_not_the_payload() {
    let (b, _) = decode_payload(
        FrameKind::Heartbeat,
        99,
        &wire(
            &Body::Heartbeat(Heartbeat {
                timestamp_ns: 1,
                beat: 3,
            }),
            SealTrailer::Unsealed,
        ),
    )
    .unwrap();
    assert_eq!(b.timestamp_ns(), 99);
}

#[test]
fn strings_truncate_at_char_boundary_on_encode() {
    let long = format!("{}é", "a".repeat(MAX_STR - 1)); // 'é' straddles MAX_STR
    let body = Body::Notice(Notice {
        timestamp_ns: TS,
        level: NoticeLevel::Warning,
        message: long.clone(),
    });
    let (got, _) =
        decode_payload(FrameKind::Notice, TS, &wire(&body, SealTrailer::Unsealed)).unwrap();
    let Body::Notice(n) = got else { panic!() };
    assert_eq!(n.message, "a".repeat(MAX_STR - 1));
    assert!(long.starts_with(&n.message));
}

#[test]
fn answers_are_capped_and_worst_case_fits() {
    let Body::Record(TelemetryRecord::DnsQuery(mut q)) = dns(true, 0) else {
        panic!()
    };
    q.domain = "d".repeat(MAX_STR);
    q.client_comm = Some("c".repeat(MAX_STR));
    q.server_addr = "[2001:db8::1]:53".parse().unwrap();
    q.client_addr = "[2001:db8::2]:53".parse().unwrap();
    q.answers = vec![v4("2001:db8::7"); 5000];
    let body = Body::Record(TelemetryRecord::DnsQuery(q));
    let p = wire(&body, SealTrailer::Unsealed);
    assert!(p.len() <= MAX_PAYLOAD, "{}", p.len());
    let (Body::Record(TelemetryRecord::DnsQuery(got)), _) =
        decode_payload(FrameKind::DnsQuery, TS, &p).unwrap()
    else {
        panic!()
    };
    assert_eq!(got.answers.len(), MAX_ANSWERS);

    // Exec with all three strings at MAX_STR.
    let Body::Record(TelemetryRecord::ProcessExec(mut e)) = exec(true, "", "") else {
        panic!()
    };
    e.comm = "c".repeat(MAX_STR);
    e.filename = "f".repeat(MAX_STR);
    e.exe_path = Some("p".repeat(MAX_STR));
    let p = wire(
        &Body::Record(TelemetryRecord::ProcessExec(e)),
        SealTrailer::Unsealed,
    );
    assert!(p.len() <= MAX_PAYLOAD);
}

#[test]
fn boot_id_is_binary_and_unparsable_is_omitted() {
    let boot = |id: Option<&str>| {
        Body::Boot(Boot {
            timestamp_ns: TS,
            daemon_pid: 1,
            version: String::new(),
            bpf: false,
            observe: false,
            boot_id: id.map(str::to_string),
            boot_time_ns: None,
            seal: None,
        })
    };
    let with = wire(&boot(Some(UUID)), SealTrailer::Unsealed);
    let without = wire(&boot(None), SealTrailer::Unsealed);
    assert_eq!(with.len(), without.len() + 16);
    // Uppercase input is normalized to lowercase.
    let (Body::Boot(b), _) = decode_payload(
        FrameKind::Boot,
        TS,
        &wire(&boot(Some(&UUID.to_uppercase())), SealTrailer::Unsealed),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(b.boot_id.as_deref(), Some(UUID));
    for bad in [
        "",
        "not-a-uuid",
        "0123abcd-4567-89ef-0123-456789abcdeg",
        "0123abcd456789ef0123456789abcdef0000",
    ] {
        assert_eq!(
            wire(&boot(Some(bad)), SealTrailer::Unsealed),
            without,
            "{bad}"
        );
    }
}

#[test]
fn tamper_ops_names_and_zero_rejected() {
    let all = TamperOps::from_bits(0xFF);
    assert_eq!(
        all.names().collect::<Vec<_>>(),
        [
            "close_write",
            "attrib",
            "create",
            "delete",
            "moved_from",
            "moved_to",
            "dir_gone",
            "overflow"
        ]
    );
    let two = TamperOps::ATTRIB | TamperOps::DELETE;
    assert_eq!(two.names().collect::<Vec<_>>(), ["attrib", "delete"]);
    assert!(two.contains(TamperOps::DELETE) && !two.contains(TamperOps::CREATE));
    assert_eq!(TamperOps::empty().names().count(), 0);

    let mut p = Vec::new();
    Enc::new(&mut p).put_u32(1);
    p.extend_from_slice(&[0, 0]); // ops = 0, flags = 0
    Enc::new(&mut p).put_str("/x");
    assert_eq!(
        decode_payload(FrameKind::LogTamper, TS, &p),
        Err(DecodeError::Invalid("tamper ops"))
    );
}

#[test]
fn boot_with_out_of_range_epoch_length_is_undecodable() {
    for bad in [0u32, 1, 59, 86_401, u32::MAX] {
        let body = Body::Boot(Boot {
            timestamp_ns: TS,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            boot_id: None,
            boot_time_ns: None,
            seal: Some(SealInfo {
                run: 1,
                prev_segment: 0,
                epoch_len_s: bad,
                epoch_start_ns: 0,
                fingerprint: [1; 16],
            }),
        });
        let p = wire(&body, SealTrailer::Unsealed);
        assert_eq!(
            decode_payload(FrameKind::Boot, TS, &p),
            Err(DecodeError::Invalid("seal epoch length")),
            "{bad}"
        );
    }
}

#[test]
fn unknown_flag_and_enum_values_are_errors() {
    // Notice level 2 is reserved.
    let mut p = vec![2, 0, 0];
    assert_eq!(
        decode_payload(FrameKind::Notice, TS, &p),
        Err(DecodeError::BadEnum {
            field: "notice level"
        })
    );
    p[0] = 1;
    assert!(decode_payload(FrameKind::Notice, TS, &p).is_ok());

    // Retire reason 2.
    let mut p = vec![0u8; 24];
    p.push(2);
    assert_eq!(
        decode_payload(FrameKind::Retire, TS, &p),
        Err(DecodeError::BadEnum {
            field: "retire reason"
        })
    );

    // Undefined flag bit in the exec flags byte (after pid, ppid, uid, gid).
    let body = exec(true, "a", "b");
    let mut p = wire(&body, SealTrailer::Unsealed);
    p[16] |= 0x80;
    assert_eq!(
        decode_payload(FrameKind::ProcessExec, TS, &p),
        Err(DecodeError::BadFlags)
    );

    // SegmentStart: prev_truncated without prev.
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_u64(1);
    e.put_u8(SEG_PREV_TRUNCATED);
    assert_eq!(
        decode_payload(FrameKind::SegmentStart, TS, &p),
        Err(DecodeError::BadFlags)
    );

    // Seal trailer flag other than 0/1.
    let mut p = Vec::new();
    Enc::new(&mut p).put_u64(1);
    p.push(2);
    assert_eq!(
        decode_payload(FrameKind::Heartbeat, TS, &p),
        Err(DecodeError::BadEnum { field: "sealed" })
    );

    // DNS action 2.
    let mut p = wire(&dns(false, 0), SealTrailer::Unsealed);
    let action_off = p.len() - 8 - 2 - 1; // action, latency_us (8), answer_count (2)
    p[action_off] = 2;
    assert_eq!(
        decode_payload(FrameKind::DnsQuery, TS, &p),
        Err(DecodeError::BadEnum {
            field: "dns action"
        })
    );
}

#[test]
fn alert_fields_are_bounded_and_worst_case_fits() {
    let long = "x".repeat(MAX_STR);
    let body = Body::Alert(Alert {
        timestamp_ns: TS,
        rule: long.clone(),
        severity: Severity::Critical,
        pid: Some(1),
        comm: Some(long.clone()),
        summary: long.clone(),
        details: (0..ALERT_MAX_DETAILS + 3).map(|_| (long.clone(), long.clone())).collect(),
    });
    let p = wire(&body, SealTrailer::Unsealed);
    assert!(p.len() <= MAX_PAYLOAD, "{} bytes", p.len());
    let (got, _) = decode_payload(FrameKind::Alert, TS, &p).unwrap();
    let Body::Alert(a) = got else { panic!("not an alert") };
    assert_eq!(a.rule.len(), ALERT_MAX_RULE);
    assert_eq!(a.summary.len(), ALERT_MAX_TEXT);
    assert_eq!(a.details.len(), ALERT_MAX_DETAILS);
    assert!(a.details.iter().all(|(k, v)| k.len() == ALERT_MAX_KEY && v.len() == ALERT_MAX_TEXT));

    // Hand-built payloads the encoder never writes are rejected.
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_str("r");
    e.put_u8(5);
    assert_eq!(
        decode_payload(FrameKind::Alert, TS, &p),
        Err(DecodeError::BadEnum { field: "alert severity" })
    );
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_str(&"r".repeat(ALERT_MAX_RULE + 1));
    e.put_u8(1);
    e.put_u8(0);
    e.put_str("s");
    e.put_u8(0);
    assert_eq!(decode_payload(FrameKind::Alert, TS, &p), Err(DecodeError::Invalid("alert rule")));
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_str("r");
    e.put_u8(1);
    e.put_u8(0);
    e.put_str("s");
    e.put_u8(ALERT_MAX_DETAILS as u8 + 1);
    assert_eq!(
        decode_payload(FrameKind::Alert, TS, &p),
        Err(DecodeError::Invalid("alert detail count"))
    );
}

#[test]
fn appended_bytes_are_trailing() {
    for body in samples() {
        let mut p = wire(&body, SealTrailer::Unsealed);
        p.push(0);
        assert_eq!(
            decode_payload(body.kind(), TS, &p),
            Err(DecodeError::Trailing),
            "{:?}",
            body.kind()
        );
    }
}

#[test]
fn every_strict_prefix_fails() {
    let sealed = SealTrailer::Sealed {
        epoch: 3,
        mac: [1; 32],
    };
    for body in samples() {
        let p = wire(&body, sealed);
        if p.len() > 400 {
            continue;
        }
        for n in 0..p.len() {
            assert!(
                decode_payload(body.kind(), TS, &p[..n]).is_err(),
                "{:?} prefix {n}",
                body.kind()
            );
        }
    }
}

#[test]
fn every_single_byte_flip_never_panics() {
    let sealed = SealTrailer::Sealed {
        epoch: 3,
        mac: [1; 32],
    };
    for body in samples() {
        let p = wire(&body, sealed);
        if p.len() > 400 {
            continue;
        }
        let mut q = p.clone();
        for i in 0..p.len() {
            for x in 1..=255u8 {
                q[i] = p[i] ^ x;
                // Err or a valid body; both are fine, a panic is not.
                let _ = decode_payload(body.kind(), TS, &q);
            }
            q[i] = p[i];
        }
    }
}

#[test]
fn decoding_garbage_as_every_kind_never_panics() {
    let junk: Vec<u8> = (0..200u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    for kind in FrameKind::ALL {
        for n in 0..junk.len() {
            let _ = decode_payload(kind, 0, &junk[..n]);
        }
    }
    // A huge DNS answer count with no data must not allocate or loop.
    let Body::Record(TelemetryRecord::DnsQuery(mut q)) = dns(false, 0) else {
        panic!()
    };
    q.answers.clear();
    let mut p = wire(
        &Body::Record(TelemetryRecord::DnsQuery(q)),
        SealTrailer::Unsealed,
    );
    let n = p.len();
    p[n - 2] = 0xFF;
    p[n - 1] = 0xFF;
    assert_eq!(
        decode_payload(FrameKind::DnsQuery, TS, &p),
        Err(DecodeError::Short)
    );
}

#[test]
fn kinds_match_bodies() {
    for body in samples() {
        let (_, seal) =
            decode_payload(body.kind(), TS, &wire(&body, SealTrailer::Unsealed)).unwrap();
        assert_eq!(seal.is_some(), has_seal_trailer(body.kind()));
    }
    assert_eq!(dns(false, 0).kind(), FrameKind::DnsQuery);
}
