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
        unlinked: full,
        exe_name: String::new(),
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
                    v4(&format!("2001:db8::{i:x}"))
                }
            })
            .collect(),
        truncated: full,
        unsolicited: full,
        late: full,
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
            taps_loaded: false,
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
            taps_loaded: true,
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
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: String::new(),
        }),
        Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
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
    for action in DeviceAction::ALL {
        v.push(Body::DeviceEvent(DeviceEvent {
            timestamp_ns: TS,
            action,
            class: DeviceClass::Usb,
            devpath: "/devices/pci0000:00/0000:00:14.0/usb1/1-2".into(),
            item: (action != DeviceAction::Remove).then(usb_item),
        }));
    }
    v.push(Body::HwInventory(HwInventory {
        timestamp_ns: TS,
        class: DeviceClass::Cpu,
        part: 1,
        parts: 1,
        digest: [7; 32],
        items: Vec::new(),
    }));
    v.push(Body::HwInventory(HwInventory {
        timestamp_ns: TS,
        class: DeviceClass::Usb,
        part: 2,
        parts: 3,
        digest: [0xEE; 32],
        items: vec![
            usb_item(),
            DeviceItem::new(DeviceClass::Usb, "k", Vec::new()),
        ],
    }));
    v
}

fn usb_item() -> DeviceItem {
    DeviceItem::new(
        DeviceClass::Usb,
        "046d:c52b:XYZ",
        vec![
            ("vendor_id".into(), "046d".into()),
            ("product".into(), "Logitech USB Receiver".into()),
            ("interfaces".into(), "03/00/00 03/01/01 03/01/02".into()),
        ],
    )
}

/// An item with every field at its limit (multi-byte chars so truncation hits a boundary).
fn huge_item(class: DeviceClass, tag: usize) -> DeviceItem {
    DeviceItem {
        class,
        key: format!("{tag}{}", "k".repeat(DEVICE_MAX_KEY)),
        attrs: (0..DEVICE_MAX_ATTRS + 5)
            .map(|i| {
                (
                    format!("{i:02}{}", "é".repeat(DEVICE_MAX_ATTR_NAME)),
                    format!("a{}", "é".repeat(DEVICE_MAX_ATTR_VALUE)),
                )
            })
            .collect(),
    }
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
            taps_loaded: false,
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
fn boot_taps_loaded_is_flag_bit_5_and_absent_in_old_frames() {
    let boot = |taps_loaded| {
        Body::Boot(Boot {
            timestamp_ns: TS,
            daemon_pid: 1,
            version: "t".into(),
            bpf: true,
            observe: false,
            taps_loaded,
            boot_id: None,
            boot_time_ns: None,
            seal: None,
        })
    };
    let off = wire(&boot(false), SealTrailer::Unsealed);
    let mut on = wire(&boot(true), SealTrailer::Unsealed);
    let diff: Vec<usize> = (0..off.len()).filter(|&i| off[i] != on[i]).collect();
    assert_eq!(off.len(), on.len());
    assert_eq!(diff.len(), 1);
    assert_eq!(off[diff[0]] ^ on[diff[0]], 1 << 5);
    let decoded = |p: &[u8]| decode_payload(FrameKind::Boot, TS, p).unwrap().0;
    assert_eq!(decoded(&on), boot(true));
    // A frame written before the bit existed has it clear.
    on[diff[0]] &= !(1 << 5);
    assert_eq!(decoded(&on), boot(false));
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
            taps_loaded: false,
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
fn notice_category_and_severity_round_trip() {
    let notice = Body::Notice(Notice {
        timestamp_ns: TS,
        level: NoticeLevel::Warning,
        message: "m".into(),
        category: "dns_resolvers".into(),
        severity: Severity::Low,
    });
    let mut p = Vec::new();
    encode_payload(&notice, &mut p);
    assert_eq!(
        p,
        [&[1u8, 1, 0, b'm', 13, 0][..], b"dns_resolvers", &[1]].concat()
    );
    assert_eq!(decode_payload(FrameKind::Notice, TS, &p).unwrap().0, notice);
}

#[test]
fn notice_without_category_is_general_medium() {
    // A 0.2.x payload ends after the message.
    let (b, _) = decode_payload(FrameKind::Notice, TS, &[1, 1, 0, b'm']).unwrap();
    assert_eq!(
        b,
        Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            message: "m".into(),
            category: "general".into(),
            severity: Severity::Medium,
        })
    );
}

#[test]
fn notice_category_must_be_snake_case_and_is_never_written_otherwise() {
    for bad in ["", "Taps", "a-b", "a b", "dns\u{e9}"] {
        let mut p = vec![1, 0, 0];
        p.extend((bad.len() as u16).to_le_bytes());
        p.extend(bad.as_bytes());
        p.push(2);
        assert_eq!(
            decode_payload(FrameKind::Notice, TS, &p),
            Err(DecodeError::Invalid("notice category")),
            "{bad:?}"
        );
        let notice = Body::Notice(Notice {
            timestamp_ns: TS,
            level: NoticeLevel::Warning,
            message: "m".into(),
            category: bad.into(),
            severity: Severity::Low,
        });
        let mut p = Vec::new();
        encode_payload(&notice, &mut p);
        match decode_payload(FrameKind::Notice, TS, &p).unwrap().0 {
            Body::Notice(n) => assert_eq!(n.category, "general", "{bad:?}"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn notice_rejects_bad_severity_oversize_category_and_trailing_bytes() {
    let mut p = vec![1, 0, 0, 1, 0, b'x', 5];
    assert_eq!(
        decode_payload(FrameKind::Notice, TS, &p),
        Err(DecodeError::BadEnum {
            field: "notice severity"
        })
    );
    p[6] = 0;
    assert!(decode_payload(FrameKind::Notice, TS, &p).is_err());
    let mut p = vec![1, 0, 0, 33, 0];
    p.extend([b'x'; 33]);
    p.push(2);
    assert_eq!(
        decode_payload(FrameKind::Notice, TS, &p),
        Err(DecodeError::Invalid("notice category"))
    );
    let p = [&[1u8, 0, 0, 1, 0, b'x', 2][..], &[0]].concat();
    assert!(decode_payload(FrameKind::Notice, TS, &p).is_err());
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
    let (b, _) = decode_payload(FrameKind::Notice, TS, &p).unwrap();
    assert!(matches!(&b, Body::Notice(n) if n.message.is_empty() && n.timestamp_ns == TS));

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
    // Bit 3 (unlinked) is defined; bit 4 is not.
    let mut p = wire(&exec(false, "a", "b"), SealTrailer::Unsealed);
    p[16] |= 0x08;
    assert!(matches!(
        decode_payload(FrameKind::ProcessExec, TS, &p),
        Ok((Body::Record(TelemetryRecord::ProcessExec(e)), _)) if e.unlinked
    ));
    p[16] |= 0x10;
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
fn dns_late_flag_is_its_own_bit() {
    let roundtrip = |late: bool, unsolicited: bool| {
        let Body::Record(TelemetryRecord::DnsQuery(mut d)) = dns(false, 1) else {
            unreachable!()
        };
        d.late = late;
        d.unsolicited = unsolicited;
        let p = wire(
            &Body::Record(TelemetryRecord::DnsQuery(d)),
            SealTrailer::Unsealed,
        );
        let (b, _) = decode_payload(FrameKind::DnsQuery, TS, &p).unwrap();
        let Body::Record(TelemetryRecord::DnsQuery(d)) = b else {
            unreachable!()
        };
        (d.late, d.unsolicited)
    };
    assert_eq!(roundtrip(true, false), (true, false));
    assert_eq!(roundtrip(false, true), (false, true));
    // A frame written before the bit existed has it clear: not late.
    assert_eq!(roundtrip(false, false), (false, false));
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
        details: (0..ALERT_MAX_DETAILS + 3)
            .map(|_| (long.clone(), long.clone()))
            .collect(),
    });
    let p = wire(&body, SealTrailer::Unsealed);
    assert!(p.len() <= MAX_PAYLOAD, "{} bytes", p.len());
    let (got, _) = decode_payload(FrameKind::Alert, TS, &p).unwrap();
    let Body::Alert(a) = got else {
        panic!("not an alert")
    };
    assert_eq!(a.rule.len(), ALERT_MAX_RULE);
    assert_eq!(a.summary.len(), ALERT_MAX_TEXT);
    assert_eq!(a.details.len(), ALERT_MAX_DETAILS);
    assert!(a
        .details
        .iter()
        .all(|(k, v)| k.len() == ALERT_MAX_KEY && v.len() == ALERT_MAX_TEXT));

    // Hand-built payloads the encoder never writes are rejected.
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_str("r");
    e.put_u8(5);
    assert_eq!(
        decode_payload(FrameKind::Alert, TS, &p),
        Err(DecodeError::BadEnum {
            field: "alert severity"
        })
    );
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_str(&"r".repeat(ALERT_MAX_RULE + 1));
    e.put_u8(1);
    e.put_u8(0);
    e.put_str("s");
    e.put_u8(0);
    assert_eq!(
        decode_payload(FrameKind::Alert, TS, &p),
        Err(DecodeError::Invalid("alert rule"))
    );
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
        // A notice cut after its message is the 0.2.x payload.
        let legacy_notice = match &body {
            Body::Notice(n) => Some(3 + n.message.len()),
            _ => None,
        };
        for n in 0..p.len() {
            if legacy_notice == Some(n) {
                continue;
            }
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

fn inv_payload(class: u8, part: u16, parts: u16, count: u16, items: &[DeviceItem]) -> Vec<u8> {
    let mut p = Vec::new();
    let mut e = Enc::new(&mut p);
    e.put_u8(class);
    e.put_u16(part);
    e.put_u16(parts);
    e.put_bytes(&[0; 32]);
    e.put_u16(count);
    for i in items {
        put_item(&mut e, i);
    }
    p
}

#[test]
fn device_event_truncates_at_char_boundary_and_drops_extra_attrs() {
    let body = Body::DeviceEvent(DeviceEvent {
        timestamp_ns: TS,
        action: DeviceAction::Add,
        class: DeviceClass::Pci,
        devpath: "é".repeat(DEVICE_MAX_DEVPATH),
        item: Some(huge_item(DeviceClass::Pci, 1)),
    });
    let p = wire(&body, SealTrailer::Unsealed);
    assert!(p.len() <= MAX_PAYLOAD);
    let (Body::DeviceEvent(got), _) = decode_payload(FrameKind::DeviceEvent, TS, &p).unwrap()
    else {
        panic!()
    };
    assert_eq!(got.devpath, "é".repeat(DEVICE_MAX_DEVPATH / 2));
    let item = got.item.unwrap();
    assert_eq!(item.key, format!("1{}", "k".repeat(DEVICE_MAX_KEY - 1)));
    assert_eq!(item.attrs.len(), DEVICE_MAX_ATTRS);
    for (i, attr) in item.attrs.iter().enumerate() {
        // The name keeps "NN" + 15 two-byte chars (32 bytes); the value 'a' + 255 of them
        // (511 bytes, the cut backs off a char boundary).
        assert_eq!(
            *attr,
            (
                format!("{i:02}{}", "é".repeat(15)),
                format!("a{}", "é".repeat(255))
            )
        );
    }
}

#[test]
fn device_event_decoder_rejections() {
    let ok = wire(
        &Body::DeviceEvent(DeviceEvent {
            timestamp_ns: TS,
            action: DeviceAction::Change,
            class: DeviceClass::Usb,
            devpath: "/devices/x".into(),
            item: Some(usb_item()),
        }),
        SealTrailer::Unsealed,
    );
    assert!(decode_payload(FrameKind::DeviceEvent, TS, &ok).is_ok());

    let mut p = ok.clone();
    p[0] = 7;
    assert_eq!(
        decode_payload(FrameKind::DeviceEvent, TS, &p),
        Err(DecodeError::BadEnum {
            field: "device action"
        })
    );
    let mut p = ok.clone();
    p[1] = 6;
    assert_eq!(
        decode_payload(FrameKind::DeviceEvent, TS, &p),
        Err(DecodeError::BadEnum {
            field: "device class"
        })
    );
    let mut p = ok.clone();
    p[2] |= 0x02;
    assert_eq!(
        decode_payload(FrameKind::DeviceEvent, TS, &p),
        Err(DecodeError::BadFlags)
    );
    // Item class differs from the event class.
    let mut p = ok.clone();
    p[1] = DeviceClass::Pci as u8;
    assert_eq!(
        decode_payload(FrameKind::DeviceEvent, TS, &p),
        Err(DecodeError::Invalid("device item class"))
    );
    // Flag says item, none follows.
    let mut p = ok[..3].to_vec();
    Enc::new(&mut p).put_str("/d");
    assert_eq!(
        decode_payload(FrameKind::DeviceEvent, TS, &p),
        Err(DecodeError::Short)
    );

    let hand = |devpath: &str, item: Option<(&str, u8, &str, &str)>| {
        let mut p = vec![0, 0, u8::from(item.is_some())];
        let mut e = Enc::new(&mut p);
        e.put_str(devpath);
        if let Some((key, n, name, value)) = item {
            e.put_u8(0);
            e.put_str(key);
            e.put_u8(n);
            if n > 0 && n as usize <= DEVICE_MAX_ATTRS {
                e.put_str(name);
                e.put_str(value);
            }
        }
        p
    };
    let long = |n: usize| "x".repeat(n);
    for (p, what) in [
        (hand(&long(DEVICE_MAX_DEVPATH + 1), None), "device path"),
        (
            hand("/d", Some((&long(DEVICE_MAX_KEY + 1), 0, "", ""))),
            "device key",
        ),
        (
            hand("/d", Some(("k", 1, &long(DEVICE_MAX_ATTR_NAME + 1), "v"))),
            "device attribute name",
        ),
        (
            hand("/d", Some(("k", 1, "n", &long(DEVICE_MAX_ATTR_VALUE + 1)))),
            "device attribute value",
        ),
        (
            hand("/d", Some(("k", DEVICE_MAX_ATTRS as u8 + 1, "", ""))),
            "device attribute count",
        ),
    ] {
        assert_eq!(
            decode_payload(FrameKind::DeviceEvent, TS, &p),
            Err(DecodeError::Invalid(what))
        );
    }
    // Boundary values are accepted.
    let p = hand(
        &long(DEVICE_MAX_DEVPATH),
        Some((
            &long(DEVICE_MAX_KEY),
            1,
            &long(DEVICE_MAX_ATTR_NAME),
            &long(DEVICE_MAX_ATTR_VALUE),
        )),
    );
    assert!(decode_payload(FrameKind::DeviceEvent, TS, &p).is_ok());
}

#[test]
fn inventory_round_trips_empty_and_max_size_items() {
    for items in [Vec::new(), vec![huge_item(DeviceClass::Net, 1); 3]] {
        let body = Body::HwInventory(HwInventory {
            timestamp_ns: TS,
            class: DeviceClass::Net,
            part: 1,
            parts: 1,
            digest: [3; 32],
            items: items.clone(),
        });
        let p = wire(&body, SealTrailer::Unsealed);
        assert!(p.len() <= MAX_PAYLOAD);
        let (Body::HwInventory(got), _) = decode_payload(FrameKind::HwInventory, TS, &p).unwrap()
        else {
            panic!()
        };
        assert_eq!(got.items.len(), items.len());
        for g in &got.items {
            assert_eq!(g.key, format!("1{}", "k".repeat(DEVICE_MAX_KEY - 1)));
            assert_eq!(g.attrs.len(), DEVICE_MAX_ATTRS);
            for (i, attr) in g.attrs.iter().enumerate() {
                assert_eq!(
                    *attr,
                    (
                        format!("{i:02}{}", "é".repeat(15)),
                        format!("a{}", "é".repeat(255))
                    )
                );
            }
        }
    }
}

#[test]
fn inventory_decoder_rejections() {
    let it = |c: DeviceClass| DeviceItem::new(c, "k", Vec::new());
    let good = inv_payload(1, 1, 2, 1, &[it(DeviceClass::Pci)]);
    assert!(decode_payload(FrameKind::HwInventory, TS, &good).is_ok());

    let bad_class = inv_payload(9, 1, 1, 0, &[]);
    assert_eq!(
        decode_payload(FrameKind::HwInventory, TS, &bad_class),
        Err(DecodeError::BadEnum {
            field: "device class"
        })
    );
    for (part, parts) in [(0, 1), (0, 0), (2, 1), (u16::MAX, 3)] {
        let p = inv_payload(1, part, parts, 0, &[]);
        assert_eq!(
            decode_payload(FrameKind::HwInventory, TS, &p),
            Err(DecodeError::Invalid("inventory part")),
            "{part}/{parts}"
        );
    }
    // Item of another class.
    let p = inv_payload(1, 1, 1, 2, &[it(DeviceClass::Pci), it(DeviceClass::Usb)]);
    assert_eq!(
        decode_payload(FrameKind::HwInventory, TS, &p),
        Err(DecodeError::Invalid("device item class"))
    );
    // Count larger than the items present: short, with no huge allocation.
    let p = inv_payload(1, 1, 1, u16::MAX, &[it(DeviceClass::Pci)]);
    assert_eq!(
        decode_payload(FrameKind::HwInventory, TS, &p),
        Err(DecodeError::Short)
    );
    // Count smaller than the items present: trailing bytes.
    let p = inv_payload(1, 1, 1, 1, &[it(DeviceClass::Pci), it(DeviceClass::Pci)]);
    assert_eq!(
        decode_payload(FrameKind::HwInventory, TS, &p),
        Err(DecodeError::Trailing)
    );
}

#[test]
fn split_inventory_bounds_every_part_and_reassembles() {
    let digest = [0x42; 32];
    // Empty class: one part, no items.
    let parts = split_inventory(TS, DeviceClass::Block, digest, &[]);
    assert_eq!(parts.len(), 1);
    assert_eq!((parts[0].part, parts[0].parts), (1, 1));
    assert!(parts[0].items.is_empty());

    // Large synthetic inventory: unique keys, mixed sizes, several parts.
    let items: Vec<DeviceItem> = (0..400)
        .map(|i| {
            let mut it = huge_item(DeviceClass::Usb, i);
            it.attrs.truncate(DEVICE_MAX_ATTRS);
            if i % 3 == 0 {
                it.attrs.truncate(2);
            }
            it
        })
        .collect();
    let parts = split_inventory(TS, DeviceClass::Usb, digest, &items);
    assert!(parts.len() > 1);
    // Items keep their order across the parts.
    assert_eq!(
        parts
            .iter()
            .flat_map(|p| p.items.clone())
            .collect::<Vec<_>>(),
        items
    );
    let mut joined = Vec::new();
    for (i, part) in parts.iter().enumerate() {
        assert_eq!(part.part as usize, i + 1);
        assert_eq!(part.parts as usize, parts.len());
        assert_eq!(part.digest, digest);
        assert_eq!(part.timestamp_ns, TS);
        assert!(!part.items.is_empty());
        let body = Body::HwInventory(part.clone());
        let p = wire(&body, SealTrailer::Unsealed);
        assert!(p.len() <= MAX_PAYLOAD - 1024, "part {i}: {} bytes", p.len());
        let (got, _) = decode_payload(FrameKind::HwInventory, TS, &p).unwrap();
        let Body::HwInventory(got) = got else {
            panic!()
        };
        joined.extend(got.items);
    }
    assert_eq!(joined.len(), items.len());
    assert!(joined
        .iter()
        .map(|g| g.key.as_str())
        .eq(items.iter().map(|i| &i.key[..DEVICE_MAX_KEY])));
    for (g, i) in joined.iter().zip(&items) {
        assert_eq!(g.attrs.len(), i.attrs.len());
    }

    // Small inventory stays in one part and reassembles exactly.
    let small = vec![
        usb_item(),
        DeviceItem::new(DeviceClass::Usb, "z", Vec::new()),
    ];
    let parts = split_inventory(TS, DeviceClass::Usb, digest, &small);
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].items, small);
}
