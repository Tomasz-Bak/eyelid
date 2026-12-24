use super::*;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const MIB: u64 = 1 << 20;
const DAY_NS: u64 = 86_400 * 1_000_000_000;

fn policy() -> Policy {
    Policy {
        segment_max_bytes: MIB,
        segment_max_age: Duration::from_secs(3600),
        retain_bytes: 10 * MIB,
        retain_age: None,
        retain_min_age: Duration::ZERO,
        append_only: false,
    }
}

fn seg(index: u64, bytes: u64, mtime_ns: u64) -> SegmentInfo {
    SegmentInfo {
        index,
        bytes,
        mtime_ns,
    }
}

/// Plans over `segs` the way the old "newest two stay" rule did.
fn plan_for(segs: &[SegmentInfo], p: &Policy, now: u64) -> Plan {
    let keep = segs.len().saturating_sub(2);
    let total = segs.iter().map(|s| s.bytes).sum();
    retention_plan(&segs[..keep], total, p, now, &mut |s| s.mtime_ns)
}

fn retired_of(plan: &Plan) -> Vec<(u64, RetireReason)> {
    plan.retire.iter().map(|p| (p.index, p.reason)).collect()
}

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "eyelid-keeper-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_dir(dir: &Path) -> OwnedFd {
    let c = CString::new(dir.to_str().unwrap()).unwrap();
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    assert!(fd >= 0);
    unsafe { OwnedFd::from_raw_fd(fd) }
}

#[test]
fn sync_dir_flushes_a_directory_and_reports_a_bad_descriptor() {
    let dir = std::fs::File::open(std::env::temp_dir()).unwrap();
    sync_dir(dir.as_raw_fd()).unwrap();
    assert_eq!(sync_dir(-1).unwrap_err().raw_os_error(), Some(libc::EBADF));
}

// ---- retention_plan ----

#[test]
fn retention_retires_oldest_first_until_within_budget() {
    let p = Policy {
        retain_bytes: 25,
        ..policy()
    };
    let segs = [
        seg(1, 10, 1),
        seg(2, 10, 2),
        seg(3, 10, 3),
        seg(4, 10, 4),
        seg(5, 0, 5),
    ];
    let plan = plan_for(&segs, &p, 100);
    // 40 bytes total: retiring 1 leaves 30 > 25, retiring 2 leaves 20.
    assert_eq!(
        retired_of(&plan),
        vec![
            (1, RetireReason::RetainBytes),
            (2, RetireReason::RetainBytes)
        ]
    );
    assert!(!plan.over_budget);
}

#[test]
fn retention_never_touches_the_newest_two() {
    let p = Policy {
        retain_bytes: 0,
        ..policy()
    };
    let segs = [seg(1, 10, 1), seg(2, 10, 2), seg(3, 10, 3)];
    let plan = plan_for(&segs, &p, 100);
    assert_eq!(retired_of(&plan), vec![(1, RetireReason::RetainBytes)]);
}

#[test]
fn retention_candidates_exclude_by_identity_not_position() {
    let segs = [seg(1, 1, 1), seg(2, 1, 2), seg(3, 1, 3), seg(5, 1, 5)];
    // The keeper's just-closed segment is 1 although 3 and 5 are newer; 5 is the newest
    // on disk and 6 is being created.
    let candidates = retention_candidates(&segs, &[6, 1, 5]);
    assert_eq!(
        candidates.iter().map(|s| s.index).collect::<Vec<_>>(),
        vec![2, 3]
    );
}

#[test]
fn retention_reads_timestamps_lazily_and_stops_at_first_kept() {
    let p = Policy {
        retain_bytes: u64::MAX,
        retain_age: Some(Duration::from_secs(86_400)),
        ..policy()
    };
    let now = 10 * DAY_NS;
    let cands = [seg(1, 1, 0), seg(2, 1, 0), seg(3, 1, 0), seg(4, 1, 0)];
    let mut asked = Vec::new();
    let plan = retention_plan(&cands, 4, &p, now, &mut |s| {
        asked.push(s.index);
        if s.index <= 2 {
            DAY_NS
        } else {
            now
        }
    });
    assert_eq!(
        retired_of(&plan),
        vec![(1, RetireReason::RetainAge), (2, RetireReason::RetainAge)]
    );
    assert_eq!(asked, vec![1, 2, 3], "segment 4 is never looked at");

    // Within the byte budget and without an age limit nothing is read at all.
    let p = Policy {
        retain_bytes: 100,
        retain_age: None,
        ..policy()
    };
    let plan = retention_plan(&cands, 4, &p, now, &mut |_| panic!("no read needed"));
    assert!(plan.retire.is_empty());
}

#[test]
fn retention_by_age_uses_last_frame_time() {
    let p = Policy {
        retain_age: Some(Duration::from_secs(86_400)),
        ..policy()
    };
    let now = 10 * DAY_NS;
    let segs = [
        seg(1, 1, 2 * DAY_NS),
        seg(2, 1, 9 * DAY_NS + DAY_NS / 2),
        seg(3, 1, now),
        seg(4, 0, now),
    ];
    let plan = plan_for(&segs, &p, now);
    // Segment 2 ended half a day ago: kept, and it stops the scan.
    assert_eq!(retired_of(&plan), vec![(1, RetireReason::RetainAge)]);
}

#[test]
fn retention_stops_at_minimum_age_and_reports_over_budget() {
    let p = Policy {
        retain_bytes: 5,
        retain_min_age: Duration::from_secs(7 * 86_400),
        ..policy()
    };
    let now = 20 * DAY_NS;
    let segs = [
        seg(1, 10, 1 * DAY_NS),
        seg(2, 10, 18 * DAY_NS),
        seg(3, 10, 19 * DAY_NS),
        seg(4, 0, now),
    ];
    let plan = plan_for(&segs, &p, now);
    assert_eq!(retired_of(&plan), vec![(1, RetireReason::RetainBytes)]);
    assert!(plan.over_budget);
}

#[test]
fn retention_with_nothing_to_retire() {
    let p = Policy {
        retain_bytes: 0,
        ..policy()
    };
    let empty = Plan {
        retire: vec![],
        over_budget: false,
    };
    assert_eq!(plan_for(&[], &p, 1), empty);
    assert_eq!(plan_for(&[seg(1, 99, 1)], &p, 1), empty);
    assert_eq!(plan_for(&[seg(1, 99, 1), seg(2, 99, 1)], &p, 1), empty);
}

// ---- rotation_allowed ----

#[test]
fn rotation_policy() {
    let p = policy();
    assert!(rotation_allowed(OpenReason::Start, false, 0, Duration::ZERO, &p).is_ok());
    assert!(rotation_allowed(OpenReason::Start, true, 0, Duration::ZERO, &p).is_err());
    assert!(rotation_allowed(OpenReason::Size, true, MIB - 1, Duration::ZERO, &p).is_err());
    assert!(rotation_allowed(OpenReason::Size, true, MIB, Duration::ZERO, &p).is_ok());
    assert!(rotation_allowed(OpenReason::Size, false, MIB, Duration::ZERO, &p).is_err());
    assert!(rotation_allowed(OpenReason::Age, true, 0, Duration::from_secs(3599), &p).is_err());
    assert!(rotation_allowed(OpenReason::Age, true, 0, Duration::from_secs(3600), &p).is_ok());
}

// ---- protocol ----

fn sample_opened() -> WireOpened {
    WireOpened {
        segment: 7,
        prev: Some(PrevSegment {
            segment: 6,
            link: [9; 16],
            seq: 1234,
            truncated: true,
        }),
        prev_segment: 6,
        prev_unreadable: false,
        retired: vec![
            Retire {
                timestamp_ns: 5,
                segment: 1,
                bytes: 100,
                last_ts: 3,
                reason: RetireReason::RetainBytes,
            },
            Retire {
                timestamp_ns: 6,
                segment: 2,
                bytes: 200,
                last_ts: 4,
                reason: RetireReason::RetainAge,
            },
        ],
        notices: vec!["one".into(), "zwei \u{e4}".into()],
    }
}

#[test]
fn response_round_trip() {
    for r in [
        Response::Opened(sample_opened()),
        Response::Opened(WireOpened {
            segment: 1,
            prev: None,
            prev_segment: 4,
            prev_unreadable: true,
            retired: vec![],
            notices: vec![],
        }),
        Response::Refused("too early".into()),
        Response::Failed(libc::ENOSPC),
    ] {
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
}

#[test]
fn request_decoding() {
    assert_eq!(decode_request(&[VERSION, 2]), Ok(OpenReason::Age));
    assert!(decode_request(&[VERSION, 3]).is_err());
    assert!(decode_request(&[VERSION + 1, 0]).is_err());
    assert!(decode_request(&[VERSION]).is_err());
}

#[test]
fn decoding_rejects_truncation_and_oversized_counts() {
    let full = encode_response(&Response::Opened(sample_opened()));
    for cut in 0..full.len() {
        assert!(
            decode_response(&full[..cut]).is_err(),
            "prefix of {cut} bytes decoded"
        );
    }
    let mut trailing = full.clone();
    trailing.push(0);
    assert!(decode_response(&trailing).is_err());

    let header_len = 2 + 8 + 1 + 8 + 16 + 8 + 1 + 1;
    let mut many_retired = full.clone();
    many_retired[header_len..header_len + 2]
        .copy_from_slice(&((MAX_RETIRED as u16) + 1).to_le_bytes());
    assert!(decode_response(&many_retired).is_err());

    let notices_at = header_len + 2 + 2 * 33;
    let mut many_notices = full.clone();
    many_notices[notices_at..notices_at + 2]
        .copy_from_slice(&((MAX_NOTICES as u16) + 1).to_le_bytes());
    assert!(decode_response(&many_notices).is_err());

    let mut long = vec![VERSION, 1];
    long.extend_from_slice(&((MAX_NOTICE_LEN as u16) + 1).to_le_bytes());
    long.extend(std::iter::repeat(b'a').take(MAX_NOTICE_LEN + 1));
    assert!(decode_response(&long).is_err());

    let mut bad_utf8 = vec![VERSION, 1, 1, 0, 0xff];
    assert!(decode_response(&bad_utf8).is_err());
    bad_utf8[0] = 9;
    assert!(decode_response(&bad_utf8).is_err());
}

#[test]
fn encoder_bounds_what_it_sends() {
    let mut w = sample_opened();
    w.notices = (0..40).map(|i| format!("n{i}")).collect();
    w.notices.push("é".repeat(600));
    let Response::Opened(back) =
        decode_response(&encode_response(&Response::Opened(w))).unwrap()
    else {
        panic!("not opened");
    };
    assert_eq!(back.notices.len(), MAX_NOTICES);
    let mut n = Notices(Vec::new());
    for i in 0..40 {
        n.push(format!("n{i}"));
    }
    assert_eq!(n.0.len(), MAX_NOTICES);
    assert!(n.0.last().unwrap().contains("suppressed"));
}

// ---- real keeper process ----

#[test]
fn keeper_process_rotates_and_retires() {
    let dir = temp_dir("rotate");
    // Two old, unreadable segments: with a zero budget the oldest must go.
    std::fs::write(dir.join(segment_name(1)), b"old one").unwrap();
    std::fs::write(dir.join(segment_name(2)), b"old two").unwrap();
    std::fs::write(dir.join("stray\n.txt"), b"x").unwrap();
    let p = Policy {
        retain_bytes: 0,
        append_only: true,
        ..policy()
    };
    let (mut client, process) = spawn(open_dir(&dir), &dir, p, None, None).unwrap();

    let mut first = client.open(OpenReason::Start).unwrap();
    assert_eq!(first.segment, 3);
    assert!(first.prev.is_none());
    assert!(first.prev_unreadable);
    assert!(
        first
            .notices
            .iter()
            .any(|n| n.contains("holds no valid frame")),
        "{:?}",
        first.notices
    );
    assert!(
        first
            .notices
            .iter()
            .any(|n| n == "unexpected file in log dir: stray?.txt"),
        "{:?}",
        first.notices
    );
    if unsafe { libc::geteuid() } != 0 {
        assert!(
            first.notices.iter().any(|n| n.contains("append-only")),
            "{:?}",
            first.notices
        );
    }
    assert_eq!(first.retired.len(), 1);
    assert_eq!(first.retired[0].segment, 1);
    assert_eq!(first.retired[0].bytes, 7);
    assert_eq!(first.retired[0].reason, RetireReason::RetainBytes);
    assert!(first.retired[0].timestamp_ns > 0);
    assert!(!dir.join(segment_name(1)).exists());
    assert!(dir.join(segment_name(2)).exists());
    assert_eq!(
        std::fs::read_link(dir.join(CURRENT_LINK)).unwrap(),
        PathBuf::from(segment_name(3))
    );

    // Policy is enforced by the keeper: too early and a second Start are refused.
    assert!(matches!(
        client.open(OpenReason::Size),
        Err(KeeperError::Refused(_))
    ));
    assert!(matches!(
        client.open(OpenReason::Age),
        Err(KeeperError::Refused(_))
    ));
    assert!(matches!(
        client.open(OpenReason::Start),
        Err(KeeperError::Refused(_))
    ));

    first
        .file
        .write_all(&vec![0u8; (MIB + 1) as usize])
        .unwrap();
    let second = client.open(OpenReason::Size).unwrap();
    assert_eq!(second.segment, 4);
    assert!(second.prev.is_none() && !second.prev_unreadable);
    assert_eq!(
        std::fs::read_link(dir.join(CURRENT_LINK)).unwrap(),
        PathBuf::from(segment_name(4))
    );
    // Newest two (3 and 4) stay; segment 2 goes now.
    assert_eq!(
        second.retired.iter().map(|r| r.segment).collect::<Vec<_>>(),
        vec![2]
    );
    assert_eq!(
        std::fs::metadata(dir.join(segment_name(3))).unwrap().len(),
        MIB + 1
    );

    // The returned descriptor writes into the new segment.
    let mut file = second.file;
    file.write_all(b"hello").unwrap();
    assert_eq!(std::fs::read(dir.join(segment_name(4))).unwrap(), b"hello");

    drop(client);
    process.reap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keeper_process_first_start_in_empty_dir() {
    let dir = temp_dir("first");
    let (mut client, process) = spawn(open_dir(&dir), &dir, policy(), None, None).unwrap();
    let opened = client.open(OpenReason::Start).unwrap();
    assert_eq!(opened.segment, 1);
    assert!(opened.prev.is_none() && opened.retired.is_empty() && opened.notices.is_empty());
    assert_eq!(
        std::fs::read_link(dir.join(CURRENT_LINK)).unwrap(),
        PathBuf::from(segment_name(1))
    );
    assert_ne!(process.pid(), 0);
    drop(client);
    process.reap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_after_timeout_polls_without_waiting() {
    let (client_end, _keeper_end) = eyelid_telemetry::helper::socketpair().unwrap();
    let mut client = KeeperClient {
        sock: client_end,
        outstanding: true,
        lost: false,
    };
    let started = Instant::now();
    assert!(matches!(
        client.open(OpenReason::Size),
        Err(KeeperError::Timeout)
    ));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a reply already waited for must not cost another full timeout"
    );
    assert!(client.outstanding);
}

#[test]
fn take_outstanding_waits_for_a_late_reply() {
    let (client_end, keeper_end) = eyelid_telemetry::helper::socketpair().unwrap();
    let mut client = KeeperClient {
        sock: client_end,
        outstanding: true,
        lost: false,
    };
    let sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let reply = encode_response(&Response::Failed(libc::ENOSPC));
        send_datagram(keeper_end.as_raw_fd(), &reply, None).unwrap();
        keeper_end
    });
    match client.take_outstanding() {
        Some(Err(KeeperError::Failed(e))) => assert_eq!(e.raw_os_error(), Some(libc::ENOSPC)),
        other => panic!(
            "expected the late reply, got {:?}",
            other.map(|r| r.is_ok())
        ),
    }
    assert!(!client.outstanding);
    drop(sender.join().unwrap());
}

#[test]
fn client_reports_a_dead_keeper_as_lost() {
    let dir = temp_dir("lost");
    let (mut client, process) = spawn(open_dir(&dir), &dir, policy(), None, None).unwrap();
    unsafe {
        libc::kill(process.pid as libc::pid_t, libc::SIGKILL);
    }
    process.reap();
    assert!(matches!(
        client.open(OpenReason::Start),
        Err(KeeperError::Lost)
    ));
    assert!(matches!(
        client.open(OpenReason::Start),
        Err(KeeperError::Lost)
    ));
    let _ = std::fs::remove_dir_all(&dir);
}
