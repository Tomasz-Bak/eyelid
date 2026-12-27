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
        seg(1, 10, DAY_NS),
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
    // No candidates: nothing to retire however far over budget the total is.
    assert_eq!(
        retention_plan(&[], 198, &p, 1, &mut |_| panic!("nothing to read")),
        empty
    );
    // A candidate inside the budget is kept.
    let roomy = Policy {
        retain_bytes: 10,
        ..policy()
    };
    assert_eq!(
        retention_plan(&[seg(1, 1, 1)], 1, &roomy, 1, &mut |_| panic!(
            "no age limit, no read"
        )),
        empty
    );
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
    long.extend(std::iter::repeat_n(b'a', MAX_NOTICE_LEN + 1));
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
    let sent = w.notices.clone();
    let Response::Opened(back) = decode_response(&encode_response(&Response::Opened(w))).unwrap()
    else {
        panic!("not opened");
    };
    assert_eq!(back.notices, sent[..MAX_NOTICES]);
    let mut n = Notices(Vec::new());
    for i in 0..40 {
        n.push(format!("n{i}"));
    }
    assert_eq!(n.0.len(), MAX_NOTICES);
    assert_eq!(n.0.last().unwrap(), "further log keeper notices suppressed");
    assert_eq!(n.0[..MAX_NOTICES - 1], sent[..MAX_NOTICES - 1]);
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

// ---- keeper engine, driven in-process ----

use eyelid_logfmt::body::{Body, Notice, NoticeLevel, SegmentStart};
use eyelid_logfmt::encoder::FrameEncoder;
use std::os::unix::ffi::OsStrExt;

fn keeper_in(dir: &Path, policy: Policy) -> Keeper {
    Keeper {
        dir: open_dir(dir),
        policy,
        started: false,
        current: None,
    }
}

/// A segment holding a start frame and `n` notices (timestamps `1000 + i`): the bytes, the
/// offset of the last frame and the chain state (link, seq) after it.
fn segment_bytes(n: u64) -> (Vec<u8>, usize, [u8; 16], u64) {
    let mut enc = FrameEncoder::new(None);
    let mut out = Vec::new();
    let mut last_start = 0;
    out.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1,
        segment: 1,
        prev: None,
        prev_unreadable: false,
    })));
    for i in 0..n {
        last_start = out.len();
        out.extend_from_slice(enc.encode(&Body::Notice(Notice {
            timestamp_ns: 1000 + i,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: format!("notice {i}"),
        })));
    }
    let (link, seq) = enc.state();
    (out, last_start, link, seq)
}

fn write_segment(dir: &Path, index: u64, bytes: &[u8]) {
    std::fs::write(dir.join(segment_name(index)), bytes).unwrap();
}

fn current_target(dir: &Path) -> PathBuf {
    std::fs::read_link(dir.join(CURRENT_LINK)).unwrap()
}

fn segment_indices(dir: &Path) -> Vec<u64> {
    let mut v: Vec<u64> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| parse_segment_name(e.unwrap().file_name().to_str().unwrap()))
        .collect();
    v.sort();
    v
}

fn refusal(r: Result<WireOpened, Fault>) -> String {
    match r {
        Err(Fault::Refused(m)) => m,
        Err(Fault::Failed(e)) => panic!("failed, not refused: {e}"),
        Ok(w) => panic!("opened segment {}", w.segment),
    }
}

fn failure(r: Result<WireOpened, Fault>) -> io::Error {
    match r {
        Err(Fault::Failed(e)) => e,
        Err(Fault::Refused(m)) => panic!("refused, not failed: {m}"),
        Ok(w) => panic!("opened segment {}", w.segment),
    }
}

fn grow_current(k: &Keeper, bytes: usize) {
    let (file, _, _) = k.current.as_ref().unwrap();
    (&*file).write_all(&vec![0u8; bytes]).unwrap();
}

#[test]
fn start_in_an_empty_directory_creates_segment_one_and_the_link() {
    let dir = temp_dir("eng-empty");
    let mut k = keeper_in(&dir, policy());
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.segment, 1);
    assert!(w.prev.is_none() && !w.prev_unreadable && w.retired.is_empty());
    assert!(w.notices.is_empty(), "{:?}", w.notices);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(1)));
    assert!(k.started);
    let (_, _, index) = k.current.as_ref().unwrap();
    assert_eq!(*index, 1);
    // Created exclusively with O_APPEND: two writers through separate descriptors interleave
    // at the end instead of overwriting each other.
    grow_current(&k, 3);
    let second = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.join(segment_name(1)))
        .unwrap();
    (&second).write_all(b"ab").unwrap();
    grow_current(&k, 1);
    assert_eq!(
        std::fs::metadata(dir.join(segment_name(1))).unwrap().len(),
        6
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn start_links_to_the_previous_runs_chain_tail() {
    let dir = temp_dir("eng-prev");
    let (b3, _, _, _) = segment_bytes(3);
    let (b5, _, link5, seq5) = segment_bytes(5);
    write_segment(&dir, 3, &b3);
    write_segment(&dir, 8, &b5);
    let mut k = keeper_in(&dir, policy());
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.segment, 9, "next index follows the highest existing one");
    assert_eq!(
        w.prev,
        Some(PrevSegment {
            segment: 8,
            link: link5,
            seq: seq5,
            truncated: false
        })
    );
    assert!(!w.prev_unreadable);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(9)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn start_reports_a_torn_tail_as_truncated() {
    let dir = temp_dir("eng-torn");
    let (full, last_start, _, _) = segment_bytes(5);
    let (_, _, link4, seq4) = segment_bytes(4);
    write_segment(&dir, 2, &full[..last_start + 20]);
    let mut k = keeper_in(&dir, policy());
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(
        w.prev,
        Some(PrevSegment {
            segment: 2,
            link: link4,
            seq: seq4,
            truncated: true
        })
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn start_over_an_unreadable_newest_segment_restarts_the_chain() {
    let dir = temp_dir("eng-unreadable");
    let (good, _, _, _) = segment_bytes(2);
    write_segment(&dir, 1, &good);
    write_segment(&dir, 2, b"garbage, no frames");
    let mut k = keeper_in(&dir, policy());
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert!(w.prev.is_none());
    assert!(w.prev_unreadable);
    // The flag names the unreadable segment even though prev is absent.
    assert_eq!(w.prev_segment, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_start_reads_the_previous_tail_and_lists_strays() {
    let dir = temp_dir("eng-nonstart");
    let (good, _, _, _) = segment_bytes(2);
    write_segment(&dir, 1, &good);
    std::fs::write(dir.join("junk.txt"), b"x").unwrap();
    let mut k = keeper_in(&dir, policy());
    let start = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(start.notices, vec!["unexpected file in log dir: junk.txt"]);
    grow_current(&k, MIB as usize);
    let size = k.open(OpenReason::Size).ok().unwrap();
    assert_eq!(size.segment, 3);
    assert!(size.prev.is_none() && !size.prev_unreadable);
    assert!(size.notices.is_empty(), "{:?}", size.notices);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stray_notices_are_capped_and_sanitized() {
    let dir = temp_dir("eng-strays");
    for i in 0..12 {
        std::fs::write(dir.join(format!("junk-{i:02}")), b"x").unwrap();
    }
    let mut k = keeper_in(&dir, policy());
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.notices.len(), MAX_STRAY_NOTICES + 1);
    assert_eq!(w.notices[0], "unexpected file in log dir: junk-00");
    assert_eq!(
        w.notices[MAX_STRAY_NOTICES - 1],
        "unexpected file in log dir: junk-07"
    );
    assert_eq!(
        w.notices[MAX_STRAY_NOTICES],
        "unexpected file in log dir: 4 more not listed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn size_and_age_rotation_follow_the_policy() {
    let dir = temp_dir("eng-rotate");
    let p = Policy {
        segment_max_bytes: 100,
        segment_max_age: Duration::from_secs(86_400),
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    // Before Start nothing else is allowed.
    assert!(refusal(k.open(OpenReason::Size)).contains("start first"));
    assert!(refusal(k.open(OpenReason::Age)).contains("start first"));
    assert!(
        segment_indices(&dir).is_empty(),
        "a refusal creates nothing"
    );

    k.open(OpenReason::Start).ok().unwrap();
    assert!(refusal(k.open(OpenReason::Start)).contains("already"));
    grow_current(&k, 99);
    assert!(refusal(k.open(OpenReason::Size)).contains("99 bytes"));
    assert!(refusal(k.open(OpenReason::Age)).contains("below the 86400s limit"));
    assert_eq!(segment_indices(&dir), vec![1]);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(1)));

    grow_current(&k, 1);
    let w = k.open(OpenReason::Size).ok().unwrap();
    assert_eq!(w.segment, 2);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(2)));
    assert_eq!(k.current.as_ref().unwrap().2, 2);

    // Age: pretend the current segment is old by moving the policy under it.
    k.policy.segment_max_age = Duration::ZERO;
    let w = k.open(OpenReason::Age).ok().unwrap();
    assert_eq!(w.segment, 3);
    assert_eq!(segment_indices(&dir), vec![1, 2, 3]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retention_by_bytes_keeps_the_newest_and_the_current_segment() {
    let dir = temp_dir("eng-ret-bytes");
    for i in 1..=5 {
        write_segment(&dir, i, b"0123456789");
    }
    let p = Policy {
        retain_bytes: 25,
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.segment, 6);
    assert_eq!(
        w.retired.iter().map(|r| r.segment).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    for r in &w.retired {
        assert_eq!(r.bytes, 10);
        assert_eq!(r.reason, RetireReason::RetainBytes);
        assert!(r.last_ts > 0, "unreadable segments fall back to mtime");
        assert!(r.timestamp_ns >= r.last_ts);
    }
    assert_eq!(segment_indices(&dir), vec![4, 5, 6]);

    // Zero budget: everything old goes, but the just-closed current and the new one stay.
    k.policy.retain_bytes = 0;
    grow_current(&k, MIB as usize);
    let w = k.open(OpenReason::Size).ok().unwrap();
    assert_eq!(w.segment, 7);
    assert_eq!(
        w.retired.iter().map(|r| r.segment).collect::<Vec<_>>(),
        vec![4, 5]
    );
    assert_eq!(segment_indices(&dir), vec![6, 7]);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(7)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retention_by_age_uses_the_last_frame_time_not_the_mtime() {
    let dir = temp_dir("eng-ret-age");
    for i in 1..=3 {
        write_segment(&dir, i, &segment_bytes(3).0);
    }
    let len = segment_bytes(3).0.len() as u64;
    let p = Policy {
        retain_bytes: u64::MAX,
        retain_age: Some(Duration::from_secs(86_400)),
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    let w = k.open(OpenReason::Start).ok().unwrap();
    // Frames are stamped near the epoch although the files were just written.
    assert_eq!(
        w.retired
            .iter()
            .map(|r| (r.segment, r.reason))
            .collect::<Vec<_>>(),
        vec![(1, RetireReason::RetainAge), (2, RetireReason::RetainAge)]
    );
    assert!(w
        .retired
        .iter()
        .all(|r| r.last_ts == 1002 && r.bytes == len));
    assert_eq!(segment_indices(&dir), vec![3, 4]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recent_segments_survive_an_age_limit() {
    let dir = temp_dir("eng-ret-young");
    write_segment(&dir, 1, b"unreadable but fresh");
    write_segment(&dir, 2, b"newest");
    let p = Policy {
        retain_bytes: u64::MAX,
        retain_age: Some(Duration::from_secs(86_400)),
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert!(w.retired.is_empty());
    assert_eq!(segment_indices(&dir), vec![1, 2, 3]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn minimum_retention_blocks_deletion_and_says_so() {
    let dir = temp_dir("eng-ret-min");
    write_segment(&dir, 1, b"fresh");
    write_segment(&dir, 2, b"newest");
    let p = Policy {
        retain_bytes: 0,
        retain_min_age: Duration::from_secs(86_400),
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert!(w.retired.is_empty());
    assert_eq!(segment_indices(&dir), vec![1, 2, 3]);
    assert_eq!(w.notices.len(), 1, "{:?}", w.notices);
    assert!(
        w.notices[0].contains("over its 0 byte budget"),
        "{:?}",
        w.notices
    );
    assert!(w.notices[0].contains("minimum retention"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs a non-root user: root may hold CAP_LINUX_IMMUTABLE and then sets the flag"]
fn append_only_policy_degrades_to_a_notice_without_the_capability() {
    let dir = temp_dir("eng-append");
    let p = Policy {
        append_only: true,
        ..policy()
    };
    let mut k = keeper_in(&dir, p);
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.notices.len(), 1, "{:?}", w.notices);
    assert!(
        w.notices[0].starts_with("segment 1 created without the append-only flag"),
        "{:?}",
        w.notices
    );
    // The segment is usable regardless.
    grow_current(&k, 4);
    assert_eq!(
        std::fs::metadata(dir.join(segment_name(1))).unwrap().len(),
        4
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_link_swap_leaves_no_new_segment_and_the_keeper_unstarted() {
    let dir = temp_dir("eng-swapfail");
    // A directory squatting on the link name makes the final rename fail.
    std::fs::create_dir(dir.join(CURRENT_LINK)).unwrap();
    let mut k = keeper_in(&dir, policy());
    let e = failure(k.open(OpenReason::Start));
    assert_eq!(e.raw_os_error(), Some(libc::EISDIR));
    assert!(!k.started && k.current.is_none());
    assert!(
        segment_indices(&dir).is_empty(),
        "half-created segment left behind"
    );
    assert!(!dir.join(TMP_LINK).exists(), "temporary link left behind");

    std::fs::remove_dir(dir.join(CURRENT_LINK)).unwrap();
    let w = k.open(OpenReason::Start).ok().unwrap();
    assert_eq!(w.segment, 1, "the abandoned index is reused");
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- directory helpers ----

#[test]
fn swap_current_replaces_the_link_and_a_stale_temporary() {
    let dir = temp_dir("swap");
    let fd = open_dir(&dir);
    std::os::unix::fs::symlink(segment_name(1), dir.join(CURRENT_LINK)).unwrap();
    // A crash between symlink and rename leaves the temporary behind, even as a regular file.
    std::fs::write(dir.join(TMP_LINK), b"stale").unwrap();
    swap_current(fd.as_raw_fd(), &segment_name(2)).unwrap();
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(2)));
    assert!(!dir.join(TMP_LINK).exists());

    swap_current(fd.as_raw_fd(), &segment_name(3)).unwrap();
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(3)));

    let e = swap_current(fd.as_raw_fd(), "bad\0name").unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(3)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dir_entries_lists_names_without_dot_entries() {
    let dir = temp_dir("entries");
    std::fs::write(dir.join("b"), b"").unwrap();
    std::fs::write(dir.join("a"), b"").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    let fd = open_dir(&dir);
    let mut names = dir_entries(fd.as_raw_fd()).unwrap();
    names.sort();
    assert_eq!(names, vec![b"a".to_vec(), b"b".to_vec(), b"sub".to_vec()]);
    // Listing twice sees the same thing: the duplicated descriptor is rewound.
    assert_eq!(dir_entries(fd.as_raw_fd()).unwrap().len(), 3);

    assert_eq!(
        dir_entries(-1).unwrap_err().raw_os_error(),
        Some(libc::EBADF)
    );
    let file = File::open(dir.join("a")).unwrap();
    assert_eq!(
        dir_entries(file.as_raw_fd()).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_dir_separates_segments_from_strays() {
    let dir = temp_dir("scan");
    write_segment(&dir, 5, b"1234567");
    write_segment(&dir, 2, b"123");
    std::fs::create_dir(dir.join(segment_name(9))).unwrap();
    std::os::unix::fs::symlink(segment_name(5), dir.join(segment_name(7))).unwrap();
    std::os::unix::fs::symlink(segment_name(5), dir.join(CURRENT_LINK)).unwrap();
    std::fs::write(dir.join(TMP_LINK), b"").unwrap();
    std::fs::write(dir.join("z.txt"), b"").unwrap();
    std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"bad\xffname")), b"").unwrap();
    let fd = open_dir(&dir);
    let scan = scan_dir(fd.as_raw_fd()).unwrap();
    assert_eq!(
        scan.segments
            .iter()
            .map(|s| (s.index, s.bytes))
            .collect::<Vec<_>>(),
        vec![(2, 3), (5, 7)]
    );
    assert!(scan.segments.iter().all(|s| s.mtime_ns > 0));
    // Non-regular entries named like segments still reserve their index.
    assert_eq!(scan.max_index, 9);
    assert_eq!(
        scan.strays,
        vec![
            "bad\u{fffd}name".to_string(),
            segment_name(7),
            segment_name(9),
            "z.txt".to_string()
        ]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_tail_reads_one_segment_on_demand() {
    let dir = temp_dir("tail");
    let (bytes, _, link, seq) = segment_bytes(4);
    write_segment(&dir, 1, &bytes);
    write_segment(&dir, 2, b"");
    let fd = open_dir(&dir);
    let t = read_tail(fd.as_raw_fd(), 1).unwrap().unwrap();
    assert_eq!(
        (t.link, t.seq, t.last_ts, t.truncated),
        (link, seq, 1003, false)
    );
    assert!(read_tail(fd.as_raw_fd(), 2).unwrap().is_none());
    assert_eq!(
        read_tail(fd.as_raw_fd(), 3).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retire_segment_deletes_and_reports_missing() {
    let dir = temp_dir("retire");
    write_segment(&dir, 1, b"x");
    let fd = open_dir(&dir);
    retire_segment(fd.as_raw_fd(), 1).unwrap();
    assert!(!dir.join(segment_name(1)).exists());
    assert_eq!(
        retire_segment(fd.as_raw_fd(), 1).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    // A symlink named like a segment is never followed.
    std::fs::write(dir.join("victim"), b"x").unwrap();
    std::os::unix::fs::symlink("victim", dir.join(segment_name(2))).unwrap();
    assert!(retire_segment(fd.as_raw_fd(), 2).is_err());
    assert!(dir.join("victim").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn raw_helpers_report_errno_and_reject_nul() {
    let dir = temp_dir("raw");
    let fd = open_dir(&dir);
    let raw = fd.as_raw_fd();
    assert_eq!(
        openat(raw, "nope", libc::O_RDONLY, 0).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        openat(raw, "a\0b", libc::O_RDONLY, 0).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(
        unlinkat(raw, "nope").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        unlinkat(raw, "a\0b").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let f = openat(
        raw,
        "new",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )
    .unwrap();
    // Exclusive creation refuses an existing name.
    assert_eq!(
        openat(
            raw,
            "new",
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::AlreadyExists
    );
    drop(f);
    unlinkat(raw, "new").unwrap();
    assert!(!dir.join("new").exists());

    // Inode flags are not a thing on a character device.
    let null = File::open("/dev/null").unwrap();
    assert_eq!(
        get_flags(&null).unwrap_err().raw_os_error(),
        Some(libc::ENOTTY)
    );
    assert_eq!(
        set_flags(&null, 0).unwrap_err().raw_os_error(),
        Some(libc::ENOTTY)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sanitize_hides_control_bytes_and_bounds_length() {
    assert_eq!(sanitize(b"plain.txt"), "plain.txt");
    assert_eq!(sanitize(b"a\nb\x1b[2Jc\x7f"), "a?b?[2Jc?");
    assert_eq!(sanitize(b"bad\xff\xfe"), "bad\u{fffd}\u{fffd}");
    let long = "é".repeat(150);
    let s = sanitize(long.as_bytes());
    assert_eq!(s.len(), 200, "cut on a character boundary");
    assert!(s.chars().all(|c| c == 'é'));
    let ascii = "x".repeat(500);
    assert_eq!(sanitize(ascii.as_bytes()).len(), 200);
}

// ---- serve over a socketpair ----

fn serve_in_thread(keeper: Keeper) -> (KeeperClient, std::thread::JoinHandle<io::Result<()>>) {
    let (client_end, keeper_end) = eyelid_telemetry::helper::socketpair().unwrap();
    let handle = std::thread::spawn(move || serve(keeper_end, keeper));
    (
        KeeperClient {
            sock: client_end,
            outstanding: false,
            lost: false,
        },
        handle,
    )
}

fn raw_exchange(client: &KeeperClient, request: &[u8]) -> Response {
    send_datagram(client.sock.as_raw_fd(), request, None).unwrap();
    let Ok((data, fd)) = recv_datagram(client.sock.as_raw_fd(), Some(Duration::from_secs(5)))
    else {
        panic!("no reply");
    };
    assert!(fd.is_none());
    decode_response(&data).unwrap()
}

#[test]
fn serve_answers_requests_and_exits_when_the_client_leaves() {
    let dir = temp_dir("serve");
    let p = Policy {
        segment_max_bytes: 10,
        ..policy()
    };
    let (mut client, handle) = serve_in_thread(keeper_in(&dir, p));

    let opened = client.open(OpenReason::Start).unwrap();
    assert_eq!(opened.segment, 1);
    // The descriptor that came over the socket writes into the segment on disk.
    let mut file = opened.file;
    file.write_all(&[7u8; 10]).unwrap();
    assert_eq!(
        std::fs::read(dir.join(segment_name(1))).unwrap(),
        vec![7u8; 10]
    );

    match client.open(OpenReason::Age) {
        Err(KeeperError::Refused(m)) => assert!(m.contains("below the"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!client.outstanding, "a refusal still consumes the reply");

    // Malformed requests are answered, not fatal.
    assert_eq!(
        raw_exchange(&client, &[VERSION, 9]),
        Response::Refused("unknown open reason".into())
    );
    assert_eq!(
        raw_exchange(&client, &[VERSION + 1, 0]),
        Response::Refused("unsupported keeper protocol version".into())
    );
    assert_eq!(
        raw_exchange(&client, b"abc"),
        Response::Refused("malformed request".into())
    );
    // A descriptor attached to a request is discarded, not acted upon.
    let null = File::open("/dev/null").unwrap();
    send_datagram(
        client.sock.as_raw_fd(),
        &[VERSION, 2],
        Some(null.as_raw_fd()),
    )
    .unwrap();
    assert!(matches!(
        client.receive(Duration::from_secs(5)),
        Err(KeeperError::Refused(_))
    ));
    // Nothing was rotated by all that.
    assert_eq!(segment_indices(&dir), vec![1]);

    let second = {
        let mut f = file;
        f.write_all(b"x").unwrap();
        client.open(OpenReason::Size).unwrap()
    };
    assert_eq!(second.segment, 2);
    assert_eq!(current_target(&dir), PathBuf::from(segment_name(2)));

    drop(client);
    handle.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_maps_a_failure_to_its_errno() {
    let dir = temp_dir("serve-fail");
    std::fs::create_dir(dir.join(CURRENT_LINK)).unwrap();
    let (mut client, handle) = serve_in_thread(keeper_in(&dir, policy()));
    match client.open(OpenReason::Start) {
        Err(KeeperError::Failed(e)) => assert_eq!(e.raw_os_error(), Some(libc::EISDIR)),
        other => panic!("{other:?}"),
    }
    // The keeper survived and still honours Start once the obstacle is gone.
    std::fs::remove_dir(dir.join(CURRENT_LINK)).unwrap();
    assert_eq!(client.open(OpenReason::Start).unwrap().segment, 1);
    drop(client);
    handle.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn serve_stops_quietly_when_the_client_hangs_up_before_the_answer() {
    let dir = temp_dir("serve-hangup");
    let (client, handle) = serve_in_thread(keeper_in(&dir, policy()));
    send_datagram(client.sock.as_raw_fd(), &[VERSION, 0], None).unwrap();
    drop(client);
    handle.join().unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- client against a scripted keeper ----

fn scripted() -> (KeeperClient, OwnedFd) {
    let (client_end, keeper_end) = eyelid_telemetry::helper::socketpair().unwrap();
    (
        KeeperClient {
            sock: client_end,
            outstanding: false,
            lost: false,
        },
        keeper_end,
    )
}

fn opened_wire() -> WireOpened {
    WireOpened {
        segment: 12,
        prev: None,
        prev_segment: 4,
        prev_unreadable: true,
        retired: vec![],
        notices: vec!["hello".into()],
    }
}

#[test]
fn client_turns_an_opened_reply_into_a_usable_segment() {
    let (mut client, keeper_end) = scripted();
    let tmp = temp_dir("client-opened");
    let f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(tmp.join("seg"))
        .unwrap();
    send_datagram(
        keeper_end.as_raw_fd(),
        &encode_response(&Response::Opened(opened_wire())),
        Some(f.as_raw_fd()),
    )
    .unwrap();
    let mut opened = client.open(OpenReason::Start).unwrap();
    assert_eq!(opened.segment, 12);
    assert!(opened.prev_unreadable && opened.prev.is_none());
    assert_eq!(
        opened.notices,
        vec![
            "hello".to_string(),
            "previous segment 4 holds no valid frame; the chain starts fresh".to_string()
        ]
    );
    opened.file.write_all(b"via fd").unwrap();
    assert_eq!(std::fs::read(tmp.join("seg")).unwrap(), b"via fd");
    assert!(!client.outstanding);
    // The request the client sent is what the keeper would have read.
    let Ok((req, _)) = recv_datagram(keeper_end.as_raw_fd(), Some(Duration::from_secs(1))) else {
        panic!("request not sent");
    };
    assert_eq!(req, vec![VERSION, 0]);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn client_rejects_an_opened_reply_without_a_descriptor() {
    let (mut client, keeper_end) = scripted();
    send_datagram(
        keeper_end.as_raw_fd(),
        &encode_response(&Response::Opened(opened_wire())),
        None,
    )
    .unwrap();
    match client.open(OpenReason::Start) {
        Err(KeeperError::Failed(e)) => {
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert!(e.to_string().contains("without a descriptor"));
        }
        other => panic!("{other:?}"),
    }
    assert!(!client.outstanding && !client.lost);
}

#[test]
fn client_maps_refusals_failures_and_garbage() {
    let (mut client, keeper_end) = scripted();
    let k = keeper_end.as_raw_fd();
    send_datagram(k, &encode_response(&Response::Refused("nope".into())), None).unwrap();
    assert!(matches!(
        client.open(OpenReason::Size),
        Err(KeeperError::Refused(m)) if m == "nope"
    ));
    send_datagram(k, &encode_response(&Response::Failed(libc::ENOSPC)), None).unwrap();
    assert!(matches!(
        client.open(OpenReason::Size),
        Err(KeeperError::Failed(e)) if e.raw_os_error() == Some(libc::ENOSPC)
    ));
    send_datagram(k, &[VERSION, 7], None).unwrap();
    assert!(matches!(
        client.open(OpenReason::Size),
        Err(KeeperError::Failed(e)) if e.kind() == io::ErrorKind::InvalidData
    ));
    // Garbage was still an answer: the client may send the next request.
    assert!(!client.outstanding && !client.lost);
}

#[test]
fn client_reports_a_closed_keeper_end_as_lost_and_stays_lost() {
    let (mut client, keeper_end) = scripted();
    drop(keeper_end);
    assert!(matches!(
        client.open(OpenReason::Start),
        Err(KeeperError::Lost)
    ));
    assert!(client.lost);
    assert!(client.take_outstanding().is_none());

    // Hang-up while waiting for an answer is just as final.
    let (mut client, keeper_end) = scripted();
    client.outstanding = true;
    drop(keeper_end);
    assert!(matches!(
        client.take_outstanding(),
        Some(Err(KeeperError::Lost))
    ));
    assert!(client.lost);
    assert!(matches!(
        client.open(OpenReason::Start),
        Err(KeeperError::Lost)
    ));
}

#[test]
fn take_outstanding_has_nothing_to_take_without_a_pending_request() {
    let (mut client, _keeper_end) = scripted();
    assert!(client.take_outstanding().is_none());
}

#[test]
fn classify_only_treats_disconnects_as_lost() {
    let (mut client, _keeper_end) = scripted();
    for kind in [
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::BrokenPipe,
        io::ErrorKind::UnexpectedEof,
    ] {
        client.lost = false;
        assert!(matches!(
            client.classify(io::Error::from(kind)),
            KeeperError::Lost
        ));
        assert!(client.lost);
    }
    client.lost = false;
    assert!(matches!(
        client.classify(io::Error::from_raw_os_error(libc::EACCES)),
        KeeperError::Failed(e) if e.raw_os_error() == Some(libc::EACCES)
    ));
    assert!(!client.lost);
}

#[test]
fn keeper_errors_render_for_the_daemon_log() {
    assert_eq!(
        KeeperError::Refused("too early".into()).to_string(),
        "log keeper refused: too early"
    );
    assert_eq!(
        KeeperError::Failed(io::Error::from_raw_os_error(libc::ENOSPC)).to_string(),
        format!(
            "log keeper failed: {}",
            io::Error::from_raw_os_error(libc::ENOSPC)
        )
    );
    assert_eq!(KeeperError::Timeout.to_string(), "log keeper timed out");
    assert_eq!(KeeperError::Lost.to_string(), "log keeper lost");
}

// ---- datagram I/O ----

#[test]
fn datagrams_keep_boundaries_and_carry_one_descriptor() {
    let (a, b) = eyelid_telemetry::helper::socketpair().unwrap();
    let tmp = temp_dir("dgram");
    std::fs::write(tmp.join("f"), b"payload").unwrap();
    let f = File::open(tmp.join("f")).unwrap();
    send_datagram(a.as_raw_fd(), b"first", Some(f.as_raw_fd())).unwrap();
    send_datagram(a.as_raw_fd(), b"second", None).unwrap();
    let Ok((data, fd)) = recv_datagram(b.as_raw_fd(), None) else {
        panic!("recv failed");
    };
    assert_eq!(data, b"first");
    let mut got = String::new();
    std::io::Read::read_to_string(&mut File::from(fd.unwrap()), &mut got).unwrap();
    assert_eq!(got, "payload");
    let Ok((data, fd)) = recv_datagram(b.as_raw_fd(), Some(Duration::from_secs(1))) else {
        panic!("recv failed");
    };
    assert_eq!(data, b"second");
    assert!(fd.is_none());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn recv_datagram_times_out_reports_eof_and_rejects_oversize() {
    let (a, b) = eyelid_telemetry::helper::socketpair().unwrap();
    assert!(matches!(
        recv_datagram(b.as_raw_fd(), Some(Duration::ZERO)),
        Err(RecvError::Timeout)
    ));
    send_datagram(a.as_raw_fd(), &vec![1u8; MAX_DATAGRAM + 1], None).unwrap();
    match recv_datagram(b.as_raw_fd(), Some(Duration::from_secs(1))) {
        Err(RecvError::Io(e)) => {
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert!(e.to_string().contains("oversized"));
        }
        _ => panic!("oversized datagram accepted"),
    }
    // Exactly the limit is fine.
    send_datagram(a.as_raw_fd(), &vec![2u8; MAX_DATAGRAM], None).unwrap();
    match recv_datagram(b.as_raw_fd(), None) {
        Ok((d, _)) => assert_eq!(d.len(), MAX_DATAGRAM),
        Err(_) => panic!("datagram at the limit rejected"),
    }
    drop(a);
    for timeout in [None, Some(Duration::from_secs(1))] {
        match recv_datagram(b.as_raw_fd(), timeout) {
            Err(RecvError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof),
            _ => panic!("expected EOF"),
        }
    }
    // Sending to a closed peer is a broken pipe, not a signal.
    assert_eq!(
        send_datagram(b.as_raw_fd(), b"x", None).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
}

// ---- codec corner cases ----

#[test]
fn decode_rejects_bad_flags_reasons_and_statuses() {
    let full = encode_response(&Response::Opened(sample_opened()));
    // Offsets: [2..10] segment, [10] has_prev, [43] truncated, [44] prev_unreadable,
    // [47] first retire's reason is at 47 + 24.
    for (at, what) in [(10, "has_prev"), (43, "truncated"), (44, "unreadable")] {
        let mut bad = full.clone();
        bad[at] = 2;
        assert!(decode_response(&bad).is_err(), "{what} flag of 2 accepted");
    }
    let mut reason = full.clone();
    reason[47 + 24] = 2;
    assert!(decode_response(&reason).is_err());
    assert!(decode_response(&[VERSION, 3]).is_err());
    assert!(decode_response(&[]).is_err());
    assert!(decode_response(&[VERSION]).is_err());
    // A previous segment cannot be both present and unreadable.
    let mut both = full.clone();
    both[44] = 1;
    assert!(decode_response(&both).is_err());
    // Failed carries exactly four errno bytes.
    assert!(decode_response(&[VERSION, 2, 1, 0, 0]).is_err());
    assert!(decode_response(&[VERSION, 2, 1, 0, 0, 0, 0]).is_err());
    assert_eq!(
        decode_response(&[VERSION, 2, 28, 0, 0, 0]).unwrap(),
        Response::Failed(28)
    );
    // Refused trailing bytes and a string that overruns the datagram.
    assert!(decode_response(&[VERSION, 1, 1, 0, b'a', b'b']).is_err());
    assert!(decode_response(&[VERSION, 1, 5, 0, b'a']).is_err());
}

#[test]
fn request_decoding_messages() {
    assert_eq!(decode_request(&[VERSION, 0]), Ok(OpenReason::Start));
    assert_eq!(decode_request(&[VERSION, 1]), Ok(OpenReason::Size));
    assert_eq!(decode_request(&[VERSION, 2]), Ok(OpenReason::Age));
    assert_eq!(
        decode_request(&[VERSION, 3]).unwrap_err(),
        "unknown open reason"
    );
    assert_eq!(decode_request(&[VERSION]).unwrap_err(), "malformed request");
    assert_eq!(
        decode_request(&[VERSION + 1, 0]).unwrap_err(),
        "unsupported keeper protocol version"
    );
    assert_eq!(
        decode_request(&[VERSION, 9]).unwrap_err(),
        "unknown open reason"
    );
    assert_eq!(
        decode_request(&[0, 0]).unwrap_err(),
        "unsupported keeper protocol version"
    );
    assert_eq!(decode_request(&[]).unwrap_err(), "malformed request");
    assert_eq!(
        decode_request(&[VERSION, 0, 0]).unwrap_err(),
        "malformed request"
    );
}

#[test]
fn encoder_truncates_on_character_boundaries_and_caps_retired() {
    let mut w = sample_opened();
    w.notices = vec!["é".repeat(600)];
    w.retired = (0..100)
        .map(|i| Retire {
            timestamp_ns: i,
            segment: i,
            bytes: 1,
            last_ts: 1,
            reason: RetireReason::RetainBytes,
        })
        .collect();
    let Response::Opened(back) = decode_response(&encode_response(&Response::Opened(w))).unwrap()
    else {
        panic!("not opened");
    };
    assert_eq!(back.retired.len(), MAX_RETIRED);
    assert_eq!(
        back.retired[63].segment, 63,
        "the oldest are kept, in order"
    );
    assert_eq!(back.notices[0], "é".repeat(MAX_NOTICE_LEN / 2));
    let long = encode_response(&Response::Refused("x".repeat(5000)));
    let Response::Refused(r) = decode_response(&long).unwrap() else {
        panic!("not refused");
    };
    assert_eq!(r.len(), MAX_NOTICE_LEN);
}
