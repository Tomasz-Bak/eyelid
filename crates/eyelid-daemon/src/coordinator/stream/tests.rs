use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use eyelid_common::events::ProcessExitEvent;
use eyelid_common::Severity;
use eyelid_logfmt::decoder::{Anomaly, Frame, SealCheck, StreamDecoder};
use eyelid_logfmt::history::{HistoryReport, HistoryVerifier};
use eyelid_logfmt::reader::{FrameReader, Item};
use eyelid_logfmt::seal::{select_active, Seed, FILE_LEN, SLOT_LEN, SLOT_STRIDE};
use eyelid_logfmt::segment::list_segments;

use super::*;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "eyelid-stream-{name}-{}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Clone, Copy)]
enum Plan {
    Ok,
    Refuse,
    Lose,
}

struct FakeSource {
    dir: PathBuf,
    next: u64,
    plan: Arc<Mutex<VecDeque<Plan>>>,
    calls: Arc<AtomicU64>,
    /// A reply "still in flight" that `take_outstanding` hands over once.
    outstanding: Arc<Mutex<Option<Opened>>>,
}

impl FakeSource {
    fn create(&mut self) -> Opened {
        let segment = self.next;
        self.next += 1;
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(self.dir.join(segment_name(segment)))
            .unwrap();
        Opened {
            file,
            segment,
            prev: None,
            prev_unreadable: false,
            retired: Vec::new(),
            notices: Vec::new(),
        }
    }
}

impl SegmentSource for FakeSource {
    fn open(&mut self, _reason: OpenReason) -> Result<Opened, KeeperError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let next = self.plan.lock().unwrap().pop_front().unwrap_or(Plan::Ok);
        match next {
            Plan::Ok => Ok(self.create()),
            Plan::Refuse => Err(KeeperError::Refused("not yet".into())),
            Plan::Lose => Err(KeeperError::Lost),
        }
    }

    fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
        self.outstanding.lock().unwrap().take().map(Ok)
    }
}

struct Rig {
    stream: Arc<Stream>,
    logs: PathBuf,
    key_path: PathBuf,
    seed: Seed,
    plan: Arc<Mutex<VecDeque<Plan>>>,
    calls: Arc<AtomicU64>,
    outstanding: Arc<Mutex<Option<Opened>>>,
    source_dir: PathBuf,
}

fn boot_info() -> BootInfo {
    BootInfo {
        timestamp_ns: 1,
        boot_id: None,
        boot_time_ns: None,
        daemon_pid: 1,
        version: "test",
        bpf: false,
        observe: false,
        taps_loaded: false,
    }
}

/// Sealed binary stream over fake segments, already past SegmentStart and Boot.
fn rig(name: &str, plan: Vec<Plan>, max_bytes: u64) -> Rig {
    let dir = temp_dir(name);
    let logs = dir.join("log");
    std::fs::create_dir_all(&logs).unwrap();
    let seed = Seed::from_hex(&"ab".repeat(32)).unwrap();
    let key_path = dir.join("seal.key");
    let store = SealStore::create_for_test(&key_path, &seed, 900, 0);
    let plan = Arc::new(Mutex::new(VecDeque::from(plan)));
    let calls = Arc::new(AtomicU64::new(0));
    let outstanding = Arc::new(Mutex::new(None));
    let mut source = FakeSource {
        dir: logs.clone(),
        next: 1,
        plan: Arc::clone(&plan),
        calls: Arc::clone(&calls),
        outstanding: Arc::clone(&outstanding),
    };
    let first = source.create();
    let started = Stream::binary_segments(
        Some(store),
        0,
        first,
        Box::new(source),
        logs.clone(),
        max_bytes,
        Duration::from_secs(3600),
        NoticePolicy::default(),
    );
    assert!(started.seal.is_some());
    started.stream.startup(
        &boot_info(),
        started.seal,
        started.retired,
        started.notices,
        Vec::new(),
    );
    started.stream.without_retry_pause();
    Rig {
        stream: Arc::new(started.stream),
        logs: logs.clone(),
        key_path,
        seed,
        plan,
        calls,
        outstanding,
        source_dir: logs,
    }
}

/// Decodes one file without a seed.
fn frames_of(path: &Path) -> Vec<Frame> {
    FrameReader::from_decoder(File::open(path).unwrap(), StreamDecoder::new())
        .map(|item| item.unwrap())
        .map(|item| match item {
            Item::Frame(f) => f,
            Item::Anomaly(a) => panic!("anomaly {a:?}"),
        })
        .collect()
}

fn lone_segment(name: &str) -> (PathBuf, Opened) {
    let logs = temp_dir(name);
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(logs.join(segment_name(5)))
        .unwrap();
    let opened = Opened {
        file,
        segment: 5,
        prev: None,
        prev_unreadable: false,
        retired: Vec::new(),
        notices: Vec::new(),
    };
    (logs, opened)
}

struct NoSource;

impl SegmentSource for NoSource {
    fn open(&mut self, _reason: OpenReason) -> Result<Opened, KeeperError> {
        Err(KeeperError::Lost)
    }

    fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
        None
    }
}

fn exit_record(n: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExit(ProcessExitEvent::new(n as u32, 0, n))
}

/// Decodes every segment in order with one decoder; returns frames per file, the anomalies
/// and the history report.
fn read_all(rig: &Rig) -> (Vec<Vec<Frame>>, Vec<Anomaly>, HistoryReport) {
    let mut dec = StreamDecoder::new().with_seed(&rig.seed);
    let mut verifier = HistoryVerifier::new(true);
    let mut files = Vec::new();
    let mut anomalies = Vec::new();
    for (index, path) in list_segments(&rig.logs).unwrap() {
        dec.reset();
        let reader = FrameReader::from_decoder(File::open(&path).unwrap(), dec);
        verifier.begin_file(&path, Some(index));
        let mut frames = Vec::new();
        let mut reader = reader;
        for item in reader.by_ref() {
            let item = item.unwrap();
            verifier.observe(&item);
            match item {
                Item::Frame(f) => frames.push(f),
                Item::Anomaly(a) => anomalies.push(a),
            }
        }
        verifier.end_file();
        dec = reader.into_decoder();
        files.push(frames);
    }
    (files, anomalies, verifier.finish())
}

fn notices(frames: &[Frame], needle: &str) -> usize {
    frames
        .iter()
        .filter(|f| matches!(&f.body, Body::Notice(n) if n.message.contains(needle)))
        .count()
}

#[test]
fn unreadable_predecessor_is_recorded_in_the_segment_start() {
    let (logs, mut opened) = lone_segment("unreadable");
    opened.prev_unreadable = true;
    let started = Stream::binary_segments(
        None,
        0,
        opened,
        Box::new(NoSource),
        logs.clone(),
        u64::MAX,
        Duration::from_secs(3600),
        NoticePolicy::default(),
    );
    started.stream.boot(&boot_info(), started.seal);
    let frames = frames_of(&logs.join(segment_name(5)));
    match &frames[0].body {
        Body::SegmentStart(s) => {
            assert_eq!(s.segment, 5);
            assert!(s.prev.is_none());
            assert!(s.prev_unreadable);
        }
        other => panic!("first frame is {other:?}"),
    }
}

#[test]
fn notices_carry_their_category_and_the_configured_severity() {
    let (logs, opened) = lone_segment("notice-severity");
    let mut policy = NoticePolicy::default();
    policy.set(NoticeCategory::Manifest, Severity::Critical);
    let started = Stream::binary_segments(
        None,
        0,
        opened,
        Box::new(NoSource),
        logs.clone(),
        u64::MAX,
        Duration::from_secs(3600),
        policy,
    );
    started.stream.boot(&boot_info(), started.seal);
    started.stream.notice(NoticeCategory::Manifest, "m");
    started.stream.notice(NoticeCategory::DnsResolvers, "r");
    started.stream.notice(NoticeCategory::Seal, "s");
    let got: Vec<(String, Severity)> = frames_of(&logs.join(segment_name(5)))
        .into_iter()
        .filter_map(|f| match f.body {
            Body::Notice(n) => Some((n.category, n.severity)),
            _ => None,
        })
        .collect();
    assert_eq!(
        got,
        [
            ("manifest".to_owned(), Severity::Critical),
            ("dns_resolvers".to_owned(), Severity::Low),
            ("seal".to_owned(), Severity::High),
        ]
    );
}

#[test]
fn retirement_at_start_followed_by_a_startup_notice_verifies_clean() {
    let (logs, mut opened) = lone_segment("startup-order");
    opened.prev = Some(PrevSegment {
        segment: 4,
        link: [0; 16],
        seq: 0,
        truncated: false,
    });
    opened.retired = vec![Retire {
        timestamp_ns: 1,
        segment: 4,
        bytes: 10,
        last_ts: 1,
        reason: eyelid_logfmt::body::RetireReason::RetainBytes,
    }];
    opened.notices = vec!["keeper notice".to_owned()];
    let started = Stream::binary_segments(
        None,
        0,
        opened,
        Box::new(NoSource),
        logs.clone(),
        u64::MAX,
        Duration::from_secs(3600),
        NoticePolicy::default(),
    );
    started.stream.startup(
        &boot_info(),
        started.seal,
        started.retired,
        started.notices,
        vec![(
            NoticeCategory::Seal,
            "log sealing disabled: no seal key".to_owned(),
        )],
    );
    started.stream.shutdown(9, None);

    let path = logs.join(segment_name(5));
    let kinds: Vec<&str> = frames_of(&path)
        .iter()
        .map(|f| match &f.body {
            Body::SegmentStart(_) => "start",
            Body::Boot(_) => "boot",
            Body::Retire(_) => "retire",
            Body::Notice(n) if n.message == "keeper notice" => "keeper",
            Body::Notice(_) => "startup",
            Body::Shutdown(_) => "shutdown",
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        ["start", "boot", "retire", "keeper", "startup", "shutdown"]
    );

    let mut verifier = HistoryVerifier::new(false);
    verifier.begin_file(&path, Some(5));
    for item in FrameReader::from_decoder(File::open(&path).unwrap(), StreamDecoder::new()) {
        verifier.observe(&item.unwrap());
    }
    verifier.end_file();
    assert_eq!(verifier.finish().anomalies, vec![]);
}

#[test]
fn failing_begin_run_still_writes_the_start_and_continues_unsealed() {
    let (logs, opened) = lone_segment("beginfail");
    let seed = Seed::from_hex(&"ab".repeat(32)).unwrap();
    let key_path = logs.join("seal.key");
    let mut store = SealStore::create_for_test(&key_path, &seed, 900, 0);
    store.make_read_only_for_test(&key_path);
    let started = Stream::binary_segments(
        Some(store),
        0,
        opened,
        Box::new(NoSource),
        logs.clone(),
        u64::MAX,
        Duration::from_secs(3600),
        NoticePolicy::default(),
    );
    assert!(started.seal.is_none());
    assert!(
        started
            .notices
            .iter()
            .any(|n| n.1.contains("log sealing disabled")),
        "{:?}",
        started.notices
    );
    started.stream.boot(&boot_info(), started.seal);
    started
        .stream
        .keeper_events(started.retired, started.notices);
    started.stream.heartbeat(1, 5);

    let frames = frames_of(&logs.join(segment_name(5)));
    assert!(matches!(frames[0].body, Body::SegmentStart(_)));
    match &frames[1].body {
        Body::Boot(b) => assert!(b.seal.is_none()),
        other => panic!("second frame is {other:?}"),
    }
    assert_eq!(notices(&frames, "log sealing disabled"), 1);
    let beat = frames
        .iter()
        .find(|f| matches!(f.body, Body::Heartbeat(_)))
        .unwrap();
    assert_eq!(beat.seal, SealCheck::Unsealed);
    for (i, f) in frames.iter().enumerate() {
        assert_eq!(f.seq, i as u64);
    }
}

#[test]
fn shutdown_takes_in_an_outstanding_keeper_reply_first() {
    let rig = rig("outstanding", vec![], u64::MAX);
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(rig.source_dir.join(segment_name(2)))
        .unwrap();
    *rig.outstanding.lock().unwrap() = Some(Opened {
        file,
        segment: 2,
        prev: None,
        prev_unreadable: false,
        // Like the real keeper, which deletes the files before reporting them: the retired
        // segment is gone (it was never created here) and older than segment 2.
        retired: vec![Retire {
            timestamp_ns: 9,
            segment: 0,
            bytes: 3,
            last_ts: 4,
            reason: eyelid_logfmt::body::RetireReason::RetainBytes,
        }],
        notices: Vec::new(),
    });
    rig.stream.shutdown(now_epoch_ns(), None);

    let (files, anomalies, report) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    assert_eq!(files.len(), 2);
    let kinds: Vec<&str> = files[1]
        .iter()
        .map(|f| match f.body {
            Body::SegmentStart(_) => "start",
            Body::Retire(_) => "retire",
            Body::Shutdown(_) => "shutdown",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, vec!["start", "retire", "shutdown"]);
}

#[test]
fn alert_round_trips_as_an_alert_frame() {
    let rig = rig("alert", vec![], u64::MAX);
    let alert = Alert {
        timestamp_ns: 77,
        rule: "hash_mismatch".into(),
        severity: eyelid_common::Severity::Critical,
        pid: Some(4242),
        comm: Some("sh".into()),
        summary: "binary /bin/sh does not match the manifest".into(),
        details: vec![
            ("path".into(), "/bin/sh".into()),
            ("uid".into(), "0".into()),
        ],
    };
    rig.stream.alert(&alert);
    let (files, anomalies, report) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    let found: Vec<&Alert> = files[0]
        .iter()
        .filter_map(|f| match &f.body {
            Body::Alert(a) => Some(a),
            _ => None,
        })
        .collect();
    assert_eq!(found, vec![&alert]);
}

#[test]
fn concurrent_writers_keep_seq_contiguous() {
    let rig = rig("concurrent", vec![], u64::MAX);
    let writers: Vec<_> = (0..4u64)
        .map(|t| {
            let stream = Arc::clone(&rig.stream);
            thread::spawn(move || {
                for i in 0..5_000 {
                    stream.record(&exit_record(t * 10_000 + i));
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    let (files, anomalies, _) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(files.len(), 1);
    // SegmentStart + Boot + records.
    assert_eq!(files[0].len(), 2 + 20_000);
    for (i, f) in files[0].iter().enumerate() {
        assert_eq!(f.seq, i as u64);
    }
}

#[test]
fn forced_rotations_under_concurrent_writers_verify() {
    let rig = rig("rotate", vec![], u64::MAX);
    let written = Arc::new(AtomicU64::new(0));
    let writers: Vec<_> = (0..4u64)
        .map(|t| {
            let stream = Arc::clone(&rig.stream);
            let written = Arc::clone(&written);
            thread::spawn(move || {
                for i in 0..4_000 {
                    stream.record(&exit_record(t * 10_000 + i));
                    written.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    // Rotate once a fixed share of the records is written, so every rotation lands mid-stream.
    for target in [2_000, 4_000, 6_000] {
        while written.load(Ordering::Relaxed) < target {
            thread::yield_now();
        }
        rig.stream.rotate_now();
    }
    for w in writers {
        w.join().unwrap();
    }
    rig.stream.shutdown(now_epoch_ns(), None);

    let (files, anomalies, report) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    assert!(report
        .runs
        .iter()
        .all(|r| r.anomalies == 0 && r.invalid_seals == 0));
    assert_eq!(files.len(), 4);
    let indexes: Vec<u64> = list_segments(&rig.logs)
        .unwrap()
        .iter()
        .map(|(i, _)| *i)
        .collect();
    let total: usize = files
        .iter()
        .flatten()
        .filter(|f| matches!(f.body, Body::Record(_)))
        .count();
    assert_eq!(total, 16_000);
    for (n, file) in files.iter().enumerate() {
        assert!(
            file.iter().any(|f| matches!(f.body, Body::Record(_))),
            "segment {n} holds records written around its rotation"
        );
    }

    for n in 0..files.len() {
        let last = files[n].last().unwrap();
        if n + 1 < files.len() {
            match &last.body {
                Body::SegmentEnd(e) => assert_eq!(e.next_segment, indexes[n + 1]),
                other => panic!("segment {n} ends with {other:?}"),
            }
            assert!(
                matches!(last.seal, SealCheck::Valid { .. }),
                "{:?}",
                last.seal
            );
            let first = &files[n + 1][0];
            assert_eq!(first.seq, 0);
            match &first.body {
                Body::SegmentStart(s) => {
                    assert_eq!(s.segment, indexes[n + 1]);
                    assert_eq!(
                        s.prev,
                        Some(PrevSegment {
                            segment: indexes[n],
                            link: last.link,
                            seq: last.seq,
                            truncated: false
                        })
                    );
                }
                other => panic!("segment {} starts with {other:?}", n + 1),
            }
        } else {
            assert!(matches!(last.body, Body::Shutdown(_)));
        }
    }
}

#[test]
fn refused_rotation_keeps_the_file_and_notifies_once_per_streak() {
    let rig = rig(
        "refused",
        vec![
            Plan::Refuse,
            Plan::Refuse,
            Plan::Refuse,
            Plan::Ok,
            Plan::Refuse,
        ],
        u64::MAX,
    );
    for _ in 0..3 {
        rig.stream.rotate_now();
        rig.stream.record(&exit_record(1));
    }
    assert_eq!(list_segments(&rig.logs).unwrap().len(), 1);
    rig.stream.rotate_now(); // succeeds
    rig.stream.rotate_now(); // new streak
    rig.stream.record(&exit_record(2));
    let (files, anomalies, _) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert_eq!(files.len(), 2);
    assert_eq!(notices(&files[0], "log rotation failed"), 1);
    assert_eq!(notices(&files[1], "log rotation failed"), 1);
    // The records written during the streak are all in the first file.
    let records = files[0]
        .iter()
        .filter(|f| matches!(f.body, Body::Record(_)))
        .count();
    assert_eq!(records, 3);
}

#[test]
fn lost_keeper_disables_rotation() {
    let rig = rig("lost", vec![Plan::Lose], u64::MAX);
    rig.stream.rotate_now();
    rig.stream.rotate_now();
    rig.stream.rotate_now();
    assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
    assert!(rig.plan.lock().unwrap().is_empty());
    let (files, _, _) = read_all(&rig);
    assert_eq!(files.len(), 1);
    assert_eq!(notices(&files[0], "log rotation disabled"), 1);
}

#[test]
fn size_limit_rotates_from_the_write_path() {
    let rig = rig("size", vec![], 300);
    for i in 0..50 {
        rig.stream.record(&exit_record(i));
    }
    let (files, anomalies, report) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    // Golden layout, measured once from the contract "rotate after the first frame that makes the
    // segment reach 300 bytes": the first segment also holds the Boot frame (4 records), each
    // later one 5 records (415 bytes with SegmentStart and SegmentEnd), the open one the rest.
    let per_file: Vec<usize> = files
        .iter()
        .map(|f| {
            f.iter()
                .filter(|x| matches!(x.body, Body::Record(_)))
                .count()
        })
        .collect();
    assert_eq!(per_file, [4, 5, 5, 5, 5, 5, 5, 5, 5, 5, 1]);
    let total = files
        .iter()
        .flatten()
        .filter(|f| matches!(f.body, Body::Record(_)))
        .count();
    assert_eq!(total, 50, "rotation must not lose records");
    for file in &files[..files.len() - 1] {
        assert!(
            matches!(file.last().unwrap().body, Body::SegmentEnd(_)),
            "rotated segments are closed"
        );
    }
}

#[test]
fn heartbeat_across_an_epoch_boundary_seals_old_then_new_epoch() {
    let rig = rig("epoch", vec![], u64::MAX);
    let s = 1_000_000_000u64;
    rig.stream.heartbeat(1, 899 * s);
    rig.stream.heartbeat(2, 900 * s);
    rig.stream.heartbeat(3, 901 * s);
    let (files, anomalies, _) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    let epochs: Vec<u64> = files[0]
        .iter()
        .filter(|f| matches!(f.body, Body::Heartbeat(_)))
        .map(|f| match f.seal {
            SealCheck::Valid { epoch } => epoch,
            other => panic!("heartbeat seal {other:?}"),
        })
        .collect();
    assert_eq!(epochs, vec![0, 0, 1]);

    let bytes = std::fs::read(&rig.key_path).unwrap();
    assert_eq!(bytes.len(), FILE_LEN);
    let (active, state) = select_active(&bytes).unwrap();
    assert_eq!(state.epoch, 1);
    let other = 1 - active;
    assert!(bytes[other * SLOT_STRIDE..other * SLOT_STRIDE + SLOT_LEN]
        .iter()
        .all(|b| *b == 0));
}

#[test]
fn every_rotated_segment_starts_with_the_latest_manifest_notice() {
    let rig = rig("manifest-notice", vec![], u64::MAX);
    rig.stream.rotate_now(); // before any notice: segment 2 has none
    rig.stream
        .manifest_notice("manifest /m: 1 entries, fingerprint aaaaaaaaaaaaaaaa");
    rig.stream.rotate_now();
    rig.stream
        .manifest_notice("manifest /m: 2 entries, fingerprint bbbbbbbbbbbbbbbb");
    rig.stream.rotate_now();
    rig.stream.shutdown(now_epoch_ns(), None);

    let (files, anomalies, report) = read_all(&rig);
    assert!(anomalies.is_empty(), "{anomalies:?}");
    assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
    assert_eq!(files.len(), 4);
    let count = |i: usize, needle: &str| notices(&files[i], needle);
    // The carried notice sits right after SegmentStart (FakeSource adds no retired/notices).
    assert!(
        matches!(&files[2][1].body, Body::Notice(n) if n.message.ends_with("aaaaaaaaaaaaaaaa"))
    );
    assert!(
        matches!(&files[3][1].body, Body::Notice(n) if n.message.ends_with("bbbbbbbbbbbbbbbb"))
    );
    assert_eq!(count(0, "manifest /m"), 0);
    assert_eq!(count(1, "manifest /m"), 1, "written when it was recorded");
    assert_eq!(count(2, "aaaaaaaaaaaaaaaa"), 1, "carried into segment 3");
    assert_eq!(count(2, "bbbbbbbbbbbbbbbb"), 1, "and the newer notice too");
    assert_eq!(
        count(3, "bbbbbbbbbbbbbbbb"),
        1,
        "newest segment: latest notice"
    );
    assert_eq!(
        count(3, "aaaaaaaaaaaaaaaa"),
        0,
        "the older notice is not repeated"
    );
}

#[test]
fn boot_reports_taps_loaded_only_for_a_freshly_loaded_set() {
    use eyelid_bpf::Origin;
    let loaded = Origin::Loaded {
        seed: Err("unused".into()),
        pinned: Ok(()),
        exe_link: Ok(()),
        discarded: None,
    };
    assert!(BootInfo::capture(true, false, Some(&loaded)).taps_loaded);
    assert!(!BootInfo::capture(true, false, Some(&Origin::Adopted)).taps_loaded);
    assert!(!BootInfo::capture(false, true, None).taps_loaded);
}

#[test]
fn notices_save_their_fingerprints_in_the_seal_state() {
    let rig = rig("baseline-fps", vec![], u64::MAX);
    let saved = |rig: &Rig| {
        select_active(&std::fs::read(&rig.key_path).unwrap())
            .unwrap()
            .1
    };
    assert_eq!(saved(&rig).manifest_fp, None);

    rig.stream
        .manifest_notice("manifest /srv/m.b3: 1 entries, fingerprint 0123456789abcdef");
    let state = saved(&rig);
    let manifest = state.manifest_fp.expect("manifest fingerprint saved");
    assert_eq!(manifest.hex(), "0123456789abcdef");
    assert!(manifest.is_for("/srv/m.b3"));
    assert_eq!(state.hardware_fp, None);

    rig.stream
        .hardware_notice("hardware baseline /srv/hw.toml: 2 entries, fingerprint fedcba9876543210");
    // A rotation saves the state again and keeps both.
    rig.stream.rotate_now();
    let state = saved(&rig);
    assert_eq!(state.manifest_fp, Some(manifest));
    let hardware = state.hardware_fp.expect("hardware fingerprint saved");
    assert_eq!(hardware.hex(), "fedcba9876543210");
    assert!(hardware.is_for("/srv/hw.toml"));
}

#[test]
fn startup_saves_the_remembered_fingerprints() {
    let rig = rig("baseline-fps-start", vec![], u64::MAX);
    rig.stream.remember_manifest_notice(
        "manifest /srv/m.b3: 1 entries, fingerprint 0123456789abcdef".to_owned(),
    );
    rig.stream
        .startup(&boot_info(), None, Vec::new(), Vec::new(), Vec::new());
    let state = select_active(&std::fs::read(&rig.key_path).unwrap())
        .unwrap()
        .1;
    assert_eq!(state.manifest_fp.unwrap().hex(), "0123456789abcdef");
}
