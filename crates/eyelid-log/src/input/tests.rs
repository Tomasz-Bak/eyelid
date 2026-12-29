use super::*;
use eyelid_logfmt::body::{Body, Boot, Heartbeat, SegmentStart};
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::segment::segment_name;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("eyelid-log-input-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn segment(
    enc: &mut FrameEncoder,
    index: u64,
    prev: Option<([u8; 16], u64)>,
    boot: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: index,
        segment: index,
        prev: prev.map(|(link, seq)| eyelid_logfmt::body::PrevSegment {
            segment: index - 1,
            link,
            seq,
            truncated: false,
        }),
        prev_unreadable: false,
    })));
    if boot {
        out.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: index,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            taps_loaded: false,
            boot_id: None,
            boot_time_ns: None,
            seal: None,
        })));
    }
    out.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
        timestamp_ns: index,
        beat: index,
    })));
    out
}

#[test]
fn directory_expands_in_index_order_and_scan_reads_all() {
    let d = tmpdir("dir");
    let mut enc = FrameEncoder::new(None);
    std::fs::write(d.join(segment_name(10)), segment(&mut enc, 10, None, true)).unwrap();
    let prev = enc.state();
    std::fs::write(
        d.join(segment_name(11)),
        segment(&mut enc, 11, Some(prev), false),
    )
    .unwrap();
    std::fs::write(d.join("current.elog"), b"ignored").unwrap();

    let sources = expand(&[d.display().to_string()]).unwrap();
    let segments: Vec<_> = sources
        .iter()
        .map(|s| match s {
            Source::File { segment, .. } => *segment,
            Source::Stdin => None,
        })
        .collect();
    assert_eq!(segments, vec![Some(10), Some(11)]);

    let mut frames = 0;
    let mut anomalies = 0;
    scan(&sources, None, &mut |_, item| {
        match item {
            Item::Frame(_) => frames += 1,
            Item::Anomaly(_) => anomalies += 1,
        }
        Ok(Flow::Continue)
    })
    .unwrap();
    assert_eq!((frames, anomalies), (5, 0));

    let mut seen = 0;
    scan(&sources, None, &mut |_, _| {
        seen += 1;
        Ok(Flow::Stop)
    })
    .unwrap();
    assert_eq!(seen, 1);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn several_seeds_are_picked_per_file_by_boot_fingerprint() {
    use eyelid_logfmt::body::SealInfo;
    use eyelid_logfmt::decoder::SealCheck;
    use eyelid_logfmt::seal::SealKey;

    let d = tmpdir("reseed");
    let seeds = [
        Seed::from_hex(&"11".repeat(32)).unwrap(),
        Seed::from_hex(&"22".repeat(32)).unwrap(),
    ];
    for (i, seed) in seeds.iter().enumerate() {
        let index = i as u64 + 1;
        let mut enc = FrameEncoder::new(Some(SealKey::from_seed(seed)));
        let mut bytes = Vec::new();
        bytes.extend_from_slice(enc.encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: index,
            segment: index,
            prev: None,
            prev_unreadable: false,
        })));
        bytes.extend_from_slice(enc.encode(&Body::Boot(Boot {
            timestamp_ns: index,
            daemon_pid: 1,
            version: "t".into(),
            bpf: false,
            observe: false,
            taps_loaded: false,
            boot_id: None,
            boot_time_ns: None,
            seal: Some(SealInfo {
                run: index,
                prev_segment: index - 1,
                epoch_len_s: 900,
                epoch_start_ns: 0,
                fingerprint: seed.fingerprint(),
            }),
        })));
        for beat in 1..=2 {
            bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
                timestamp_ns: index + beat,
                beat,
            })));
        }
        std::fs::write(d.join(segment_name(index)), bytes).unwrap();
    }
    let sources = expand(&[d.display().to_string()]).unwrap();
    // The later seed first: each file must still find its own.
    let order = [
        Seed::from_hex(&"22".repeat(32)).unwrap(),
        Seed::from_hex(&"11".repeat(32)).unwrap(),
    ];
    let (mut valid, mut bad) = (0, 0);
    scan_events(&sources, &order, &mut |_, event| {
        if let Event::Item(Item::Frame(f)) = event {
            match f.seal {
                SealCheck::Valid { .. } => valid += 1,
                SealCheck::Invalid { .. }
                | SealCheck::Late { .. }
                | SealCheck::Unchecked { .. } => bad += 1,
                _ => {}
            }
        }
        Ok(Flow::Continue)
    })
    .unwrap();
    // Per file: the two heartbeats are sealed; SegmentStart and Boot precede the seal.
    assert_eq!(valid, 4, "two heartbeats in each of two files");
    assert_eq!(bad, 0);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn vanished_segment_is_reported_not_fatal() {
    let d = tmpdir("vanish");
    let mut enc = FrameEncoder::new(None);
    std::fs::write(d.join(segment_name(1)), segment(&mut enc, 1, None, true)).unwrap();
    let mut sources = expand(&[d.display().to_string()]).unwrap();
    sources.insert(
        0,
        Source::File {
            path: d.join(segment_name(0)),
            segment: Some(0),
        },
    );
    let mut vanished = 0;
    let mut begun = 0;
    scan_events(&sources, &[], &mut |_, event| {
        match event {
            Event::Vanished => vanished += 1,
            Event::Begin => begun += 1,
            _ => {}
        }
        Ok(Flow::Continue)
    })
    .unwrap();
    assert_eq!((vanished, begun), (1, 1));
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn missing_path_is_reported_by_name() {
    let err = expand(&["/nonexistent/eyelid-log-test".to_string()]).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(err
        .to_string()
        .contains("/nonexistent/eyelid-log-test does not exist"));
}
