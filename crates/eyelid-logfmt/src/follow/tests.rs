use super::*;
use crate::body::{Heartbeat, Notice, NoticeLevel, PrevSegment, SegmentEnd, SegmentStart};
use crate::encoder::FrameEncoder;

fn start(segment: u64, prev: Option<PrevSegment>) -> Body {
    Body::SegmentStart(SegmentStart {
        timestamp_ns: 1,
        segment,
        prev,
        prev_unreadable: false,
    })
}

fn beat(n: u64) -> Body {
    Body::Heartbeat(Heartbeat {
        timestamp_ns: 10 + n,
        beat: n,
    })
}

fn notice(text: &str) -> Body {
    Body::Notice(Notice {
        timestamp_ns: 5,
        level: NoticeLevel::Warning,
        message: text.to_string(),
    })
}

fn encode_all(enc: &mut FrameEncoder, bodies: &[Body]) -> Vec<u8> {
    let mut out = Vec::new();
    for b in bodies {
        out.extend_from_slice(enc.encode(b));
    }
    out
}

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-follow-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn split(bytes: &[u8], chunk: usize) -> Vec<Item> {
    let mut s = FrameSplitter::new(StreamDecoder::new());
    let mut items = Vec::new();
    for c in bytes.chunks(chunk) {
        s.feed(c, &mut |i| items.push(i));
    }
    s.finish(&mut |i| items.push(i));
    items
}

fn drain(src: &mut LogSource) -> Vec<Item> {
    let mut items = Vec::new();
    src.read_items(READ_CHUNK_MAX, &mut |i| items.push(i))
        .unwrap();
    items
}

fn seqs(items: &[Item]) -> Vec<u64> {
    items
        .iter()
        .map(|i| match i {
            Item::Frame(f) => f.seq,
            Item::Anomaly(a) => panic!("unexpected anomaly: {a}"),
        })
        .collect()
}

#[test]
fn splitter_is_chunking_independent() {
    let mut enc = FrameEncoder::new(None);
    let mut bodies = vec![start(1, None)];
    for n in 1..=12 {
        bodies.push(beat(n));
        if n % 4 == 0 {
            bodies.push(notice("a notice with some text"));
        }
    }
    let bytes = encode_all(&mut enc, &bodies);

    let whole = split(&bytes, bytes.len());
    assert_eq!(whole.len(), bodies.len());
    assert_eq!(seqs(&whole), (0..bodies.len() as u64).collect::<Vec<_>>());
    assert_eq!(split(&bytes, 1), whole);
    assert_eq!(split(&bytes, 7), whole);
}

#[test]
fn splitter_reports_torn_tail_at_eof_only() {
    let mut enc = FrameEncoder::new(None);
    let bytes = encode_all(&mut enc, &[start(1, None), beat(1)]);
    let torn = &bytes[..bytes.len() - 3];
    let items = split(torn, 5);
    assert!(matches!(items[0], Item::Frame(_)));
    assert!(matches!(items[1], Item::Anomaly(_)));
    assert_eq!(items.len(), 2);
}

#[test]
fn tail_seek_recovers_at_next_boundary() {
    let dir = tmp_dir("tail");
    let path = dir.join("seg.elog");
    let mut enc = FrameEncoder::new(None);
    let mut bodies = vec![start(1, None)];
    bodies.extend((1..=200).map(beat));
    let bytes = encode_all(&mut enc, &bodies);
    std::fs::write(&path, &bytes).unwrap();

    // Start 3 bytes into some frame in the middle of the file.
    let replay = bytes.len() as u64 / 2 + 3;
    let mut src = LogSource::open_file(&path, replay).unwrap();
    let items = drain(&mut src);
    let got = seqs(&items);
    assert!(!got.is_empty());
    assert!(
        got[0] > 1,
        "first recovered frame must come from the middle: {got:?}"
    );
    assert_eq!(*got.last().unwrap(), 200);
    assert!(got.windows(2).all(|w| w[1] == w[0] + 1), "{got:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn follows_current_link_across_segment_end() {
    let dir = tmp_dir("follow");
    let seg1 = dir.join(segment_name(1));
    let seg2 = dir.join(segment_name(2));
    let current = dir.join(CURRENT_LINK);

    let mut enc = FrameEncoder::new(None);
    let first = encode_all(
        &mut enc,
        &[
            start(1, None),
            beat(1),
            Body::SegmentEnd(SegmentEnd {
                timestamp_ns: 20,
                next_segment: 2,
            }),
        ],
    );
    std::fs::write(&seg1, &first).unwrap();
    std::os::unix::fs::symlink(segment_name(1), &current).unwrap();

    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    let items = drain(&mut src);
    assert_eq!(seqs(&items), vec![0, 1, 2]);
    // The next segment does not exist yet: nothing more, and nothing repeated.
    assert!(drain(&mut src).is_empty());

    // Segment 2 appears while `current.elog` still names segment 1.
    let (link, seq) = enc.state();
    let mut enc2 = FrameEncoder::new(None);
    let second = encode_all(
        &mut enc2,
        &[
            start(
                2,
                Some(PrevSegment {
                    segment: 1,
                    link,
                    seq,
                    truncated: false,
                }),
            ),
            beat(2),
        ],
    );
    std::fs::write(&seg2, &second).unwrap();
    let items = drain(&mut src);
    assert_eq!(seqs(&items), vec![0, 1]);
    match &items[0] {
        Item::Frame(f) => assert!(matches!(&f.body, Body::SegmentStart(s) if s.segment == 2)),
        other => panic!("{other:?}"),
    }

    // The link catches up: same file, nothing is replayed.
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(2), &current).unwrap();
    assert!(drain(&mut src).is_empty());

    // More data in segment 2 arrives exactly once.
    let more = encode_all(&mut enc2, &[beat(3)]).to_vec();
    let mut f = OpenOptions::new().append(true).open(&seg2).unwrap();
    std::io::Write::write_all(&mut f, &more).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![2]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn retired_next_segment_is_followed_through_the_link() {
    let dir = tmp_dir("retired");
    let current = dir.join(CURRENT_LINK);
    let mut enc = FrameEncoder::new(None);
    let first = encode_all(
        &mut enc,
        &[
            start(1, None),
            Body::SegmentEnd(SegmentEnd {
                timestamp_ns: 20,
                next_segment: 2,
            }),
        ],
    );
    std::fs::write(dir.join(segment_name(1)), &first).unwrap();
    std::os::unix::fs::symlink(segment_name(1), &current).unwrap();
    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![0, 1]);
    assert!(drain(&mut src).is_empty());

    // Segment 2 never shows up (retired); the link names segment 3.
    let mut enc3 = FrameEncoder::new(None);
    std::fs::write(
        dir.join(segment_name(3)),
        encode_all(&mut enc3, &[start(3, None), beat(1)]),
    )
    .unwrap();
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(3), &current).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![0, 1]);
    assert!(drain(&mut src).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_run_without_segment_end_does_not_skip_intermediate_segment() {
    let dir = tmp_dir("noskip");
    let current = dir.join(CURRENT_LINK);
    let mut enc = FrameEncoder::new(None);
    std::fs::write(
        dir.join(segment_name(1)),
        encode_all(&mut enc, &[start(1, None), beat(1)]),
    )
    .unwrap();
    std::os::unix::fs::symlink(segment_name(1), &current).unwrap();
    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![0, 1]);

    for n in [2u64, 3] {
        let mut e = FrameEncoder::new(None);
        std::fs::write(
            dir.join(segment_name(n)),
            encode_all(&mut e, &[start(n, None), beat(n)]),
        )
        .unwrap();
    }
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(3), &current).unwrap();

    let mut segments = Vec::new();
    for _ in 0..3 {
        for item in drain(&mut src) {
            if let Item::Frame(f) = item {
                if let Body::SegmentStart(s) = f.body {
                    segments.push(s.segment);
                }
            }
        }
    }
    assert_eq!(segments, vec![2, 3]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replay_zero_delivers_next_appended_frame_immediately() {
    let dir = tmp_dir("eofseek");
    let path = dir.join("seg.elog");
    let mut enc = FrameEncoder::new(None);
    std::fs::write(&path, encode_all(&mut enc, &[start(1, None), beat(1)])).unwrap();

    let mut src = LogSource::open_file(&path, 0).unwrap();
    assert!(drain(&mut src).is_empty());

    let more = encode_all(&mut enc, &[beat(2)]);
    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    std::io::Write::write_all(&mut f, &more).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![2]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn new_run_without_segment_end_is_followed_through_the_link() {
    let dir = tmp_dir("newrun");
    let current = dir.join(CURRENT_LINK);
    let mut enc = FrameEncoder::new(None);
    std::fs::write(
        dir.join(segment_name(1)),
        encode_all(&mut enc, &[start(1, None), beat(1)]),
    )
    .unwrap();
    std::os::unix::fs::symlink(segment_name(1), &current).unwrap();
    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![0, 1]);

    let mut enc2 = FrameEncoder::new(None);
    std::fs::write(
        dir.join(segment_name(2)),
        encode_all(&mut enc2, &[start(2, None), beat(1)]),
    )
    .unwrap();
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(2), &current).unwrap();
    let items = drain(&mut src);
    assert_eq!(seqs(&items), vec![0, 1]);
    let _ = std::fs::remove_dir_all(&dir);
}
