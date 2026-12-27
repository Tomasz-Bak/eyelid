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
        category: "general".into(),
        severity: eyelid_common::Severity::Medium,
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
        s.feed(c, &mut |i, _| items.push(i));
    }
    s.finish(&mut |i, _| items.push(i));
    items
}

fn drain(src: &mut LogSource) -> Vec<Item> {
    let mut items = Vec::new();
    src.read_items(READ_CHUNK_MAX, &mut |i, _| items.push(i))
        .unwrap();
    items
}

/// Like `drain`, with the segment each item was read from.
fn drain_segments(src: &mut LogSource) -> Vec<(Item, Option<u64>)> {
    let mut items = Vec::new();
    src.read_items(READ_CHUNK_MAX, &mut |i, seg| items.push((i, seg)))
        .unwrap();
    items
}

/// A segment file image whose `SegmentStart` is damaged, followed by intact frames.
fn headless_segment(segment: u64) -> Vec<u8> {
    let mut enc = FrameEncoder::new(None);
    let head = enc.encode(&start(segment, None)).to_vec();
    let mut bytes = head.clone();
    bytes[0] ^= 0xFF;
    bytes.extend_from_slice(enc.encode(&beat(1)));
    bytes.extend_from_slice(enc.encode(&beat(2)));
    bytes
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
    let start_bytes = encode_all(&mut enc, &[start(1, None)]);
    let beat_bytes = encode_all(&mut enc, &[beat(1)]);
    let (start_len, beat_len) = (start_bytes.len() as u64, beat_bytes.len() as u64);
    let bytes = [start_bytes, beat_bytes].concat();
    let torn = &bytes[..bytes.len() - 3];
    let mut s = FrameSplitter::new(StreamDecoder::new());
    let mut items = Vec::new();
    s.feed(torn, &mut |i, _| items.push(i));
    // A torn tail may still be completed by the next read: nothing is reported yet.
    assert_eq!(seqs(&items), vec![0]);
    s.finish(&mut |i, _| items.push(i));
    assert_eq!(items.len(), 2);
    assert!(matches!(
        &items[1],
        Item::Anomaly(Anomaly::TruncatedTail { offset, have })
            if (*offset, *have) == (start_len, beat_len - 3)
    ));
}

#[test]
fn tail_seek_recovers_at_next_boundary() {
    let dir = tmp_dir("tail");
    let path = dir.join("seg.elog");
    let mut bodies = vec![start(1, None)];
    bodies.extend((1..=200).map(beat));
    let (bytes, offsets) = encode_offsets(&bodies);
    std::fs::write(&path, &bytes).unwrap();

    // Start 3 bytes into some frame in the middle of the file.
    let replay = bytes.len() as u64 / 2 + 3;
    let mut src = LogSource::open_file(&path, replay).unwrap();
    let items = drain(&mut src);
    let got = seqs(&items);
    // Recovery resumes at the first frame boundary at or after the seek offset.
    let first = offsets.iter().position(|&o| o >= replay).unwrap() as u64;
    assert_eq!(got, (first..=200).collect::<Vec<_>>());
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
    let seg3 = encode_all(&mut enc3, &[start(3, None), beat(1)]);
    let seg3_len = seg3.len() as u64;
    std::fs::write(dir.join(segment_name(3)), seg3).unwrap();
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(3), &current).unwrap();
    let items = drain(&mut src);
    assert_eq!(seqs(&items), vec![0, 1]);
    assert!(matches!(
        &items[0],
        Item::Frame(f) if matches!(&f.body, Body::SegmentStart(s) if s.segment == 3)
    ));
    assert_eq!(src.position(), Some((3, seg3_len)));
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
    let seg2 = encode_all(&mut enc2, &[start(2, None), beat(1)]);
    let seg2_len = seg2.len() as u64;
    std::fs::write(dir.join(segment_name(2)), seg2).unwrap();
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(2), &current).unwrap();
    let items = drain(&mut src);
    assert_eq!(seqs(&items), vec![0, 1]);
    assert!(matches!(
        &items[0],
        Item::Frame(f) if matches!(&f.body, Body::SegmentStart(s) if s.segment == 2)
    ));
    assert_eq!(src.position(), Some((2, seg2_len)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Encodes one frame per body and returns the bytes with each frame's start offset.
fn encode_offsets(bodies: &[Body]) -> (Vec<u8>, Vec<u64>) {
    let mut enc = FrameEncoder::new(None);
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    for b in bodies {
        offsets.push(out.len() as u64);
        out.extend_from_slice(enc.encode(b));
    }
    (out, offsets)
}

#[test]
fn replay_start_is_first_frame_after_resync() {
    let dir = tmp_dir("replaystart");
    let path = dir.join(segment_name(7));
    let mut bodies = vec![start(7, None)];
    bodies.extend((1..=200).map(beat));
    let (bytes, offsets) = encode_offsets(&bodies);
    std::fs::write(&path, &bytes).unwrap();
    let canon = std::fs::canonicalize(&path).unwrap();

    let replay = bytes.len() as u64 / 2 + 3;
    let seek = bytes.len() as u64 - replay;
    let mut src = LogSource::open_file(&path, replay).unwrap();
    let opened = src.replay_start().unwrap();
    assert_eq!(opened.offset, seek);
    assert_eq!(opened.segment, Some(7));
    assert_eq!(opened.path, canon);

    let items = drain(&mut src);
    let first = items
        .iter()
        .find_map(|i| match i {
            Item::Frame(f) => Some(f.seq),
            _ => None,
        })
        .unwrap();
    let rs = src.replay_start().unwrap();
    assert_eq!(rs.offset, offsets[first as usize]);
    assert!(rs.offset > seek, "resync moved past the seek offset");
    assert_eq!((rs.segment, rs.path), (Some(7), canon));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replay_start_whole_file_is_zero() {
    let dir = tmp_dir("replaywhole");
    let path = dir.join(segment_name(1));
    let (bytes, _) = encode_offsets(&[start(1, None), beat(1)]);
    std::fs::write(&path, &bytes).unwrap();
    let mut src = LogSource::open_file(&path, 1 << 20).unwrap();
    assert_eq!(src.replay_start().unwrap().offset, 0);
    drain(&mut src);
    assert_eq!(src.replay_start().unwrap().offset, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn position_is_the_followed_segment_and_bytes_read() {
    let dir = tmp_dir("position");
    let (bytes, _) = encode_offsets(&[start(1, None), beat(1)]);
    std::fs::write(dir.join(segment_name(1)), &bytes).unwrap();
    let mut src = LogSource::open_file(&dir.join(segment_name(1)), 1 << 20).unwrap();
    assert_eq!(src.position(), Some((1, 0)));
    drain(&mut src);
    assert_eq!(src.position(), Some((1, bytes.len() as u64)));
    let plain = dir.join("plain.log");
    std::fs::write(&plain, &bytes).unwrap();
    assert_eq!(
        LogSource::open_file(&plain, 1 << 20).unwrap().position(),
        None
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replay_start_with_zero_replay_is_first_appended_frame() {
    let dir = tmp_dir("replayzero");
    let path = dir.join(segment_name(1));
    let (bytes, offsets) = encode_offsets(&[start(1, None), beat(1), beat(2)]);
    let cut = offsets[2] as usize;
    std::fs::write(&path, &bytes[..cut]).unwrap();
    let mut src = LogSource::open_file(&path, 0).unwrap();
    assert_eq!(src.replay_start().unwrap().offset, cut as u64);
    assert!(drain(&mut src).is_empty());
    assert_eq!(src.replay_start().unwrap().offset, cut as u64);

    let mut f = OpenOptions::new().append(true).open(&path).unwrap();
    std::io::Write::write_all(&mut f, &bytes[cut..]).unwrap();
    assert_eq!(seqs(&drain(&mut src)), vec![2]);
    assert_eq!(src.replay_start().unwrap().offset, offsets[2]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn replay_start_never_names_a_segment_the_open_file_is_not() {
    use std::os::unix::fs::symlink;
    let dir = tmp_dir("replayrace");
    let (b1, _) = encode_offsets(&[start(1, None), beat(1)]);
    let (b2, _) = encode_offsets(&[start(2, None), beat(2)]);
    std::fs::write(dir.join(segment_name(1)), b1).unwrap();
    std::fs::write(dir.join(segment_name(2)), b2).unwrap();
    let link = dir.join(CURRENT_LINK);
    symlink(segment_name(1), &link).unwrap();
    let src = LogSource::open_file(&link, 0).unwrap();
    let canon_dir = std::fs::canonicalize(&dir).unwrap();
    assert_eq!(src.replay_start().unwrap().segment, Some(1));

    // The link moves to segment 2 while the open file is segment 1.
    std::fs::remove_file(&link).unwrap();
    symlink(segment_name(2), &link).unwrap();
    let SourceInner::File(fs) = &src.inner else {
        panic!()
    };
    let (seg, path) = fs.canonical();
    assert_eq!(seg, Some(1));
    assert_eq!(path, canon_dir.join(segment_name(1)));

    // A stale index that does not match the open file is never reported.
    let mut stale = FileSource {
        file: File::open(dir.join(segment_name(1))).unwrap(),
        path: link.clone(),
        file_id: fs.file_id,
        path_id: fs.path_id,
        index: Some(2),
        offset: 0,
    };
    assert_eq!(stale.canonical().0, None);
    stale.index = None;
    assert_eq!(stale.canonical().0, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn items_carry_the_segment_and_never_keep_a_stale_one_across_files() {
    let dir = tmp_dir("segment-labels");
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
    std::fs::write(dir.join(segment_name(1)), &first).unwrap();
    std::os::unix::fs::symlink(segment_name(1), &current).unwrap();
    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    assert_eq!(src.position().map(|p| p.0), Some(1));
    let items = drain_segments(&mut src);
    assert_eq!(items.len(), 3);
    assert!(items.iter().all(|(_, s)| *s == Some(1)));

    // Followed through `SegmentEnd` into a segment whose `SegmentStart` is damaged.
    std::fs::write(dir.join(segment_name(2)), headless_segment(2)).unwrap();
    let items = drain_segments(&mut src);
    // The damaged head, then the two intact heartbeats.
    assert_eq!(items.len(), 3);
    assert!(matches!(items[0].0, Item::Anomaly(Anomaly::Corrupt { .. })));
    assert!(items.iter().all(|(_, s)| *s == Some(2)));
    assert_eq!(src.position().map(|p| p.0), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_to_a_new_run_with_damaged_head_is_not_labelled_with_the_old_segment() {
    let dir = tmp_dir("segment-rotate");
    let current = dir.join(CURRENT_LINK);
    let mut enc = FrameEncoder::new(None);
    std::fs::write(
        dir.join(segment_name(4)),
        encode_all(&mut enc, &[start(4, None), beat(1)]),
    )
    .unwrap();
    std::os::unix::fs::symlink(segment_name(4), &current).unwrap();
    let mut src = LogSource::open_file(&current, 1 << 20).unwrap();
    assert!(drain_segments(&mut src).iter().all(|(_, s)| *s == Some(4)));

    // The daemon restarted: the link names segment 5 (no `SegmentEnd` in segment 4).
    std::fs::write(dir.join(segment_name(5)), headless_segment(5)).unwrap();
    std::fs::remove_file(&current).unwrap();
    std::os::unix::fs::symlink(segment_name(5), &current).unwrap();
    let items = drain_segments(&mut src);
    assert_eq!(items.len(), 3);
    assert!(matches!(items[0].0, Item::Anomaly(Anomaly::Corrupt { .. })));
    assert!(matches!(&items[1].0, Item::Frame(f) if f.seq == 1));
    assert!(matches!(&items[2].0, Item::Frame(f) if f.seq == 2));
    assert_eq!(
        items.iter().map(|(_, s)| *s).collect::<Vec<_>>(),
        [Some(5); 3]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncation_keeps_the_files_segment_for_a_damaged_head() {
    let dir = tmp_dir("segment-trunc");
    let path = dir.join(segment_name(6));
    let mut enc = FrameEncoder::new(None);
    std::fs::write(
        &path,
        encode_all(
            &mut enc,
            &[start(6, None), beat(1), beat(2), beat(3), beat(4)],
        ),
    )
    .unwrap();
    let mut src = LogSource::open_file(&path, 1 << 20).unwrap();
    drain_segments(&mut src);
    std::fs::write(&path, headless_segment(6)).unwrap();
    let items = drain_segments(&mut src);
    assert_eq!(items.len(), 3);
    assert!(matches!(items[0].0, Item::Anomaly(Anomaly::Corrupt { .. })));
    assert!(items.iter().all(|(_, s)| *s == Some(6)));
    let _ = std::fs::remove_dir_all(&dir);
}
