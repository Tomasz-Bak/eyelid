use super::*;
use crate::body::{Body, Heartbeat, SegmentStart};
use crate::encoder::FrameEncoder;

/// Hands out at most `.1` bytes per read.
struct Chunked<'a>(&'a [u8], usize);

impl Read for Chunked<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.0.len().min(self.1).min(out.len());
        out[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

fn heartbeats(range: std::ops::Range<u64>, enc: &mut FrameEncoder) -> Vec<u8> {
    let mut buf = Vec::new();
    for i in range {
        buf.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 2 + i,
            beat: i,
        })));
    }
    buf
}

fn start(enc: &mut FrameEncoder) -> Vec<u8> {
    enc.encode(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1,
        segment: 0,
        prev: None,
        prev_unreadable: false,
    }))
    .to_vec()
}

fn skipped(items: &[Item]) -> Vec<u64> {
    items
        .iter()
        .filter_map(|i| match i {
            Item::Anomaly(Anomaly::Corrupt { skipped, .. }) => Some(*skipped),
            _ => None,
        })
        .collect()
}

#[test]
fn garbage_is_chunking_independent_and_exactly_counted() {
    let mut enc = FrameEncoder::new(None);
    let mut buf = start(&mut enc);
    buf.extend(heartbeats(0..5, &mut enc));
    // 52 bytes of garbage with a lone magic byte, a bogus header and a trailing E7.
    let mut garbage = vec![0x11u8; 52];
    garbage[3] = 0xE7;
    garbage[10..13].copy_from_slice(&[0xE7, 0x1D, 0x09]);
    garbage[51] = 0xE7;
    buf.extend_from_slice(&garbage);
    buf.extend(heartbeats(5..12, &mut enc));
    // A second, shorter burst and a torn tail.
    buf.extend_from_slice(&[0x00; 5]);
    buf.extend(heartbeats(12..15, &mut enc));
    buf.extend_from_slice(&[0xE7, 0x1D, 0x01]);

    let whole = collect(Chunked(&buf, usize::MAX));
    assert_eq!(skipped(&whole), vec![52, 5]);
    for n in [1, 7, 4093] {
        assert_eq!(collect(Chunked(&buf, n)), whole, "chunk size {n}");
    }
}

#[test]
fn garbage_longer_than_a_frame_is_chunk_independent() {
    let mut enc = FrameEncoder::new(None);
    let mut buf = start(&mut enc);
    buf.extend(heartbeats(0..3, &mut enc));
    let gap = crate::frame::MAX_FRAME + 4424;
    buf.resize(buf.len() + gap, 0);
    buf.extend(heartbeats(3..6, &mut enc));

    let whole = collect(Chunked(&buf, usize::MAX));
    assert_eq!(skipped(&whole), vec![crate::frame::MAX_FRAME as u64, 4424]);
    for n in [4093, 30_011] {
        assert_eq!(collect(Chunked(&buf, n)), whole, "chunk size {n}");
    }
}

fn stream() -> Vec<u8> {
    let mut enc = FrameEncoder::new(None);
    let mut buf = enc
        .encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1,
            segment: 0,
            prev: None,
            prev_unreadable: false,
        }))
        .to_vec();
    for i in 0..20u64 {
        buf.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 2 + i,
            beat: i,
        })));
    }
    // Garbage, a cut-off tail: exercises anomalies too.
    buf.splice(100..100, [0x01, 0x02, 0x03]);
    buf.extend_from_slice(&[0xE7, 0x1D, 0x01]);
    buf
}

fn collect(r: impl Read) -> Vec<Item> {
    FrameReader::new(r).map(Result::unwrap).collect()
}

#[test]
fn clean_stream_yields_all_frames() {
    let mut enc = FrameEncoder::new(None);
    let mut buf = enc
        .encode(&Body::SegmentStart(SegmentStart {
            timestamp_ns: 1,
            segment: 0,
            prev: None,
            prev_unreadable: false,
        }))
        .to_vec();
    for i in 0..3000u64 {
        buf.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat {
            timestamp_ns: 2 + i,
            beat: i,
        })));
    }
    let items = collect(&buf[..]);
    assert_eq!(items.len(), 3001);
    assert!(matches!(
        &items[0],
        Item::Frame(Frame {
            body: Body::SegmentStart(_),
            ..
        })
    ));
    // Every heartbeat, in order, across the 64 KiB read boundaries.
    let beats: Vec<u64> = items[1..]
        .iter()
        .map(|i| match i {
            Item::Frame(Frame {
                body: Body::Heartbeat(h),
                ..
            }) => h.beat,
            other => panic!("unexpected item {other:?}"),
        })
        .collect();
    assert_eq!(beats, (0..3000).collect::<Vec<_>>());
}

struct Failing(usize);

impl Read for Failing {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0 += 1;
        match self.0 {
            1 => Err(io::Error::from(ErrorKind::Interrupted)),
            _ => Err(io::Error::other("boom")),
        }
    }
}

#[test]
fn io_error_is_yielded_once_after_interrupt_retry() {
    let mut r = FrameReader::new(Failing(0));
    assert!(matches!(r.next(), Some(Err(e)) if e.to_string() == "boom"));
    assert!(r.next().is_none());
}

#[test]
fn decoder_is_recoverable() {
    let buf = stream();
    let mut r = FrameReader::new(&buf[..]);
    while r.next().is_some() {}
    let offset = r.into_decoder().offset();
    // Every byte is consumed: the garbage is skipped, the cut-off tail ends the stream.
    assert_eq!(offset, buf.len() as u64);
    // 21 frames were encoded; the one the garbage landed in is lost, the rest resync.
    let frames = collect(&buf[..])
        .iter()
        .filter(|i| matches!(i, Item::Frame(_)))
        .count();
    assert_eq!(frames, 20);
}
