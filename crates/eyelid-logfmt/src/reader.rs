//! Blocking reader adapter over [`StreamDecoder`] (plan section 5.4).

use std::io::{self, ErrorKind, Read};

use crate::decoder::{Anomaly, Frame, Step, StreamDecoder};

/// Bytes requested per read.
const CHUNK: usize = 64 * 1024;

/// One decoded item.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Frame(Frame),
    Anomaly(Anomaly),
}

/// Iterates the frames and anomalies of a byte stream. An I/O error is yielded once; the
/// iterator then ends.
pub struct FrameReader<R: Read> {
    inner: R,
    /// Unconsumed bytes are `buf[start..]`.
    buf: Vec<u8>,
    start: usize,
    dec: StreamDecoder,
    eof: bool,
    done: bool,
}

impl<R: Read> FrameReader<R> {
    /// Reads a whole file or stream from its beginning.
    pub fn new(r: R) -> Self {
        Self::from_decoder(r, StreamDecoder::new())
    }

    /// Reads with a configured decoder (seed, unanchored start, carried run info).
    pub fn from_decoder(r: R, dec: StreamDecoder) -> Self {
        Self {
            inner: r,
            buf: Vec::new(),
            start: 0,
            dec,
            eof: false,
            done: false,
        }
    }

    /// The decoder, to read its run seal info or reuse it for the next file.
    pub fn into_decoder(self) -> StreamDecoder {
        self.dec
    }

    /// Drops the consumed prefix and appends one chunk. Sets `eof` when the reader is drained.
    fn fill(&mut self) -> io::Result<()> {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        let old = self.buf.len();
        self.buf.resize(old + CHUNK, 0);
        loop {
            match self.inner.read(&mut self.buf[old..]) {
                Ok(n) => {
                    self.buf.truncate(old + n);
                    self.eof = n == 0;
                    return Ok(());
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => {
                    self.buf.truncate(old);
                    return Err(e);
                }
            }
        }
    }
}

impl<R: Read> Iterator for FrameReader<R> {
    type Item = io::Result<Item>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if self.done {
                return None;
            }
            match self.dec.next(&self.buf[self.start..], self.eof) {
                Step::Frame { frame, consumed } => {
                    self.start += consumed;
                    return Some(Ok(Item::Frame(frame)));
                }
                Step::Anomaly { anomaly, consumed } => {
                    self.start += consumed;
                    return Some(Ok(Item::Anomaly(anomaly)));
                }
                Step::NeedMore if self.eof => {
                    self.done = true;
                    return None;
                }
                Step::NeedMore => {
                    if let Err(e) = self.fill() {
                        self.done = true;
                        return Some(Err(e));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(skipped(&whole).iter().sum::<u64>(), gap as u64);
        assert!(skipped(&whole).len() >= 2);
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
    fn one_byte_reads_match_whole_reads() {
        let buf = stream();
        let whole = collect(&buf[..]);
        let dribbled = collect(Chunked(&buf, 1));
        assert_eq!(whole, dribbled);
        assert!(whole.iter().any(|i| matches!(i, Item::Frame(_))));
        assert!(whole.iter().any(|i| matches!(i, Item::Anomaly(_))));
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
        assert!(items.iter().all(|i| matches!(i, Item::Frame(_))));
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
        assert!(offset > 0 && offset <= buf.len() as u64);
    }
}
