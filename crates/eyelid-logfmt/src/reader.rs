//! Blocking reader adapter over [`StreamDecoder`] (plan section 5.4).

use std::io::{self, ErrorKind, Read};

use crate::body::Body;
use crate::decoder::{Anomaly, Frame, Step, StreamDecoder};

/// Bytes requested per read.
const CHUNK: usize = 64 * 1024;

/// One decoded item.
#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Frame(Frame),
    Anomaly(Anomaly),
}

/// Follows which segment the items being read belong to: starts from the segment the reader
/// was opened in (`None` when unknown, e.g. stdin) and switches on each `SegmentStart` frame.
/// Observe an item before building a notification from it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SegmentTracker {
    current: Option<u64>,
}

impl SegmentTracker {
    pub fn new(initial: Option<u64>) -> Self {
        Self { current: initial }
    }

    pub fn observe(&mut self, item: &Item) {
        if let Item::Frame(Frame {
            body: Body::SegmentStart(s),
            ..
        }) = item
        {
            self.current = Some(s.segment);
        }
    }

    /// The segment of the last observed position, `None` when not known yet.
    pub fn current(&self) -> Option<u64> {
        self.current
    }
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
mod tests;
