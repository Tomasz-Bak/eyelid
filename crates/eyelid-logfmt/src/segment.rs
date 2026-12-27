//! Segment file naming, listing and tail inspection (plan sections 3 and 6.3a).

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use crate::decoder::{Anomaly, Step, StreamDecoder};

const PREFIX: &str = "eyelidd-";
const SUFFIX: &str = ".elog";
const DIGITS: usize = 10;

/// First window `tail_link` reads from the end of the file.
const TAIL_WINDOW: u64 = 1 << 20;

/// File name of segment `index`: `eyelidd-0000000042.elog`.
pub fn segment_name(index: u64) -> String {
    format!("{PREFIX}{index:0DIGITS$}{SUFFIX}")
}

/// Inverse of [`segment_name`]; `None` for any other name.
pub fn parse_segment_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    if digits.len() != DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Regular files in `dir` named like segments, sorted by ascending index. Other entries
/// (including symlinks such as `current.elog`) are ignored.
pub fn list_segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name.to_str().and_then(parse_segment_name) else {
            continue;
        };
        if entry.file_type()?.is_file() {
            out.push((index, entry.path()));
        }
    }
    out.sort_by_key(|(i, _)| *i);
    Ok(out)
}

/// The last whole frame of a segment file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailLink {
    pub link: [u8; 16],
    pub seq: u64,
    pub last_ts: u64,
    /// The file ends in a torn frame after this one.
    pub truncated: bool,
}

/// Finds the last whole frame of `file` by decoding a window at its end. The window starts
/// at 1 MiB and doubles until a frame is found or the whole file was scanned. `None` means
/// the file holds no valid frame.
pub fn tail_link(file: &File) -> io::Result<Option<TailLink>> {
    let len = file.metadata()?.len();
    let mut window = TAIL_WINDOW;
    loop {
        let w = window.min(len);
        if w == 0 {
            return Ok(None);
        }
        let start = len - w;
        let mut buf = vec![0u8; w as usize];
        file.read_exact_at(&mut buf, start)?;
        if let Some(t) = scan_tail(&buf, start == 0) {
            return Ok(Some(t));
        }
        if start == 0 {
            return Ok(None);
        }
        window = window.saturating_mul(2);
    }
}

fn scan_tail(buf: &[u8], anchored: bool) -> Option<TailLink> {
    let mut dec = if anchored {
        StreamDecoder::new()
    } else {
        StreamDecoder::new_unanchored()
    };
    let mut pos = 0usize;
    let mut last: Option<TailLink> = None;
    let mut truncated = false;
    while pos < buf.len() {
        match dec.next(&buf[pos..], true) {
            Step::NeedMore => break,
            Step::Frame { frame, consumed } => {
                last = Some(TailLink {
                    link: frame.link,
                    seq: frame.seq,
                    last_ts: frame.body.timestamp_ns(),
                    truncated: false,
                });
                truncated = false;
                pos += consumed;
            }
            // Anomalies of a frame (chain break, seq gap) come first with zero length; the
            // frame itself follows, so only `NeedMore` or the end of the buffer stops the scan.
            Step::Anomaly { anomaly, consumed } => {
                truncated = matches!(anomaly, Anomaly::TruncatedTail { .. });
                pos += consumed;
            }
        }
    }
    last.map(|mut t| {
        t.truncated = truncated;
        t
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::{Body, Notice, NoticeLevel, SegmentStart};
    use crate::encoder::FrameEncoder;

    fn tmpdir(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("eyelid-logfmt-seg-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn notice(i: u64) -> Body {
        Body::Notice(Notice {
            timestamp_ns: 1000 + i,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: format!("notice number {i}"),
        })
    }

    /// Encodes `n` notices; returns the bytes and the offset where the last frame starts,
    /// with the encoder state after the last frame.
    fn frames(n: u64) -> (Vec<u8>, usize, ([u8; 16], u64)) {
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
            out.extend_from_slice(enc.encode(&notice(i)));
        }
        let st = enc.state();
        (out, last_start, st)
    }

    #[test]
    fn name_round_trip_and_rejects() {
        assert_eq!(segment_name(42), "eyelidd-0000000042.elog");
        for i in [0, 1, 42, 9_999_999_999] {
            assert_eq!(parse_segment_name(&segment_name(i)), Some(i));
        }
        for bad in [
            "eyelidd-12.elog",
            "eyelidd-00000000042.elog",
            "eyelidd-000000004x.elog",
            "eyelidd-+000000042.elog",
            "eyelidd-0000000042.elog.tmp",
            "xeyelidd-0000000042.elog",
            "eyelid-0000000042.elog",
            "eyelidd-0000000042.log",
            "current.elog",
            "x.elog",
            "",
        ] {
            assert_eq!(parse_segment_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn list_segments_sorts_and_ignores() {
        let d = tmpdir("list");
        for i in [7u64, 2, 30] {
            std::fs::write(d.join(segment_name(i)), b"").unwrap();
        }
        for other in ["eyelidd-12.elog", "x.elog", "notes.txt"] {
            std::fs::write(d.join(other), b"").unwrap();
        }
        std::fs::create_dir(d.join(segment_name(5))).unwrap();
        std::os::unix::fs::symlink(segment_name(30), d.join("current.elog")).unwrap();
        std::os::unix::fs::symlink(segment_name(30), d.join(segment_name(9))).unwrap();
        let got: Vec<u64> = list_segments(&d)
            .unwrap()
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        assert_eq!(got, vec![2, 7, 30]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn tail_of(bytes: &[u8], tag: &str) -> Option<TailLink> {
        let d = tmpdir(tag);
        let p = d.join("f.elog");
        std::fs::write(&p, bytes).unwrap();
        let r = tail_link(&File::open(&p).unwrap()).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        r
    }

    #[test]
    fn tail_link_clean_file() {
        let (bytes, _, (link, seq)) = frames(10);
        let t = tail_of(&bytes, "clean").unwrap();
        assert_eq!(t.link, link);
        assert_eq!(t.seq, seq);
        assert_eq!(t.last_ts, 1009);
        assert!(!t.truncated);
        assert_eq!(tail_of(b"", "empty"), None);
    }

    #[test]
    fn tail_link_sees_the_last_frame_past_a_chain_break() {
        // Corrupt the 5th notice's last message byte: its link no longer matches, which the
        // decoder reports as a zero-length anomaly before that frame.
        let (mut bytes, _, (link, seq)) = frames(10);
        let at = frames(5).0.len() - crate::frame::LINK_LEN - 1;
        bytes[at] ^= 1;
        let t = tail_of(&bytes, "chainbreak").unwrap();
        assert_eq!(t.link, link);
        assert_eq!(t.seq, seq);
        assert_eq!(t.last_ts, 1009);
        assert!(!t.truncated);
    }

    #[test]
    fn tail_link_cut_mid_frame() {
        let (bytes, last_start, _) = frames(10);
        let (prev_bytes, _, (link, seq)) = frames(9);
        assert_eq!(prev_bytes.len(), last_start);
        let cut = &bytes[..last_start + 20];
        let t = tail_of(cut, "cut").unwrap();
        assert!(t.truncated);
        assert_eq!(t.link, link);
        assert_eq!(t.seq, seq);
        assert_eq!(t.last_ts, 1008);
    }

    #[test]
    fn tail_link_widens_past_garbage() {
        let (mut bytes, _, (link, seq)) = frames(20);
        // Garbage without a magic byte pair, longer than the first window.
        bytes.extend(std::iter::repeat_n(
            0x55u8,
            TAIL_WINDOW as usize + 200 * 1024,
        ));
        let t = tail_of(&bytes, "garbage").unwrap();
        assert_eq!(t.link, link);
        assert_eq!(t.seq, seq);
        assert_eq!(tail_of(&vec![0x55u8; 4096], "nogarbage"), None);
    }
}
