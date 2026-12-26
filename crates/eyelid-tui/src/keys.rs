#![forbid(unsafe_code)]
//! Terminal key decoding.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Backspace,
    Tab,
    BackTab,
    Up,
    Down,
    Left,
    Right,
    Delete,
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
}

/// Complete `ESC [` and `ESC O` sequences that map to a key; any other sequence is skipped.
const SEQUENCES: [(&[u8], Key); 20] = [
    (b"\x1b[Z", Key::BackTab),
    (b"\x1b[A", Key::Up),
    (b"\x1b[B", Key::Down),
    (b"\x1b[C", Key::Right),
    (b"\x1b[D", Key::Left),
    (b"\x1b[3~", Key::Delete),
    (b"\x1b[5~", Key::PageUp),
    (b"\x1b[6~", Key::PageDown),
    (b"\x1b[H", Key::Home),
    (b"\x1b[1~", Key::Home),
    (b"\x1b[7~", Key::Home),
    (b"\x1b[F", Key::End),
    (b"\x1b[4~", Key::End),
    (b"\x1b[8~", Key::End),
    (b"\x1bOA", Key::Up),
    (b"\x1bOB", Key::Down),
    (b"\x1bOC", Key::Right),
    (b"\x1bOD", Key::Left),
    (b"\x1bOH", Key::Home),
    (b"\x1bOF", Key::End),
];

/// Decodes as many keys as `buf` completes and returns them with the number of bytes consumed.
///
/// With `flush == false` a trailing partial sequence is left unconsumed so the caller can
/// prepend it to the next read; with `flush == true` it is resolved immediately.
pub fn decode_partial(buf: &[u8], flush: bool) -> (Vec<Key>, usize) {
    let mut keys = Vec::new();
    let mut i = 0;

    while i < buf.len() {
        let prev = i;
        match buf[i] {
            0x03 => {
                keys.push(Key::CtrlC);
                i += 1;
            }
            b'\r' | b'\n' => {
                keys.push(Key::Enter);
                i += 1;
            }
            0x7f | 0x08 => {
                keys.push(Key::Backspace);
                i += 1;
            }
            b'\t' => {
                keys.push(Key::Tab);
                i += 1;
            }
            0x1b => {
                if i + 1 == buf.len() {
                    if !flush {
                        break; // a lone ESC may be the start of a sequence split across reads
                    }
                    keys.push(Key::Esc);
                    i += 1;
                } else if buf[i + 1] == b'[' || buf[i + 1] == b'O' {
                    let rest = &buf[i..];
                    if let Some((seq, key)) =
                        SEQUENCES.iter().find(|(seq, _)| rest.starts_with(seq))
                    {
                        keys.push(*key);
                        i += seq.len();
                    } else if buf[i + 1] == b'[' {
                        // Any other ESC [ sequence: skip it through its final byte in 0x40..=0x7e, and ignore it.
                        let mut j = i + 2;
                        while j < buf.len() && !(0x40..=0x7e).contains(&buf[j]) {
                            j += 1;
                        }
                        if j < buf.len() {
                            i = j + 1;
                        } else if !flush {
                            break; // no final byte yet: the sequence continues in the next read
                        } else {
                            i = buf.len();
                        }
                    } else if i + 2 < buf.len() {
                        i += 3; // any other ESC O x: skip it
                    } else if !flush {
                        break; // incomplete ESC O
                    } else {
                        i = buf.len();
                    }
                } else {
                    // ESC followed by a byte other than '[' or 'O': Esc
                    keys.push(Key::Esc);
                    i += 1;
                }
            }
            b if b < 0x20 => {
                // Other bytes < 0x20: ignored
                i += 1;
            }
            _ => {
                // Scan non-control run: bytes >= 0x20 and != 0x7f
                let start = i;
                let mut end = i;
                while end < buf.len() && buf[end] >= 0x20 && buf[end] != 0x7f {
                    end += 1;
                }
                let chunk = &buf[start..end];
                match std::str::from_utf8(chunk) {
                    Ok(s) => {
                        for c in s.chars() {
                            keys.push(Key::Char(c));
                        }
                        i = end;
                    }
                    Err(e) => {
                        let valid = e.valid_up_to();
                        if valid > 0 {
                            let s =
                                std::str::from_utf8(&chunk[..valid]).expect("valid UTF-8 prefix");
                            for c in s.chars() {
                                keys.push(Key::Char(c));
                            }
                            i += valid;
                        } else if e.error_len().is_none() && end == buf.len() && !flush {
                            break; // multi-byte character truncated by the end of the read
                        } else {
                            // Invalid byte, advance 1 byte
                            i += 1;
                        }
                    }
                }
            }
        }
        debug_assert!(
            i > prev,
            "decode must consume at least one byte per iteration"
        );
    }

    (keys, i)
}

/// How long a trailing partial escape sequence (a lone ESC, `ESC [`, `ESC O`, or a truncated
/// multi-byte character) is held back waiting for the rest before it is taken as typed.
/// A genuine Esc key press is therefore delayed by this much.
pub const ESC_TIMEOUT: Duration = Duration::from_millis(50);

/// Stateful decoder: reassembles escape sequences and characters split across `read`s.
#[derive(Default)]
pub struct KeyReader {
    pending: Vec<u8>,
    deadline: Option<Instant>,
}

impl KeyReader {
    /// Feeds newly read bytes (possibly none) and returns the keys completed so far. A trailing
    /// partial sequence stays pending until more bytes arrive or [`ESC_TIMEOUT`] passes with no
    /// new input, then it is resolved as [`decode`] would (a lone ESC becomes [`Key::Esc`]).
    pub fn feed(&mut self, new: &[u8], now: Instant) -> Vec<Key> {
        self.pending.extend_from_slice(new);
        let flush = new.is_empty() && self.deadline.is_some_and(|d| now >= d);
        let (keys, used) = decode_partial(&self.pending, flush);
        self.pending.drain(..used);
        self.deadline = if self.pending.is_empty() {
            None
        } else if !new.is_empty() || self.deadline.is_none() {
            Some(now + ESC_TIMEOUT)
        } else {
            self.deadline
        };
        keys
    }

    /// Time left before the held-back partial sequence must be flushed, if there is one.
    pub fn flush_in(&self, now: Instant) -> Option<Duration> {
        self.deadline.map(|d| d.saturating_duration_since(now))
    }
}

#[cfg(test)]
mod tests;
