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
    PageUp,
    PageDown,
    Home,
    End,
    CtrlC,
}

/// Decodes a complete input buffer, resolving any trailing partial sequence as typed.
#[cfg(test)]
pub fn decode(buf: &[u8]) -> Vec<Key> {
    decode_partial(buf, true).0
}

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
                } else if buf[i + 1] == b'[' {
                    // CSI sequence
                    let rest = &buf[i..];
                    if rest.starts_with(b"\x1b[Z") {
                        keys.push(Key::BackTab);
                        i += 3;
                    } else if rest.starts_with(b"\x1b[A") {
                        keys.push(Key::Up);
                        i += 3;
                    } else if rest.starts_with(b"\x1b[B") {
                        keys.push(Key::Down);
                        i += 3;
                    } else if rest.starts_with(b"\x1b[5~") {
                        keys.push(Key::PageUp);
                        i += 4;
                    } else if rest.starts_with(b"\x1b[6~") {
                        keys.push(Key::PageDown);
                        i += 4;
                    } else if rest.starts_with(b"\x1b[H") {
                        keys.push(Key::Home);
                        i += 3;
                    } else if rest.starts_with(b"\x1b[1~") || rest.starts_with(b"\x1b[7~") {
                        keys.push(Key::Home);
                        i += 4;
                    } else if rest.starts_with(b"\x1b[F") {
                        keys.push(Key::End);
                        i += 3;
                    } else if rest.starts_with(b"\x1b[4~") || rest.starts_with(b"\x1b[8~") {
                        keys.push(Key::End);
                        i += 4;
                    } else {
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
                    }
                } else if buf[i + 1] == b'O' {
                    // SS3 sequence
                    let rest = &buf[i..];
                    if rest.starts_with(b"\x1bOA") {
                        keys.push(Key::Up);
                        i += 3;
                    } else if rest.starts_with(b"\x1bOB") {
                        keys.push(Key::Down);
                        i += 3;
                    } else if rest.starts_with(b"\x1bOH") {
                        keys.push(Key::Home);
                        i += 3;
                    } else if rest.starts_with(b"\x1bOF") {
                        keys.push(Key::End);
                        i += 3;
                    } else {
                        // Any other ESC O x: skip it.
                        if i + 2 < buf.len() {
                            i += 3;
                        } else if !flush {
                            break; // incomplete ESC O
                        } else {
                            i = buf.len();
                        }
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
                            let s = std::str::from_utf8(&chunk[..valid]).expect("valid UTF-8 prefix");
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
        debug_assert!(i > prev, "decode must consume at least one byte per iteration");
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
mod tests {
    use super::*;

    #[test]
    fn test_decode_navigation_sequences() {
        assert_eq!(decode(b"\x1b[Z"), vec![Key::BackTab]);
        assert_eq!(decode(b"\x1b[A"), vec![Key::Up]);
        assert_eq!(decode(b"\x1bOA"), vec![Key::Up]);
        assert_eq!(decode(b"\x1b[B"), vec![Key::Down]);
        assert_eq!(decode(b"\x1bOB"), vec![Key::Down]);
        assert_eq!(decode(b"\x1b[5~"), vec![Key::PageUp]);
        assert_eq!(decode(b"\x1b[6~"), vec![Key::PageDown]);
        assert_eq!(decode(b"\x1b[H"), vec![Key::Home]);
        assert_eq!(decode(b"\x1bOH"), vec![Key::Home]);
        assert_eq!(decode(b"\x1b[1~"), vec![Key::Home]);
        assert_eq!(decode(b"\x1b[7~"), vec![Key::Home]);
        assert_eq!(decode(b"\x1b[F"), vec![Key::End]);
        assert_eq!(decode(b"\x1bOF"), vec![Key::End]);
        assert_eq!(decode(b"\x1b[4~"), vec![Key::End]);
        assert_eq!(decode(b"\x1b[8~"), vec![Key::End]);
    }

    #[test]
    fn test_decode_lone_esc_and_mixed_buffer() {
        assert_eq!(decode(b"\x1b"), vec![Key::Esc]);
        assert_eq!(
            decode(b"j\x1b[Bq"),
            vec![Key::Char('j'), Key::Down, Key::Char('q')]
        );
        assert_eq!(decode(b"\x1bx"), vec![Key::Esc, Key::Char('x')]);
    }

    #[test]
    fn test_decode_control_bytes() {
        assert_eq!(
            decode(b"\x03\r\x7f\t\x01"),
            vec![Key::CtrlC, Key::Enter, Key::Backspace, Key::Tab]
        );
        assert_eq!(decode(b"\n\x08"), vec![Key::Enter, Key::Backspace]);
    }

    #[test]
    fn test_decode_utf8_and_unknown_csi() {
        assert_eq!(
            decode("é\x1b[99;5uz".as_bytes()),
            vec![Key::Char('é'), Key::Char('z')]
        );
    }

    #[test]
    fn test_decode_unknown_csi_skips_parameters() {
        assert_eq!(decode(b"\x1b[99;5uz"), vec![Key::Char('z')]);
        assert_eq!(decode(b"\x1b[123m"), vec![]);
        assert_eq!(decode(b"\x1b[123ma"), vec![Key::Char('a')]);
        assert_eq!(decode(b"a\x1b[999z"), vec![Key::Char('a')]);
    }

    #[test]
    fn test_decode_unknown_csi_nonzero_offset() {
        assert_eq!(decode(b"a\x1b[999z"), vec![Key::Char('a')]);
    }

    #[test]
    fn test_decode_truncated_csi_sequence() {
        assert_eq!(decode(b"\x1b[12"), vec![]);
        assert_eq!(decode(b"a\x1b[?25"), vec![Key::Char('a')]);
    }

    #[test]
    fn test_decode_unknown_ss3_sequence() {
        assert_eq!(decode(b"\x1bOXa"), vec![Key::Char('a')]);
        assert_eq!(decode(b"z\x1bOYb"), vec![Key::Char('z'), Key::Char('b')]);
        assert_eq!(decode(b"\x1bO"), vec![]);
        assert_eq!(decode(b"c\x1bO"), vec![Key::Char('c')]);
        assert_eq!(decode(b"a\x1bOA"), vec![Key::Char('a'), Key::Up]);
        assert_eq!(decode(b"a\x1bOZ"), vec![Key::Char('a')]);
        assert_eq!(
            decode(b"abcd\x1bOZe"),
            vec![
                Key::Char('a'),
                Key::Char('b'),
                Key::Char('c'),
                Key::Char('d'),
                Key::Char('e'),
            ]
        );
    }

    #[test]
    fn test_decode_unknown_ss3_nonzero_offset() {
        assert_eq!(
            decode(b"xy\x1bOB\t"),
            vec![Key::Char('x'), Key::Char('y'), Key::Down, Key::Tab]
        );
        assert_eq!(
            decode(b"k\x1bOHend"),
            vec![Key::Char('k'), Key::Home, Key::Char('e'), Key::Char('n'), Key::Char('d')]
        );
    }

    #[test]
    fn test_decode_space_character() {
        assert_eq!(decode(b" "), vec![Key::Char(' ')]);
        assert_eq!(decode(b"a b"), vec![Key::Char('a'), Key::Char(' '), Key::Char('b')]);
    }
    #[test]
    fn test_decode_invalid_utf8_recovery() {
        assert_eq!(
            decode(b"\xc3\xa9\xffz"),
            vec![Key::Char('é'), Key::Char('z')]
        );
        assert_eq!(decode(b"\xffa"), vec![Key::Char('a')]);
        assert_eq!(decode(b"x\xffy"), vec![Key::Char('x'), Key::Char('y')]);
    }

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn test_decode_partial_leaves_trailing_partial_sequences_unconsumed() {
        assert_eq!(decode_partial(b"ab\x1b", false), (vec![Key::Char('a'), Key::Char('b')], 2));
        assert_eq!(decode_partial(b"\x1b[", false), (vec![], 0));
        assert_eq!(decode_partial(b"x\x1b[1;5", false), (vec![Key::Char('x')], 1));
        assert_eq!(decode_partial(b"\x1bO", false), (vec![], 0));
        assert_eq!(decode_partial(b"a\xc3", false), (vec![Key::Char('a')], 1));
        // Complete sequences and complete characters are consumed fully.
        assert_eq!(decode_partial(b"\x1b[Aq", false), (vec![Key::Up, Key::Char('q')], 4));
        assert_eq!(decode_partial("é".as_bytes(), false), (vec![Key::Char('é')], 2));
        // flush resolves what would otherwise be held.
        assert_eq!(decode_partial(b"ab\x1b", true), (vec![Key::Char('a'), Key::Char('b'), Key::Esc], 3));
    }

    #[test]
    fn test_truncated_multibyte_before_control_byte_is_not_held() {
        // The incomplete char is followed by more input, so waiting would not help.
        let (keys, used) = decode_partial(b"\xc3\x1b[A", false);
        assert_eq!(keys, vec![Key::Up]);
        assert_eq!(used, 4);
    }

    #[test]
    fn test_reader_reassembles_split_arrow_without_spurious_esc() {
        let t = Instant::now();
        let mut r = KeyReader::default();
        assert_eq!(r.feed(b"\x1b", t), vec![]);
        assert!(r.flush_in(t).is_some());
        assert_eq!(r.feed(b"[A", at(t, 5)), vec![Key::Up]);
        assert_eq!(r.flush_in(at(t, 5)), None);
    }

    #[test]
    fn test_reader_reassembles_split_page_down_ss3_and_utf8() {
        let t = Instant::now();
        let mut r = KeyReader::default();
        assert_eq!(r.feed(b"\x1b[6", t), vec![]);
        assert_eq!(r.feed(b"~", at(t, 1)), vec![Key::PageDown]);
        assert_eq!(r.feed(b"\x1bO", at(t, 2)), vec![]);
        assert_eq!(r.feed(b"A", at(t, 3)), vec![Key::Up]);
        assert_eq!(r.feed(b"\xc3", at(t, 4)), vec![]);
        assert_eq!(r.feed(b"\xa9", at(t, 5)), vec![Key::Char('é')]);
    }

    #[test]
    fn test_reader_lone_esc_resolves_only_after_timeout() {
        let t = Instant::now();
        let mut r = KeyReader::default();
        assert_eq!(r.feed(b"\x1b", t), vec![]);
        assert_eq!(r.flush_in(t), Some(ESC_TIMEOUT));
        // Idle wake-up before the deadline keeps holding.
        assert_eq!(r.feed(b"", at(t, 10)), vec![]);
        assert_eq!(r.flush_in(at(t, 10)), Some(ESC_TIMEOUT - Duration::from_millis(10)));
        // Deadline reached with no new input: it was a real Esc press.
        assert_eq!(r.feed(b"", t + ESC_TIMEOUT), vec![Key::Esc]);
        assert_eq!(r.flush_in(t + ESC_TIMEOUT), None);
    }

    #[test]
    fn test_reader_incomplete_csi_is_dropped_after_timeout_and_new_bytes_restart_deadline() {
        let t = Instant::now();
        let mut r = KeyReader::default();
        assert_eq!(r.feed(b"\x1b[", t), vec![]);
        // More bytes (still no final byte) restart the wait instead of flushing.
        assert_eq!(r.feed(b"1;", at(t, 40)), vec![]);
        assert_eq!(r.flush_in(at(t, 40)), Some(ESC_TIMEOUT));
        assert_eq!(r.feed(b"", at(t, 40) + ESC_TIMEOUT), vec![]);
        assert_eq!(r.flush_in(at(t, 40) + ESC_TIMEOUT), None, "garbage sequence discarded");
    }

    #[test]
    fn test_reader_key_before_trailing_esc_is_emitted_immediately() {
        let t = Instant::now();
        let mut r = KeyReader::default();
        assert_eq!(r.feed(b"j\x1b", t), vec![Key::Char('j')]);
        assert!(r.flush_in(t).is_some());
    }
}
