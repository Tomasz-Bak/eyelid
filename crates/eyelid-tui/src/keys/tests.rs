use super::*;

fn dec(b: &[u8]) -> Vec<Key> {
    decode_partial(b, true).0
}

#[test]
fn plain_and_control_bytes() {
    assert_eq!(
        dec(b"aZ/"),
        vec![Key::Char('a'), Key::Char('Z'), Key::Char('/')]
    );
    assert_eq!(dec(b"\r\n"), vec![Key::Enter, Key::Enter]);
    assert_eq!(dec(&[0x7f, 0x08]), vec![Key::Backspace, Key::Backspace]);
    assert_eq!(dec(b"\t"), vec![Key::Tab]);
    assert_eq!(dec(&[0x03]), vec![Key::CtrlC]);
    // Other control bytes are dropped without disturbing neighbours.
    assert_eq!(
        dec(&[b'a', 0x01, 0x00, 0x1a, b'b']),
        vec![Key::Char('a'), Key::Char('b')]
    );
    assert_eq!(dec(b""), Vec::<Key>::new());
}

#[test]
fn every_known_escape_sequence_maps() {
    let table: [(&[u8], Key); 20] = [
        (b"\x1b[A", Key::Up),
        (b"\x1bOA", Key::Up),
        (b"\x1b[B", Key::Down),
        (b"\x1bOB", Key::Down),
        (b"\x1b[C", Key::Right),
        (b"\x1bOC", Key::Right),
        (b"\x1b[D", Key::Left),
        (b"\x1bOD", Key::Left),
        (b"\x1b[3~", Key::Delete),
        (b"\x1b[5~", Key::PageUp),
        (b"\x1b[6~", Key::PageDown),
        (b"\x1b[1~", Key::Home),
        (b"\x1b[7~", Key::Home),
        (b"\x1b[H", Key::Home),
        (b"\x1bOH", Key::Home),
        (b"\x1b[4~", Key::End),
        (b"\x1b[8~", Key::End),
        (b"\x1b[F", Key::End),
        (b"\x1bOF", Key::End),
        (b"\x1b[Z", Key::BackTab),
    ];
    for (seq, key) in table {
        assert_eq!(
            decode_partial(seq, false),
            (vec![key], seq.len()),
            "{seq:?}"
        );
    }
}

#[test]
fn sequence_followed_by_text() {
    assert_eq!(
        dec(b"\x1b[Aj\x1b[B"),
        vec![Key::Up, Key::Char('j'), Key::Down]
    );
}

#[test]
fn unknown_csi_sequences_are_skipped_whole() {
    // F5 (ESC [ 1 5 ~), a modified arrow with parameters, and a mouse-ish sequence.
    assert_eq!(dec(b"\x1b[15~x"), vec![Key::Char('x')]);
    assert_eq!(dec(b"\x1b[1;5Cx"), vec![Key::Char('x')]);
    assert_eq!(dec(b"\x1b[<0;10;5Mx"), vec![Key::Char('x')]);
    // Unknown SS3 sequence.
    assert_eq!(dec(b"\x1bOPx"), vec![Key::Char('x')]);
}

#[test]
fn esc_handling() {
    assert_eq!(dec(b"\x1b"), vec![Key::Esc]);
    assert_eq!(decode_partial(b"\x1b", false), (vec![], 0));
    // ESC followed by an ordinary byte: Esc then that byte.
    assert_eq!(dec(b"\x1bq"), vec![Key::Esc, Key::Char('q')]);
    assert_eq!(dec(b"\x1b\x1b"), vec![Key::Esc, Key::Esc]);
}

#[test]
fn partial_sequences_wait_unless_flushed() {
    for partial in [&b"\x1b["[..], b"\x1b[1", b"\x1b[1;", b"\x1bO"] {
        assert_eq!(decode_partial(partial, false), (vec![], 0), "{partial:?}");
        assert_eq!(
            decode_partial(partial, true),
            (vec![], partial.len()),
            "{partial:?}"
        );
    }
    assert_eq!(decode_partial(b"a\x1b", false), (vec![Key::Char('a')], 1));
    // Flushing an incomplete CSI drops it; it is never typed as characters.
    assert_eq!(dec(b"\x1b[1;"), Vec::<Key>::new());
    assert_eq!(dec(b"\x1bO"), Vec::<Key>::new());
}

#[test]
fn utf8_multibyte_characters() {
    assert_eq!(
        dec("é日🙂".as_bytes()),
        vec![Key::Char('é'), Key::Char('日'), Key::Char('🙂')]
    );
    let snow = "☃".as_bytes();
    // Truncated multi-byte character waits for the rest, unless flushed.
    assert_eq!(decode_partial(&snow[..2], false), (vec![], 0));
    assert_eq!(
        decode_partial(b"a\xe2\x98", false),
        (vec![Key::Char('a')], 1)
    );
    assert_eq!(decode_partial(&snow[..2], true), (vec![], 2));
}

#[test]
fn invalid_utf8_is_skipped_byte_by_byte() {
    assert_eq!(dec(b"a\xffb"), vec![Key::Char('a'), Key::Char('b')]);
    assert_eq!(dec(b"\xc3("), vec![Key::Char('(')]);
    // A bad lead byte mid-buffer (not at the end) is skipped, not held back.
    let (keys, used) = decode_partial(b"\xe2\x98x", false);
    assert_eq!((keys, used), (vec![Key::Char('x')], 3));
}

#[test]
fn reader_reassembles_split_sequence() {
    let mut r = KeyReader::default();
    let t0 = Instant::now();
    assert_eq!(r.feed(b"\x1b", t0), vec![]);
    assert_eq!(r.flush_in(t0), Some(ESC_TIMEOUT));
    assert_eq!(r.feed(b"[", t0), vec![]);
    assert_eq!(r.feed(b"A", t0), vec![Key::Up]);
    assert_eq!(r.flush_in(t0), None);
}

#[test]
fn reader_reassembles_split_utf8() {
    let mut r = KeyReader::default();
    let t0 = Instant::now();
    let b = "日".as_bytes();
    assert_eq!(r.feed(&b[..1], t0), vec![]);
    assert_eq!(r.feed(&b[1..], t0), vec![Key::Char('日')]);
}

#[test]
fn lone_esc_flushes_only_after_timeout() {
    let mut r = KeyReader::default();
    let t0 = Instant::now();
    assert_eq!(r.feed(b"\x1b", t0), vec![]);
    assert_eq!(r.flush_in(t0), Some(ESC_TIMEOUT));
    // Idle poll before the deadline keeps holding.
    assert_eq!(r.feed(b"", t0 + ESC_TIMEOUT / 2), vec![]);
    assert_eq!(r.flush_in(t0 + ESC_TIMEOUT / 2), Some(ESC_TIMEOUT / 2));
    // At the deadline the ESC is a real Esc key.
    assert_eq!(r.feed(b"", t0 + ESC_TIMEOUT), vec![Key::Esc]);
    assert_eq!(r.flush_in(t0 + ESC_TIMEOUT), None);
}

#[test]
fn new_input_restarts_the_timeout_and_flush_in_saturates() {
    let mut r = KeyReader::default();
    let t0 = Instant::now();
    r.feed(b"\x1b", t0);
    let t1 = t0 + ESC_TIMEOUT / 2;
    assert_eq!(r.feed(b"[", t1), vec![]);
    assert_eq!(r.flush_in(t1), Some(ESC_TIMEOUT));
    // Past the deadline flush_in is zero rather than panicking.
    assert_eq!(r.flush_in(t1 + ESC_TIMEOUT * 2), Some(Duration::ZERO));
    assert_eq!(r.feed(b"", t1 + ESC_TIMEOUT), vec![]);
    assert_eq!(r.flush_in(t1 + ESC_TIMEOUT), None);
}

#[test]
fn reader_without_pending_has_no_deadline() {
    let mut r = KeyReader::default();
    let t0 = Instant::now();
    assert_eq!(r.feed(b"ab", t0), vec![Key::Char('a'), Key::Char('b')]);
    assert_eq!(r.flush_in(t0), None);
    assert_eq!(r.feed(b"", t0 + ESC_TIMEOUT), vec![]);
}
