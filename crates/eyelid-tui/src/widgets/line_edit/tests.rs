use super::*;

fn type_str(e: &mut LineEdit, s: &str) {
    for c in s.chars() {
        assert!(e.handle_key(Key::Char(c)));
    }
}

#[test]
fn inserts_and_deletes_at_the_cursor() {
    let mut e = LineEdit::default();
    type_str(&mut e, "helo");
    e.handle_key(Key::Left);
    e.handle_key(Key::Char('l'));
    assert_eq!(e.text(), "hello");
    assert_eq!(e.cursor(), 4);
    e.handle_key(Key::Backspace);
    assert_eq!(e.text(), "helo");
    e.handle_key(Key::Home);
    e.handle_key(Key::Backspace); // at start: no-op
    e.handle_key(Key::Delete);
    assert_eq!(e.text(), "elo");
    assert_eq!(e.cursor(), 0);
    e.handle_key(Key::End);
    assert_eq!(e.cursor(), 3);
    e.handle_key(Key::Right);
    e.handle_key(Key::Delete);
    assert_eq!(e.text(), "elo");
}

#[test]
fn non_editing_keys_are_not_consumed_and_controls_not_inserted() {
    let mut e = LineEdit::new("x");
    for k in [Key::Enter, Key::Esc, Key::Tab, Key::Up, Key::CtrlC] {
        assert!(!e.handle_key(k));
    }
    assert!(!e.handle_key(Key::Char('\x1b')));
    assert_eq!(e.text(), "x");
    assert_eq!(LineEdit::new("a\x1b[2Jb\n").text(), "a[2Jb");
}

#[test]
fn unicode_text_edits_by_char() {
    let mut e = LineEdit::new("żółw");
    e.handle_key(Key::Backspace);
    assert_eq!(e.text(), "żół");
    assert_eq!(e.cursor(), 3);
}

#[test]
fn render_shows_text_and_reversed_cursor_and_scrolls() {
    let mut b = Buffer::new(6, 1);
    let e = LineEdit::new("ab");
    {
        let a = b.area();
        e.render(&mut b, a, Style::new());
    }
    assert_eq!(b.to_plain_lines()[0], "ab    ");
    assert!(b.cell(2, 0).unwrap().style.reverse);
    assert!(!b.cell(1, 0).unwrap().style.reverse);

    let e = LineEdit::new("abcdefghij");
    {
        let a = b.area();
        e.render(&mut b, a, Style::new());
    }
    assert_eq!(b.to_plain_lines()[0], "fghij ");
    assert!(b.cell(5, 0).unwrap().style.reverse);

    let mut e = LineEdit::new("abcdefghij");
    e.handle_key(Key::Home);
    {
        let a = b.area();
        e.render(&mut b, a, Style::new());
    }
    assert_eq!(b.to_plain_lines()[0], "abcdef");
    assert!(b.cell(0, 0).unwrap().style.reverse);
}

#[test]
fn hostile_text_renders_neutralised() {
    let mut b = Buffer::new(10, 1);
    let mut e = LineEdit::default();
    for c in "a\u{202e}b\u{9b}c".chars() {
        e.handle_key(Key::Char(c)); // C1 is a control char: dropped
    }
    {
        let a = b.area();
        e.render(&mut b, a, Style::new());
    }
    assert_eq!(b.to_plain_lines()[0], "a?bc      ");
}
