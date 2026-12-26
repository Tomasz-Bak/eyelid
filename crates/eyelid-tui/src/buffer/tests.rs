use super::*;
use crate::style::Color;

fn buf(w: u16, h: u16) -> Buffer {
    Buffer::new(w, h)
}

#[test]
fn put_str_writes_clips_and_counts() {
    let mut b = buf(5, 2);
    assert_eq!(b.put_str(1, 0, "abcdefg", Style::new(), 10), 4);
    assert_eq!(b.to_plain_lines(), vec![" abcd", "     "]);
    assert_eq!(b.put_str(0, 1, "xyz", Style::new(), 2), 2);
    assert_eq!(b.to_plain_lines()[1], "xy   ");
    // Off-buffer writes are ignored.
    assert_eq!(b.put_str(9, 0, "a", Style::new(), 3), 0);
    assert_eq!(b.put_str(0, 9, "a", Style::new(), 3), 0);
    assert_eq!(b.put_str(u16::MAX, 0, "ab", Style::new(), 3), 0);
}

#[test]
fn hostile_text_is_neutralised_one_column_per_char() {
    let mut b = buf(40, 1);
    let hostile =
        "a\x1b[31mb\u{9b}2Jc\u{202e}d\u{200b}e\u{0301}f\u{4e2d}g\u{1f600}h\x07i\tj\nk\x7f\u{0}";
    let n = b.put_str(0, 0, hostile, Style::new(), 40);
    assert_eq!(n as usize, hostile.chars().count());
    let line = &b.to_plain_lines()[0];
    for c in line.chars().take(n as usize) {
        assert!(
            c.is_ascii_graphic() || c == ' ',
            "unsafe char {c:?} in {line:?}"
        );
    }
    assert!(line.starts_with("a?[31mb?2Jc?d?e?f?g?h?i?j?k?"));
    // The diff carries only the framework's own sequences: clear, reset, cursor move, style.
    let out = b.diff(None);
    assert_eq!(out.matches('\x1b').count(), 4, "{out:?}");
    for bad in ['\u{9b}', '\u{202e}', '\u{7}', '\u{200b}', '\u{301}'] {
        assert!(!out.contains(bad), "{bad:?} leaked");
    }
}

#[test]
fn glyph_path_allows_box_drawing_only_internally() {
    let mut b = buf(3, 1);
    b.put_glyph(0, 0, '┌', Style::new());
    b.put_str(1, 0, "┐─", Style::new(), 2);
    assert_eq!(b.to_plain_lines()[0], "┌??");
}

#[test]
fn diff_full_redraw_then_only_changes() {
    let mut a = buf(4, 2);
    a.put_str(0, 0, "ab", Style::new().fg(Color::Red), 4);
    let full = a.diff(None);
    assert!(full.starts_with("\x1b[0m\x1b[2J"));
    assert!(full.contains("\x1b[1;1H\x1b[0;31mab"));

    assert_eq!(a.diff(Some(&a.clone())), "");

    let mut b = a.clone();
    b.put_str(1, 0, "X", Style::new().fg(Color::Red), 1);
    assert_eq!(b.diff(Some(&a)), "\x1b[1;2H\x1b[0;31mX\x1b[0m");

    // Adjacent changed cells need one cursor move; unchanged cells in between force another.
    let mut c = b.clone();
    c.put_str(0, 1, "pq", Style::new(), 2);
    c.put_str(3, 1, "r", Style::new(), 1);
    assert_eq!(c.diff(Some(&b)), "\x1b[2;1H\x1b[0mpq\x1b[2;4Hr");
}

#[test]
fn diff_with_other_size_redraws_everything() {
    let a = buf(3, 1);
    let b = buf(4, 1);
    let out = b.diff(Some(&a));
    assert_eq!(out, "\x1b[0m\x1b[2J\x1b[1;1H\x1b[0m    ");
    assert_eq!(buf(0, 0).diff(None), "");
}

#[test]
fn rect_helpers() {
    let r = Rect::new(2, 3, 10, 6);
    assert_eq!(r.inner(1), Rect::new(3, 4, 8, 4));
    assert!(r.inner(3).is_empty());
    assert_eq!(r.intersect(&Rect::new(8, 0, 10, 5)), Rect::new(8, 3, 4, 2));
    assert!(r.intersect(&Rect::new(20, 0, 3, 3)).is_empty());
    assert_eq!((r.right(), r.bottom()), (12, 9));
}

#[test]
fn fill_and_set_style_clip_to_the_buffer() {
    let mut b = buf(3, 2);
    b.put_str(0, 0, "abc", Style::new(), 3);
    b.fill(Rect::new(1, 0, 10, 10), Style::new().bold());
    assert_eq!(b.to_plain_lines()[0], "a  ");
    assert!(b.cell(2, 1).unwrap().style.bold);
    assert!(!b.cell(0, 0).unwrap().style.bold);
    b.set_style(Rect::new(0, 0, 1, 1), Style::new().reverse());
    assert!(b.cell(0, 0).unwrap().style.reverse);
    assert_eq!(b.cell(0, 0).unwrap().ch, 'a');
    b.clear();
    assert_eq!(b.to_plain_lines(), vec!["   ", "   "]);
}
