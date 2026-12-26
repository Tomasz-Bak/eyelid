use super::*;
use crate::style::Color;

#[test]
fn left_and_right_segments() {
    let mut s = StatusLine::new(Style::new().reverse());
    s.left.push(Span::plain("LIVE"));
    s.right
        .push(Span::new("12/s", Style::new().fg(Color::Green)));
    let mut b = Buffer::new(16, 2);
    s.render(&mut b, Rect::new(0, 1, 16, 1));
    assert_eq!(b.to_plain_lines()[1], "LIVE        12/s");
    assert!(b.cell(5, 1).unwrap().style.reverse);
    let c = b.cell(13, 1).unwrap();
    assert_eq!((c.style.fg, c.style.reverse), (Color::Green, true));
    assert_eq!(b.to_plain_lines()[0], " ".repeat(16));
}

#[test]
fn right_part_is_dropped_when_it_would_overlap() {
    let mut s = StatusLine::new(Style::new());
    s.left.push(Span::plain("abcdefgh"));
    s.right.push(Span::plain("1234"));
    let mut b = Buffer::new(10, 1);
    {
        let a = b.area();
        s.render(&mut b, a);
    }
    assert_eq!(b.to_plain_lines()[0], "abcdefgh  ");
    let mut b = Buffer::new(5, 1);
    {
        let a = b.area();
        s.render(&mut b, a);
    }
    assert_eq!(b.to_plain_lines()[0], "abcde");
}

#[test]
fn hostile_spans_are_sanitized() {
    let mut s = StatusLine::new(Style::new());
    s.left.push(Span::plain("a\x1b[2J"));
    s.right.push(Span::plain("\u{202e}x"));
    let mut b = Buffer::new(12, 1);
    {
        let a = b.area();
        s.render(&mut b, a);
    }
    assert_eq!(b.to_plain_lines()[0], "a?[2J     ?x");
}
