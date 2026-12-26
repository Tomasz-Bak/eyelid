use super::*;
use crate::style::Color;

#[test]
fn renders_numbered_tabs_with_active_style() {
    let mut t = TabBar::new(&["Alerts", "Hardware"]);
    t.set_badge(0, Some("3".into()), Style::new().fg(Color::Red));
    let mut b = Buffer::new(40, 1);
    {
        let a = b.area();
        t.render(&mut b, a);
    }
    assert_eq!(
        b.to_plain_lines()[0],
        " 1 Alerts 3   2 Hardware                "
    );
    assert!(b.cell(1, 0).unwrap().style.reverse);
    assert!(!b.cell(15, 0).unwrap().style.reverse);
    assert_eq!(b.cell(10, 0).unwrap().ch, '3');
    assert_eq!(b.cell(10, 0).unwrap().style.fg, Color::Red);
}

#[test]
fn selection_wraps_and_ignores_bad_indexes() {
    let mut t = TabBar::new(&["a", "b", "c"]);
    t.prev();
    assert_eq!(t.selected, 2);
    t.next();
    assert_eq!(t.selected, 0);
    t.select(1);
    t.select(9);
    assert_eq!(t.selected, 1);
    let mut e = TabBar::new(&[]);
    e.next();
    e.prev();
    assert_eq!(e.selected, 0);
}

#[test]
fn clips_and_sanitizes() {
    let mut t = TabBar::new(&["a\x1b[2Jb", "second"]);
    let mut b = Buffer::new(10, 1);
    t.select(1);
    {
        let a = b.area();
        t.render(&mut b, a);
    }
    assert_eq!(b.to_plain_lines()[0], " 1 a?[2Jb ");
    let mut z = Buffer::new(0, 0);
    {
        let a = z.area();
        t.render(&mut z, a);
    }
}
