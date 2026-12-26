use super::*;

#[test]
fn centers_clears_and_returns_inner() {
    let mut b = Buffer::new(20, 10);
    for y in 0..10 {
        b.put_str(0, y, "xxxxxxxxxxxxxxxxxxxx", Style::new(), 20);
    }
    let p = Popup::new("Hi", 10, 5);
    let a = b.area();
    let inner = p.render(&mut b, a);
    assert_eq!(inner, Rect::new(6, 3, 8, 3));
    let l = b.to_plain_lines();
    let mid = |row: usize| l[row].chars().skip(5).take(10).collect::<String>();
    assert_eq!(l[1], "xxxxxxxxxxxxxxxxxxxx");
    assert_eq!(mid(2), "┌─ Hi ───┐");
    assert_eq!(mid(3), "│        │");
    assert_eq!(mid(6), "└────────┘");
    // Content around the box is untouched.
    assert!(l[3].starts_with("xxxxx│") && l[3].ends_with("│xxxxx"));
}

#[test]
fn clamps_to_the_screen_and_survives_tiny_areas() {
    let mut b = Buffer::new(6, 3);
    let a = b.area();
    let inner = Popup::new("long title", 50, 50).render(&mut b, a);
    assert_eq!(inner, Rect::new(1, 1, 4, 1));
    assert_eq!(b.to_plain_lines()[0], "┌─ l─┐");
    let mut tiny = Buffer::new(1, 1);
    assert!(Popup::new("t", 5, 5)
        .render(&mut tiny, Rect::new(0, 0, 1, 1))
        .is_empty());
    let mut none = Buffer::new(0, 0);
    assert!(Popup::new("t", 5, 5)
        .render(&mut none, Rect::new(0, 0, 0, 0))
        .is_empty());
}

#[test]
fn hostile_title_is_sanitized() {
    let mut b = Buffer::new(30, 5);
    let a = b.area();
    Popup::new("a\x1b[2Jb\u{9b}", 20, 3).render(&mut b, a);
    let top: String = b.to_plain_lines()[1].clone();
    assert!(top.contains(" a?[2Jb? "), "{top:?}");
}
