use super::*;

fn pager(n: usize) -> Pager {
    Pager::new((0..n).map(|i| format!("line {i} foo")).collect())
}

fn draw(p: &mut Pager, w: u16, h: u16) -> Buffer {
    let mut b = Buffer::new(w, h);
    let a = b.area();
    p.render(&mut b, a);
    b
}

#[test]
fn scrolls_within_bounds() {
    let mut p = pager(10);
    let b = draw(&mut p, 20, 4);
    assert_eq!(b.to_plain_lines()[0].trim_end(), "line 0 foo");
    p.scroll_by(100);
    draw(&mut p, 20, 4);
    assert_eq!(p.scroll(), 6);
    p.scroll_by(-100);
    assert_eq!(p.scroll(), 0);
    p.page_by(1);
    assert_eq!(p.scroll(), 4);
    p.end();
    assert_eq!(p.scroll(), 6);
    p.home();
    assert_eq!(p.scroll(), 0);
}

#[test]
fn search_finds_case_insensitive_matches_and_cycles() {
    let mut p = Pager::new(vec!["Foo bar".into(), "none".into(), "xfoo FOO".into()]);
    p.set_search("FOO");
    assert_eq!(p.match_position(), Some((1, 3)));
    p.next_match();
    assert_eq!(p.match_position(), Some((2, 3)));
    p.next_match();
    p.next_match();
    assert_eq!(p.match_position(), Some((1, 3)));
    p.prev_match();
    assert_eq!(p.match_position(), Some((3, 3)));
    p.set_search("zzz");
    assert_eq!(p.match_position(), None);
    p.clear_search();
    assert_eq!(p.query(), "");
}

#[test]
fn render_highlights_matches_and_reveals_the_current_one() {
    let mut p = pager(30);
    draw(&mut p, 30, 6);
    p.set_search("line 2");
    p.next_match(); // "line 2" matches lines 2 and 20..=29
    p.next_match();
    for _ in 0..8 {
        p.next_match();
    }
    let b = draw(&mut p, 30, 6);
    assert_eq!(p.match_position(), Some((11, 11)));
    assert_eq!(p.scroll(), 25);
    // Current match is line 29, shown on row 4 of 5 content rows.
    assert_eq!(b.cell(0, 4).unwrap().style.bg, Color::Cyan);
    assert!(b.cell(0, 4).unwrap().style.bold);
    // Lines 25..=28 also match and get the plain highlight.
    for row in 0..=3u16 {
        assert_eq!(b.cell(0, row).unwrap().style.bg, Color::Yellow, "row {row}");
    }
    // Last row is the search bar.
    let bar = b.to_plain_lines()[5].clone();
    assert!(bar.starts_with("/line 2"), "{bar:?}");
    assert!(bar.trim_end().ends_with("[11/11]"), "{bar:?}");
}

#[test]
fn keys_drive_search_and_close() {
    let mut p = Pager::new(vec!["alpha".into(), "beta".into(), "alpha two".into()]);
    draw(&mut p, 20, 3);
    assert_eq!(p.handle_key(Key::Char('/')), PagerAction::None);
    assert!(p.is_searching());
    for c in "alp".chars() {
        p.handle_key(Key::Char(c));
    }
    p.handle_key(Key::Backspace);
    assert_eq!(p.query(), "al");
    assert_eq!(p.handle_key(Key::Enter), PagerAction::None);
    assert!(!p.is_searching());
    assert_eq!(p.match_position(), Some((1, 2)));
    p.handle_key(Key::Char('n'));
    assert_eq!(p.match_position(), Some((2, 2)));
    p.handle_key(Key::Char('N'));
    assert_eq!(p.match_position(), Some((1, 2)));
    // Esc clears the search first, then closes.
    assert_eq!(p.handle_key(Key::Esc), PagerAction::None);
    assert_eq!(p.query(), "");
    assert_eq!(p.handle_key(Key::Esc), PagerAction::Close);
    assert_eq!(p.handle_key(Key::Char('q')), PagerAction::Close);
    // Esc while typing abandons the search.
    p.handle_key(Key::Char('/'));
    p.handle_key(Key::Char('b'));
    p.handle_key(Key::Esc);
    assert!(!p.is_searching());
    assert_eq!(p.query(), "");
}

#[test]
fn hostile_lines_and_queries_are_neutralised() {
    let mut p = Pager::new(vec!["evil \x1b[2J \u{9b}0m \u{202e}rtl".into()]);
    p.set_search("\x1b[2j");
    assert_eq!(p.match_position(), Some((1, 1)));
    let b = draw(&mut p, 40, 3);
    assert_eq!(b.to_plain_lines()[0].trim_end(), "evil ?[2J ?0m ?rtl");
    for y in 0..3 {
        for x in 0..40 {
            let c = b.cell(x, y).unwrap().ch;
            assert!(c.is_ascii_graphic() || c == ' ');
        }
    }
}

#[test]
fn set_lines_keeps_search_and_clamps_scroll() {
    let mut p = pager(20);
    draw(&mut p, 20, 5);
    p.end();
    p.set_search("line 1");
    p.set_lines(vec!["line 1".into()]);
    assert_eq!(p.scroll(), 0);
    assert_eq!(p.match_position(), Some((1, 1)));
    draw(&mut p, 0, 0);
}
