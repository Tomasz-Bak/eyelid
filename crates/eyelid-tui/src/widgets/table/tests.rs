use super::*;

fn table(keys: &[&str]) -> Table {
    let mut t = Table::new(vec![
        Column::fixed("K", 3, Align::Left),
        Column::flex("Name", Align::Left),
        Column::fixed("N", 3, Align::Right),
    ]);
    for k in keys {
        t.push(Row::new(
            *k,
            vec![
                Cell::plain(*k),
                Cell::plain(format!("name-{k}")),
                Cell::plain("7"),
            ],
        ));
    }
    t
}

fn draw(t: &Table, st: &mut TableState, w: u16, h: u16) -> Buffer {
    let mut b = Buffer::new(w, h);
    {
        let a = b.area();
        t.render(&mut b, a, st);
    }
    b
}

#[test]
fn renders_header_rows_and_alignment() {
    let t = table(&["a", "b"]);
    let b = draw(&t, &mut TableState::new(), 16, 4);
    assert_eq!(
        b.to_plain_lines(),
        vec![
            "K   Name       N",
            "a   name-a     7",
            "b   name-b     7",
            "                ",
        ]
    );
    assert!(b.cell(0, 0).unwrap().style.bold);
}

#[test]
fn selection_follows_its_key_through_inserts_and_evictions() {
    let mut st = TableState::new();
    let t = table(&["a", "b", "c", "d"]);
    st.move_by(&t, 1); // nothing selected -> first row
    st.move_by(&t, 2);
    assert_eq!(st.selected.as_deref(), Some("c"));

    // Rows inserted above: still "c".
    let t = table(&["x", "y", "a", "b", "c", "d"]);
    draw(&t, &mut st, 20, 8);
    assert_eq!(st.selected.as_deref(), Some("c"));
    assert_eq!(st.index, 4);

    // Rows evicted from the top: still "c".
    let t = table(&["b", "c", "d"]);
    draw(&t, &mut st, 20, 8);
    assert_eq!(st.selected.as_deref(), Some("c"));
    assert_eq!(st.index, 1);

    // "c" disappears: the row now at its old index takes over.
    let t = table(&["b", "d", "e"]);
    draw(&t, &mut st, 20, 8);
    assert_eq!(st.selected.as_deref(), Some("d"));

    // Old index past the end: clamped to the last row.
    st.move_by(&t, 5);
    assert_eq!(st.selected.as_deref(), Some("e"));
    let t = table(&["b"]);
    draw(&t, &mut st, 20, 8);
    assert_eq!(st.selected.as_deref(), Some("b"));

    // Everything gone: selection clears; a later row is not selected implicitly.
    let t = table(&[]);
    draw(&t, &mut st, 20, 8);
    assert_eq!(st.selected, None);
    draw(&table(&["z"]), &mut st, 20, 8);
    assert_eq!(st.selected, None);
}

#[test]
fn eviction_of_the_selected_last_row_selects_the_new_last() {
    let mut st = TableState::new();
    let t = table(&["a", "b", "c"]);
    st.end(&t);
    assert_eq!(st.selected.as_deref(), Some("c"));
    draw(&t, &mut st, 20, 6);
    let t = table(&["a", "b"]);
    draw(&t, &mut st, 20, 6);
    assert_eq!(st.selected.as_deref(), Some("b"));
}

#[test]
fn filter_is_case_insensitive_and_hides_the_selection_gracefully() {
    let mut t = table(&["Alpha", "beta", "GAMMA"]);
    t.filter = "ET".into();
    assert_eq!(
        t.visible()
            .iter()
            .map(|r| r.key.as_str())
            .collect::<Vec<_>>(),
        ["beta"]
    );
    t.filter = "name-gam".into();
    assert_eq!(t.visible()[0].key, "GAMMA");

    let mut st = TableState::new();
    let t = table(&["Alpha", "beta", "GAMMA"]);
    st.move_by(&t, 0);
    st.move_by(&t, 1);
    assert_eq!(st.selected.as_deref(), Some("beta"));
    let mut t = t;
    t.filter = "a".into(); // matches all
    draw(&t, &mut st, 30, 6);
    t.filter = "gamma".into(); // beta filtered out -> row now at its old index (clamped)
    draw(&t, &mut st, 30, 6);
    assert_eq!(st.selected.as_deref(), Some("GAMMA"));
    assert_eq!(t.selected_row(&st).unwrap().key, "GAMMA");
}

#[test]
fn scroll_keeps_selection_visible_and_pages() {
    let keys: Vec<String> = (0..20).map(|i| format!("k{i:02}")).collect();
    let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
    let t = table(&refs);
    let mut st = TableState::new();
    draw(&t, &mut st, 30, 6); // 5 data rows
    assert_eq!(st.page_size(), 5);
    st.home(&t);
    st.page(&t, true);
    assert_eq!(st.selected.as_deref(), Some("k05"));
    let b = draw(&t, &mut st, 30, 6);
    assert_eq!(st.scroll, 1);
    assert!(b.to_plain_lines()[5].starts_with("k05"));
    st.end(&t);
    let b = draw(&t, &mut st, 30, 6);
    assert_eq!(st.scroll, 15);
    assert!(b.to_plain_lines()[5].starts_with("k19"));
    st.move_by(&t, -100);
    draw(&t, &mut st, 30, 6);
    assert_eq!((st.scroll, st.selected.as_deref()), (0, Some("k00")));
    // Shrinking the table clamps a stale scroll.
    st.selected = None;
    st.scroll = 99;
    draw(&table(&["a", "b"]), &mut st, 30, 6);
    assert_eq!(st.scroll, 0);
}

#[test]
fn selected_row_is_reversed_with_cell_colors_kept() {
    use crate::style::Color;
    let mut t = Table::new(vec![Column::flex("X", Align::Left)]);
    t.push(Row::new(
        "a",
        vec![Cell::styled("hi", Style::new().fg(Color::Red))],
    ));
    let mut st = TableState::new();
    st.move_by(&t, 0);
    let b = draw(&t, &mut st, 6, 2);
    let c = b.cell(0, 1).unwrap();
    assert!(c.style.reverse);
    assert_eq!(c.style.fg, Color::Red);
    assert!(b.cell(5, 1).unwrap().style.reverse);
}

#[test]
fn hostile_cell_text_is_neutralised() {
    let mut t = Table::new(vec![Column::flex("X", Align::Left)]);
    t.push(Row::new("a", vec![Cell::plain("\x1b[2Jevil\u{9b}")]));
    let b = draw(&t, &mut TableState::new(), 20, 2);
    assert_eq!(b.to_plain_lines()[1].trim_end(), "?[2Jevil?");
}

#[test]
fn tiny_areas_render_what_fits() {
    let t = table(&["a"]);
    let mut st = TableState::new();
    draw(&t, &mut st, 0, 0);
    assert_eq!(draw(&t, &mut st, 3, 1).to_plain_lines(), ["K  "]);
    assert_eq!(draw(&t, &mut st, 1, 3).to_plain_lines(), ["K", "a", " "]);
}

#[test]
fn ensure_selects_the_first_row_of_a_fresh_or_refilled_list() {
    let mut t = Table::new(vec![Column::flex("A", Align::Left)]);
    let mut st = TableState::new();
    st.ensure(&t);
    assert_eq!(st.selected, None, "no rows, nothing to select");
    t.push(Row::new("a", vec![Cell::plain("a")]));
    t.push(Row::new("b", vec![Cell::plain("b")]));
    st.ensure(&t);
    assert_eq!(st.selected.as_deref(), Some("a"));
    st.move_by(&t, 1);
    st.ensure(&t);
    assert_eq!(st.selected.as_deref(), Some("b"), "a selection is kept");
    t.rows.clear();
    st.ensure(&t);
    assert_eq!(st.selected, None);
    t.push(Row::new("c", vec![Cell::plain("c")]));
    st.ensure(&t);
    assert_eq!(st.selected.as_deref(), Some("c"));
}
