use super::*;

fn strip(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            for d in it.by_ref() {
                if ('@'..='~').contains(&d) && d != '[' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn row(cells: &[&str]) -> TableRow {
    TableRow::new(cells.iter().map(|c| TableCell::plain(*c)).collect())
}

fn sample() -> Table {
    let mut t = Table::new(vec![
        Column::fixed("ID", 4, Align::Right),
        Column::fixed("NAME", 6, Align::Left),
        Column::flex("PATH", Align::Left),
    ]);
    for i in 0..10 {
        t.add_row(row(&[&i.to_string(), &format!("n{i}"), &format!("/p/{i}")]));
    }
    t
}

#[test]
fn header_layout_and_flex_width() {
    let (lines, max) = sample().render(30, 3, 0, "");
    assert_eq!(max, 7);
    assert_eq!(lines.len(), 4);
    // 4 + 6 + 2 separators leaves 18 for the flex column.
    assert_eq!(strip(&lines[0]), "  ID NAME   PATH              ");
    assert_eq!(strip(&lines[1]), "   0 n0     /p/0              ");
    assert!(lines[0].starts_with(SGR_BOLD));
}

#[test]
fn every_line_is_exactly_cols_wide() {
    for cols in [1, 5, 12, 30, 80] {
        let (lines, _) = sample().render(cols, 4, 2, "");
        assert_eq!(lines.len(), 5);
        for l in &lines {
            assert_eq!(strip(l).chars().count(), cols, "cols={cols}: {l:?}");
        }
    }
}

#[test]
fn scroll_is_clamped_to_last_page() {
    let (lines, max) = sample().render(30, 4, 1000, "");
    assert_eq!(max, 6);
    assert!(strip(&lines[1]).contains("/p/6"));
    assert!(strip(&lines[4]).contains("/p/9"));
    let (lines, _) = sample().render(30, 4, usize::MAX, "");
    assert!(strip(&lines[4]).contains("/p/9"));
    let (lines, _) = sample().render(30, 4, 3, "");
    assert!(strip(&lines[1]).contains("/p/3"));
}

#[test]
fn fewer_rows_than_height_are_padded() {
    let (lines, max) = sample().render(20, 15, 0, "");
    assert_eq!(max, 0);
    assert_eq!(lines.len(), 16);
    assert_eq!(strip(&lines[15]), " ".repeat(20));
    assert!(strip(&lines[10]).contains("/p/9"));
    assert_eq!(strip(&lines[11]).trim(), "");
}

#[test]
fn empty_table_renders_header_and_blank_body() {
    let t = Table::new(vec![Column::flex("EVENT", Align::Left)]);
    let (lines, max) = t.render(10, 3, 5, "");
    assert_eq!(max, 0);
    assert_eq!(lines.len(), 4);
    assert_eq!(strip(&lines[0]), "EVENT     ");
    assert!(lines[1..].iter().all(|l| strip(l).trim().is_empty()));
}

#[test]
fn zero_height_body_returns_only_header() {
    let (lines, max) = sample().render(30, 0, 0, "");
    assert_eq!(lines.len(), 1);
    assert_eq!(max, 10);
}

#[test]
fn filter_is_case_insensitive_substring_over_all_cells() {
    let mut t = Table::new(vec![
        Column::fixed("A", 5, Align::Left),
        Column::flex("B", Align::Left),
    ]);
    t.add_row(row(&["Alpha", "one"]));
    t.add_row(row(&["beta", "ALPHA-two"]));
    t.add_row(row(&["gamma", "three"]));
    let (lines, max) = t.render(30, 5, 0, "alpha");
    assert_eq!(max, 0);
    let body: Vec<String> = lines[1..]
        .iter()
        .map(|l| strip(l))
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(body.len(), 2);
    assert!(body[0].starts_with("Alpha"));
    assert!(body[1].starts_with("beta"));
    // Filter matching nothing: header plus blanks, max_scroll 0.
    let (lines, max) = t.render(30, 2, 9, "zzz");
    assert_eq!(max, 0);
    assert!(lines[1..].iter().all(|l| strip(l).trim().is_empty()));
    // A filter spanning the cell separator matches (rows are joined by a space).
    let (lines, _) = t.render(30, 2, 0, "one");
    assert!(strip(&lines[1]).starts_with("Alpha"));
    let (lines, _) = t.render(30, 2, 0, "gamma three");
    assert!(strip(&lines[1]).starts_with("gamma"));
}

#[test]
fn filter_changes_max_scroll() {
    let t = sample();
    assert_eq!(t.render(30, 3, 0, "").1, 7);
    assert_eq!(t.render(30, 3, 0, "n1").1, 0);
}

#[test]
fn right_aligned_and_truncated_cells() {
    let mut t = Table::new(vec![
        Column::fixed("N", 4, Align::Right),
        Column::fixed("S", 4, Align::Left),
    ]);
    t.add_row(row(&["123456", "abcdefgh"]));
    t.add_row(row(&["7", "x"]));
    let (lines, _) = t.render(9, 2, 0, "");
    assert_eq!(strip(&lines[1]), "123… abc…");
    assert_eq!(strip(&lines[2]), "   7 x   ");
}

#[test]
fn short_rows_render_missing_cells_empty_and_extra_cells_are_ignored() {
    let mut t = Table::new(vec![
        Column::fixed("A", 3, Align::Left),
        Column::fixed("B", 3, Align::Left),
    ]);
    t.add_row(row(&["x"]));
    t.add_row(row(&["p", "q", "extra"]));
    let (lines, _) = t.render(7, 2, 0, "");
    assert_eq!(strip(&lines[1]), "x      ");
    assert_eq!(strip(&lines[2]), "p   q  ");
}

#[test]
fn styled_cells_wrap_in_style_and_reset() {
    let mut t = Table::new(vec![Column::fixed("A", 3, Align::Left)]);
    t.add_row(TableRow::new(vec![TableCell::styled("ok", "\x1b[32m")]));
    let (lines, _) = t.render(3, 1, 0, "");
    assert_eq!(lines[1], format!("\x1b[32mok {SGR_RESET}"));
}

#[test]
fn styled_cell_cut_by_table_edge_still_strips_to_cols() {
    let mut t = Table::new(vec![Column::fixed("A", 10, Align::Left)]);
    t.add_row(TableRow::new(vec![TableCell::styled(
        "abcdefghij",
        "\x1b[32m",
    )]));
    let (lines, _) = t.render(4, 1, 0, "");
    assert_eq!(strip(&lines[1]), "abcd");
}

#[test]
fn narrower_than_fixed_columns_gives_zero_flex_width() {
    let t = Table::new(vec![
        Column::fixed("AAAA", 8, Align::Left),
        Column::flex("FLEX", Align::Left),
    ]);
    let (lines, _) = t.render(5, 1, 0, "");
    assert_eq!(strip(&lines[0]), "AAAA ");
}

#[test]
fn multiple_flex_columns_split_remaining_width_evenly() {
    let t = Table::new(vec![
        Column::flex("L", Align::Left),
        Column::flex("R", Align::Right),
    ]);
    let (lines, _) = t.render(11, 0, 0, "");
    assert_eq!(strip(&lines[0]), "L         R");
}

#[test]
fn plain_text_joins_cells_with_space() {
    assert_eq!(row(&["a", "b", ""]).plain_text(), "a b ");
    assert_eq!(row(&[]).plain_text(), "");
}

#[test]
fn hostile_cell_text_cannot_inject_escapes() {
    let mut t = Table::new(vec![Column::flex("X", Align::Left)]);
    t.add_row(row(&["a\x1b[2Jb"]));
    let (lines, _) = t.render(10, 1, 0, "");
    assert_eq!(strip(&lines[1]), "a?[2Jb    ");
}
