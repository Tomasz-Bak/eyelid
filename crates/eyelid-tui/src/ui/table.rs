//! Declarative Table rendering engine for eyelid-tui.

use super::format::{fit, fit_line, fit_right, SGR_BOLD, SGR_RESET};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColumnWidth {
    Fixed(usize),
    Flex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub title: &'static str,
    pub width: ColumnWidth,
    pub align: Align,
}

impl Column {
    pub fn fixed(title: &'static str, width: usize, align: Align) -> Self {
        Self {
            title,
            width: ColumnWidth::Fixed(width),
            align,
        }
    }

    pub fn flex(title: &'static str, align: Align) -> Self {
        Self {
            title,
            width: ColumnWidth::Flex,
            align,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableCell {
    pub text: String,
    pub ansi_style: Option<&'static str>,
}

impl TableCell {
    pub fn plain(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            ansi_style: None,
        }
    }

    pub fn styled(text: impl Into<String>, style: &'static str) -> Self {
        Self {
            text: text.into(),
            ansi_style: Some(style),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRow {
    pub cells: Vec<TableCell>,
}

impl TableRow {
    pub fn new(cells: Vec<TableCell>) -> Self {
        Self { cells }
    }

    pub fn plain_text(&self) -> String {
        let mut out = String::new();
        for (i, cell) in self.cells.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(&cell.text);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub columns: Vec<Column>,
    pub rows: Vec<TableRow>,
}

impl Table {
    pub fn new(columns: Vec<Column>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    pub fn add_row(&mut self, row: TableRow) {
        self.rows.push(row);
    }

    pub fn render(
        &self,
        cols: u16,
        max_rows: usize,
        scroll: usize,
        filter: &str,
    ) -> (Vec<String>, usize) {
        let cols_usize = cols as usize;
        let num_cols = self.columns.len();
        let num_seps = num_cols.saturating_sub(1);
        let fixed_total: usize = self
            .columns
            .iter()
            .filter_map(|c| match c.width {
                ColumnWidth::Fixed(w) => Some(w),
                ColumnWidth::Flex => None,
            })
            .sum();
        let flex_count = self
            .columns
            .iter()
            .filter(|c| matches!(c.width, ColumnWidth::Flex))
            .count();
        let flex_width = if flex_count > 0 {
            cols_usize.saturating_sub(fixed_total + num_seps) / flex_count
        } else {
            0
        };
        let col_widths: Vec<usize> = self
            .columns
            .iter()
            .map(|c| match c.width {
                ColumnWidth::Fixed(w) => w,
                ColumnWidth::Flex => flex_width,
            })
            .collect();

        // Header line
        let header_parts: Vec<String> = self
            .columns
            .iter()
            .zip(col_widths.iter())
            .map(|(c, &w)| match c.align {
                Align::Left => fit(c.title, w),
                Align::Right => fit_right(c.title, w),
            })
            .collect();
        let header_joined = header_parts.join(" ");
        let header_line = fit_line(&format!("{SGR_BOLD}{header_joined}{SGR_RESET}"), cols_usize);

        // Filter rows
        let filter_lower = filter.to_lowercase();
        let matching_rows: Vec<&TableRow> = if filter_lower.is_empty() {
            self.rows.iter().collect()
        } else {
            self.rows
                .iter()
                .filter(|row| row.plain_text().to_lowercase().contains(&filter_lower))
                .collect()
        };

        let max_scroll = matching_rows.len().saturating_sub(max_rows);
        let scroll_clamped = scroll.min(max_scroll);

        let mut out = Vec::with_capacity(1 + max_rows);
        out.push(header_line);

        let slice = if matching_rows.is_empty() {
            &[][..]
        } else {
            let end = (scroll_clamped + max_rows).min(matching_rows.len());
            &matching_rows[scroll_clamped..end]
        };

        for row in slice {
            let mut cell_strs = Vec::with_capacity(num_cols);
            for (i, col) in self.columns.iter().enumerate() {
                let w = col_widths.get(i).copied().unwrap_or(0);
                let cell = row.cells.get(i);
                let cell_text = cell.map(|c| c.text.as_str()).unwrap_or("");
                let fitted = match col.align {
                    Align::Left => fit(cell_text, w),
                    Align::Right => fit_right(cell_text, w),
                };
                let styled = match cell.and_then(|c| c.ansi_style) {
                    Some(style) => format!("{style}{fitted}{SGR_RESET}"),
                    None => fitted,
                };
                cell_strs.push(styled);
            }
            let line = cell_strs.join(" ");
            out.push(fit_line(&line, cols_usize));
        }
        while out.len() < 1 + max_rows {
            out.push(fit("", cols_usize));
        }

        (out, max_scroll)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::format::{strip_ansi, FG_RED, SGR_RESET};

    #[test]
    fn test_table_column_widths_and_flex() {
        let mut table = Table::new(vec![
            Column::fixed("PID", 5, Align::Right),
            Column::fixed("COMM", 10, Align::Left),
            Column::flex("PATH", Align::Left),
        ]);
        table.add_row(TableRow::new(vec![
            TableCell::plain("123"),
            TableCell::plain("bash"),
            TableCell::plain("/bin/bash"),
        ]));

        // cols = 40. Fixed = 5 + 10 = 15. Separators = 2. Flex = 40 - (15 + 2) = 23.
        let (lines, max_scroll) = table.render(40, 2, 0, "");
        assert_eq!(max_scroll, 0);
        assert_eq!(lines.len(), 3); // 1 header + 2 rows (1 data + 1 padded)

        let header_stripped = strip_ansi(&lines[0]);
        assert_eq!(header_stripped.chars().count(), 40);
        assert_eq!(
            header_stripped,
            format!(
                "{} {} {}",
                fit_right("PID", 5),
                fit("COMM", 10),
                fit("PATH", 23)
            )
        );

        let row_stripped = strip_ansi(&lines[1]);
        assert_eq!(row_stripped.chars().count(), 40);
        assert_eq!(
            row_stripped,
            format!(
                "{} {} {}",
                fit_right("123", 5),
                fit("bash", 10),
                fit("/bin/bash", 23)
            )
        );

        let pad_stripped = strip_ansi(&lines[2]);
        assert_eq!(pad_stripped.chars().count(), 40);
        assert_eq!(pad_stripped, " ".repeat(40));
    }

    #[test]
    fn test_table_alignment_and_styling() {
        let mut table = Table::new(vec![
            Column::fixed("STATUS", 8, Align::Left),
            Column::fixed("COUNT", 6, Align::Right),
        ]);
        table.add_row(TableRow::new(vec![
            TableCell::styled("ERR", FG_RED),
            TableCell::plain("42"),
        ]));

        let (lines, _) = table.render(20, 1, 0, "");
        assert_eq!(lines.len(), 2);

        let row = &lines[1];
        // Row should contain ANSI styling
        assert!(row.contains(FG_RED));
        assert!(row.contains(SGR_RESET));

        let stripped = strip_ansi(row);
        assert_eq!(stripped.chars().count(), 20);
        // STATUS should be left-aligned in 8 chars ("ERR     ")
        // COUNT should be right-aligned in 6 chars ("    42")
        // Separator is 1 space: "ERR          42     " (padded to 20)
        assert!(stripped.starts_with("ERR          42"));
    }

    #[test]
    fn test_table_filtering() {
        let mut table = Table::new(vec![
            Column::fixed("NAME", 10, Align::Left),
            Column::fixed("VALUE", 10, Align::Left),
        ]);
        table.add_row(TableRow::new(vec![
            TableCell::plain("Alpha"),
            TableCell::plain("100"),
        ]));
        table.add_row(TableRow::new(vec![
            TableCell::plain("Beta"),
            TableCell::plain("200"),
        ]));
        table.add_row(TableRow::new(vec![
            TableCell::plain("Gamma"),
            TableCell::plain("300"),
        ]));

        // Case-insensitive match on "beta"
        let (lines, max_scroll) = table.render(25, 2, 0, "BETA");
        assert_eq!(max_scroll, 0); // 1 filtered row fits in max_rows=2
        assert_eq!(lines.len(), 3); // 1 header + 2 rows (1 beta + 1 empty pad)
        assert!(lines[1].contains("Beta"));
        assert!(!lines[1].contains("Alpha"));
        assert_eq!(strip_ansi(&lines[2]), " ".repeat(25));

        // Matching on value "300"
        let (lines, _) = table.render(25, 2, 0, "300");
        assert!(lines[1].contains("Gamma"));

        // No match
        let (lines, max_scroll) = table.render(25, 2, 0, "nonexistent");
        assert_eq!(max_scroll, 0);
        assert_eq!(strip_ansi(&lines[1]), " ".repeat(25));
        assert_eq!(strip_ansi(&lines[2]), " ".repeat(25));
    }

    #[test]
    fn test_table_scrolling_and_padding() {
        let mut table = Table::new(vec![Column::fixed("ITEM", 10, Align::Left)]);
        for i in 0..5 {
            table.add_row(TableRow::new(vec![TableCell::plain(format!("item_{i}"))]));
        }

        // 5 rows total, max_rows = 2
        // max_scroll = 5 - 2 = 3
        let (lines, max_scroll) = table.render(15, 2, 0, "");
        assert_eq!(max_scroll, 3);
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("item_0"));
        assert!(lines[2].contains("item_1"));

        // Scroll to offset 2 -> items 2 and 3
        let (lines, max_scroll) = table.render(15, 2, 2, "");
        assert_eq!(max_scroll, 3);
        assert!(lines[1].contains("item_2"));
        assert!(lines[2].contains("item_3"));

        // Scroll beyond max_scroll (e.g. 100) -> clamped to 3 (items 3 and 4)
        let (lines, max_scroll) = table.render(15, 2, 100, "");
        assert_eq!(max_scroll, 3);
        assert!(lines[1].contains("item_3"));
        assert!(lines[2].contains("item_4"));

        // max_rows = 7 > 5 rows -> max_scroll = 0, 5 rows + 2 padded rows
        let (lines, max_scroll) = table.render(15, 7, 0, "");
        assert_eq!(max_scroll, 0);
        assert_eq!(lines.len(), 8); // 1 header + 7 body
        assert!(lines[1].contains("item_0"));
        assert!(lines[5].contains("item_4"));
        assert_eq!(strip_ansi(&lines[6]), " ".repeat(15));
        assert_eq!(strip_ansi(&lines[7]), " ".repeat(15));
    }

    #[test]
    fn test_render_fixed_widths_exceeding_cols() {
        let mut table = Table::new(vec![
            Column::fixed("COL_A", 30, Align::Left),
            Column::fixed("COL_B", 30, Align::Left),
        ]);
        table.add_row(TableRow::new(vec![
            TableCell::plain("content a"),
            TableCell::plain("content b"),
        ]));

        let (lines, _max_scroll) = table.render(40, 2, 0, "");
        assert_eq!(lines.len(), 3);
        for l in &lines {
            assert_eq!(strip_ansi(l).chars().count(), 40);
        }
    }
}
