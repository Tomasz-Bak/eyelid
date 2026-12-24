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
        cols: usize,
        max_rows: usize,
        scroll: usize,
        filter: &str,
    ) -> (Vec<String>, usize) {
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
        let flex_width = cols
            .saturating_sub(fixed_total + num_seps)
            .checked_div(flex_count)
            .unwrap_or(0);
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
        let header_line = fit_line(&format!("{SGR_BOLD}{header_joined}{SGR_RESET}"), cols);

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
            for (i, (col, &w)) in self.columns.iter().zip(&col_widths).enumerate() {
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
            out.push(fit_line(&line, cols));
        }
        while out.len() < 1 + max_rows {
            out.push(fit("", cols));
        }

        (out, max_scroll)
    }
}

#[cfg(test)]
mod tests;
