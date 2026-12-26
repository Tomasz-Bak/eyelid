//! Scrollable table whose selection follows a stable row key.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::style::Style;
use crate::text::{fit, fit_right};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Fixed(u16),
    Flex,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub title: String,
    pub width: Width,
    pub align: Align,
}

impl Column {
    pub fn fixed(title: impl Into<String>, width: u16, align: Align) -> Self {
        Self {
            title: title.into(),
            width: Width::Fixed(width),
            align,
        }
    }

    pub fn flex(title: impl Into<String>, align: Align) -> Self {
        Self {
            title: title.into(),
            width: Width::Flex,
            align,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub text: String,
    pub style: Style,
}

impl Cell {
    pub fn plain(text: impl Into<String>) -> Self {
        Self::styled(text, Style::new())
    }

    pub fn styled(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }
}

/// A row with a stable identity: the selection follows `key`, not the row's position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub key: String,
    pub cells: Vec<Cell>,
}

impl Row {
    pub fn new(key: impl Into<String>, cells: Vec<Cell>) -> Self {
        Self {
            key: key.into(),
            cells,
        }
    }

    fn matches(&self, needle_lower: &str) -> bool {
        let mut hay = String::new();
        for (i, c) in self.cells.iter().enumerate() {
            if i > 0 {
                hay.push(' ');
            }
            hay.push_str(&c.text);
        }
        hay.to_lowercase().contains(needle_lower)
    }
}

/// Selection and scroll position, kept between frames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableState {
    /// First visible data row (index into the filtered rows).
    pub scroll: usize,
    /// Key of the selected row.
    pub selected: Option<String>,
    /// Index of the selected row at the last sync, used to pick a neighbour when its key
    /// disappears.
    index: usize,
    /// Data rows shown by the last render (page size for PageUp/PageDown).
    page: usize,
}

impl TableState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rows per page as of the last render (at least 1).
    pub fn page_size(&self) -> usize {
        self.page.max(1)
    }

    /// Re-anchors the selection on `keys` (the filtered rows in display order). A selected key
    /// that is still present stays selected wherever it moved; when it is gone the selection
    /// moves to the row now at its old index (clamped), or clears when there are no rows.
    pub fn sync<'a>(&mut self, keys: impl ExactSizeIterator<Item = &'a str> + Clone) {
        let len = keys.len();
        let Some(sel) = self.selected.as_deref() else {
            return;
        };
        if let Some(pos) = keys.clone().position(|k| k == sel) {
            self.index = pos;
        } else if len == 0 {
            self.selected = None;
            self.index = 0;
        } else {
            self.index = self.index.min(len - 1);
            self.selected = keys.clone().nth(self.index).map(str::to_string);
        }
    }

    /// Like [`sync`](Self::sync), and selects the first row when nothing is selected and
    /// there are rows: the list always has a current row to act on.
    pub fn ensure(&mut self, table: &Table) {
        let rows = table.visible();
        self.sync(rows.iter().map(|r| r.key.as_str()));
        if self.selected.is_none() && !rows.is_empty() {
            self.select_index(&rows, 0);
        }
    }

    /// Moves the selection by `delta` rows within `table`'s filtered rows (selecting the
    /// first row when nothing is selected).
    pub fn move_by(&mut self, table: &Table, delta: isize) {
        let rows = table.visible();
        self.sync(rows.iter().map(|r| r.key.as_str()));
        if rows.is_empty() {
            return;
        }
        let target = if self.selected.is_none() {
            0
        } else {
            self.index.saturating_add_signed(delta).min(rows.len() - 1)
        };
        self.select_index(&rows, target);
    }

    /// Moves by one page (the rows shown at the last render).
    pub fn page(&mut self, table: &Table, down: bool) {
        let p = self.page_size() as isize;
        self.move_by(table, if down { p } else { -p });
    }

    /// Selects the first row.
    pub fn home(&mut self, table: &Table) {
        let rows = table.visible();
        if !rows.is_empty() {
            self.select_index(&rows, 0);
        }
    }

    /// Selects the last row.
    pub fn end(&mut self, table: &Table) {
        let rows = table.visible();
        if !rows.is_empty() {
            self.select_index(&rows, rows.len() - 1);
        }
    }

    fn select_index(&mut self, rows: &[&Row], i: usize) {
        self.index = i;
        self.selected = Some(rows[i].key.clone());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    /// Case-insensitive substring a row's cells (joined by a space) must contain.
    pub filter: String,
    pub header_style: Style,
    pub selected_style: Style,
}

impl Table {
    pub fn new(columns: Vec<Column>) -> Self {
        Self {
            columns,
            rows: Vec::new(),
            filter: String::new(),
            header_style: Style::new().bold(),
            selected_style: Style::new().reverse(),
        }
    }

    pub fn push(&mut self, row: Row) {
        self.rows.push(row);
    }

    /// The rows that pass the filter, in order.
    pub fn visible(&self) -> Vec<&Row> {
        if self.filter.is_empty() {
            return self.rows.iter().collect();
        }
        let needle = self.filter.to_lowercase();
        self.rows.iter().filter(|r| r.matches(&needle)).collect()
    }

    /// The selected row, if its key is among the visible rows.
    pub fn selected_row(&self, state: &TableState) -> Option<&Row> {
        let sel = state.selected.as_deref()?;
        self.visible().into_iter().find(|r| r.key == sel)
    }

    fn col_widths(&self, total: u16) -> Vec<u16> {
        let seps = self.columns.len().saturating_sub(1) as u16;
        let fixed: u16 = self
            .columns
            .iter()
            .filter_map(|c| match c.width {
                Width::Fixed(w) => Some(w),
                Width::Flex => None,
            })
            .fold(0u16, |a, w| a.saturating_add(w));
        let flex = self
            .columns
            .iter()
            .filter(|c| c.width == Width::Flex)
            .count() as u16;
        let flex_w = total
            .saturating_sub(fixed.saturating_add(seps))
            .checked_div(flex)
            .unwrap_or(0);
        self.columns
            .iter()
            .map(|c| match c.width {
                Width::Fixed(w) => w,
                Width::Flex => flex_w,
            })
            .collect()
    }

    /// [`render`](Self::render) after [`TableState::ensure`].
    pub fn render_auto(&self, buf: &mut Buffer, area: Rect, state: &mut TableState) {
        state.ensure(self);
        self.render(buf, area, state);
    }

    /// Draws the header on the first row of `area` and the data rows below it. Updates
    /// `state`: the selection is re-anchored on its key and the scroll position keeps it
    /// visible (and never leaves empty space below the last row when more rows exist above).
    pub fn render(&self, buf: &mut Buffer, area: Rect, state: &mut TableState) {
        if area.is_empty() {
            return;
        }
        let widths = self.col_widths(area.w);
        self.draw_line(buf, area, 0, &widths, |c| {
            (c.title.as_str(), self.header_style)
        });

        let rows = self.visible();
        state.sync(rows.iter().map(|r| r.key.as_str()));
        let data_h = (area.h - 1) as usize;
        state.page = data_h;

        let max_scroll = rows.len().saturating_sub(data_h);
        let mut scroll = state.scroll.min(max_scroll);
        if data_h > 0 && state.selected.is_some() {
            if state.index < scroll {
                scroll = state.index;
            } else if state.index >= scroll + data_h {
                scroll = state.index + 1 - data_h;
            }
        }
        state.scroll = scroll;

        for (line, row) in rows.iter().skip(scroll).take(data_h).enumerate() {
            let y = line as u16 + 1;
            let selected = state.selected.as_deref() == Some(row.key.as_str());
            if selected {
                buf.fill(
                    Rect::new(area.x, area.y + y, area.w, 1),
                    self.selected_style,
                );
            }
            self.draw_row(buf, area, y, &widths, row, selected);
        }
    }

    fn draw_line<'a>(
        &'a self,
        buf: &mut Buffer,
        area: Rect,
        y: u16,
        widths: &[u16],
        text: impl Fn(&'a Column) -> (&'a str, Style),
    ) {
        let mut x = 0u16;
        for (col, &w) in self.columns.iter().zip(widths) {
            let (t, style) = text(col);
            let fitted = fit_aligned(t, w as usize, col.align);
            buf.put_in(
                Rect::new(area.x + x, area.y, w.min(area.w.saturating_sub(x)), area.h),
                y,
                &fitted,
                style,
            );
            x = x.saturating_add(w).saturating_add(1);
        }
    }

    fn draw_row(
        &self,
        buf: &mut Buffer,
        area: Rect,
        y: u16,
        widths: &[u16],
        row: &Row,
        selected: bool,
    ) {
        let mut x = 0u16;
        for (i, (col, &w)) in self.columns.iter().zip(widths).enumerate() {
            let (text, mut style) = row
                .cells
                .get(i)
                .map_or(("", Style::new()), |c| (c.text.as_str(), c.style));
            if selected {
                // Keep the cell's colors, add the selection attributes.
                style.reverse |= self.selected_style.reverse;
                style.bold |= self.selected_style.bold;
            }
            let fitted = fit_aligned(text, w as usize, col.align);
            buf.put_in(
                Rect::new(area.x + x, area.y, w.min(area.w.saturating_sub(x)), area.h),
                y,
                &fitted,
                style,
            );
            x = x.saturating_add(w).saturating_add(1);
        }
    }
}

fn fit_aligned(s: &str, w: usize, align: Align) -> String {
    match align {
        Align::Left => fit(s, w),
        Align::Right => fit_right(s, w),
    }
}

#[cfg(test)]
mod tests;
