//! Cell grid with a sanitizing write path and diff flushing.
#![forbid(unsafe_code)]

use crate::style::Style;
use crate::text::sanitize_char;
use std::fmt::Write as _;

/// A rectangle on the screen, in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
}

impl Rect {
    pub const fn new(x: u16, y: u16, w: u16, h: u16) -> Self {
        Self { x, y, w, h }
    }

    pub const fn is_empty(&self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// First column right of the rectangle.
    pub fn right(&self) -> u16 {
        self.x.saturating_add(self.w)
    }

    /// First row below the rectangle.
    pub fn bottom(&self) -> u16 {
        self.y.saturating_add(self.h)
    }

    /// The rectangle shrunk by `m` cells on every side (empty when too small).
    pub fn inner(&self, m: u16) -> Rect {
        let d = m.saturating_mul(2);
        if self.w <= d || self.h <= d {
            return Rect::new(self.x, self.y, 0, 0);
        }
        Rect::new(self.x + m, self.y + m, self.w - d, self.h - d)
    }

    /// The overlap of two rectangles (empty when they do not touch).
    pub fn intersect(&self, o: &Rect) -> Rect {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let r = self.right().min(o.right());
        let b = self.bottom().min(o.bottom());
        if r <= x || b <= y {
            return Rect::new(x, y, 0, 0);
        }
        Rect::new(x, y, r - x, b - y)
    }
}

/// One screen cell: a character (always one column wide) and its style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: Style,
}

impl Cell {
    const BLANK: Cell = Cell {
        ch: ' ',
        style: Style::new(),
    };
}

/// A grid of cells. Text written through [`Buffer::put_str`] is always sanitized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Buffer {
    w: u16,
    h: u16,
    cells: Vec<Cell>,
}

impl Buffer {
    pub fn new(w: u16, h: u16) -> Self {
        Self {
            w,
            h,
            cells: vec![Cell::BLANK; w as usize * h as usize],
        }
    }

    pub fn width(&self) -> u16 {
        self.w
    }

    pub fn height(&self) -> u16 {
        self.h
    }

    pub fn area(&self) -> Rect {
        Rect::new(0, 0, self.w, self.h)
    }

    fn idx(&self, x: u16, y: u16) -> Option<usize> {
        (x < self.w && y < self.h).then(|| y as usize * self.w as usize + x as usize)
    }

    pub fn cell(&self, x: u16, y: u16) -> Option<&Cell> {
        self.idx(x, y).map(|i| &self.cells[i])
    }

    /// Resets every cell to a blank, default-styled space.
    pub fn clear(&mut self) {
        self.cells.fill(Cell::BLANK);
    }

    /// Fills `r` (clipped to the buffer) with spaces of `style`.
    pub fn fill(&mut self, r: Rect, style: Style) {
        let r = r.intersect(&self.area());
        for y in r.y..r.bottom() {
            for x in r.x..r.right() {
                self.set(x, y, ' ', style);
            }
        }
    }

    /// Restyles the cells of `r` (clipped), keeping their characters.
    pub fn set_style(&mut self, r: Rect, style: Style) {
        let r = r.intersect(&self.area());
        for y in r.y..r.bottom() {
            for x in r.x..r.right() {
                if let Some(i) = self.idx(x, y) {
                    self.cells[i].style = style;
                }
            }
        }
    }

    fn set(&mut self, x: u16, y: u16, ch: char, style: Style) {
        if let Some(i) = self.idx(x, y) {
            self.cells[i] = Cell { ch, style };
        }
    }

    /// Writes untrusted `text` starting at (`x`, `y`), clipped to the buffer and to `max_w`
    /// columns. Every char becomes exactly one cell, sanitized by
    /// [`sanitize_char`](crate::text::sanitize_char): control, C1, bidi, zero-width, combining
    /// and wide characters can never reach the terminal. Returns the columns written.
    pub fn put_str(&mut self, x: u16, y: u16, text: &str, style: Style, max_w: u16) -> u16 {
        let mut n: u16 = 0;
        if y >= self.h {
            return 0;
        }
        for c in text.chars() {
            if n >= max_w {
                break;
            }
            let Some(cx) = x.checked_add(n) else { break };
            if cx >= self.w {
                break;
            }
            self.set(cx, y, sanitize_char(c), style);
            n += 1;
        }
        n
    }

    /// Writes `text` clipped to `r` on its row `row` (relative to `r`).
    pub fn put_in(&mut self, r: Rect, row: u16, text: &str, style: Style) -> u16 {
        if row >= r.h {
            return 0;
        }
        let max_w = r.w.min(self.w.saturating_sub(r.x));
        self.put_str(r.x, r.y + row, text, style, max_w)
    }

    /// Framework-drawn glyph (box drawing, arrows, blocks) that bypasses sanitizing.
    /// Not reachable with untrusted data: callers pass literals only.
    pub(crate) fn put_glyph(&mut self, x: u16, y: u16, ch: char, style: Style) {
        self.set(x, y, ch, style);
    }

    /// The buffer as plain text, one string per row (trailing spaces kept).
    pub fn to_plain_lines(&self) -> Vec<String> {
        (0..self.h)
            .map(|y| {
                let start = y as usize * self.w as usize;
                self.cells[start..start + self.w as usize]
                    .iter()
                    .map(|c| c.ch)
                    .collect()
            })
            .collect()
    }

    /// The terminal output that turns the screen showing `prev` into this buffer, touching
    /// only changed cells. A full redraw (clear, then every cell) when `prev` is `None` or has
    /// another size. Empty when nothing changed. Ends with a style reset when it wrote anything.
    pub fn diff(&self, prev: Option<&Buffer>) -> String {
        let prev = prev.filter(|p| p.w == self.w && p.h == self.h);
        let mut out = String::new();
        if prev.is_none() {
            if self.w == 0 || self.h == 0 {
                return out;
            }
            out.push_str("\x1b[0m\x1b[2J");
        }
        let mut style: Option<Style> = None;
        // Cursor position after the last written cell, to skip redundant moves.
        let mut cursor: Option<(u16, u16)> = None;
        for y in 0..self.h {
            for x in 0..self.w {
                let i = y as usize * self.w as usize + x as usize;
                let cell = self.cells[i];
                if prev.is_some_and(|p| p.cells[i] == cell) {
                    continue;
                }
                if cursor != Some((x, y)) {
                    let _ = write!(out, "\x1b[{};{}H", y + 1, x + 1);
                }
                if style != Some(cell.style) {
                    out.push_str(&cell.style.sgr());
                    style = Some(cell.style);
                }
                out.push(cell.ch);
                cursor = Some((x + 1, y));
            }
        }
        if style.is_some() && style != Some(Style::new()) {
            out.push_str("\x1b[0m");
        }
        out
    }
}

#[cfg(test)]
mod tests;
