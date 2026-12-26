//! Centered bordered box.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::style::Style;

/// A centered, bordered box with a title.
#[derive(Debug, Clone)]
pub struct Popup {
    pub title: String,
    /// Desired outer size including the border; clamped to the screen.
    pub width: u16,
    pub height: u16,
    pub border_style: Style,
    pub fill_style: Style,
}

impl Popup {
    pub fn new(title: impl Into<String>, width: u16, height: u16) -> Self {
        Self {
            title: title.into(),
            width,
            height,
            border_style: Style::new().bold(),
            fill_style: Style::new(),
        }
    }

    /// The outer rectangle: centered in `screen`, clamped to it.
    pub fn outer(&self, screen: Rect) -> Rect {
        let w = self.width.min(screen.w);
        let h = self.height.min(screen.h);
        Rect::new(
            screen.x + (screen.w - w) / 2,
            screen.y + (screen.h - h) / 2,
            w,
            h,
        )
    }

    /// Clears the box area, draws the border and title, and returns the inner rectangle for
    /// the caller's content (empty when the box is too small for a border).
    pub fn render(&self, buf: &mut Buffer, screen: Rect) -> Rect {
        let outer = self.outer(screen).intersect(&buf.area());
        buf.fill(outer, self.fill_style);
        if outer.w < 2 || outer.h < 2 {
            return Rect::new(outer.x, outer.y, 0, 0);
        }
        let (x0, y0) = (outer.x, outer.y);
        let (x1, y1) = (outer.right() - 1, outer.bottom() - 1);
        let s = self.border_style;
        for x in x0 + 1..x1 {
            buf.put_glyph(x, y0, '─', s);
            buf.put_glyph(x, y1, '─', s);
        }
        for y in y0 + 1..y1 {
            buf.put_glyph(x0, y, '│', s);
            buf.put_glyph(x1, y, '│', s);
        }
        buf.put_glyph(x0, y0, '┌', s);
        buf.put_glyph(x1, y0, '┐', s);
        buf.put_glyph(x0, y1, '└', s);
        buf.put_glyph(x1, y1, '┘', s);
        if !self.title.is_empty() && outer.w > 4 {
            let title = format!(" {} ", self.title);
            buf.put_str(x0 + 2, y0, &title, s, outer.w - 4);
        }
        outer.inner(1)
    }
}

#[cfg(test)]
mod tests;
