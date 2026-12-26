//! One-line status bar with left and right aligned segments.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::style::Style;

/// A piece of text with its own style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub text: String,
    pub style: Style,
}

impl Span {
    pub fn new(text: impl Into<String>, style: Style) -> Self {
        Self {
            text: text.into(),
            style,
        }
    }

    pub fn plain(text: impl Into<String>) -> Self {
        Self::new(text, Style::new())
    }
}

/// Fills one row with `base`, left spans from the left edge and right spans against the
/// right edge. The right part is dropped when it would overlap the left part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusLine {
    pub left: Vec<Span>,
    pub right: Vec<Span>,
    pub base: Style,
}

impl StatusLine {
    pub fn new(base: Style) -> Self {
        Self {
            base,
            ..Self::default()
        }
    }

    pub fn render(&self, buf: &mut Buffer, area: Rect) {
        if area.is_empty() {
            return;
        }
        let row = Rect::new(area.x, area.y, area.w, 1);
        buf.fill(row, self.base);
        let mut x = 0u16;
        for s in &self.left {
            x += buf.put_in(
                Rect::new(area.x + x, area.y, area.w - x, 1),
                0,
                &s.text,
                merge(self.base, s.style),
            );
        }
        let rw: u16 = self
            .right
            .iter()
            .map(|s| s.text.chars().count().min(u16::MAX as usize) as u16)
            .fold(0, u16::saturating_add);
        if rw > 0 && rw.saturating_add(x) < area.w {
            let mut rx = area.w - rw;
            for s in &self.right {
                rx += buf.put_in(
                    Rect::new(area.x + rx, area.y, area.w - rx, 1),
                    0,
                    &s.text,
                    merge(self.base, s.style),
                );
            }
        }
    }
}

/// `over` on top of `base`: unset colors fall through to the base, attributes add up.
fn merge(base: Style, over: Style) -> Style {
    use crate::style::Color;
    Style {
        fg: if over.fg == Color::Default {
            base.fg
        } else {
            over.fg
        },
        bg: if over.bg == Color::Default {
            base.bg
        } else {
            over.bg
        },
        bold: base.bold || over.bold,
        dim: base.dim || over.dim,
        underline: base.underline || over.underline,
        reverse: base.reverse || over.reverse,
    }
}

#[cfg(test)]
mod tests;
