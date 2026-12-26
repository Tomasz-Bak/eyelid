//! Single-line text input.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::keys::Key;
use crate::style::Style;

/// An editable line with a cursor (counted in chars). The text is stored as typed; drawing
/// sanitizes it, one column per char.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LineEdit {
    text: Vec<char>,
    cursor: usize,
}

impl LineEdit {
    /// A line holding `initial` with the cursor at its end.
    pub fn new(initial: &str) -> Self {
        let text: Vec<char> = initial.chars().filter(|c| !c.is_control()).collect();
        let cursor = text.len();
        Self { text, cursor }
    }

    pub fn text(&self) -> String {
        self.text.iter().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Cursor position in chars from the start.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
    }

    pub fn set_text(&mut self, s: &str) {
        *self = Self::new(s);
    }

    /// Applies an editing key. Returns true when the key was an editing key (even when it
    /// changed nothing, like Left at the start); Enter, Esc, Tab and others are left to the
    /// caller. Control characters are never inserted.
    pub fn handle_key(&mut self, key: Key) -> bool {
        match key {
            Key::Char(c) if !c.is_control() => {
                self.text.insert(self.cursor, c);
                self.cursor += 1;
            }
            Key::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.text.remove(self.cursor);
                }
            }
            Key::Delete => {
                if self.cursor < self.text.len() {
                    self.text.remove(self.cursor);
                }
            }
            Key::Left => self.cursor = self.cursor.saturating_sub(1),
            Key::Right => self.cursor = (self.cursor + 1).min(self.text.len()),
            Key::Home => self.cursor = 0,
            Key::End => self.cursor = self.text.len(),
            _ => return false,
        }
        true
    }

    /// Draws the first row of `area`, scrolled horizontally to keep the cursor visible; the
    /// cursor cell is shown reversed.
    pub fn render(&self, buf: &mut Buffer, area: Rect, style: Style) {
        if area.is_empty() {
            return;
        }
        let w = area.w as usize;
        // Room for the cursor cell after the last char.
        let start = (self.cursor + 1).saturating_sub(w);
        let visible: String = self.text.iter().skip(start).take(w).collect();
        buf.fill(Rect::new(area.x, area.y, area.w, 1), style);
        buf.put_str(area.x, area.y, &visible, style, area.w);
        let cx = (self.cursor - start) as u16;
        if cx < area.w {
            let mut cur = style;
            cur.reverse = !cur.reverse;
            buf.set_style(Rect::new(area.x + cx, area.y, 1, 1), cur);
        }
    }
}

#[cfg(test)]
mod tests;
