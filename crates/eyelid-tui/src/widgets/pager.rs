//! Scrollable text with `/` search.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::keys::Key;
use crate::style::{Color, Style};
use crate::text::sanitize_char;
use crate::widgets::line_edit::LineEdit;

/// What the caller should do after [`Pager::handle_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagerAction {
    /// The key was handled (or ignored); keep the pager open.
    None,
    /// The user asked to close the pager.
    Close,
}

/// A line-oriented text viewer. Lines are untrusted: they are sanitized when drawn.
#[derive(Debug, Clone, Default)]
pub struct Pager {
    lines: Vec<String>,
    scroll: usize,
    /// Rows of text shown by the last render.
    page: usize,
    query: String,
    /// Match start positions as (line, column), columns in sanitized chars.
    matches: Vec<(usize, usize)>,
    current: Option<usize>,
    input: Option<LineEdit>,
    /// Scroll so the current match is visible at the next render.
    reveal: bool,
}

impl Pager {
    pub fn new(lines: Vec<String>) -> Self {
        Self {
            lines,
            page: 1,
            ..Self::default()
        }
    }

    /// Replaces the content, keeping scroll and re-running the search.
    pub fn set_lines(&mut self, lines: Vec<String>) {
        self.lines = lines;
        self.scroll = self.scroll.min(self.max_scroll());
        self.rebuild_matches();
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    pub fn scroll(&self) -> usize {
        self.scroll
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    /// 1-based index of the current match and the match count.
    pub fn match_position(&self) -> Option<(usize, usize)> {
        self.current.map(|c| (c + 1, self.matches.len()))
    }

    pub fn is_searching(&self) -> bool {
        self.input.is_some()
    }

    fn max_scroll(&self) -> usize {
        self.lines.len().saturating_sub(self.page.max(1))
    }

    pub fn scroll_by(&mut self, delta: isize) {
        self.scroll = self
            .scroll
            .saturating_add_signed(delta)
            .min(self.max_scroll());
    }

    pub fn page_by(&mut self, pages: isize) {
        self.scroll_by(pages.saturating_mul(self.page.max(1) as isize));
    }

    pub fn home(&mut self) {
        self.scroll = 0;
    }

    pub fn end(&mut self) {
        self.scroll = self.max_scroll();
    }

    /// Sets the search text (case-insensitive over what is displayed) and jumps to the first
    /// match at or below the top line. An empty query clears the search.
    pub fn set_search(&mut self, query: &str) {
        self.query = query.chars().map(fold).collect();
        self.rebuild_matches();
        self.current = self.matches.iter().position(|&(l, _)| l >= self.scroll).or(
            if self.matches.is_empty() {
                None
            } else {
                Some(0)
            },
        );
        self.reveal = self.current.is_some();
    }

    pub fn clear_search(&mut self) {
        self.set_search("");
    }

    fn rebuild_matches(&mut self) {
        self.matches.clear();
        if self.query.is_empty() {
            self.current = None;
            return;
        }
        let q: Vec<char> = self.query.chars().collect();
        for (li, line) in self.lines.iter().enumerate() {
            let chars: Vec<char> = line.chars().map(fold).collect();
            if chars.len() < q.len() {
                continue;
            }
            for col in 0..=chars.len() - q.len() {
                if chars[col..col + q.len()] == q[..] {
                    self.matches.push((li, col));
                }
            }
        }
        self.current = match self.matches.len() {
            0 => None,
            n => Some(self.current.unwrap_or(0).min(n - 1)),
        };
    }

    pub fn next_match(&mut self) {
        if self.matches.is_empty() {
            return;
        }
        self.current = Some(self.current.map_or(0, |c| (c + 1) % self.matches.len()));
        self.reveal = true;
    }

    pub fn prev_match(&mut self) {
        if self.matches.is_empty() {
            return;
        }
        let n = self.matches.len();
        self.current = Some(self.current.map_or(n - 1, |c| (c + n - 1) % n));
        self.reveal = true;
    }

    /// Handles a key: scrolling, `/` search entry, `n`/`N` next/previous match. Esc first
    /// leaves search entry, then clears the search, then closes; `q` closes.
    pub fn handle_key(&mut self, key: Key) -> PagerAction {
        if let Some(edit) = &mut self.input {
            match key {
                Key::Enter => self.input = None,
                Key::Esc => {
                    self.input = None;
                    self.clear_search();
                }
                Key::CtrlC => return PagerAction::Close,
                k => {
                    if edit.handle_key(k) {
                        let text = edit.text().to_string();
                        self.set_search(&text);
                    }
                }
            }
            return PagerAction::None;
        }
        match key {
            Key::Char('q') | Key::CtrlC => return PagerAction::Close,
            Key::Esc => {
                if self.query.is_empty() {
                    return PagerAction::Close;
                }
                self.clear_search();
            }
            Key::Char('/') => self.input = Some(LineEdit::new(&self.query)),
            Key::Char('n') => self.next_match(),
            Key::Char('N') => self.prev_match(),
            Key::Up | Key::Char('k') => self.scroll_by(-1),
            Key::Down | Key::Char('j') | Key::Enter => self.scroll_by(1),
            Key::PageUp => self.page_by(-1),
            Key::PageDown | Key::Char(' ') => self.page_by(1),
            Key::Home | Key::Char('g') => self.home(),
            Key::End | Key::Char('G') => self.end(),
            _ => {}
        }
        PagerAction::None
    }

    /// Draws the text in `area`; while searching (or with an active query) the last row shows
    /// the search prompt.
    pub fn render(&mut self, buf: &mut Buffer, area: Rect) {
        if area.is_empty() {
            return;
        }
        let show_bar = self.input.is_some() || !self.query.is_empty();
        let text_h = if show_bar && area.h > 1 {
            area.h - 1
        } else {
            area.h
        };
        self.page = text_h as usize;
        self.scroll = self.scroll.min(self.max_scroll());
        if self.reveal {
            self.reveal = false;
            if let Some(&(line, _)) = self.current.and_then(|c| self.matches.get(c)) {
                if line < self.scroll || line >= self.scroll + self.page {
                    self.scroll = line.saturating_sub(self.page / 2).min(self.max_scroll());
                }
            }
        }

        let plain = Style::new();
        let hit = Style::new().fg(Color::Black).bg(Color::Yellow);
        let cur = Style::new().fg(Color::Black).bg(Color::Cyan).bold();
        let qlen = self.query.chars().count() as u16;
        for row in 0..text_h {
            let li = self.scroll + row as usize;
            let Some(line) = self.lines.get(li) else {
                break;
            };
            buf.put_in(area, row, line, plain);
            if qlen == 0 {
                continue;
            }
            let first = self.matches.partition_point(|&(l, _)| l < li);
            for (mi, &(l, col)) in self.matches.iter().enumerate().skip(first) {
                if l != li {
                    break;
                }
                let style = if Some(mi) == self.current { cur } else { hit };
                let x = col.min(u16::MAX as usize) as u16;
                if x < area.w {
                    let r = Rect::new(area.x + x, area.y + row, qlen.min(area.w - x), 1);
                    buf.set_style(r, style);
                }
            }
        }

        if show_bar && area.h > 1 {
            let bar = Rect::new(area.x, area.y + area.h - 1, area.w, 1);
            let status = match self.match_position() {
                Some((i, n)) => format!("[{i}/{n}]"),
                None if self.query.is_empty() => String::new(),
                None => "[no match]".to_string(),
            };
            let sw = status.chars().count() as u16;
            let text_w = bar.w.saturating_sub(1 + sw);
            buf.put_str(bar.x, bar.y, "/", Style::new().bold(), 1);
            match &self.input {
                Some(edit) => {
                    edit.render(buf, Rect::new(bar.x + 1, bar.y, text_w, 1), Style::new())
                }
                None => {
                    buf.put_str(bar.x + 1, bar.y, &self.query, Style::new().bold(), text_w);
                }
            }
            buf.put_str(
                bar.x + bar.w.saturating_sub(sw),
                bar.y,
                &status,
                Style::new().dim(),
                sw,
            );
        }
    }
}

/// Maps a char to what is displayed (sanitized) and folds ASCII case.
fn fold(c: char) -> char {
    sanitize_char(c).to_ascii_lowercase()
}

#[cfg(test)]
mod tests;
