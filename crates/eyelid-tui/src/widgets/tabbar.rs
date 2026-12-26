//! Row of numbered tabs.
#![forbid(unsafe_code)]

use crate::buffer::{Buffer, Rect};
use crate::style::Style;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tab {
    pub title: String,
    /// Optional count or marker shown after the title, e.g. `3` for unseen alerts.
    pub badge: Option<String>,
    /// Style of the badge (e.g. red for critical alerts).
    pub badge_style: Style,
}

impl Tab {
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            badge: None,
            badge_style: Style::new().bold(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabBar {
    pub tabs: Vec<Tab>,
    pub selected: usize,
    pub normal: Style,
    pub active: Style,
}

impl TabBar {
    pub fn new(titles: &[&str]) -> Self {
        Self {
            tabs: titles.iter().map(|t| Tab::new(*t)).collect(),
            selected: 0,
            normal: Style::new(),
            active: Style::new().bold().reverse(),
        }
    }

    pub fn select(&mut self, i: usize) {
        if i < self.tabs.len() {
            self.selected = i;
        }
    }

    pub fn next(&mut self) {
        if !self.tabs.is_empty() {
            self.selected = (self.selected + 1) % self.tabs.len();
        }
    }

    pub fn prev(&mut self) {
        if !self.tabs.is_empty() {
            self.selected = (self.selected + self.tabs.len() - 1) % self.tabs.len();
        }
    }

    pub fn set_badge(&mut self, i: usize, badge: Option<String>, style: Style) {
        if let Some(t) = self.tabs.get_mut(i) {
            t.badge = badge;
            t.badge_style = style;
        }
    }

    /// Draws ` 1 Title ` entries (with badges) left to right on the first row of `area`;
    /// the selected one in the active style. Entries that do not fit are cut off.
    pub fn render(&self, buf: &mut Buffer, area: Rect) {
        if area.is_empty() {
            return;
        }
        buf.fill(Rect::new(area.x, area.y, area.w, 1), self.normal);
        let mut x = 0u16;
        for (i, tab) in self.tabs.iter().enumerate() {
            if x >= area.w {
                break;
            }
            let style = if i == self.selected {
                self.active
            } else {
                self.normal
            };
            let label = format!(" {} {} ", i + 1, tab.title);
            x += buf.put_in(
                Rect::new(area.x + x, area.y, area.w - x, 1),
                0,
                &label,
                style,
            );
            if let Some(badge) = &tab.badge {
                let mut bs = tab.badge_style;
                if i == self.selected {
                    bs.reverse = style.reverse;
                }
                let text = format!("{badge} ");
                x += buf.put_in(
                    Rect::new(area.x + x, area.y, area.w.saturating_sub(x), 1),
                    0,
                    &text,
                    bs,
                );
            }
            x = x.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests;
