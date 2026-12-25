pub mod chrome;
pub mod format;
pub mod table;
pub mod views;

use std::fmt::Write as _;

use crate::model::Model;
use crate::ui::table::Table;

/// Minimum terminal column width required to render the full UI.
pub const MIN_COLS: usize = 40;
/// Minimum terminal row height required to render the full UI.
pub const MIN_ROWS: usize = 8;
/// Total number of header and footer chrome rows (header, counters, tab bar, footer).
pub const CHROME_ROWS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Processes,
    Connections,
    Dns,
    Events,
    Devices,
}

impl Tab {
    pub fn index(self) -> usize {
        match self {
            Self::Processes => 0,
            Self::Connections => 1,
            Self::Dns => 2,
            Self::Events => 3,
            Self::Devices => 4,
        }
    }

    pub fn next(self) -> Tab {
        match self {
            Self::Processes => Self::Connections,
            Self::Connections => Self::Dns,
            Self::Dns => Self::Events,
            Self::Events => Self::Devices,
            Self::Devices => Self::Processes,
        }
    }

    pub fn prev(self) -> Tab {
        match self {
            Self::Processes => Self::Devices,
            Self::Connections => Self::Processes,
            Self::Dns => Self::Connections,
            Self::Events => Self::Dns,
            Self::Devices => Self::Events,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub tab: Tab,
    pub scroll: [usize; 5],
    pub filter: String,
    pub editing_filter: bool,
    pub paused: bool,
}

impl Default for View {
    fn default() -> Self {
        Self {
            tab: Tab::Processes,
            scroll: [0; 5],
            filter: String::new(),
            editing_filter: false,
            paused: false,
        }
    }
}

pub struct Frame<'a> {
    pub label: &'a str,
    pub status: &'a str,
    pub rate: f64,
    pub now_ns: u64,
    pub cols: u16,
    pub rows: u16,
}

pub struct Rendered {
    pub lines: Vec<String>,
    pub max_scroll: usize,
}

pub fn render(model: &Model, view: &View, frame: &Frame) -> Rendered {
    let cols = frame.cols as usize;
    let rows = frame.rows as usize;

    if cols < MIN_COLS || rows < MIN_ROWS {
        let mut lines = Vec::with_capacity(rows);
        if rows > 0 {
            lines.push(format::fit(
                &format!("terminal too small (need {MIN_COLS}x{MIN_ROWS})"),
                cols,
            ));
            for _ in 1..rows {
                lines.push(format::fit("", cols));
            }
        }
        return Rendered {
            lines,
            max_scroll: 0,
        };
    }

    let line1 = chrome::render_header(frame, model.notice.as_deref());
    let line2 = chrome::render_counters(model, cols);
    let line3 = chrome::render_tab_bar(view.tab, cols);
    let line_r = chrome::render_footer(view, cols);

    let body_h = rows - CHROME_ROWS;

    let (body_lines, max_scroll) = match view.tab {
        Tab::Processes => views::processes::render(model, view, frame, body_h, cols),
        Tab::Connections => views::connections::render(model, view, frame, body_h, cols),
        Tab::Dns => views::dns::render(model, view, frame, body_h, cols),
        Tab::Events => views::events::render(model, view, frame, body_h, cols),
        Tab::Devices => views::devices::render(model, view, frame, body_h, cols),
    };

    let mut lines = Vec::with_capacity(rows);
    lines.push(line1);
    lines.push(line2);
    lines.push(line3);
    lines.extend(body_lines);
    lines.push(line_r);

    Rendered { lines, max_scroll }
}

pub fn compose(lines: &[String]) -> String {
    let mut out = String::with_capacity(lines.len() * 128);
    out.push_str("\x1b[H");
    for (i, line) in lines.iter().enumerate() {
        let _ = write!(out, "\x1b[{};1H{}{}\x1b[K", i + 1, line, format::SGR_RESET);
    }
    out
}

/// Renders a table view with scrolling and filtering for the given tab.
pub fn render_table(
    table: &Table,
    view: &View,
    tab: Tab,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let data_h = body_h.saturating_sub(1);
    let scroll = view.scroll[tab.index()];
    table.render(cols, data_h, scroll, &view.filter)
}

#[cfg(test)]
mod tests;
