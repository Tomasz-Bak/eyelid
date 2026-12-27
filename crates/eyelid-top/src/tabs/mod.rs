//! The six tabs. Each owns its state and draws itself; [`Tabs`] is the dispatcher.

pub mod alerts;
pub mod connections;
pub mod dns;
pub mod events;
pub mod hardware;
pub mod processes;

use crate::ids::Ids;
use crate::model::{BaselineView, Model};
use eyelid_common::{DeviceClass, Severity};
use eyelid_logfmt::notification::Notification;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::style::{Color, Style};
use eyelid_tui::widgets::table::{Table, TableState};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabId {
    Alerts,
    Hardware,
    Processes,
    Connections,
    Dns,
    Events,
}

impl TabId {
    pub const ALL: [TabId; 6] = [
        Self::Alerts,
        Self::Hardware,
        Self::Processes,
        Self::Connections,
        Self::Dns,
        Self::Events,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Alerts => "Alerts",
            Self::Hardware => "Hardware",
            Self::Processes => "Processes",
            Self::Connections => "Connections",
            Self::Dns => "DNS",
            Self::Events => "Events",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    /// The tab named `s` on the command line (lowercase title).
    pub fn parse(s: &str) -> Option<TabId> {
        Self::ALL
            .into_iter()
            .find(|t| t.title().eq_ignore_ascii_case(s))
    }
}

/// Read-only state every tab draws from.
pub struct Env<'a> {
    pub model: &'a Model,
    pub baseline: &'a BaselineView,
    /// PCI and USB id names, for display only.
    pub ids: &'a Ids,
    pub now_ns: u64,
}

/// What opening an alert detail remembers for the keys inside the popup.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocCtx {
    /// The alert shown; opening it marks it seen.
    pub seq: Option<u64>,
    /// `r`/`t` scan the log for this process at `at_ns`.
    pub pid: Option<u32>,
    pub at_ns: u64,
    /// `h` jumps to this hardware item.
    pub hardware: Option<(DeviceClass, String)>,
}

/// A report, timeline or summary over the current system boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drill {
    Report { pid: u32, at_ns: u64 },
    Timeline { pid: u32 },
    Summary,
}

/// What a tab asks the application to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    /// A text popup.
    Detail {
        title: String,
        lines: Vec<String>,
        ctx: DocCtx,
    },
    Drill(Drill),
    MarkAllSeen,
    /// Export these notifications (oldest first).
    Export(Vec<Notification>),
    /// A transient message for the status line.
    Status(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The tab does not use the key.
    Ignored,
    /// The key changed the tab (redraw).
    Handled,
    Request(Request),
}

pub trait Tab {
    /// Short key hints for the footer.
    fn hint(&self) -> &'static str;
    fn filter(&self) -> &str;
    fn set_filter(&mut self, filter: &str);
    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env);
    fn on_key(&mut self, key: Key, env: &Env) -> Outcome;
}

/// The state of all tabs.
#[derive(Default)]
pub struct Tabs {
    pub alerts: alerts::AlertsTab,
    pub hardware: hardware::HardwareTab,
    pub processes: processes::ProcessesTab,
    pub connections: connections::ConnectionsTab,
    pub dns: dns::DnsTab,
    pub events: events::EventsTab,
}

impl Tabs {
    pub fn get(&self, id: TabId) -> &dyn Tab {
        match id {
            TabId::Alerts => &self.alerts,
            TabId::Hardware => &self.hardware,
            TabId::Processes => &self.processes,
            TabId::Connections => &self.connections,
            TabId::Dns => &self.dns,
            TabId::Events => &self.events,
        }
    }

    pub fn get_mut(&mut self, id: TabId) -> &mut dyn Tab {
        match id {
            TabId::Alerts => &mut self.alerts,
            TabId::Hardware => &mut self.hardware,
            TabId::Processes => &mut self.processes,
            TabId::Connections => &mut self.connections,
            TabId::Dns => &mut self.dns,
            TabId::Events => &mut self.events,
        }
    }
}

/// Moves the selection of `state` over `table` for a navigation key; false for other keys.
pub fn navigate(state: &mut TableState, table: &Table, key: Key) -> bool {
    if is_navigation(key) {
        // A fresh list has its first row current, so the first move goes to the second.
        state.ensure(table);
    }
    match key {
        Key::Up | Key::Char('k') => state.move_by(table, -1),
        Key::Down | Key::Char('j') => state.move_by(table, 1),
        Key::PageUp => state.page(table, false),
        Key::PageDown => state.page(table, true),
        Key::Home | Key::Char('g') => state.home(table),
        Key::End | Key::Char('G') => state.end(table),
        _ => return false,
    }
    true
}

pub fn is_navigation(key: Key) -> bool {
    matches!(
        key,
        Key::Up
            | Key::Down
            | Key::PageUp
            | Key::PageDown
            | Key::Home
            | Key::End
            | Key::Char('k' | 'j' | 'g' | 'G')
    )
}

/// Foreground color of a severity.
pub fn severity_style(s: Severity) -> Style {
    match s {
        Severity::Low => Style::new().fg(Color::Cyan),
        Severity::Medium => Style::new().fg(Color::Yellow),
        Severity::High => Style::new().fg(Color::Red),
        Severity::Critical => Style::new().fg(Color::Red).bold(),
    }
}

/// `MM-DD HH:MM:SS` (UTC) of an epoch time: alerts can be days apart.
pub fn short_utc(ns: u64) -> String {
    let full = eyelid_common::util::format_utc(ns);
    // `YYYY-MM-DDTHH:MM:SS.mmmZ`
    match (full.get(5..10), full.get(11..19)) {
        (Some(date), Some(time)) => format!("{date} {time}"),
        _ => full,
    }
}

/// A table that shows `selected` highlighted only while its pane has the focus.
pub fn pane_style(focused: bool) -> Style {
    if focused {
        Style::new().reverse()
    } else {
        Style::new().bold()
    }
}

#[cfg(test)]
mod tests;
