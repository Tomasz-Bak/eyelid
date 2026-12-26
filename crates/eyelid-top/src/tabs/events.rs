//! The raw event feed, newest first.

use super::{is_navigation, navigate, Env, Outcome, Tab};
use eyelid_common::{DnsAction, TelemetryRecord};
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::style::{Color, Style};
use eyelid_tui::widgets::table::{Align, Cell, Column, Row, Table, TableState};

#[derive(Default)]
pub struct EventsTab {
    state: TableState,
    filter: String,
}

/// DNS colors shared by the DNS and event tabs.
pub fn dns_action_style(a: DnsAction) -> Style {
    match a {
        DnsAction::Observed => Style::new().fg(Color::Green),
        DnsAction::Malformed => Style::new().fg(Color::Magenta),
    }
}

impl EventsTab {
    fn table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![Column::flex("EVENT", Align::Left)]);
        table.filter = self.filter.clone();
        let first = env.model.events_first_seq;
        for (i, rec) in env.model.events.iter().enumerate().rev() {
            let style = match rec {
                TelemetryRecord::ProcessExec(_) => Style::new().fg(Color::Cyan),
                TelemetryRecord::ProcessExit(_) => Style::new().fg(Color::Gray),
                TelemetryRecord::SocketState(_) => Style::new().fg(Color::Magenta),
                TelemetryRecord::DnsQuery(d) => dns_action_style(d.action),
                TelemetryRecord::EncryptedDns(_) => Style::new().fg(Color::Yellow),
            };
            table.push(Row::new(
                (first + i as u64).to_string(),
                vec![Cell::styled(rec.format_plain(), style)],
            ));
        }
        table
    }
}

impl Tab for EventsTab {
    fn hint(&self) -> &'static str {
        ""
    }

    fn filter(&self) -> &str {
        &self.filter
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
    }

    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env) {
        self.table(env).render_auto(buf, area, &mut self.state);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        if !is_navigation(key) {
            return Outcome::Ignored;
        }
        let table = self.table(env);
        navigate(&mut self.state, &table, key);
        Outcome::Handled
    }
}
