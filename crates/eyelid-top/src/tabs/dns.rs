//! Recent DNS queries (upper pane) and the busiest domains (lower pane).

use super::events::dns_action_style;
use super::{is_navigation, navigate, pane_style, Env, Outcome, Tab};
use crate::model::DomainStat;
use eyelid_common::{format_time, DnsAction};
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::layout::{vsplit, Constraint};
use eyelid_tui::style::{Color, Style};
use eyelid_tui::widgets::table::{Align, Cell, Column, Row, Table, TableState};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Pane {
    #[default]
    Queries,
    Domains,
}

#[derive(Default)]
pub struct DnsTab {
    focus: Pane,
    queries: TableState,
    domains: TableState,
    filter: String,
}

impl DnsTab {
    fn queries_table(&self, env: &Env) -> Table {
        let model = env.model;
        let mut table = Table::new(vec![
            Column::fixed("TIME UTC", 12, Align::Left),
            Column::fixed("ACTION", 9, Align::Left),
            Column::fixed("RCODE", 11, Align::Left),
            Column::fixed("PID", 7, Align::Right),
            Column::fixed("COMM", 16, Align::Left),
            Column::fixed("SERVER", 21, Align::Left),
            Column::fixed("TYPE", 5, Align::Left),
            Column::fixed("LAT", 8, Align::Right),
            Column::flex("DOMAIN", Align::Left),
        ]);
        table.filter = self.filter.clone();
        for (i, d) in model.dns_recent.iter().enumerate().rev() {
            let action = match (d.action, d.late) {
                (DnsAction::Malformed, _) => "MALFORMED",
                (DnsAction::Observed, true) => "LATE",
                (DnsAction::Observed, false) => "SEEN",
            };
            let pid = match d.client_pid {
                Some(0) | None => "-".to_string(),
                Some(p) => p.to_string(),
            };
            let comm = d
                .client_comm
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    d.client_pid
                        .and_then(|pid| model.procs.get(&pid).map(|p| p.comm.as_str()))
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("-");
            let lat = if d.rcode.is_none() || d.unsolicited {
                "-".to_string()
            } else {
                format!("{}us", d.latency_us)
            };
            let rcode_text = if d.truncated {
                format!("{}+TC", d.rcode_name())
            } else {
                d.rcode_name().to_string()
            };
            // A missing response is the interesting case (dropped upstream, dead resolver).
            let rcode = match (d.action, d.rcode) {
                (DnsAction::Malformed, _) => Cell::plain("-"),
                (_, None) => Cell::styled(rcode_text, Style::new().fg(Color::Yellow)),
                (_, Some(_)) => Cell::plain(rcode_text),
            };
            table.push(Row::new(
                (model.dns_first_seq + i as u64).to_string(),
                vec![
                    Cell::plain(format_time(d.timestamp_ns)),
                    Cell::styled(action, dns_action_style(d.action)),
                    rcode,
                    Cell::plain(pid),
                    Cell::plain(comm),
                    Cell::plain(d.server_addr.to_string()),
                    Cell::plain(d.qtype_name()),
                    Cell::plain(lat),
                    Cell::plain(d.domain.as_str()),
                ],
            ));
        }
        table
    }

    fn domains_table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("QUERIES", 8, Align::Right),
            Column::fixed("LAST UTC", 12, Align::Left),
            Column::flex("DOMAIN", Align::Left),
        ]);
        table.filter = self.filter.clone();
        let mut domains: Vec<&DomainStat> = env.model.domains.values().collect();
        domains.sort_by(|a, b| {
            b.queries
                .cmp(&a.queries)
                .then_with(|| a.domain.cmp(&b.domain))
        });
        for s in domains {
            table.push(Row::new(
                s.domain.as_str(),
                vec![
                    Cell::plain(s.queries.to_string()),
                    Cell::plain(format_time(s.last_ns)),
                    Cell::plain(s.domain.as_str()),
                ],
            ));
        }
        table
    }
}

impl Tab for DnsTab {
    fn hint(&self) -> &'static str {
        "Left/Right pane"
    }

    fn filter(&self) -> &str {
        &self.filter
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
    }

    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env) {
        let parts = vsplit(area, &[Constraint::Fill(3), Constraint::Fill(2)]);
        let mut queries = self.queries_table(env);
        queries.selected_style = pane_style(self.focus == Pane::Queries);
        queries.render_auto(buf, parts[0], &mut self.queries);
        let mut domains = self.domains_table(env);
        domains.selected_style = pane_style(self.focus == Pane::Domains);
        domains.render_auto(buf, parts[1], &mut self.domains);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        match key {
            Key::Left => self.focus = Pane::Queries,
            Key::Right => self.focus = Pane::Domains,
            k if is_navigation(k) => match self.focus {
                Pane::Queries => {
                    let table = self.queries_table(env);
                    navigate(&mut self.queries, &table, k);
                }
                Pane::Domains => {
                    let table = self.domains_table(env);
                    navigate(&mut self.domains, &table, k);
                }
            },
            _ => return Outcome::Ignored,
        }
        Outcome::Handled
    }
}
