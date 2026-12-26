//! Established connections, newest first.

use super::{is_navigation, navigate, Drill, Env, Outcome, Request, Tab};
use crate::model::Conn;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::text::format_age;
use eyelid_tui::widgets::table::{Align, Cell, Column, Row, Table, TableState};
use std::net::SocketAddr;

#[derive(Default)]
pub struct ConnectionsTab {
    state: TableState,
    filter: String,
}

/// Stable identity of a connection: protocol and both endpoints.
fn conn_key(c: &Conn) -> String {
    format!(
        "{}/{}>{}",
        c.key.protocol,
        SocketAddr::new(c.key.saddr, c.key.sport),
        SocketAddr::new(c.key.daddr, c.key.dport)
    )
}

impl ConnectionsTab {
    /// The table and, parallel to its rows' keys, the owning pid of each connection.
    fn table(&self, env: &Env) -> (Table, Vec<(String, u32)>) {
        let model = env.model;
        let mut table = Table::new(vec![
            Column::fixed("PID", 7, Align::Right),
            Column::fixed("COMM", 16, Align::Left),
            Column::fixed("PARENT", 12, Align::Left),
            Column::fixed("PROTO", 5, Align::Left),
            Column::fixed("AGE", 6, Align::Right),
            Column::fixed("LOCAL", 28, Align::Left),
            Column::flex("REMOTE", Align::Left),
        ]);
        table.filter = self.filter.clone();

        let mut conns: Vec<&Conn> = model.conns.values().collect();
        conns.sort_by(|a, b| {
            b.since_ns
                .cmp(&a.since_ns)
                .then_with(|| a.key.sport.cmp(&b.key.sport))
        });
        let mut owners = Vec::with_capacity(conns.len());
        for c in conns {
            let pid = if c.pid == 0 {
                "-".to_string()
            } else {
                c.pid.to_string()
            };
            let comm = model.procs.get(&c.pid).map_or("-", |p| p.comm.as_str());
            // Parent comm gives context when the process name is generic (e.g. "exe" after a
            // /proc/self/exe re-exec). Falls back to the bare PPID if the parent exec was not
            // observed (started before eyelidd).
            let parent = match model.procs.get(&c.pid) {
                Some(p) => match model.procs.get(&p.ppid) {
                    Some(parent) => parent.comm.clone(),
                    None => format!("[{}]", p.ppid),
                },
                None => "-".to_string(),
            };
            let remote = match &c.remote_domain {
                Some(domain) => format!("{domain}:{} ({})", c.key.dport, c.key.daddr),
                None => SocketAddr::new(c.key.daddr, c.key.dport).to_string(),
            };
            let key = conn_key(c);
            owners.push((key.clone(), c.pid));
            table.push(Row::new(
                key,
                vec![
                    Cell::plain(pid),
                    Cell::plain(comm),
                    Cell::plain(parent),
                    Cell::plain(eyelid_common::proto::protocol_name(c.key.protocol)),
                    Cell::plain(format_age(env.now_ns.saturating_sub(c.since_ns))),
                    Cell::plain(SocketAddr::new(c.key.saddr, c.key.sport).to_string()),
                    Cell::plain(remote),
                ],
            ));
        }
        (table, owners)
    }
}

impl Tab for ConnectionsTab {
    fn hint(&self) -> &'static str {
        "Enter report  t timeline"
    }

    fn filter(&self) -> &str {
        &self.filter
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
    }

    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env) {
        self.table(env).0.render_auto(buf, area, &mut self.state);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        let (table, owners) = self.table(env);
        match key {
            k if is_navigation(k) => {
                navigate(&mut self.state, &table, k);
                Outcome::Handled
            }
            Key::Enter | Key::Char('t') => {
                self.state.ensure(&table);
                let Some(sel) = table.selected_row(&self.state) else {
                    return Outcome::Ignored;
                };
                let pid = owners.iter().find(|(k, _)| *k == sel.key).map(|(_, p)| *p);
                match pid {
                    Some(0) | None => {
                        Outcome::Request(Request::Status("connection has no known process".into()))
                    }
                    Some(pid) if key == Key::Enter => {
                        Outcome::Request(Request::Drill(Drill::Report {
                            pid,
                            at_ns: env.now_ns,
                        }))
                    }
                    Some(pid) => Outcome::Request(Request::Drill(Drill::Timeline { pid })),
                }
            }
            _ => Outcome::Ignored,
        }
    }
}
