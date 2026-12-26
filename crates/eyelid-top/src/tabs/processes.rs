//! The process table: one row per live process, newest first.

use super::{is_navigation, navigate, Drill, Env, Outcome, Request, Tab};
use crate::model::Proc;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::text::format_age;
use eyelid_tui::widgets::table::Cell;
use eyelid_tui::widgets::table::{Align, Column, Row, Table, TableState};

#[derive(Default)]
pub struct ProcessesTab {
    state: TableState,
    filter: String,
}

impl ProcessesTab {
    fn table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("PID", 7, Align::Right),
            Column::fixed("PPID", 7, Align::Right),
            Column::fixed("UID", 6, Align::Right),
            Column::fixed("AGE", 6, Align::Right),
            Column::fixed("COMM", 16, Align::Left),
            Column::fixed("HASH", 8, Align::Left),
            Column::flex("PATH", Align::Left),
        ]);
        table.filter = self.filter.clone();

        let mut procs: Vec<&Proc> = env.model.procs.values().collect();
        procs.sort_by(|a, b| {
            b.started_ns
                .cmp(&a.started_ns)
                .then_with(|| a.pid.cmp(&b.pid))
        });
        for p in procs {
            let hash = match &p.exe_hash {
                Some(h) => eyelid_common::util::hex_encode_32(h)[..8].to_string(),
                None => "-".to_string(),
            };
            table.push(Row::new(
                p.pid.to_string(),
                vec![
                    Cell::plain(p.pid.to_string()),
                    Cell::plain(p.ppid.to_string()),
                    Cell::plain(p.uid.to_string()),
                    Cell::plain(format_age(env.now_ns.saturating_sub(p.started_ns))),
                    Cell::plain(p.comm.as_str()),
                    Cell::plain(hash),
                    Cell::plain(p.exe_path.as_deref().unwrap_or(&p.filename)),
                ],
            ));
        }
        table
    }
}

/// The pid a row keyed by a decimal pid stands for.
pub(super) fn selected_pid(state: &TableState, table: &Table) -> Option<u32> {
    table.selected_row(state)?.key.parse().ok()
}

impl Tab for ProcessesTab {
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
        self.table(env).render_auto(buf, area, &mut self.state);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        let table = self.table(env);
        match key {
            k if is_navigation(k) => {
                navigate(&mut self.state, &table, k);
                Outcome::Handled
            }
            Key::Enter | Key::Char('t') => {
                self.state.ensure(&table);
                match selected_pid(&self.state, &table) {
                    Some(pid) if key == Key::Enter => {
                        Outcome::Request(Request::Drill(Drill::Report {
                            pid,
                            at_ns: env.now_ns,
                        }))
                    }
                    Some(pid) => Outcome::Request(Request::Drill(Drill::Timeline { pid })),
                    None => Outcome::Ignored,
                }
            }
            _ => Outcome::Ignored,
        }
    }
}
