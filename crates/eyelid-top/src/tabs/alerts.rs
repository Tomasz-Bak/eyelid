//! The alert list: alerts and log-tamper events, newest first.

use super::{
    is_navigation, navigate, severity_style, short_utc, DocCtx, Env, Outcome, Request, Tab,
};
use crate::model::AlertEntry;
use eyelid_common::{DeviceClass, Severity};
use eyelid_logfmt::notification::Notification;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::keys::Key;
use eyelid_tui::style::Style;
use eyelid_tui::widgets::table::{Align, Cell, Column, Row, Table, TableState};
use std::collections::HashMap;

/// The severity floors `s` cycles through.
const FLOORS: [Option<Severity>; 4] = [
    None,
    Some(Severity::Medium),
    Some(Severity::High),
    Some(Severity::Critical),
];

#[derive(Default)]
pub struct AlertsTab {
    state: TableState,
    filter: String,
    floor: usize,
}

impl AlertsTab {
    /// The lowest severity listed.
    pub fn floor(&self) -> Option<Severity> {
        FLOORS[self.floor]
    }

    /// The listed alerts of `env`, newest first, above the severity floor.
    fn listed<'a>(&self, env: &'a Env) -> Vec<&'a AlertEntry> {
        let floor = self.floor();
        env.model
            .alerts
            .iter()
            .rev()
            .filter(|e| floor.is_none_or(|f| e.n.severity >= f))
            .collect()
    }

    fn table(&self, env: &Env) -> Table {
        let mut table = Table::new(vec![
            Column::fixed("TIME UTC", 14, Align::Left),
            Column::fixed("SEV", 8, Align::Left),
            Column::fixed("RULE", 22, Align::Left),
            Column::fixed("PID", 7, Align::Right),
            Column::fixed("COMM", 14, Align::Left),
            Column::flex("SUMMARY", Align::Left),
        ]);
        table.filter = self.filter.clone();
        for e in self.listed(env) {
            let n = &e.n;
            let base = if e.seen {
                Style::new()
            } else {
                Style::new().bold()
            };
            let mut sev = severity_style(n.severity);
            sev.bold |= base.bold;
            table.push(Row::new(
                e.seq.to_string(),
                vec![
                    Cell::styled(short_utc(n.timestamp_ns), base),
                    Cell::styled(n.severity.as_str(), sev),
                    Cell::styled(n.rule.as_str(), base),
                    Cell::styled(n.pid.map_or_else(|| "-".into(), |p| p.to_string()), base),
                    Cell::styled(n.comm.as_deref().unwrap_or("-"), base),
                    Cell::styled(n.summary.as_str(), base),
                ],
            ));
        }
        table
    }

    /// The notifications the table lists now (floor and filter applied), oldest first.
    fn exported(&self, env: &Env) -> Vec<Notification> {
        let table = self.table(env);
        let by_seq: HashMap<u64, &Notification> =
            env.model.alerts.iter().map(|e| (e.seq, &e.n)).collect();
        table
            .visible()
            .iter()
            .rev()
            .filter_map(|r| by_seq.get(&r.key.parse().ok()?).map(|n| (*n).clone()))
            .collect()
    }

    /// Key of the selected alert, if it still exists.
    fn selected<'a>(&self, env: &'a Env, table: &Table) -> Option<&'a AlertEntry> {
        let seq: u64 = table.selected_row(&self.state)?.key.parse().ok()?;
        env.model.alerts.iter().rev().find(|e| e.seq == seq)
    }
}

/// The popup text of one alert: every field and every detail.
pub fn alert_lines(n: &Notification) -> Vec<String> {
    let mut lines = vec![
        format!(
            "time:      {}",
            eyelid_common::util::format_utc(n.timestamp_ns)
        ),
        format!("type:      {}", n.kind.as_str()),
        format!("rule:      {}", n.rule),
        format!("severity:  {}", n.severity.as_str()),
        format!(
            "pid:       {}",
            n.pid.map_or_else(|| "-".into(), |p| p.to_string())
        ),
        format!("comm:      {}", n.comm.as_deref().unwrap_or("-")),
        format!("summary:   {}", n.summary),
    ];
    if n.details.is_empty() {
        lines.push("details:   -".into());
    } else {
        lines.push("details:".into());
        lines.extend(n.details.iter().map(|(k, v)| format!("  {k}: {v}")));
    }
    lines
}

/// The hardware item a device alert is about: `key` (and `class`, else implied by a `usb_*`
/// rule) among its details.
pub fn alert_device(n: &Notification) -> Option<(DeviceClass, String)> {
    let detail = |name: &str| {
        n.details
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let key = detail("key")?;
    let class = match detail("class") {
        Some(c) => DeviceClass::parse(c)?,
        None if n.rule.starts_with("usb_") => DeviceClass::Usb,
        None => return None,
    };
    Some((class, key.to_string()))
}

impl Tab for AlertsTab {
    fn hint(&self) -> &'static str {
        "Enter details  s severity  a all seen  e export"
    }

    fn filter(&self) -> &str {
        &self.filter
    }

    fn set_filter(&mut self, filter: &str) {
        self.filter = filter.to_string();
    }

    fn render(&mut self, buf: &mut Buffer, area: Rect, env: &Env) {
        if area.is_empty() {
            return;
        }
        let table = self.table(env);
        let listed = table.visible().len();
        let floor = self.floor().map_or("all", |s| s.as_str());
        let info = format!(
            " severity: {floor}+   {listed} of {} alerts",
            env.model.alerts.len()
        );
        buf.put_in(area, 0, &info, Style::new().dim());
        let rest = Rect::new(area.x, area.y + 1, area.w, area.h - 1);
        table.render_auto(buf, rest, &mut self.state);
    }

    fn on_key(&mut self, key: Key, env: &Env) -> Outcome {
        match key {
            Key::Char('s') => {
                self.floor = (self.floor + 1) % FLOORS.len();
                Outcome::Handled
            }
            Key::Char('a') => Outcome::Request(Request::MarkAllSeen),
            Key::Char('e') => {
                let rows = self.exported(env);
                if rows.is_empty() {
                    Outcome::Request(Request::Status("no alerts to export".into()))
                } else {
                    Outcome::Request(Request::Export(rows))
                }
            }
            Key::Enter => {
                let table = self.table(env);
                self.state.ensure(&table);
                match self.selected(env, &table) {
                    Some(e) => Outcome::Request(Request::Detail {
                        title: format!("alert {}", e.n.rule),
                        lines: alert_lines(&e.n),
                        ctx: DocCtx {
                            seq: Some(e.seq),
                            pid: e.n.pid,
                            at_ns: e.n.timestamp_ns,
                            hardware: alert_device(&e.n),
                        },
                    }),
                    None => Outcome::Ignored,
                }
            }
            k if is_navigation(k) => {
                let table = self.table(env);
                navigate(&mut self.state, &table, k);
                Outcome::Handled
            }
            _ => Outcome::Ignored,
        }
    }
}
