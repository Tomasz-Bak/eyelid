use std::net::SocketAddr;

use crate::model::Model;
use crate::ui::format::format_age;
use crate::ui::table::{Align, Column, Table, TableCell, TableRow};
use crate::ui::{Frame, Tab, View};

pub fn render(
    model: &Model,
    view: &View,
    frame: &Frame,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let mut table = Table::new(vec![
        Column::fixed("PID", 7, Align::Right),
        Column::fixed("COMM", 16, Align::Left),
        Column::fixed("PARENT", 12, Align::Left),
        Column::fixed("PROTO", 5, Align::Left),
        Column::fixed("AGE", 6, Align::Right),
        Column::fixed("LOCAL", 28, Align::Left),
        Column::flex("REMOTE", Align::Left),
    ]);

    let mut conns: Vec<&crate::model::Conn> = model.conns.values().collect();
    conns.sort_by(|a, b| {
        b.since_ns
            .cmp(&a.since_ns)
            .then_with(|| a.key.sport.cmp(&b.key.sport))
    });

    for c in conns {
        let pid_str = if c.pid == 0 {
            "-".to_string()
        } else {
            c.pid.to_string()
        };
        let comm_str = model
            .procs
            .get(&c.pid)
            .map(|p| p.comm.as_str())
            .unwrap_or("-");
        // Parent comm gives context when the process name is generic (e.g. "exe" after a
        // /proc/self/exe re-exec). Falls back to the bare PPID if the parent exec was not
        // observed (started before eyelidd).
        let parent_str = match model.procs.get(&c.pid) {
            Some(p) => match model.procs.get(&p.ppid) {
                Some(parent) => parent.comm.clone(),
                None => format!("[{}]", p.ppid),
            },
            None => "-".to_string(),
        };
        let proto_str = eyelid_common::proto::protocol_name(c.key.protocol);
        let age = format_age(frame.now_ns.saturating_sub(c.since_ns));
        let local = SocketAddr::new(c.key.saddr, c.key.sport).to_string();
        let remote = match &c.remote_domain {
            Some(domain) => format!("{domain}:{} ({})", c.key.dport, c.key.daddr),
            None => SocketAddr::new(c.key.daddr, c.key.dport).to_string(),
        };

        table.add_row(TableRow::new(vec![
            TableCell::plain(pid_str),
            TableCell::plain(comm_str),
            TableCell::plain(parent_str),
            TableCell::plain(proto_str),
            TableCell::plain(age),
            TableCell::plain(local),
            TableCell::plain(remote),
        ]));
    }

    crate::ui::render_table(&table, view, Tab::Connections, body_h, cols)
}
