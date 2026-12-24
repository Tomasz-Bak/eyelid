use crate::model::{Model, Proc};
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
        Column::fixed("PPID", 7, Align::Right),
        Column::fixed("UID", 6, Align::Right),
        Column::fixed("AGE", 6, Align::Right),
        Column::fixed("COMM", 16, Align::Left),
        Column::fixed("HASH", 8, Align::Left),
        Column::flex("PATH", Align::Left),
    ]);

    let mut procs: Vec<&Proc> = model.procs.values().collect();
    procs.sort_by(|a, b| {
        b.started_ns
            .cmp(&a.started_ns)
            .then_with(|| a.pid.cmp(&b.pid))
    });

    for p in procs {
        let age = format_age(frame.now_ns.saturating_sub(p.started_ns));
        let hash_str = match &p.exe_hash {
            Some(h) => eyelid_common::util::hex_encode_32(h)[..8].to_string(),
            None => "-".to_string(),
        };
        table.add_row(TableRow::new(vec![
            TableCell::plain(p.pid.to_string()),
            TableCell::plain(p.ppid.to_string()),
            TableCell::plain(p.uid.to_string()),
            TableCell::plain(age),
            TableCell::plain(&p.comm),
            TableCell::plain(&hash_str),
            TableCell::plain(p.exe_path.as_deref().unwrap_or(&p.filename)),
        ]));
    }

    crate::ui::render_table(&table, view, Tab::Processes, body_h, cols)
}
