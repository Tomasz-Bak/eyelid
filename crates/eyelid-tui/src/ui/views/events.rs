use eyelid_common::TelemetryRecord;

use crate::model::Model;
use crate::ui::format::{dns_action_color, FG_CYAN, FG_GRAY, FG_MAGENTA, FG_YELLOW};
use crate::ui::table::{Align, Column, Table, TableCell, TableRow};
use crate::ui::{Frame, Tab, View};

pub fn render(
    model: &Model,
    view: &View,
    _frame: &Frame,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let mut table = Table::new(vec![Column::flex("EVENT", Align::Left)]);

    for rec in model.events.iter().rev() {
        let plain = rec.format_plain();
        let color = match rec {
            TelemetryRecord::ProcessExec(_) => FG_CYAN,
            TelemetryRecord::ProcessExit(_) => FG_GRAY,
            TelemetryRecord::SocketState(_) => FG_MAGENTA,
            TelemetryRecord::DnsQuery(d) => dns_action_color(d.action),
            TelemetryRecord::EncryptedDns(_) => FG_YELLOW,
        };
        table.add_row(TableRow::new(vec![TableCell::styled(plain, color)]));
    }

    crate::ui::render_table(&table, view, Tab::Events, body_h, cols)
}
