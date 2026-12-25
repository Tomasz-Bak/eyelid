use eyelid_common::device::attr;
use eyelid_common::{format_time, DeviceAction, DeviceItem};

use crate::model::{Model, UsbDevice};
use crate::ui::format::{FG_CYAN, FG_GRAY, FG_YELLOW};
use crate::ui::table::{Align, Column, Table, TableCell, TableRow};
use crate::ui::{render_table, Frame, Tab, View};

/// Numerator for the current-devices pane fractional height.
const USB_PANE_NUM: usize = 2;
/// Denominator for the current-devices pane fractional height.
const USB_PANE_DEN: usize = 5;

/// What names an item for humans: manufacturer and product, or the best single attribute.
fn describe(item: &DeviceItem) -> String {
    let product = [
        attr::PRODUCT,
        attr::MODEL,
        attr::PRODUCT_NAME,
        attr::MODEL_NAME,
    ]
    .iter()
    .find_map(|n| item.attr(n))
    .filter(|s| !s.is_empty());
    match (
        item.attr(attr::MANUFACTURER).filter(|s| !s.is_empty()),
        product,
    ) {
        (Some(m), Some(p)) => format!("{m} {p}"),
        (None, Some(p)) => p.to_owned(),
        (Some(m), None) => m.to_owned(),
        (None, None) => String::new(),
    }
}

fn action_color(a: DeviceAction) -> Option<&'static str> {
    match a {
        DeviceAction::Add => Some(FG_CYAN),
        DeviceAction::Remove => Some(FG_GRAY),
        DeviceAction::Change | DeviceAction::Move | DeviceAction::Rescan => Some(FG_YELLOW),
        DeviceAction::Bind | DeviceAction::Unbind => None,
    }
}

/// Upper pane: recent device events, newest first. Lower pane: the USB devices present now.
/// Text from sysfs is sanitized by the table renderer.
pub fn render(
    model: &Model,
    view: &View,
    _frame: &Frame,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let lower_h = body_h * USB_PANE_NUM / USB_PANE_DEN;
    let upper_h = body_h - lower_h;

    let mut upper = Table::new(vec![
        Column::fixed("TIME UTC", 12, Align::Left),
        Column::fixed("ACTION", 7, Align::Left),
        Column::fixed("CLASS", 5, Align::Left),
        Column::fixed("KEY", 28, Align::Left),
        Column::flex("DEVICE", Align::Left),
    ]);
    for ev in model.device_events.iter().rev() {
        let name = ev.item.as_ref().map(describe).unwrap_or_default();
        let detail = if name.is_empty() {
            ev.devpath.clone()
        } else {
            format!("{name} ({})", ev.devpath)
        };
        let action = ev.action.as_str();
        upper.add_row(TableRow::new(vec![
            TableCell::plain(format_time(ev.timestamp_ns)),
            match action_color(ev.action) {
                Some(c) => TableCell::styled(action, c),
                None => TableCell::plain(action),
            },
            TableCell::plain(ev.class.as_str()),
            TableCell::plain(ev.item.as_ref().map_or("-", |i| i.key.as_str())),
            TableCell::plain(detail),
        ]));
    }

    let mut lower = Table::new(vec![
        Column::fixed("SINCE UTC", 12, Align::Left),
        Column::fixed("KEY", 28, Align::Left),
        Column::flex("USB DEVICE", Align::Left),
    ]);
    let mut devices: Vec<&UsbDevice> = model.usb_devices.values().collect();
    devices.sort_by(|a, b| {
        b.since_ns
            .cmp(&a.since_ns)
            .then_with(|| a.item.key.cmp(&b.item.key))
    });
    for d in devices {
        lower.add_row(TableRow::new(vec![
            TableCell::plain(format_time(d.since_ns)),
            TableCell::plain(&d.item.key),
            TableCell::plain(describe(&d.item)),
        ]));
    }

    // Only the event pane scrolls; the device pane always shows its first rows.
    let (mut lines, max_scroll) = render_table(&upper, view, Tab::Devices, upper_h, cols);
    lines.extend(
        lower
            .render(cols, lower_h.saturating_sub(1), 0, &view.filter)
            .0,
    );
    (lines, max_scroll)
}
