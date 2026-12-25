//! Text rendering of the hardware frames, with the timestamp prefix the record lines use.

use eyelid_common::{format_time, DeviceEvent, HwInventory};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::render::{format_device_event, format_hw_inventory};

/// `[<time>] <one-liner>` for a `device_event`. Strings from the device are escaped by the
/// renderers in `eyelid_logfmt::render`.
pub fn event_line(ev: &DeviceEvent, ansi: bool) -> String {
    format!(
        "[{}] {}",
        format_time(ev.timestamp_ns),
        format_device_event(ev, ansi)
    )
}

/// `[<time>] <one-liner>` for one `hw_inventory` part.
pub fn inventory_line(inv: &HwInventory, ansi: bool) -> String {
    format!(
        "[{}] {}",
        format_time(inv.timestamp_ns),
        format_hw_inventory(inv, ansi)
    )
}

/// The line for a `device_event` or `hw_inventory` body, `None` for any other.
pub fn format_line(body: &Body, ansi: bool) -> Option<String> {
    match body {
        Body::DeviceEvent(ev) => Some(event_line(ev, ansi)),
        Body::HwInventory(inv) => Some(inventory_line(inv, ansi)),
        _ => None,
    }
}
