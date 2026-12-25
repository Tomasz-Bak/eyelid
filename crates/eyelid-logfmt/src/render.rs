//! One-line text rendering of the hardware bodies (`device_event`, `hw_inventory`) for the
//! ANSI stream and the plain-text readers.
//!
//! Every string in these bodies comes from sysfs or from the device itself, so it is passed
//! through [`escape_untrusted`] before it reaches a terminal.

use std::fmt::Write as _;

use eyelid_common::device::attr;
use eyelid_common::util::escape_untrusted;
use eyelid_common::{DeviceEvent, DeviceItem, HwInventory};

/// Attributes that name an item for humans, in order of preference.
const NAME_ATTRS: [&str; 5] = [
    attr::PRODUCT,
    attr::MODEL,
    attr::PRODUCT_NAME,
    attr::MODEL_NAME,
    attr::DRIVER,
];

/// Human name of `item`, if it carries one.
fn item_name(item: &DeviceItem) -> Option<&str> {
    NAME_ATTRS
        .iter()
        .find_map(|n| item.attr(n))
        .filter(|s| !s.is_empty())
}

/// Renders a `device_event` as `[DEVICE]   add usb <key> "<name>" (<devpath>)`.
pub fn format_device_event(ev: &DeviceEvent, ansi: bool) -> String {
    let badge = if ansi {
        "\x1b[1;35m[DEVICE]\x1b[0m"
    } else {
        "[DEVICE]"
    };
    let mut s = format!("{badge}   {} {}", ev.action, ev.class);
    if let Some(item) = &ev.item {
        let _ = write!(s, " {}", escape_untrusted(&item.key));
        if let Some(name) = item_name(item) {
            let _ = write!(s, " \"{}\"", escape_untrusted(name));
        }
    }
    let _ = write!(s, " ({})", escape_untrusted(&ev.devpath));
    s
}

/// Renders a `hw_inventory` part as `[HWINV]    usb 12 items digest <16 hex> (part 1/1)`.
pub fn format_hw_inventory(inv: &HwInventory, ansi: bool) -> String {
    let badge = if ansi {
        "\x1b[1;36m[HWINV]\x1b[0m"
    } else {
        "[HWINV]"
    };
    let mut digest = String::with_capacity(16);
    for b in &inv.digest[..8] {
        let _ = write!(digest, "{b:02x}");
    }
    format!(
        "{badge}    {} {} items digest {digest} (part {}/{})",
        inv.class,
        inv.items.len(),
        inv.part,
        inv.parts
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::{DeviceAction, DeviceClass};

    fn usb(key: &str, product: &str) -> DeviceItem {
        DeviceItem::new(
            DeviceClass::Usb,
            key,
            vec![(attr::PRODUCT.to_string(), product.to_string())],
        )
    }

    #[test]
    fn device_event_line_has_key_name_and_path() {
        let ev = DeviceEvent {
            timestamp_ns: 1,
            action: DeviceAction::Add,
            class: DeviceClass::Usb,
            devpath: "/devices/pci0000:00/usb1/1-2".into(),
            item: Some(usb("046d:c52b:XYZ", "Logitech USB Receiver")),
        };
        assert_eq!(
            format_device_event(&ev, false),
            "[DEVICE]   add usb 046d:c52b:XYZ \"Logitech USB Receiver\" (/devices/pci0000:00/usb1/1-2)"
        );
        assert!(format_device_event(&ev, true).starts_with("\x1b[1;35m[DEVICE]\x1b[0m   add usb"));
    }

    #[test]
    fn device_event_without_item_and_hostile_strings() {
        let ev = DeviceEvent {
            timestamp_ns: 1,
            action: DeviceAction::Remove,
            class: DeviceClass::Block,
            devpath: "/devices/x\n[ALERT] fake".into(),
            item: None,
        };
        let line = format_device_event(&ev, false);
        assert_eq!(
            line,
            "[DEVICE]   remove block (/devices/x\\x0a[ALERT] fake)"
        );

        let ev = DeviceEvent {
            item: Some(usb("a\x1b[2Jb", "p\rq")),
            ..ev
        };
        let line = format_device_event(&ev, false);
        assert!(!line.contains('\x1b') && !line.contains('\r') && !line.contains('\n'));
        assert!(line.contains("a\\x1b[2Jb \"p\\x0dq\""));
    }

    #[test]
    fn bidi_and_zero_width_characters_are_escaped() {
        let ev = DeviceEvent {
            timestamp_ns: 1,
            action: DeviceAction::Add,
            class: DeviceClass::Usb,
            devpath: "/devices/a\u{200b}b".into(),
            item: Some(usb("k\u{202e}1", "Evil\u{202e}gpj.exe")),
        };
        let line = format_device_event(&ev, false);
        assert!(!line.contains('\u{202e}') && !line.contains('\u{200b}'));
        assert!(line.contains("k\\u{202e}1") && line.contains("Evil\\u{202e}gpj.exe"));
        assert!(line.contains("a\\u{200b}b"));
    }

    #[test]
    fn inventory_line_shows_count_digest_and_part() {
        let inv = HwInventory {
            timestamp_ns: 1,
            class: DeviceClass::Usb,
            part: 1,
            parts: 3,
            digest: [0xab; 32],
            items: vec![usb("a", "b"); 12],
        };
        assert_eq!(
            format_hw_inventory(&inv, false),
            "[HWINV]    usb 12 items digest abababababababab (part 1/3)"
        );
    }
}
