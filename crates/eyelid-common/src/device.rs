//! Hardware inventory and device-event types shared by the daemon, the log format and the
//! readers.
//!
//! Every hardware item is a class, a stable identity key and a canonical attribute list
//! (sorted by name, names unique). The attribute names per class are fixed below
//! ([`attr`]); readers and rules use them, so they are part of the log contract. Values come
//! from sysfs and, for USB strings, from the device itself: they are untrusted text and are
//! escaped by every renderer.

use std::fmt;

/// Longest item key, in bytes.
pub const DEVICE_MAX_KEY: usize = 256;
/// Longest attribute name, in bytes.
pub const DEVICE_MAX_ATTR_NAME: usize = 32;
/// Longest attribute value, in bytes.
pub const DEVICE_MAX_ATTR_VALUE: usize = 512;
/// Most attributes one item carries; further attributes are dropped by the encoder.
pub const DEVICE_MAX_ATTRS: usize = 24;
/// Longest kernel device path (`DEVPATH`), in bytes.
pub const DEVICE_MAX_DEVPATH: usize = 1024;

/// Hardware class of an item. Wire values are normative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceClass {
    Usb = 0,
    Pci = 1,
    Dmi = 2,
    Block = 3,
    Net = 4,
    Cpu = 5,
}

impl DeviceClass {
    /// Every class, in wire order.
    pub const ALL: [DeviceClass; 6] = [
        Self::Usb,
        Self::Pci,
        Self::Dmi,
        Self::Block,
        Self::Net,
        Self::Cpu,
    ];

    /// Lowercase name, as used in rule files, the baseline file and CLI options.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Pci => "pci",
            Self::Dmi => "dmi",
            Self::Block => "block",
            Self::Net => "net",
            Self::Cpu => "cpu",
        }
    }

    /// The class with wire value `b`.
    pub fn from_u8(b: u8) -> Option<DeviceClass> {
        Self::ALL.into_iter().find(|c| *c as u8 == b)
    }

    /// The class named `s` (lowercase name).
    pub fn parse(s: &str) -> Option<DeviceClass> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

impl fmt::Display for DeviceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Kernel uevent action, plus `Rescan` for a change found by a periodic or reload rescan
/// that produced no uevent. Wire values are normative.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceAction {
    Add = 0,
    Remove = 1,
    Change = 2,
    Bind = 3,
    Unbind = 4,
    Move = 5,
    Rescan = 6,
}

impl DeviceAction {
    /// Every action, in wire order.
    pub const ALL: [DeviceAction; 7] = [
        Self::Add,
        Self::Remove,
        Self::Change,
        Self::Bind,
        Self::Unbind,
        Self::Move,
        Self::Rescan,
    ];

    /// Lowercase name (the uevent `ACTION=` value, or `rescan`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Change => "change",
            Self::Bind => "bind",
            Self::Unbind => "unbind",
            Self::Move => "move",
            Self::Rescan => "rescan",
        }
    }

    /// The action with wire value `b`.
    pub fn from_u8(b: u8) -> Option<DeviceAction> {
        Self::ALL.into_iter().find(|a| *a as u8 == b)
    }

    /// The action named by a uevent `ACTION=` value.
    pub fn parse(s: &str) -> Option<DeviceAction> {
        Self::ALL.into_iter().find(|a| a.as_str() == s)
    }
}

impl fmt::Display for DeviceAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Canonical attribute names per class. An attribute that is absent or unreadable is left
/// out of the item (never written as an empty value).
pub mod attr {
    // usb (one item per USB device, `DEVTYPE=usb_device`; interfaces are folded in)
    pub const VENDOR_ID: &str = "vendor_id"; // 4 lowercase hex digits (idVendor)
    pub const PRODUCT_ID: &str = "product_id"; // 4 lowercase hex digits (idProduct)
    pub const SERIAL: &str = "serial";
    pub const MANUFACTURER: &str = "manufacturer";
    pub const PRODUCT: &str = "product";
    pub const BCD_DEVICE: &str = "bcd_device";
    /// Port path, the sysfs device name (`1-2.3`).
    pub const PORT: &str = "port";
    /// Interface classes, `cc/ss/pp` lowercase hex triples, sorted, unique, space-separated.
    pub const INTERFACES: &str = "interfaces";

    // pci (key: slot `0000:00:1f.3`)
    pub const VENDOR: &str = "vendor"; // 4 lowercase hex digits (as `DEVICE`, `SUBSYSTEM_*`)
    pub const DEVICE: &str = "device";
    pub const SUBSYSTEM_VENDOR: &str = "subsystem_vendor";
    pub const SUBSYSTEM_DEVICE: &str = "subsystem_device";
    pub const CLASS: &str = "class"; // 6 lowercase hex digits
    pub const REVISION: &str = "revision"; // 2 lowercase hex digits
                                           // DRIVER (below): the bound driver, absent while unbound

    // dmi (single item, key `dmi`)
    pub const SYS_VENDOR: &str = "sys_vendor";
    pub const PRODUCT_NAME: &str = "product_name";
    pub const PRODUCT_SERIAL: &str = "product_serial";
    pub const PRODUCT_UUID: &str = "product_uuid";
    pub const BOARD_VENDOR: &str = "board_vendor";
    pub const BOARD_NAME: &str = "board_name";
    pub const BOARD_SERIAL: &str = "board_serial";
    pub const CHASSIS_SERIAL: &str = "chassis_serial";
    pub const BIOS_VENDOR: &str = "bios_vendor";
    pub const BIOS_VERSION: &str = "bios_version";
    pub const BIOS_DATE: &str = "bios_date";

    // block (whole physical disks only)
    pub const MODEL: &str = "model";
    // SERIAL (above) is shared
    pub const WWN: &str = "wwn";
    pub const SIZE_SECTORS: &str = "size_sectors";
    pub const REMOVABLE: &str = "removable"; // "0" | "1"
    pub const TRANSPORT: &str = "transport"; // usb | sata | nvme | scsi | mmc | virtio | other

    // net (physical interfaces only)
    /// Driver bound to the device (pci) or to the interface's parent device (net).
    pub const DRIVER: &str = "driver";
    pub const BUS: &str = "bus"; // pci | usb | other
    /// The device the interface was registered on: `pci:<slot>`, `usb:<vid>:<pid>` (the
    /// owning USB device), else `<subsystem>:<device name>` (`virtio:virtio0`).
    pub const PARENT: &str = "parent";
    pub const PERM_ADDR: &str = "perm_addr"; // lowercase colon-separated MAC
    pub const ADDR_ASSIGN_TYPE: &str = "addr_assign_type"; // permanent | random | stolen | set

    // cpu (single item, key `cpu`)
    pub const MODEL_NAME: &str = "model_name";
    pub const CPU_VENDOR: &str = "vendor_id_cpu";
    pub const FAMILY: &str = "family";
    pub const CPU_MODEL: &str = "cpu_model";
    pub const STEPPING: &str = "stepping";
    pub const LOGICAL_CPUS: &str = "logical_cpus";
    pub const MICROCODE: &str = "microcode"; // lowercase hex with 0x prefix
}

/// One hardware item: class, identity key and canonical attributes.
///
/// Key forms (normative):
/// - usb: `<vid>:<pid>:<serial>` when the device reports a serial, else `<vid>:<pid>@<port>`
/// - pci: the slot, `0000:00:1f.3`
/// - dmi: `dmi`; cpu: `cpu`
/// - block: `wwn:<wwn>`, else `serial:<model>:<serial>`, else `path:<devpath>`
/// - net: `mac:<perm_addr>`, else `path:<devpath>`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceItem {
    pub class: DeviceClass,
    pub key: String,
    /// Sorted by name, names unique.
    pub attrs: Vec<(String, String)>,
}

impl DeviceItem {
    /// Builds an item, sorting `attrs` by name and keeping the last value of a repeated name.
    pub fn new(class: DeviceClass, key: impl Into<String>, attrs: Vec<(String, String)>) -> Self {
        let mut attrs = attrs;
        attrs.reverse();
        attrs.sort_by(|a, b| a.0.cmp(&b.0));
        attrs.dedup_by(|later, first| later.0 == first.0);
        Self {
            class,
            key: key.into(),
            attrs,
        }
    }

    /// The value of attribute `name`.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .binary_search_by(|(n, _)| n.as_str().cmp(name))
            .ok()
            .map(|i| self.attrs[i].1.as_str())
    }
}

/// A device appeared, went away or changed (kernel uevent, or a rescan finding).
///
/// `item` is the identity read from sysfs when the event was handled; it is `None` for a
/// `remove` whose device was never seen (the sysfs node is already gone) and for devices
/// whose attributes could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEvent {
    pub timestamp_ns: u64,
    pub action: DeviceAction,
    pub class: DeviceClass,
    /// Kernel `DEVPATH`, relative to `/sys` (starts with `/devices/`).
    pub devpath: String,
    pub item: Option<DeviceItem>,
}

/// The hardware inventory of one class at one point in time, possibly split across several
/// frames (`part` counts from 1 to `parts`). `digest` is the BLAKE3 digest of the whole
/// class inventory (all parts), computed by `eyelid-hw`, identical in every part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwInventory {
    pub timestamp_ns: u64,
    pub class: DeviceClass,
    pub part: u16,
    pub parts: u16,
    pub digest: [u8; 32],
    pub items: Vec<DeviceItem>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_values_and_names_are_pinned() {
        assert_eq!(
            DeviceClass::ALL.map(|c| (c.as_str(), c as u8)),
            [
                ("usb", 0),
                ("pci", 1),
                ("dmi", 2),
                ("block", 3),
                ("net", 4),
                ("cpu", 5)
            ]
        );
        assert_eq!(
            DeviceAction::ALL.map(|a| (a.as_str(), a as u8)),
            [
                ("add", 0),
                ("remove", 1),
                ("change", 2),
                ("bind", 3),
                ("unbind", 4),
                ("move", 5),
                ("rescan", 6)
            ]
        );
        assert_eq!(DeviceClass::parse("net"), Some(DeviceClass::Net));
        assert_eq!(DeviceClass::from_u8(4), Some(DeviceClass::Net));
        assert_eq!(DeviceAction::parse("unbind"), Some(DeviceAction::Unbind));
        assert_eq!(DeviceAction::from_u8(4), Some(DeviceAction::Unbind));
        assert_eq!(DeviceClass::from_u8(6), None);
        assert_eq!(DeviceAction::from_u8(7), None);
    }

    #[test]
    fn item_attrs_are_sorted_and_last_value_wins() {
        let item = DeviceItem::new(
            DeviceClass::Usb,
            "1d6b:0002@usb1",
            vec![
                ("product".into(), "a".into()),
                ("vendor_id".into(), "1d6b".into()),
                ("product".into(), "b".into()),
            ],
        );
        assert_eq!(
            item.attrs,
            vec![
                ("product".to_string(), "b".to_string()),
                ("vendor_id".to_string(), "1d6b".to_string()),
            ]
        );
        assert_eq!(item.attr("vendor_id"), Some("1d6b"));
        assert_eq!(item.attr("serial"), None);
    }
}
