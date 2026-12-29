//! Human names of hardware items: the device's own strings, else the PCI and USB id
//! databases; a network interface is named after the device it was registered on.

use crate::ids::Ids;
use crate::model::{BaselineView, Hardware};
use crate::tabs::Env;
use eyelid_common::device::attr;
use eyelid_common::{DeviceClass, DeviceItem};

/// PCI base class names (class code byte 2), used without a `pci.ids`.
const PCI_BASE_CLASSES: [&str; 20] = [
    "Unclassified device",
    "Mass storage controller",
    "Network controller",
    "Display controller",
    "Multimedia controller",
    "Memory controller",
    "Bridge",
    "Communication controller",
    "Generic system peripheral",
    "Input device controller",
    "Docking station",
    "Processor",
    "Serial bus controller",
    "Wireless controller",
    "Intelligent controller",
    "Satellite communications controller",
    "Encryption controller",
    "Signal processing controller",
    "Processing accelerators",
    "Non-Essential Instrumentation",
];

/// Names items with what the tab can see: the id databases, the other classes' items and
/// the baseline.
pub struct Namer<'a> {
    ids: &'a Ids,
    hw: &'a Hardware,
    baseline: &'a BaselineView,
}

fn hex16(item: &DeviceItem, name: &str) -> Option<u16> {
    u16::from_str_radix(item.attr(name)?, 16).ok()
}

/// Manufacturer and product strings, or the best single one.
fn strings(item: &DeviceItem) -> Option<String> {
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
        (Some(m), Some(p)) => Some(format!("{m} {p}")),
        (None, Some(p)) => Some(p.to_owned()),
        (Some(m), None) => Some(m.to_owned()),
        (None, None) => None,
    }
}

/// `a b` of the parts that are present.
fn join(parts: &[Option<&str>]) -> String {
    parts
        .iter()
        .flatten()
        .copied()
        .collect::<Vec<_>>()
        .join(" ")
}

impl<'a> Namer<'a> {
    pub fn new(env: &Env<'a>) -> Self {
        Namer {
            ids: env.ids,
            hw: &env.model.hardware,
            baseline: env.baseline,
        }
    }

    /// The name shown in lists; empty when nothing names the item. PCI devices and network
    /// interfaces carry their driver (and an interface its parent) in parentheses.
    pub fn describe(&self, item: &DeviceItem) -> String {
        match item.class {
            DeviceClass::Pci => {
                let name = self.pci(item);
                match item.attr(attr::DRIVER) {
                    Some(d) => format!("{name} ({d})"),
                    None => name,
                }
            }
            DeviceClass::Usb => self.usb(item).unwrap_or_default(),
            DeviceClass::Net => {
                let parent = item.attr(attr::PARENT);
                let name = parent.and_then(|p| self.parent(p)).unwrap_or_else(|| {
                    format!(
                        "{} network interface",
                        item.attr(attr::BUS).unwrap_or("unknown")
                    )
                });
                let via: Vec<&str> = [item.attr(attr::DRIVER), parent]
                    .into_iter()
                    .flatten()
                    .collect();
                if via.is_empty() {
                    name
                } else {
                    format!("{name} ({})", via.join(", "))
                }
            }
            _ => strings(item).unwrap_or_default(),
        }
    }

    /// Vendor and device names, else what is known: vendor, class and the raw ids.
    fn pci(&self, item: &DeviceItem) -> String {
        let (v, d) = (hex16(item, attr::VENDOR), hex16(item, attr::DEVICE));
        let db = self.ids.pci.as_ref();
        let vendor = db.zip(v).and_then(|(db, v)| db.vendor(v));
        let device = db.zip(v.zip(d)).and_then(|(db, (v, d))| db.device(v, d));
        if let (Some(vn), Some(dn)) = (vendor, device) {
            return format!("{vn} {dn}");
        }
        let ids = format!(
            "[{}:{}]",
            item.attr(attr::VENDOR).unwrap_or("?"),
            item.attr(attr::DEVICE).unwrap_or("?")
        );
        let kind = self.pci_class(item).map(|(base, sub)| sub.unwrap_or(base));
        join(&[vendor, device.or(kind.as_deref()), Some(&ids)])
    }

    /// The base class and subclass names of a PCI item.
    pub fn pci_class(&self, item: &DeviceItem) -> Option<(String, Option<String>)> {
        let code = u32::from_str_radix(item.attr(attr::CLASS)?, 16).ok()?;
        let (base, sub) = ((code >> 16) as u8, (code >> 8) as u8);
        let (db_base, db_sub) = self
            .ids
            .pci
            .as_ref()
            .map_or((None, None), |db| db.class(base, sub));
        let base_name = db_base.or_else(|| PCI_BASE_CLASSES.get(usize::from(base)).copied())?;
        Some((base_name.to_string(), db_sub.map(str::to_string)))
    }

    /// The subsystem (board vendor's product) name of a PCI item.
    pub fn pci_subsystem(&self, item: &DeviceItem) -> Option<String> {
        let db = self.ids.pci.as_ref()?;
        let (v, d) = (hex16(item, attr::VENDOR)?, hex16(item, attr::DEVICE)?);
        let (sv, sd) = (
            hex16(item, attr::SUBSYSTEM_VENDOR)?,
            hex16(item, attr::SUBSYSTEM_DEVICE)?,
        );
        match db.subsystem(v, d, sv, sd) {
            Some(name) => Some(name.to_string()),
            None => db.vendor(sv).map(|vn| format!("{vn} [{sv:04x}:{sd:04x}]")),
        }
    }

    /// Device strings, else the `usb.ids` names of the vendor and product ids.
    fn usb(&self, item: &DeviceItem) -> Option<String> {
        strings(item).or_else(|| {
            let db = self.ids.usb.as_ref()?;
            let v = hex16(item, attr::VENDOR_ID)?;
            let vendor = db.vendor(v);
            let product = hex16(item, attr::PRODUCT_ID).and_then(|p| db.device(v, p));
            (vendor.is_some() || product.is_some()).then(|| join(&[vendor, product]))
        })
    }

    /// The name of the device a network interface was registered on (`parent` attribute).
    pub fn parent(&self, parent: &str) -> Option<String> {
        let (bus, id) = parent.split_once(':')?;
        match bus {
            "pci" => {
                let item = self
                    .hw
                    .get(DeviceClass::Pci, id)
                    .map(|h| &h.item)
                    .or_else(|| self.baseline.item(DeviceClass::Pci, id));
                Some(match item {
                    Some(item) => self.pci(item),
                    None => format!("PCI device {id}"),
                })
            }
            "usb" => {
                let (vid, rest) = id.split_once(':')?;
                let (pid, serial) = rest
                    .split_once(':')
                    .map_or((rest, None), |(p, s)| (p, Some(s)));
                // With a serial the parent is the USB item's key; without one, the first
                // device with the ids (identical serial-less adapters are indistinguishable).
                let known = match serial {
                    Some(_) => self
                        .hw
                        .get(DeviceClass::Usb, id)
                        .map(|h| &h.item)
                        .or_else(|| self.baseline.item(DeviceClass::Usb, id)),
                    None => self.hw.items(DeviceClass::Usb).map(|h| &h.item).find(|i| {
                        i.attr(attr::VENDOR_ID) == Some(vid)
                            && i.attr(attr::PRODUCT_ID) == Some(pid)
                    }),
                };
                let probe = DeviceItem::new(
                    DeviceClass::Usb,
                    String::new(),
                    vec![
                        (attr::VENDOR_ID.into(), vid.into()),
                        (attr::PRODUCT_ID.into(), pid.into()),
                    ],
                );
                known
                    .and_then(|i| self.usb(i))
                    .or_else(|| self.usb(&probe))
                    .or_else(|| Some(format!("USB device {id}")))
            }
            _ => None,
        }
    }
}
