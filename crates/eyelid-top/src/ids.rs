//! Names for PCI and USB ids from the system's `pci.ids` and `usb.ids` (hwdata format).
//!
//! The names are for display only: they never enter an item, a key or a comparison, so a
//! different or missing database changes what is shown, never a status.

use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::ops::Range;

/// Where distributions install `pci.ids`, first match wins.
const PCI_IDS: [&str; 3] = [
    "/usr/share/hwdata/pci.ids",
    "/usr/share/misc/pci.ids",
    "/usr/share/pci.ids",
];
/// Where distributions install `usb.ids`, first match wins.
const USB_IDS: [&str; 4] = [
    "/usr/share/hwdata/usb.ids",
    "/usr/share/misc/usb.ids",
    "/usr/share/usb.ids",
    "/var/lib/usbutils/usb.ids",
];
/// Largest database read (`pci.ids` is about 1.5 MiB).
const MAX_IDS_BYTES: u64 = 16 << 20;

/// One parsed database: names are byte ranges into `text`.
#[derive(Debug, Default)]
pub struct IdsFile {
    text: String,
    vendors: HashMap<u16, Range<u32>>,
    devices: HashMap<(u16, u16), Range<u32>>,
    /// `(vendor, device, subsystem vendor, subsystem device)`.
    subsystems: HashMap<(u16, u16, u16, u16), Range<u32>>,
    classes: HashMap<u8, Range<u32>>,
    subclasses: HashMap<(u8, u8), Range<u32>>,
}

/// The PCI and USB databases found on this system.
#[derive(Debug, Default)]
pub struct Ids {
    pub pci: Option<IdsFile>,
    pub usb: Option<IdsFile>,
}

impl Ids {
    /// Reads the databases from their usual places; a missing one is `None`.
    pub fn load_system() -> Ids {
        Ids {
            pci: PCI_IDS
                .iter()
                .find_map(|p| read_capped(p))
                .map(IdsFile::parse),
            usb: USB_IDS
                .iter()
                .find_map(|p| read_capped(p))
                .map(IdsFile::parse),
        }
    }
}

fn read_capped(path: &str) -> Option<String> {
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_IDS_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// `n` hex digits at the start of `s`, followed by two spaces; the value and the rest.
fn hex_then_name(s: &str, n: usize) -> Option<(u32, &str)> {
    let id = s.get(..n)?;
    let name = s.get(n..)?.strip_prefix("  ")?;
    if !id.bytes().all(|b| b.is_ascii_hexdigit()) || name.is_empty() {
        return None;
    }
    Some((u32::from_str_radix(id, 16).ok()?, name))
}

#[derive(Clone, Copy)]
enum Section {
    /// Inside a vendor block: the vendor and the last device.
    Vendor(u16, Option<u16>),
    /// Inside a class block (`C xx`).
    Class(u8),
    /// A section this parser does not use (usb.ids `AT`, `HID`, ...).
    Other,
}

impl IdsFile {
    /// Parses hwdata text. Unknown or malformed lines are skipped.
    pub fn parse(text: String) -> IdsFile {
        let mut f = IdsFile::default();
        let mut section = Section::Other;
        let mut at = 0usize;
        for line in text.split_inclusive('\n') {
            let start = at;
            at += line.len();
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let span = |name: &str| {
                let off = start + (name.as_ptr() as usize - line.as_ptr() as usize);
                off as u32..(off + name.trim_end().len()) as u32
            };
            if let Some(rest) = line.strip_prefix("\t\t") {
                // Subsystem `svvv sddd  name` (pci.ids only; usb.ids class protocols too).
                if let (Section::Vendor(v, Some(d)), Some(ids)) = (section, rest.get(..9)) {
                    let (sv, sd) = (ids.get(..4), ids.get(5..9));
                    if let (Some(sv), Some(sd), Some(name)) =
                        (sv, sd, rest.get(9..).and_then(|r| r.strip_prefix("  ")))
                    {
                        if let (Ok(sv), Ok(sd)) =
                            (u16::from_str_radix(sv, 16), u16::from_str_radix(sd, 16))
                        {
                            f.subsystems.insert((v, d, sv, sd), span(name));
                        }
                    }
                }
            } else if let Some(rest) = line.strip_prefix('\t') {
                match &mut section {
                    Section::Vendor(v, dev) => {
                        *dev = hex_then_name(rest, 4).map(|(d, name)| {
                            f.devices.insert((*v, d as u16), span(name));
                            d as u16
                        });
                    }
                    Section::Class(c) => {
                        if let Some((s, name)) = hex_then_name(rest, 2) {
                            f.subclasses.insert((*c, s as u8), span(name));
                        }
                    }
                    Section::Other => {}
                }
            } else if let Some((v, name)) = hex_then_name(line, 4) {
                f.vendors.insert(v as u16, span(name));
                section = Section::Vendor(v as u16, None);
            } else if let Some((c, name)) =
                line.strip_prefix("C ").and_then(|r| hex_then_name(r, 2))
            {
                f.classes.insert(c as u8, span(name));
                section = Section::Class(c as u8);
            } else {
                section = Section::Other;
            }
        }
        f.text = text;
        f
    }

    fn name(&self, r: Option<&Range<u32>>) -> Option<&str> {
        let r = r?;
        self.text.get(r.start as usize..r.end as usize)
    }

    pub fn vendor(&self, v: u16) -> Option<&str> {
        self.name(self.vendors.get(&v))
    }

    pub fn device(&self, v: u16, d: u16) -> Option<&str> {
        self.name(self.devices.get(&(v, d)))
    }

    pub fn subsystem(&self, v: u16, d: u16, sv: u16, sd: u16) -> Option<&str> {
        self.name(self.subsystems.get(&(v, d, sv, sd)))
    }

    /// The base class name and the subclass name of a PCI class code.
    pub fn class(&self, base: u8, sub: u8) -> (Option<&str>, Option<&str>) {
        (
            self.name(self.classes.get(&base)),
            self.name(self.subclasses.get(&(base, sub))),
        )
    }
}

#[cfg(test)]
mod tests;
