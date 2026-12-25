//! The `Devices` summary section: device event counts, the USB devices seen and the hardware
//! inventory digest of each daemon run.

use std::collections::HashMap;
use std::fmt;

use eyelid_common::device::attr;
use eyelid_common::util::format_utc;
use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};

/// Writes device-sourced text with control, bidi and zero-width characters escaped.
fn write_escaped(f: &mut fmt::Formatter<'_>, s: &str) -> fmt::Result {
    f.write_str(&eyelid_common::util::escape_untrusted(s))
}

/// USB devices listed in the text rendering.
pub const MAX_USB_ROWS: usize = 20;
/// Distinct USB keys tracked; devices beyond are counted in `usb_untracked` only.
const MAX_USB_TRACKED: usize = 4_096;
/// Most recent daemon runs whose inventory digests are listed.
pub const MAX_RUN_ROWS: usize = 10;

/// One USB device (by key) seen in events or inventories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbSeen {
    pub key: String,
    pub product: Option<String>,
    pub first_ns: u64,
    pub last_ns: u64,
    pub adds: u64,
    pub removes: u64,
}

/// The inventory of one class as last logged in one daemon run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassDigest {
    pub class: DeviceClass,
    pub timestamp_ns: u64,
    pub digest: [u8; 32],
    /// Items in the parts seen.
    pub items: u64,
    pub parts: u16,
    pub parts_seen: u16,
    /// The digest differs from the same class's digest in the nearest earlier run that had one.
    pub changed: bool,
}

/// Inventory digests of one daemon run (run 0 = before the first boot marker).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunInventory {
    pub run: u32,
    pub boot_ns: Option<u64>,
    pub classes: Vec<ClassDigest>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceSummary {
    pub events_total: u64,
    /// Counts by class then action, zero counts omitted.
    pub by_class_action: Vec<(DeviceClass, DeviceAction, u64)>,
    /// USB devices ordered by first sighting; the first `MAX_USB_ROWS` are printed.
    pub usb: Vec<UsbSeen>,
    /// Distinct keys beyond the tracking bound (not in `usb`).
    pub usb_untracked: u64,
    /// Runs that logged an inventory, in log order.
    pub runs: Vec<RunInventory>,
}

impl DeviceSummary {
    fn is_empty(&self) -> bool {
        self.events_total == 0 && self.usb.is_empty() && self.runs.is_empty()
    }
}

#[derive(Debug, Default)]
struct Pending {
    ts: u64,
    digest: [u8; 32],
    parts: u16,
    seen: Vec<u16>,
    items: u64,
}

#[derive(Debug, Default)]
pub(super) struct DevicesBuilder {
    events_total: u64,
    counts: HashMap<(DeviceClass, DeviceAction), u64>,
    usb: HashMap<String, UsbSeen>,
    usb_untracked: u64,
    run: u32,
    boots: Vec<u64>,
    /// Per run (index = position in `run_ids`), the pending digest per class.
    run_ids: Vec<u32>,
    run_classes: Vec<HashMap<DeviceClass, Pending>>,
}

impl DevicesBuilder {
    pub(super) fn boot(&mut self, ts: u64) {
        self.run += 1;
        self.boots.push(ts);
    }

    fn touch_usb(&mut self, item: &DeviceItem, ts: u64) -> Option<&mut UsbSeen> {
        if !self.usb.contains_key(&item.key) {
            if self.usb.len() >= MAX_USB_TRACKED {
                self.usb_untracked += 1;
                return None;
            }
            self.usb.insert(
                item.key.clone(),
                UsbSeen {
                    key: item.key.clone(),
                    product: None,
                    first_ns: ts,
                    last_ns: ts,
                    adds: 0,
                    removes: 0,
                },
            );
        }
        let seen = self.usb.get_mut(&item.key)?;
        seen.first_ns = seen.first_ns.min(ts);
        seen.last_ns = seen.last_ns.max(ts);
        if let Some(p) = item.attr(attr::PRODUCT).filter(|p| !p.is_empty()) {
            seen.product = Some(p.to_owned());
        }
        Some(seen)
    }

    pub(super) fn event(&mut self, ev: &DeviceEvent) {
        self.events_total += 1;
        *self.counts.entry((ev.class, ev.action)).or_default() += 1;
        if ev.class != DeviceClass::Usb {
            return;
        }
        let Some(item) = &ev.item else { return };
        let action = ev.action;
        if let Some(seen) = self.touch_usb(item, ev.timestamp_ns) {
            match action {
                DeviceAction::Add => seen.adds += 1,
                DeviceAction::Remove => seen.removes += 1,
                _ => {}
            }
        }
    }

    pub(super) fn inventory(&mut self, inv: &HwInventory) {
        if self.run_ids.last() != Some(&self.run) {
            self.run_ids.push(self.run);
            self.run_classes.push(HashMap::new());
        }
        let classes = self.run_classes.last_mut().expect("pushed above");
        let p = classes.entry(inv.class).or_default();
        if p.seen.is_empty() || p.ts != inv.timestamp_ns {
            // First part of a newer inventory of this class in this run replaces the old one.
            if p.seen.is_empty() || inv.timestamp_ns > p.ts {
                *p = Pending {
                    ts: inv.timestamp_ns,
                    digest: inv.digest,
                    parts: inv.parts,
                    seen: Vec::new(),
                    items: 0,
                };
            } else {
                return;
            }
        }
        if !p.seen.contains(&inv.part) {
            p.seen.push(inv.part);
            p.items += inv.items.len() as u64;
        }
        if inv.class == DeviceClass::Usb {
            for item in &inv.items {
                self.touch_usb(item, inv.timestamp_ns);
            }
        }
    }

    pub(super) fn finish(self) -> DeviceSummary {
        let mut by_class_action: Vec<_> = self
            .counts
            .into_iter()
            .map(|((c, a), n)| (c, a, n))
            .collect();
        by_class_action.sort_by_key(|&(c, a, _)| (c as u8, a as u8));
        let mut usb: Vec<UsbSeen> = self.usb.into_values().collect();
        usb.sort_by(|a, b| a.first_ns.cmp(&b.first_ns).then_with(|| a.key.cmp(&b.key)));

        let mut previous: HashMap<DeviceClass, [u8; 32]> = HashMap::new();
        let mut runs = Vec::new();
        for (run, classes) in self.run_ids.into_iter().zip(self.run_classes) {
            let mut list: Vec<ClassDigest> = classes
                .into_iter()
                .map(|(class, p)| {
                    let changed = previous.get(&class).is_some_and(|d| *d != p.digest);
                    previous.insert(class, p.digest);
                    ClassDigest {
                        class,
                        timestamp_ns: p.ts,
                        digest: p.digest,
                        items: p.items,
                        parts: p.parts,
                        parts_seen: p.seen.len() as u16,
                        changed,
                    }
                })
                .collect();
            list.sort_by_key(|c| c.class as u8);
            runs.push(RunInventory {
                run,
                boot_ns: run
                    .checked_sub(1)
                    .and_then(|i| self.boots.get(i as usize).copied()),
                classes: list,
            });
        }
        DeviceSummary {
            events_total: self.events_total,
            by_class_action,
            usb,
            usb_untracked: self.usb_untracked,
            runs,
        }
    }
}

fn short_digest(d: &[u8; 32]) -> String {
    d[..8].iter().map(|b| format!("{b:02x}")).collect()
}

impl DeviceSummary {
    pub(super) fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\nDevices")?;
        if self.is_empty() {
            return writeln!(f, "  (none)");
        }
        writeln!(f, "  {} device events", self.events_total)?;
        for (class, action, n) in &self.by_class_action {
            writeln!(f, "  {n:>10}  {class} {action}")?;
        }
        let usb_total = self.usb.len() as u64 + self.usb_untracked;
        writeln!(f, "  USB devices seen: {usb_total}")?;
        for u in self.usb.iter().take(MAX_USB_ROWS) {
            f.write_str("    ")?;
            write_escaped(f, &u.key)?;
            if let Some(p) = &u.product {
                f.write_str("  \"")?;
                write_escaped(f, p)?;
                f.write_str("\"")?;
            }
            writeln!(
                f,
                "  first {}  last {}  added {}  removed {}",
                format_utc(u.first_ns),
                format_utc(u.last_ns),
                u.adds,
                u.removes
            )?;
        }
        let more = usb_total.saturating_sub(MAX_USB_ROWS.min(self.usb.len()) as u64);
        if more > 0 {
            writeln!(f, "    ... and {more} more")?;
        }
        if self.runs.is_empty() {
            return writeln!(f, "  Inventory: (none logged)");
        }
        writeln!(f, "  Inventory per daemon run")?;
        let skipped = self.runs.len().saturating_sub(MAX_RUN_ROWS);
        if skipped > 0 {
            writeln!(f, "    ... {skipped} earlier runs not shown")?;
        }
        for r in self.runs.iter().skip(skipped) {
            match r.boot_ns {
                Some(b) => writeln!(f, "    run {}  started {}", r.run, format_utc(b))?,
                None => writeln!(f, "    run {}  (before the first start marker)", r.run)?,
            }
            for c in &r.classes {
                write!(
                    f,
                    "      {:<5} {:>4} items  digest {}",
                    c.class,
                    c.items,
                    short_digest(&c.digest)
                )?;
                if c.parts_seen < c.parts {
                    write!(f, "  incomplete: {}/{} parts", c.parts_seen, c.parts)?;
                }
                if c.changed {
                    f.write_str("  CHANGED since the previous run")?;
                }
                writeln!(f)?;
            }
        }
        Ok(())
    }
}
