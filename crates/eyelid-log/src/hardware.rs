//! `eyelid-log hardware`: the hardware inventory of one daemon run (or point in time),
//! reassembled from its `hw_inventory` parts and checked against the digest the daemon logged.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::io::{self, Write};

use eyelid_common::util::{escape_untrusted, format_utc};
use eyelid_common::{DeviceClass, DeviceItem, HwInventory};
use eyelid_hw::digest::class_digest;
use eyelid_logfmt::body::Boot;

/// Which inventory to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Select {
    /// The newest daemon run that logged an inventory.
    Latest,
    /// The 1-based daemon run (the n-th `boot` marker in the input; run 0 would be a log that
    /// starts mid-run and is shown by `Latest` only).
    Run(u32),
    /// The newest inventory of each class logged at or before this time (ns since epoch).
    At(u64),
}

/// All parts of one class inventory taken at one time.
#[derive(Debug)]
struct Set {
    run: u32,
    timestamp_ns: u64,
    digest: [u8; 32],
    parts: u16,
    /// Part number -> items; the first copy of a part wins.
    received: BTreeMap<u16, Vec<DeviceItem>>,
    duplicate_parts: Vec<u16>,
    /// Parts of this set disagree about the digest or the part count.
    inconsistent: bool,
}

/// How the recomputed digest relates to the logged one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Verified,
    /// Not all parts are in the input; the digest cannot be checked.
    Incomplete {
        missing: Vec<u16>,
    },
    Mismatch {
        computed: [u8; 32],
    },
}

/// One reassembled class inventory.
#[derive(Debug)]
pub struct ClassInventory {
    pub class: DeviceClass,
    pub run: u32,
    pub timestamp_ns: u64,
    /// The digest the daemon logged.
    pub digest: [u8; 32],
    pub parts: u16,
    /// Items of the parts present, sorted by key.
    pub items: Vec<DeviceItem>,
    pub check: Check,
    pub duplicate_parts: Vec<u16>,
    pub inconsistent: bool,
}

impl ClassInventory {
    fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        match &self.check {
            Check::Verified => {}
            Check::Incomplete { missing } => w.push(format!(
                "incomplete: part(s) {} of {} missing; digest not verified",
                join(missing),
                self.parts
            )),
            Check::Mismatch { computed } => w.push(format!(
                "digest mismatch: logged {}, recomputed {}",
                hex(&self.digest),
                hex(computed)
            )),
        }
        if !self.duplicate_parts.is_empty() {
            w.push(format!(
                "part(s) {} present more than once",
                join(&self.duplicate_parts)
            ));
        }
        if self.inconsistent {
            w.push("parts disagree about the digest or part count".to_owned());
        }
        w
    }
}

fn join(parts: &[u16]) -> String {
    parts
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn hex(d: &[u8; 32]) -> String {
    eyelid_common::util::hex_encode_32(d)
}

/// The result of a scan.
#[derive(Debug, Default)]
pub struct HardwareReport {
    /// Selected classes that have an inventory, in class order.
    pub classes: Vec<ClassInventory>,
    /// Classes that were asked for (`--class`) but have no inventory in the selection.
    pub missing_classes: Vec<DeviceClass>,
    /// Start time of the daemon run the inventory belongs to (`Latest`/`Run`).
    pub boot_ns: Option<u64>,
}

impl HardwareReport {
    /// Warnings over all classes, including classes asked for but absent.
    pub fn warning_count(&self) -> usize {
        self.classes
            .iter()
            .map(|c| c.warnings().len())
            .sum::<usize>()
            + self.missing_classes.len()
    }

    pub fn render_text(&self, out: &mut dyn Write) -> io::Result<()> {
        if let Some(b) = self.boot_ns {
            writeln!(out, "Daemon run started {}", format_utc(b))?;
        }
        for c in &self.classes {
            writeln!(
                out,
                "== {}  {} items  run {}  {}  digest {}  ({})",
                c.class,
                c.items.len(),
                c.run,
                format_utc(c.timestamp_ns),
                hex(&c.digest),
                match c.check {
                    Check::Verified => "verified",
                    Check::Incomplete { .. } => "unverified",
                    Check::Mismatch { .. } => "MISMATCH",
                }
            )?;
            for w in c.warnings() {
                writeln!(out, "  warning: {w}")?;
            }
            for item in &c.items {
                write!(out, "  {}", escape_untrusted(&item.key))?;
                for (name, value) in &item.attrs {
                    write!(out, "  {name}={}", quote(value))?;
                }
                writeln!(out)?;
            }
            writeln!(out)?;
        }
        for class in &self.missing_classes {
            writeln!(out, "warning: no {class} inventory in the selected run")?;
        }
        Ok(())
    }
}

/// An attribute value, quoted when it has spaces, and always escaped.
fn quote(v: &str) -> String {
    let e = escape_untrusted(v);
    if e.is_empty() || e.contains([' ', '"']) {
        format!("\"{}\"", e.replace('"', "\\\""))
    } else {
        e.into_owned()
    }
}

/// Streaming collector; feed boots and inventory parts in log order, then `finish`.
pub struct HardwareBuilder {
    select: Select,
    /// Empty = every class.
    classes: Vec<DeviceClass>,
    /// Daemon runs started so far (boot markers seen).
    run: u32,
    boots: Vec<u64>,
    /// Newest run that logged an inventory (`Latest` only).
    best_run: u32,
    sets: BTreeMap<DeviceClass, Set>,
}

impl HardwareBuilder {
    pub fn new(select: Select, classes: Vec<DeviceClass>) -> Self {
        Self {
            select,
            classes,
            run: 0,
            boots: Vec::new(),
            best_run: 0,
            sets: BTreeMap::new(),
        }
    }

    pub fn add_boot(&mut self, b: &Boot) {
        self.run += 1;
        self.boots.push(b.timestamp_ns);
    }

    pub fn add_inventory(&mut self, inv: &HwInventory) {
        if !self.classes.is_empty() && !self.classes.contains(&inv.class) {
            return;
        }
        // Run 0 holds inventories logged before any boot marker (a log that starts mid-run).
        let run = self.run;
        match self.select {
            Select::Latest => {
                if run < self.best_run {
                    return;
                }
                if run > self.best_run {
                    self.best_run = run;
                    self.sets.clear();
                }
            }
            Select::Run(n) if n != run => return,
            Select::At(t) if inv.timestamp_ns > t => return,
            _ => {}
        }
        match self.sets.get_mut(&inv.class) {
            Some(set) if set.timestamp_ns == inv.timestamp_ns => {
                if set.digest != inv.digest || set.parts != inv.parts {
                    set.inconsistent = true;
                }
                match set.received.entry(inv.part) {
                    Entry::Vacant(e) => {
                        e.insert(inv.items.clone());
                    }
                    Entry::Occupied(_) => set.duplicate_parts.push(inv.part),
                }
            }
            Some(set) if set.timestamp_ns > inv.timestamp_ns => {}
            _ => {
                self.sets.insert(
                    inv.class,
                    Set {
                        run,
                        timestamp_ns: inv.timestamp_ns,
                        digest: inv.digest,
                        parts: inv.parts,
                        received: BTreeMap::from([(inv.part, inv.items.clone())]),
                        duplicate_parts: Vec::new(),
                        inconsistent: false,
                    },
                );
            }
        }
    }

    pub fn finish(self) -> HardwareReport {
        let boot_ns = match self.select {
            Select::At(_) => None,
            _ => self
                .sets
                .values()
                .map(|s| s.run)
                .max()
                .and_then(|r| self.boots.get((r as usize).checked_sub(1)?).copied()),
        };
        let classes: Vec<ClassInventory> = self
            .sets
            .into_iter()
            .map(|(class, set)| {
                let missing: Vec<u16> = (1..=set.parts)
                    .filter(|p| !set.received.contains_key(p))
                    .collect();
                let mut items: Vec<DeviceItem> = set.received.into_values().flatten().collect();
                items.sort_by(|a, b| a.key.cmp(&b.key));
                let check = if !missing.is_empty() {
                    Check::Incomplete { missing }
                } else {
                    let computed = class_digest(&items);
                    if computed == set.digest {
                        Check::Verified
                    } else {
                        Check::Mismatch { computed }
                    }
                };
                ClassInventory {
                    class,
                    run: set.run,
                    timestamp_ns: set.timestamp_ns,
                    digest: set.digest,
                    parts: set.parts,
                    items,
                    check,
                    duplicate_parts: set.duplicate_parts,
                    inconsistent: set.inconsistent,
                }
            })
            .collect();
        let missing_classes = self
            .classes
            .iter()
            .copied()
            .filter(|c| !classes.iter().any(|i| i.class == *c))
            .collect();
        HardwareReport {
            classes,
            missing_classes,
            boot_ns,
        }
    }
}

#[cfg(test)]
mod tests;
