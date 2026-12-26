//! Hardware state of all six device classes: every item ever learned of (present or gone),
//! the verified inventory it came from, and a change counter per class.

use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};
use std::collections::{BTreeSet, HashMap};

/// Most items kept per class; absent items are evicted first, then the oldest.
pub const MAX_HW_ITEMS: usize = 4096;

/// Most inventory items collected per class to verify the digest; a bigger inventory stays
/// unverifiable.
const MAX_INVENTORY_ITEMS: usize = 65_536;

/// Outcome of checking the inventory digest against the items received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryCheck {
    /// All parts arrived and the digest matches.
    Verified,
    /// Not every part arrived (or the inventory was too large to verify).
    Incomplete { missing: u16 },
    /// All parts arrived but the items do not hash to the announced digest.
    Mismatch { computed: [u8; 32] },
}

/// The inventory a class was last replaced by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryMeta {
    pub timestamp_ns: u64,
    pub digest: [u8; 32],
    pub parts: u16,
    /// Distinct parts received so far.
    pub received: u16,
    /// A part of the same inventory claimed a different part count; the digest is then
    /// never verified.
    pub conflict: bool,
    pub check: InventoryCheck,
}

/// One device of a class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwItem {
    pub item: DeviceItem,
    /// False once a `remove` was seen; the item stays listed.
    pub present: bool,
    /// Kernel device path; empty for items known only from an inventory.
    pub devpath: String,
    pub first_seen_ns: u64,
    pub last_change_ns: u64,
    /// Action of the last event that touched it; `None` for inventory-only items.
    pub last_action: Option<DeviceAction>,
    pub from_inventory: bool,
}

#[derive(Debug, Default, Clone)]
struct Collect {
    parts: BTreeSet<u16>,
    items: Vec<DeviceItem>,
    overflow: bool,
}

/// State of one class.
#[derive(Debug, Default, Clone)]
pub struct ClassState {
    pub items: HashMap<String, HwItem>,
    pub inventory: Option<InventoryMeta>,
    generation: u64,
    collect: Collect,
}

impl ClassState {
    pub fn present_count(&self) -> usize {
        self.items.values().filter(|i| i.present).count()
    }

    /// Inserts `hw`, first making room: absent items go first, then the oldest.
    fn put(&mut self, hw: HwItem) {
        let key = &hw.item.key;
        if !self.items.contains_key(key) && self.items.len() >= MAX_HW_ITEMS {
            let age = |i: &HwItem| {
                if i.present {
                    i.first_seen_ns
                } else {
                    i.last_change_ns
                }
            };
            let victim = self
                .items
                .iter()
                .min_by(|a, b| (a.1.present, age(a.1), a.0).cmp(&(b.1.present, age(b.1), b.0)))
                .map(|(k, _)| k.clone());
            if let Some(k) = victim {
                self.items.remove(&k);
            }
        }
        self.items.insert(hw.item.key.clone(), hw);
    }

    /// Adds or refreshes a present item, keeping the time it was first seen.
    fn upsert(&mut self, item: DeviceItem, devpath: String, ts: u64, action: Option<DeviceAction>) {
        let first_seen_ns = self.items.get(&item.key).map_or(ts, |i| i.first_seen_ns);
        self.put(HwItem {
            item,
            present: true,
            devpath,
            first_seen_ns,
            last_change_ns: ts,
            last_action: action,
            from_inventory: action.is_none(),
        });
    }

    fn apply_remove(&mut self, ev: &DeviceEvent) -> bool {
        let key = ev.item.as_ref().map(|i| i.key.as_str());
        let mut hit = false;
        for (k, hw) in &mut self.items {
            // Inventory-known devices have no device path; never match on an empty one.
            if Some(k.as_str()) == key || (!ev.devpath.is_empty() && hw.devpath == ev.devpath) {
                hw.present = false;
                hw.last_change_ns = ev.timestamp_ns;
                hw.last_action = Some(DeviceAction::Remove);
                hit = true;
            }
        }
        if !hit {
            if let Some(item) = &ev.item {
                // A device we never saw come: remember that it went.
                self.put(HwItem {
                    item: item.clone(),
                    present: false,
                    devpath: ev.devpath.clone(),
                    first_seen_ns: ev.timestamp_ns,
                    last_change_ns: ev.timestamp_ns,
                    last_action: Some(DeviceAction::Remove),
                    from_inventory: false,
                });
                hit = true;
            }
        }
        hit
    }
}

/// All classes, indexed like [`DeviceClass::ALL`].
#[derive(Debug, Default, Clone)]
pub struct Hardware {
    classes: [ClassState; 6],
}

impl Hardware {
    pub fn class(&self, class: DeviceClass) -> &ClassState {
        &self.classes[class as usize]
    }

    pub fn get(&self, class: DeviceClass, key: &str) -> Option<&HwItem> {
        self.class(class).items.get(key)
    }

    pub fn items(&self, class: DeviceClass) -> impl Iterator<Item = &HwItem> {
        self.class(class).items.values()
    }

    pub fn inventory(&self, class: DeviceClass) -> Option<&InventoryMeta> {
        self.class(class).inventory.as_ref()
    }

    /// Changes whenever `class` changes.
    pub fn generation(&self, class: DeviceClass) -> u64 {
        self.class(class).generation
    }

    /// Folds one device event in. `bind`/`unbind` change nothing here.
    pub fn apply_event(&mut self, ev: &DeviceEvent) {
        let st = &mut self.classes[ev.class as usize];
        let changed = match ev.action {
            DeviceAction::Remove => st.apply_remove(ev),
            DeviceAction::Add
            | DeviceAction::Change
            | DeviceAction::Move
            | DeviceAction::Rescan => match ev.item.as_ref().filter(|i| i.class == ev.class) {
                Some(item) => {
                    st.upsert(
                        item.clone(),
                        ev.devpath.clone(),
                        ev.timestamp_ns,
                        Some(ev.action),
                    );
                    true
                }
                None => false,
            },
            DeviceAction::Bind | DeviceAction::Unbind => false,
        };
        if changed {
            st.generation += 1;
        }
    }

    /// Folds one inventory part in. The first part of a new `(timestamp, digest)` replaces
    /// the whole class; the digest is checked once every part is in.
    pub fn apply_inventory(&mut self, inv: &HwInventory) {
        if inv.parts == 0 || inv.part == 0 || inv.part > inv.parts {
            return;
        }
        let st = &mut self.classes[inv.class as usize];
        let fresh = st
            .inventory
            .as_ref()
            .is_none_or(|m| (m.timestamp_ns, m.digest) != (inv.timestamp_ns, inv.digest));
        if fresh {
            st.items.clear();
            st.collect = Collect::default();
            st.inventory = Some(InventoryMeta {
                timestamp_ns: inv.timestamp_ns,
                digest: inv.digest,
                parts: inv.parts,
                received: 0,
                conflict: false,
                check: InventoryCheck::Incomplete { missing: inv.parts },
            });
            st.generation += 1;
        }
        let Some(meta) = st.inventory.as_mut() else {
            return;
        };
        let (meta_parts, conflict) = (meta.parts, meta.conflict);
        if inv.parts != meta_parts {
            // Same inventory identity, different shape: its numbering cannot be trusted.
            // Keep nothing of this part and never claim the inventory verified.
            meta.conflict = true;
            meta.check = InventoryCheck::Incomplete {
                missing: meta.parts.saturating_sub(meta.received),
            };
            st.generation += 1;
            return;
        }
        if !st.collect.parts.insert(inv.part) {
            return; // a repeated part adds nothing
        }
        st.generation += 1;
        if !st.collect.overflow {
            if st.collect.items.len() + inv.items.len() > MAX_INVENTORY_ITEMS {
                st.collect.overflow = true;
                st.collect.items = Vec::new();
            } else {
                st.collect.items.extend(inv.items.iter().cloned());
            }
        }
        for item in inv.items.iter().filter(|i| i.class == inv.class) {
            st.upsert(item.clone(), String::new(), inv.timestamp_ns, None);
        }
        let received = st.collect.parts.len() as u16;
        let check = if received < meta_parts || st.collect.overflow || conflict {
            InventoryCheck::Incomplete {
                missing: meta_parts.saturating_sub(received),
            }
        } else {
            let computed = eyelid_hw::digest::class_digest(&st.collect.items);
            st.collect.items = Vec::new();
            if computed == inv.digest {
                InventoryCheck::Verified
            } else {
                InventoryCheck::Mismatch { computed }
            }
        };
        if let Some(meta) = st.inventory.as_mut() {
            meta.received = received;
            meta.check = check;
        }
    }

    /// Raises every generation by `by`, so a replaced state never repeats an old value.
    pub(super) fn bump_generations(&mut self, by: u64) {
        for st in &mut self.classes {
            st.generation += by;
        }
    }

    /// Lays the state `live` accumulated over `self`: a class `live` has an inventory for is
    /// taken whole (the inventory replaced everything before it), otherwise its items win.
    pub(super) fn overlay(&mut self, live: &Hardware) {
        for (st, l) in self.classes.iter_mut().zip(&live.classes) {
            if l.inventory.is_some() {
                let generation = st.generation + 1;
                *st = l.clone();
                st.generation = generation;
            } else if !l.items.is_empty() {
                for hw in l.items.values() {
                    st.put(hw.clone());
                }
                st.generation += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests;
