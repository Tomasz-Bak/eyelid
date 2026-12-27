//! Hardware state of all six device classes: every item ever learned of (present or gone),
//! the verified inventory it came from, and a change counter per class.
//!
//! A new inventory does not forget anything: items it lists are confirmed or updated, and
//! once all its parts are in, the present items it does not list are marked gone.

use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};
use std::collections::{BTreeSet, HashMap, HashSet};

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

/// The latest inventory of a class (folded over the items known before it).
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
    /// False once a `remove` was seen or a complete inventory no longer listed it; the item
    /// stays listed.
    pub present: bool,
    /// Kernel device path; empty for items known only from an inventory.
    pub devpath: String,
    pub first_seen_ns: u64,
    pub last_change_ns: u64,
    /// How it was first learned of: the event's action, `None` for an inventory.
    pub first_action: Option<DeviceAction>,
    /// Action of the last event that changed it; `None` when that was an inventory (which
    /// listed it, or, for an absent item, no longer listed it).
    pub last_action: Option<DeviceAction>,
}

#[derive(Debug, Default, Clone)]
struct Collect {
    parts: BTreeSet<u16>,
    items: Vec<DeviceItem>,
    overflow: bool,
    /// Keys present before this inventory that none of its parts listed yet.
    stale: HashSet<String>,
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

    /// Adds or refreshes a present item, keeping how and when it was first seen and, when
    /// `devpath` is empty (inventories, rescans), the device path. An inventory listing a
    /// present item unchanged changes nothing.
    fn upsert(&mut self, item: DeviceItem, devpath: String, ts: u64, action: Option<DeviceAction>) {
        let Some(old) = self.items.get_mut(&item.key) else {
            self.put(HwItem {
                item,
                present: true,
                devpath,
                first_seen_ns: ts,
                last_change_ns: ts,
                first_action: action,
                last_action: action,
            });
            return;
        };
        if action.is_none() && old.present && old.item == item {
            return;
        }
        old.item = item;
        old.present = true;
        if !devpath.is_empty() {
            old.devpath = devpath;
        }
        old.last_change_ns = ts;
        old.last_action = action;
    }

    /// Whether every part of the current inventory is in, consistently.
    fn inventory_complete(&self) -> bool {
        self.inventory
            .as_ref()
            .is_some_and(|m| !m.conflict && m.received == m.parts)
    }

    /// Marks the items the complete inventory of `ts` did not list as gone.
    fn sweep(&mut self, ts: u64) {
        for key in std::mem::take(&mut self.collect.stale) {
            if let Some(hw) = self.items.get_mut(&key).filter(|h| h.present) {
                hw.present = false;
                hw.last_change_ns = ts;
                hw.last_action = None;
            }
        }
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
                    first_action: Some(DeviceAction::Remove),
                    last_action: Some(DeviceAction::Remove),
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

    /// Folds one device event in. A `bind`/`unbind` carries the device as it is afterwards
    /// (a PCI item records its driver).
    pub fn apply_event(&mut self, ev: &DeviceEvent) {
        let st = &mut self.classes[ev.class as usize];
        let changed = match ev.action {
            DeviceAction::Remove => st.apply_remove(ev),
            DeviceAction::Add
            | DeviceAction::Change
            | DeviceAction::Move
            | DeviceAction::Rescan
            | DeviceAction::Bind
            | DeviceAction::Unbind => match ev.item.as_ref().filter(|i| i.class == ev.class) {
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
        };
        if changed {
            st.generation += 1;
        }
    }

    /// Folds one inventory part in. The first part of a new `(timestamp, digest)` starts a
    /// new inventory of the class; once every part is in, the digest is checked and present
    /// items no part listed are marked gone.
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
            st.collect = Collect {
                stale: st
                    .items
                    .values()
                    .filter(|h| h.present)
                    .map(|h| h.item.key.clone())
                    .collect(),
                ..Collect::default()
            };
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
            st.collect.stale.remove(&item.key);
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
        if st.inventory_complete() {
            st.sweep(inv.timestamp_ns);
        }
    }

    /// Raises every generation by `by`, so a replaced state never repeats an old value.
    pub(super) fn bump_generations(&mut self, by: u64) {
        for st in &mut self.classes {
            st.generation += by;
        }
    }

    /// Lays the state `live` accumulated over `self`: a class `live` has an inventory for is
    /// taken from `live`, with the earlier items it does not know kept as gone (pending
    /// while that inventory is incomplete); otherwise the items of `live` win.
    pub(super) fn overlay(&mut self, live: &Hardware) {
        for (st, l) in self.classes.iter_mut().zip(&live.classes) {
            if let Some(meta) = &l.inventory {
                let generation = st.generation + 1;
                let earlier = std::mem::replace(st, l.clone());
                for (key, hw) in earlier.items {
                    if st.items.contains_key(&key) {
                        continue;
                    }
                    if hw.present {
                        st.collect.stale.insert(key);
                    }
                    st.put(hw);
                }
                if st.inventory_complete() {
                    st.sweep(meta.timestamp_ns);
                }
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
