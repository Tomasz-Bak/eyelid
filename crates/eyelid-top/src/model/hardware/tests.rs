use super::*;
use eyelid_hw::digest::class_digest;

use crate::model::support::{item, usb};

fn ev(
    class: DeviceClass,
    action: DeviceAction,
    devpath: &str,
    item: Option<DeviceItem>,
    ts: u64,
) -> DeviceEvent {
    DeviceEvent {
        timestamp_ns: ts,
        action,
        class,
        devpath: devpath.into(),
        item,
    }
}

fn inv(
    class: DeviceClass,
    part: u16,
    parts: u16,
    ts: u64,
    digest: [u8; 32],
    items: Vec<DeviceItem>,
) -> HwInventory {
    HwInventory {
        timestamp_ns: ts,
        class,
        part,
        parts,
        digest,
        items,
    }
}

#[test]
fn every_class_is_tracked_independently() {
    let mut hw = Hardware::default();
    for (i, c) in DeviceClass::ALL.into_iter().enumerate() {
        hw.apply_event(&ev(
            c,
            DeviceAction::Add,
            "/d",
            Some(item(c, "k", "m")),
            i as u64 + 1,
        ));
    }
    for c in DeviceClass::ALL {
        assert_eq!(hw.class(c).items.len(), 1, "{c}");
        assert_eq!(hw.generation(c), 1);
    }
    hw.apply_event(&ev(
        DeviceClass::Pci,
        DeviceAction::Change,
        "/d",
        Some(item(DeviceClass::Pci, "k", "n")),
        9,
    ));
    assert_eq!(hw.generation(DeviceClass::Pci), 2);
    assert_eq!(hw.generation(DeviceClass::Usb), 1);
}

#[test]
fn remove_keeps_the_item_as_absent_and_readd_revives_it() {
    let mut hw = Hardware::default();
    hw.apply_event(&ev(
        DeviceClass::Usb,
        DeviceAction::Add,
        "/d/1",
        Some(usb("a", "A")),
        5,
    ));
    hw.apply_event(&ev(DeviceClass::Usb, DeviceAction::Remove, "/d/1", None, 8));
    let h = hw.get(DeviceClass::Usb, "a").unwrap();
    assert!(!h.present);
    assert_eq!((h.first_seen_ns, h.last_change_ns), (5, 8));
    assert_eq!(h.last_action, Some(DeviceAction::Remove));
    assert_eq!(hw.class(DeviceClass::Usb).present_count(), 0);
    hw.apply_event(&ev(
        DeviceClass::Usb,
        DeviceAction::Add,
        "/d/1",
        Some(usb("a", "A")),
        20,
    ));
    let h = hw.get(DeviceClass::Usb, "a").unwrap();
    assert!(h.present);
    assert_eq!((h.first_seen_ns, h.last_change_ns), (5, 20));
    assert!(!h.from_inventory);
}

#[test]
fn remove_matches_by_key_and_never_by_an_empty_devpath() {
    let mut hw = Hardware::default();
    let c = DeviceClass::Usb;
    hw.apply_event(&inv_event(c, "a"));
    hw.apply_inventory(&inv(c, 1, 1, 1, [0; 32], vec![usb("b", "B")]));
    hw.apply_event(&ev(c, DeviceAction::Remove, "", Some(usb("b", "B")), 3));
    assert!(!hw.get(c, "b").unwrap().present);
    let before = hw.generation(c);
    hw.apply_event(&ev(c, DeviceAction::Remove, "", None, 4));
    assert_eq!(hw.generation(c), before, "nothing matched, nothing changed");
    // A remove of a device never seen is remembered as gone.
    hw.apply_event(&ev(c, DeviceAction::Remove, "/d/z", Some(usb("z", "Z")), 5));
    assert!(!hw.get(c, "z").unwrap().present);
    // Bind/unbind change nothing.
    hw.apply_event(&ev(c, DeviceAction::Bind, "/d/z", Some(usb("z", "Z")), 6));
    assert!(!hw.get(c, "z").unwrap().present);
}

fn inv_event(c: DeviceClass, key: &str) -> DeviceEvent {
    ev(c, DeviceAction::Add, "/d/ev", Some(item(c, key, "E")), 1)
}

#[test]
fn inventory_replaces_the_class_and_leaves_other_classes_alone() {
    let mut hw = Hardware::default();
    hw.apply_event(&inv_event(DeviceClass::Usb, "old"));
    hw.apply_event(&ev(
        DeviceClass::Usb,
        DeviceAction::Remove,
        "/d/ev",
        None,
        2,
    ));
    hw.apply_event(&inv_event(DeviceClass::Pci, "p"));
    let items = vec![usb("a", "A"), usb("b", "B")];
    let digest = class_digest(&items);
    hw.apply_inventory(&inv(DeviceClass::Usb, 1, 1, 100, digest, items));
    let mut keys: Vec<_> = hw
        .items(DeviceClass::Usb)
        .map(|h| h.item.key.clone())
        .collect();
    keys.sort();
    assert_eq!(keys, ["a", "b"], "the absent old item is replaced too");
    assert!(hw
        .items(DeviceClass::Usb)
        .all(|h| h.present && h.from_inventory && h.devpath.is_empty()));
    assert_eq!(hw.class(DeviceClass::Pci).items.len(), 1);
    // A later inventory replaces again; the same one repeated does not.
    let g = hw.generation(DeviceClass::Usb);
    let again = inv(
        DeviceClass::Usb,
        1,
        1,
        100,
        digest,
        vec![usb("a", "A"), usb("b", "B")],
    );
    hw.apply_inventory(&again);
    assert_eq!(hw.generation(DeviceClass::Usb), g);
    hw.apply_inventory(&inv(
        DeviceClass::Usb,
        1,
        1,
        200,
        [9; 32],
        vec![usb("c", "C")],
    ));
    assert_eq!(
        hw.class(DeviceClass::Usb).items.keys().collect::<Vec<_>>(),
        ["c"]
    );
    assert!(hw.generation(DeviceClass::Usb) > g);
}

#[test]
fn digest_is_verified_once_all_parts_are_in() {
    let c = DeviceClass::Block;
    let all = vec![item(c, "a", "1"), item(c, "b", "2"), item(c, "c", "3")];
    let digest = class_digest(&all);
    let mut hw = Hardware::default();
    hw.apply_inventory(&inv(c, 1, 3, 7, digest, vec![all[0].clone()]));
    let meta = hw.inventory(c).unwrap();
    assert_eq!((meta.parts, meta.received), (3, 1));
    assert_eq!(meta.check, InventoryCheck::Incomplete { missing: 2 });
    // A repeated part is not counted twice.
    hw.apply_inventory(&inv(c, 1, 3, 7, digest, vec![all[0].clone()]));
    assert_eq!(hw.inventory(c).unwrap().received, 1);
    // Parts may arrive out of order.
    hw.apply_inventory(&inv(c, 3, 3, 7, digest, vec![all[2].clone()]));
    assert_eq!(
        hw.inventory(c).unwrap().check,
        InventoryCheck::Incomplete { missing: 1 }
    );
    hw.apply_inventory(&inv(c, 2, 3, 7, digest, vec![all[1].clone()]));
    let meta = hw.inventory(c).unwrap();
    assert_eq!(meta.received, 3);
    assert_eq!(meta.check, InventoryCheck::Verified);
    assert_eq!(meta.timestamp_ns, 7);
    assert_eq!(hw.class(c).items.len(), 3);
}

#[test]
fn digest_mismatch_reports_the_computed_digest() {
    let c = DeviceClass::Net;
    let items = vec![item(c, "a", "1")];
    let mut hw = Hardware::default();
    hw.apply_inventory(&inv(c, 1, 1, 1, [0xEE; 32], items.clone()));
    assert_eq!(
        hw.inventory(c).unwrap().check,
        InventoryCheck::Mismatch {
            computed: class_digest(&items)
        }
    );
    // An item of another class in the inventory is not listed and breaks the digest.
    let mut hw = Hardware::default();
    let stray = item(DeviceClass::Cpu, "x", "1");
    let digest = class_digest(&[item(c, "a", "1")]);
    hw.apply_inventory(&inv(c, 1, 1, 1, digest, vec![item(c, "a", "1"), stray]));
    assert_eq!(hw.class(c).items.len(), 1);
    assert!(matches!(
        hw.inventory(c).unwrap().check,
        InventoryCheck::Mismatch { .. }
    ));
    // Malformed part numbers are ignored.
    let mut hw = Hardware::default();
    hw.apply_inventory(&inv(c, 0, 1, 1, digest, vec![]));
    hw.apply_inventory(&inv(c, 2, 1, 1, digest, vec![]));
    hw.apply_inventory(&inv(c, 1, 0, 1, digest, vec![]));
    assert!(hw.inventory(c).is_none());
}

#[test]
fn per_class_cap_evicts_absent_items_before_present_ones() {
    let c = DeviceClass::Usb;
    let mut hw = Hardware::default();
    for i in 0..MAX_HW_ITEMS as u64 {
        hw.apply_event(&ev(
            c,
            DeviceAction::Add,
            "",
            Some(usb(&format!("k{i:05}"), "P")),
            100 + i,
        ));
    }
    // Two items go away: the later-removed one is newer.
    hw.apply_event(&ev(
        c,
        DeviceAction::Remove,
        "",
        Some(usb("k00700", "P")),
        9000,
    ));
    hw.apply_event(&ev(
        c,
        DeviceAction::Remove,
        "",
        Some(usb("k00300", "P")),
        8000,
    ));
    // Other classes do not count against this one.
    hw.apply_event(&inv_event(DeviceClass::Pci, "p"));
    hw.apply_event(&ev(
        c,
        DeviceAction::Add,
        "",
        Some(usb("new1", "P")),
        10_000,
    ));
    let st = hw.class(c);
    assert_eq!(st.items.len(), MAX_HW_ITEMS);
    assert!(!st.items.contains_key("k00300"), "oldest absent goes first");
    assert!(st.items.contains_key("k00700"));
    hw.apply_event(&ev(
        c,
        DeviceAction::Add,
        "",
        Some(usb("new2", "P")),
        10_001,
    ));
    assert!(!hw.class(c).items.contains_key("k00700"));
    // Only present items left: the oldest (first seen) goes, a refresh of a key never evicts.
    hw.apply_event(&ev(
        c,
        DeviceAction::Add,
        "",
        Some(usb("new3", "P")),
        10_002,
    ));
    assert!(!hw.class(c).items.contains_key("k00000"));
    assert!(hw.class(c).items.contains_key("k00001"));
    hw.apply_event(&ev(
        c,
        DeviceAction::Change,
        "",
        Some(usb("k00001", "Q")),
        10_003,
    ));
    assert_eq!(hw.class(c).items.len(), MAX_HW_ITEMS);
    assert!(hw.class(c).items.contains_key("k00002"));
    assert_eq!(hw.class(DeviceClass::Pci).items.len(), 1);
}

#[test]
fn part_with_a_different_part_count_is_ignored_and_poisons_verification() {
    let c = DeviceClass::Pci;
    let all = vec![item(c, "a", "1"), item(c, "b", "2")];
    let digest = class_digest(&all);
    let mut hw = Hardware::default();
    hw.apply_inventory(&inv(c, 1, 2, 5, digest, vec![all[0].clone()]));
    hw.apply_inventory(&inv(c, 1, 1, 5, digest, vec![item(c, "evil", "x")]));
    assert!(hw.get(c, "evil").is_none());
    let meta = hw.inventory(c).unwrap();
    assert!(meta.conflict);
    assert_eq!(meta.received, 1);
    hw.apply_inventory(&inv(c, 2, 2, 5, digest, vec![all[1].clone()]));
    let meta = hw.inventory(c).unwrap();
    assert_eq!(meta.received, 2);
    assert_eq!(meta.check, InventoryCheck::Incomplete { missing: 0 });
    // A fresh inventory starts clean.
    hw.apply_inventory(&inv(
        c,
        1,
        1,
        9,
        class_digest(&all[..1]),
        vec![all[0].clone()],
    ));
    assert!(!hw.inventory(c).unwrap().conflict);
    assert_eq!(hw.inventory(c).unwrap().check, InventoryCheck::Verified);
}
