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
    assert_eq!(h.first_action, Some(DeviceAction::Add));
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
    // A bind carries the device as it is now (a PCI driver, for instance).
    let p = DeviceClass::Pci;
    hw.apply_event(&ev(
        p,
        DeviceAction::Add,
        "/d/p",
        Some(item(p, "p", "a")),
        6,
    ));
    hw.apply_event(&ev(
        p,
        DeviceAction::Bind,
        "/d/p",
        Some(item(p, "p", "b")),
        7,
    ));
    let h = hw.get(p, "p").unwrap();
    assert_eq!(h.item, item(p, "p", "b"));
    assert_eq!(h.last_action, Some(DeviceAction::Bind));
    assert_eq!(h.first_action, Some(DeviceAction::Add));
}

fn inv_event(c: DeviceClass, key: &str) -> DeviceEvent {
    ev(c, DeviceAction::Add, "/d/ev", Some(item(c, key, "E")), 1)
}

#[test]
fn inventory_keeps_removed_items_and_leaves_other_classes_alone() {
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
    assert_eq!(keys, ["a", "b", "old"], "the removed item stays listed");
    let old = hw.get(DeviceClass::Usb, "old").unwrap();
    assert!(!old.present);
    assert_eq!(
        (old.last_change_ns, old.last_action),
        (2, Some(DeviceAction::Remove))
    );
    assert!(hw
        .items(DeviceClass::Usb)
        .filter(|h| h.item.key != "old")
        .all(|h| h.present && h.first_action.is_none() && h.devpath.is_empty()));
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
    // A later inventory that no longer lists `a` and `b` marks them gone at its time.
    hw.apply_inventory(&inv(
        DeviceClass::Usb,
        1,
        1,
        200,
        [9; 32],
        vec![usb("c", "C")],
    ));
    let present: Vec<_> = hw
        .items(DeviceClass::Usb)
        .filter(|h| h.present)
        .map(|h| h.item.key.as_str())
        .collect();
    assert_eq!(present, ["c"]);
    let a = hw.get(DeviceClass::Usb, "a").unwrap();
    assert_eq!(
        (a.present, a.last_change_ns, a.last_action),
        (false, 200, None)
    );
    assert_eq!(a.first_seen_ns, 100);
    assert_eq!(hw.class(DeviceClass::Usb).items.len(), 4);
    assert!(hw.generation(DeviceClass::Usb) > g);
}

#[test]
fn overlay_keeps_earlier_items_the_live_inventory_does_not_list_as_gone() {
    let c = DeviceClass::Usb;
    let mut history = Hardware::default();
    let earlier = vec![usb("old", "O"), usb("keep", "K")];
    history.apply_inventory(&inv(c, 1, 1, 10, class_digest(&earlier), earlier));

    // A complete live inventory: what it does not list is gone as of its time.
    let now = vec![usb("keep", "K"), usb("x", "X")];
    let mut live = Hardware::default();
    live.apply_inventory(&inv(c, 1, 1, 50, class_digest(&now), now.clone()));
    let mut merged = history.clone();
    merged.overlay(&live);
    let old = merged.get(c, "old").unwrap();
    assert_eq!((old.present, old.last_change_ns), (false, 50));
    assert_eq!(old.first_seen_ns, 10);
    assert!(merged.get(c, "keep").unwrap().present);
    assert!(merged.get(c, "x").unwrap().present);

    // An incomplete one: the earlier item stays present until the last part is in.
    let mut live = Hardware::default();
    let digest = class_digest(&now);
    live.apply_inventory(&inv(c, 1, 2, 50, digest, vec![now[0].clone()]));
    let mut merged = history.clone();
    merged.overlay(&live);
    assert!(merged.get(c, "old").unwrap().present);
    merged.apply_inventory(&inv(c, 2, 2, 50, digest, vec![now[1].clone()]));
    assert!(!merged.get(c, "old").unwrap().present);
    assert!(merged.get(c, "keep").unwrap().present);
}

#[test]
fn inventory_sweeps_only_once_complete_and_keeps_unchanged_items_untouched() {
    let c = DeviceClass::Pci;
    let mut hw = Hardware::default();
    hw.apply_event(&ev(
        c,
        DeviceAction::Add,
        "/d/a",
        Some(item(c, "a", "1")),
        5,
    ));
    hw.apply_event(&ev(
        c,
        DeviceAction::Add,
        "/d/b",
        Some(item(c, "b", "1")),
        6,
    ));
    let all = vec![item(c, "a", "1"), item(c, "n", "1")];
    let digest = class_digest(&all);
    hw.apply_inventory(&inv(c, 1, 2, 50, digest, vec![all[0].clone()]));
    // `b` is not listed yet, but part 2 may still list it.
    assert!(hw.get(c, "b").unwrap().present);
    let a = hw.get(c, "a").unwrap();
    assert_eq!(
        (a.last_change_ns, a.last_action, a.devpath.as_str()),
        (5, Some(DeviceAction::Add), "/d/a"),
        "an unchanged item keeps its history"
    );
    hw.apply_inventory(&inv(c, 2, 2, 50, digest, vec![all[1].clone()]));
    let b = hw.get(c, "b").unwrap();
    assert_eq!((b.present, b.last_change_ns), (false, 50));
    assert!(hw.get(c, "n").unwrap().present);
    assert_eq!(hw.inventory(c).unwrap().check, InventoryCheck::Verified);
    // A changed item is updated and keeps its device path.
    hw.apply_inventory(&inv(
        c,
        1,
        1,
        60,
        class_digest(&[item(c, "a", "2")]),
        vec![item(c, "a", "2")],
    ));
    let a = hw.get(c, "a").unwrap();
    assert_eq!(a.item, item(c, "a", "2"));
    assert_eq!((a.last_change_ns, a.last_action), (60, None));
    assert_eq!(a.devpath, "/d/a");
    assert_eq!(a.first_action, Some(DeviceAction::Add));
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
