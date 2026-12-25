use super::*;
use crate::fixtures::*;
use eyelid_common::DeviceClass::{Pci, Usb};

fn build(
    select: Select,
    classes: &[DeviceClass],
    feed: &[(Option<u64>, Vec<HwInventory>)],
) -> HardwareReport {
    let mut b = HardwareBuilder::new(select, classes.to_vec());
    for (boot_at, parts) in feed {
        if let Some(t) = boot_at {
            b.add_boot(&boot(*t));
        }
        for p in parts {
            b.add_inventory(p);
        }
    }
    b.finish()
}

fn text(r: &HardwareReport) -> String {
    let mut buf = Vec::new();
    r.render_text(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn two_part_usb(ts: u64) -> Vec<HwInventory> {
    inventory(
        ts,
        Usb,
        &[
            vec![usb_item("b:2", "Second")],
            vec![usb_item("a:1", "First"), usb_item("c:3", "Third")],
        ],
    )
}

#[test]
fn multi_part_inventory_is_reassembled_and_verified() {
    let r = build(
        Select::Latest,
        &[],
        &[(Some(10 * SEC), two_part_usb(11 * SEC))],
    );
    assert_eq!(r.classes.len(), 1);
    let c = &r.classes[0];
    assert_eq!((c.class, c.parts, c.run), (Usb, 2, 1));
    assert_eq!(c.check, Check::Verified);
    let keys: Vec<&str> = c.items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        keys,
        ["a:1", "b:2", "c:3"],
        "items from every part, sorted by key"
    );
    assert_eq!(r.warning_count(), 0);
    assert_eq!(r.boot_ns, Some(10 * SEC));
    let t = text(&r);
    assert!(t.contains("== usb  3 items  run 1"), "{t}");
    assert!(t.contains("(verified)") && !t.contains("warning"), "{t}");
    assert!(t.contains("  a:1  product=First"), "{t}");
}

#[test]
fn missing_part_is_a_warning_and_the_digest_is_not_verified() {
    let mut parts = two_part_usb(11 * SEC);
    parts.remove(0);
    let r = build(Select::Latest, &[], &[(Some(10 * SEC), parts)]);
    let c = &r.classes[0];
    assert_eq!(c.check, Check::Incomplete { missing: vec![1] });
    assert_eq!(c.items.len(), 2, "the parts present are still listed");
    assert_eq!(r.warning_count(), 1);
    let t = text(&r);
    assert!(
        t.contains("warning: incomplete: part(s) 1 of 2 missing"),
        "{t}"
    );
    assert!(t.contains("(unverified)"), "{t}");
}

#[test]
fn digest_mismatch_is_flagged_with_both_digests() {
    let items = vec![usb_item("a:1", "First")];
    let parts = inventory_with_digest(11 * SEC, Usb, [7; 32], std::slice::from_ref(&items));
    let r = build(Select::Latest, &[], &[(Some(SEC), parts)]);
    let c = &r.classes[0];
    let real = eyelid_hw::digest::class_digest(&items);
    assert_eq!(c.check, Check::Mismatch { computed: real });
    assert_eq!(r.warning_count(), 1);
    let t = text(&r);
    assert!(t.contains("digest mismatch: logged 0707"), "{t}");
    assert!(
        t.contains(&eyelid_common::util::hex_encode_32(&real)),
        "{t}"
    );
    assert!(t.contains("MISMATCH"), "{t}");
}

#[test]
fn duplicate_and_inconsistent_parts_are_reported() {
    let mut parts = two_part_usb(11 * SEC);
    parts.push(parts[0].clone());
    parts[1].digest = [9; 32];
    let r = build(Select::Latest, &[], &[(Some(SEC), parts)]);
    let t = text(&r);
    assert!(t.contains("part(s) 1 present more than once"), "{t}");
    assert!(
        t.contains("parts disagree about the digest or part count"),
        "{t}"
    );
}

#[test]
fn latest_run_wins_and_older_runs_stay_selectable() {
    let run1 = inventory(2 * SEC, Usb, &[vec![usb_item("old:1", "Old")]]);
    let run2 = inventory(12 * SEC, Usb, &[vec![usb_item("new:1", "New")]]);
    let run2_pci = inventory(12 * SEC, Pci, &[vec![item(Pci, "0000:00:1f.3", &[])]]);
    let feed = [
        (Some(SEC), run1),
        (Some(10 * SEC), run2.into_iter().chain(run2_pci).collect()),
    ];
    let latest = build(Select::Latest, &[], &feed);
    assert_eq!(latest.classes.len(), 2);
    assert!(latest.classes.iter().all(|c| c.run == 2));
    assert_eq!(latest.boot_ns, Some(10 * SEC));

    let first = build(Select::Run(1), &[], &feed);
    assert_eq!(first.classes.len(), 1);
    assert_eq!(first.classes[0].items[0].key, "old:1");
    assert_eq!(first.boot_ns, Some(SEC));

    let none = build(Select::Run(3), &[], &feed);
    assert!(none.classes.is_empty());
}

#[test]
fn latest_ignores_a_class_logged_only_in_an_older_run() {
    let feed = [
        (
            Some(SEC),
            inventory(2 * SEC, Pci, &[vec![item(Pci, "0000:00:00.0", &[])]]),
        ),
        (
            Some(10 * SEC),
            inventory(12 * SEC, Usb, &[vec![usb_item("n:1", "N")]]),
        ),
    ];
    let r = build(Select::Latest, &[], &feed);
    assert_eq!(r.classes.len(), 1);
    assert_eq!(r.classes[0].class, Usb);
}

#[test]
fn at_selects_the_newest_inventory_not_after_t_per_class() {
    let feed = [
        (
            Some(SEC),
            inventory(2 * SEC, Usb, &[vec![usb_item("one:1", "One")]]),
        ),
        (
            Some(10 * SEC),
            inventory(12 * SEC, Usb, &[vec![usb_item("two:2", "Two")]]),
        ),
    ];
    let r = build(Select::At(5 * SEC), &[], &feed);
    assert_eq!(r.classes[0].items[0].key, "one:1");
    assert_eq!(r.boot_ns, None);
    let r = build(Select::At(12 * SEC), &[], &feed);
    assert_eq!(r.classes[0].items[0].key, "two:2");
    assert!(build(Select::At(SEC), &[], &feed).classes.is_empty());
}

#[test]
fn class_option_limits_output_and_missing_classes_warn() {
    let feed = [(Some(SEC), two_part_usb(2 * SEC))];
    let r = build(Select::Latest, &[Usb, Pci], &feed);
    assert_eq!(r.classes.len(), 1);
    assert_eq!(r.missing_classes, vec![Pci]);
    assert_eq!(r.warning_count(), 1);
    assert!(text(&r).contains("warning: no pci inventory in the selected run"));
    let r = build(Select::Latest, &[Pci], &feed);
    assert!(r.classes.is_empty());
}

#[test]
fn hostile_strings_are_escaped() {
    let it = item(
        Usb,
        "k\x1b[2J",
        &[("product", "a \"b\"\nc"), ("serial", "")],
    );
    let r = build(
        Select::Latest,
        &[],
        &[(Some(SEC), inventory(2 * SEC, Usb, &[vec![it]]))],
    );
    let t = text(&r);
    assert!(!t.contains('\x1b'), "{t:?}");
    assert!(t.contains("k\\x1b[2J"), "{t}");
    assert!(t.contains("product=\"a \\\"b\\\"\\x0ac\""), "{t}");
    assert!(t.contains("serial=\"\""), "{t}");
}

#[test]
fn inventory_before_any_boot_is_run_zero_and_only_shown_by_latest() {
    let feed = [(None, inventory(2 * SEC, Usb, &[vec![usb_item("a:1", "A")]]))];
    let r = build(Select::Latest, &[], &feed);
    assert_eq!((r.classes[0].run, r.boot_ns), (0, None));
    assert!(build(Select::Run(1), &[], &feed).classes.is_empty());
}

#[test]
fn bidi_and_zero_width_characters_are_escaped() {
    let it = item(Usb, "k\u{202e}gpj", &[("product", "a\u{200b}b")]);
    let r = build(
        Select::Latest,
        &[],
        &[(Some(SEC), inventory(2 * SEC, Usb, &[vec![it]]))],
    );
    let t = text(&r);
    assert!(!t.contains('\u{202e}') && !t.contains('\u{200b}'), "{t:?}");
    assert!(
        t.contains("k\\u{202e}gpj") && t.contains("a\\u{200b}b"),
        "{t}"
    );
}
