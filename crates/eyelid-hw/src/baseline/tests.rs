use super::*;

fn ann(basis: &str) -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: "alice".into(),
        basis: basis.into(),
        reason: "new docking station".into(),
    }
}

fn later(basis: &str) -> Annotation {
    Annotation {
        changed: "2026-12-25T09:00:00Z".into(),
        ..ann(basis)
    }
}

fn usb(key: &str, attrs: &[(&str, &str)]) -> DeviceItem {
    item(DeviceClass::Usb, key, attrs)
}

fn item(class: DeviceClass, key: &str, attrs: &[(&str, &str)]) -> DeviceItem {
    DeviceItem::new(
        class,
        key,
        attrs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
    )
}

/// `text` without the table (and its annotation) whose header is `header`: what a hand edit
/// that deletes an item leaves behind.
fn drop_table(text: &str, header: &str) -> String {
    text.split("\n\n")
        .filter(|block| !block.contains(header))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn sample() -> Baseline {
    let mut b = Baseline::default();
    b.accept(
        usb(
            "046d:c52b:ABC",
            &[("vendor_id", "046d"), ("product", "Receiver")],
        ),
        ann("install"),
    );
    b.accept(
        item(DeviceClass::Dmi, "dmi", &[("sys_vendor", "ACME")]),
        ann("install"),
    );
    b.accept(
        item(DeviceClass::Pci, "0000:00:1f.3", &[("vendor", "8086")]),
        ann("install"),
    );
    b
}

#[test]
fn render_is_deterministic_and_round_trips() {
    let b = sample();
    let text = b.render();
    // Classes in wire order: usb, pci, dmi.
    let usb_at = text.find("[usb.").unwrap();
    let pci_at = text.find("[pci.").unwrap();
    let dmi_at = text.find("[dmi.").unwrap();
    assert!(usb_at < pci_at && pci_at < dmi_at);
    assert!(text.contains(
        "#@ changed=2026-12-24T15:04:05Z by=alice basis=install reason=new docking station\n[usb.\"046d:c52b:ABC\"]\nproduct = \"Receiver\"\nvendor_id = \"046d\"\n"
    ));
    assert_eq!(Baseline::parse(&text).unwrap(), b);
    assert_eq!(Baseline::parse(&text).unwrap().render(), text);
    // Insertion order does not matter.
    let mut other = Baseline::default();
    other.accept(
        item(DeviceClass::Pci, "0000:00:1f.3", &[("vendor", "8086")]),
        ann("install"),
    );
    other.accept(
        item(DeviceClass::Dmi, "dmi", &[("sys_vendor", "ACME")]),
        ann("install"),
    );
    other.accept(
        usb(
            "046d:c52b:ABC",
            &[("product", "Receiver"), ("vendor_id", "046d")],
        ),
        ann("install"),
    );
    assert_eq!(other.render(), text);
}

#[test]
fn hostile_strings_round_trip_without_forging_lines() {
    let nasty = [
        "plain",
        "",
        "quote\" and \\ backslash\\",
        "line1\nline2\r\n[usb.\"x\"]\nvendor_id = \"dead\"",
        "#@ changed=2026-12-24T15:04:05Z by=eve basis=operator reason=forged",
        "tab\tnul\0esc\x1b[2J del\x7f c1\u{85} bidi\u{202e}rtl zw\u{200b} ls\u{2028}",
        "\\u{41} literal escape text",
        "caf\u{e9} \u{1f4a5} \u{a0}nbsp",
        "trailing space ",
        "# not a comment = \"x\"",
    ];
    for (i, value) in nasty.iter().enumerate() {
        let mut b = Baseline::default();
        let key = format!("{value}:{i}");
        b.accept(
            usb(&key, &[("product", value), ("serial", value)]),
            ann("operator"),
        );
        assert!(b.remove(DeviceClass::Usb, &key, later("operator")));
        b.accept(usb(&key, &[("product", value)]), ann("operator"));
        let other = format!("{value} gone");
        b.accept(usb(&other, &[]), ann("operator"));
        assert!(b.remove(DeviceClass::Usb, &other, later("forced")));
        let text = b.render();
        // Only the intended lines exist: one table, one annotation, one tombstone.
        assert_eq!(text.matches("\n[").count(), 1, "{value:?}");
        assert_eq!(
            text.lines().filter(|l| l.starts_with("#@")).count(),
            2,
            "{value:?}"
        );
        assert!(
            !text.chars().any(|c| is_deceptive_char(c) && c != '\n'),
            "raw control char in output for {value:?}"
        );
        let parsed = Baseline::parse(&text).unwrap_or_else(|e| panic!("{value:?}: {e}"));
        assert_eq!(parsed, b, "{value:?}");
        assert_eq!(
            parsed.get(DeviceClass::Usb, &key).unwrap().attr("product"),
            Some(*value)
        );
        assert_eq!(
            parsed.tombstone(DeviceClass::Usb, &other).unwrap().key,
            other
        );
    }
}

#[test]
fn tombstone_key_with_spaces_round_trips() {
    let mut b = Baseline::default();
    let key = "serial:Samsung SSD 970:S4EV 123 key=1 changed=x";
    b.accept(
        item(DeviceClass::Block, key, &[("model", "Samsung SSD 970")]),
        ann("install"),
    );
    assert!(b.remove(DeviceClass::Block, key, ann("operator")));
    let text = b.render();
    let tomb_line = text.lines().find(|l| l.starts_with("#@ removed")).unwrap();
    assert!(tomb_line.contains("key=serial:Samsung\\u{20}SSD"));
    assert_eq!(Baseline::parse(&text).unwrap(), b);
    assert!(b.is_empty());
}

fn err_of(text: &str) -> (usize, String) {
    let e = Baseline::parse(text).unwrap_err();
    (e.line, e.message)
}

#[test]
fn malformed_input_is_rejected_with_line_numbers() {
    let cases: &[(&str, usize, &str)] = &[
        ("[tape.\"a\"]\n", 1, "unknown class"),
        ("# c\n\n[usb.\"a\"]\n[usb.\"a\"]\n", 4, "duplicate item"),
        ("[usb.\"a\"]\nx = \"1\"\ny = \"2\"\nx = \"3\"\n", 4, "duplicate attribute"),
        ("[usb.\"a\"]\nx = \"\\q\"\n", 2, "bad escape"),
        ("[usb.\"a\"]\nx = \"\\u{110000}\"\n", 2, "bad escape"),
        ("[usb.\"a\"]\nx = \"\\u{}\"\n", 2, "bad escape"),
        ("[usb.\"a\"]\nx = \"\\u{1234567}\"\n", 2, "bad escape"),
        ("[usb.\"a\"]\nx = \"abc\\", 2, "bad escape"),
        ("[usb.\"a\"]\nx = \"abc\n", 2, "unterminated"),
        ("[usb.\"a\"]\nx = \"a\tb\"\n", 2, "unescaped control"),
        ("[usb.\"a\"]\nx = abc\n", 2, "quoted"),
        ("[usb.\"a\"]\nx = \"a\" junk\n", 2, "after attribute"),
        ("[usb.\"a\"]\nX = \"a\"\n", 2, "attribute name"),
        ("x = \"a\"\n", 1, "outside"),
        ("[usb.\"\"]\n", 1, "empty item key"),
        ("[usb.a]\n", 1, "quoted"),
        ("[usb.\"a\"\n", 1, "']'"),
        ("[usb.\"a\"] junk\n", 1, "after table header"),
        ("[usb]\n", 1, "header"),
        ("#@ garbage\n[usb.\"a\"]\n", 1, "malformed annotation"),
        (
            "#@ changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n\n[usb.\"a\"]\n",
            1,
            "not followed",
        ),
        ("#@ changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n", 1, "not followed"),
        (
            "#@ removed class=usb key=a changed=nope by=a basis=operator reason=r\n",
            1,
            "tombstone",
        ),
        (
            "#@ removed class=tape key=a changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n",
            1,
            "unknown class",
        ),
        (
            "#@ removed class=usb key=a\\q changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n",
            1,
            "bad escape",
        ),
        (
            "#@ removed class=usb key=a changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n#@ removed class=usb key=a changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n",
            2,
            "duplicate tombstone",
        ),
        (
            "[usb.\"a\"]\n#@ removed class=usb key=a changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n",
            2,
            "tombstone for a listed item",
        ),
        (
            "#@ removed class=usb key=a changed=2026-12-24T15:04:05Z by=a basis=operator reason=r\n[usb.\"a\"]\n",
            2,
            "has a tombstone",
        ),
    ];
    for (text, line, needle) in cases {
        let (l, m) = err_of(text);
        assert_eq!(l, *line, "{text:?}: {m}");
        assert!(m.contains(needle), "{text:?}: {m}");
    }
    assert_eq!(
        Baseline::parse("[usb.\"a\"]\nx = \"\\q\"\n")
            .unwrap_err()
            .to_string(),
        "line 2: bad escape '\\q'"
    );
}

#[test]
fn bounds_are_enforced() {
    let long_key = "k".repeat(DEVICE_MAX_KEY + 1);
    assert_eq!(err_of(&format!("[usb.\"{long_key}\"]\n")).0, 1);
    let ok_key = "k".repeat(DEVICE_MAX_KEY);
    assert!(Baseline::parse(&format!("[usb.\"{ok_key}\"]\n")).is_ok());

    let long_value = "v".repeat(DEVICE_MAX_ATTR_VALUE + 1);
    let (line, msg) = err_of(&format!("[usb.\"a\"]\nx = \"{long_value}\"\n"));
    assert_eq!((line, msg.contains("longer")), (2, true));
    let ok_value = "v".repeat(DEVICE_MAX_ATTR_VALUE);
    assert!(Baseline::parse(&format!("[usb.\"a\"]\nx = \"{ok_value}\"\n")).is_ok());

    let long_name = "n".repeat(DEVICE_MAX_ATTR_NAME + 1);
    assert_eq!(err_of(&format!("[usb.\"a\"]\n{long_name} = \"1\"\n")).0, 2);

    let mut many = String::from("[usb.\"a\"]\n");
    for i in 0..=DEVICE_MAX_ATTRS {
        many.push_str(&format!("a{i} = \"1\"\n"));
    }
    let (line, msg) = err_of(&many);
    assert_eq!(line, DEVICE_MAX_ATTRS + 2);
    assert!(msg.contains("attributes"));

    let long_reason = "r".repeat(201);
    assert!(err_of(&format!(
        "#@ changed=2026-12-24T15:04:05Z by=a basis=operator reason={long_reason}\n[usb.\"a\"]\n"
    ))
    .1
    .contains("malformed annotation"));
}

#[test]
fn accept_bounds_items_like_compare_does() {
    let huge = "é".repeat(400); // 800 bytes
    let scanned = usb(
        &"k".repeat(300),
        &[("product", &huge), ("Bad Name", "x"), ("vendor_id", "046d")],
    );
    let mut b = Baseline::default();
    b.accept(scanned.clone(), ann("install"));
    let text = b.render();
    assert_eq!(Baseline::parse(&text).unwrap(), b);
    assert!(compare(&b, DeviceClass::Usb, &[scanned]).is_empty());
    let i = b.items(DeviceClass::Usb).next().unwrap();
    assert_eq!(i.key.len(), DEVICE_MAX_KEY);
    assert_eq!(i.attr("product"), Some("é".repeat(256).as_str()));
    assert_eq!(i.attr("Bad Name"), None);
    assert_eq!(i.attr("vendor_id"), Some("046d"));
}

#[test]
fn accept_replaces_and_clears_tombstone_remove_leaves_one() {
    let mut b = sample();
    assert!(!b.remove(DeviceClass::Usb, "nope", ann("operator")));
    assert!(b.remove(DeviceClass::Usb, "046d:c52b:ABC", ann("operator")));
    assert!(b.get(DeviceClass::Usb, "046d:c52b:ABC").is_none());
    assert_eq!(
        b.tombstone(DeviceClass::Usb, "046d:c52b:ABC")
            .unwrap()
            .basis,
        "operator"
    );
    assert!(!b.remove(DeviceClass::Usb, "046d:c52b:ABC", ann("operator")));
    b.accept(
        usb("046d:c52b:ABC", &[("product", "Again")]),
        later("operator"),
    );
    assert!(b.tombstone(DeviceClass::Usb, "046d:c52b:ABC").is_none());
    assert_eq!(
        b.annotation(DeviceClass::Usb, "046d:c52b:ABC"),
        Some(&later("operator"))
    );
    assert_eq!(
        b.items(DeviceClass::Usb).next().unwrap().attr("product"),
        Some("Again")
    );
    assert_eq!(b.len(), 3);
}

#[test]
#[should_panic(expected = "validation")]
fn accept_rejects_invalid_annotation() {
    let mut bad = ann("operator");
    bad.reason = "forged\n[usb.\"x\"]".into();
    Baseline::default().accept(usb("a", &[]), bad);
}

#[test]
fn from_inventory_annotates_every_item() {
    let inv = vec![
        (DeviceClass::Usb, vec![usb("a", &[]), usb("b", &[])]),
        (
            DeviceClass::Cpu,
            vec![item(DeviceClass::Cpu, "cpu", &[("family", "6")])],
        ),
    ];
    let b = Baseline::from_inventory(&inv, ann("install"));
    assert_eq!(b.len(), 3);
    assert_eq!(b.annotation(DeviceClass::Cpu, "cpu"), Some(&ann("install")));
    assert_eq!(b.items(DeviceClass::Usb).count(), 2);
    assert_eq!(b.items(DeviceClass::Net).count(), 0);
}

#[test]
fn fingerprint_is_16_hex_and_content_sensitive() {
    let a = Baseline::fingerprint_hex("a");
    assert_eq!(a, blake3::hash(b"a").to_hex()[..16]);
    assert_ne!(a, Baseline::fingerprint_hex("b"));
}

#[test]
fn load_reports_io_and_parse_errors() {
    let dir = std::env::temp_dir().join(format!("eyelid-hw-baseline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ok = dir.join("ok.toml");
    std::fs::write(&ok, sample().render()).unwrap();
    assert_eq!(Baseline::load(&ok).unwrap(), sample());
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "[usb.\"a\"]\n[usb.\"a\"]\n").unwrap();
    assert!(matches!(
        Baseline::load(&bad),
        Err(LoadError::Parse(BaselineError { line: 2, .. }))
    ));
    assert!(matches!(
        Baseline::load(&dir.join("missing.toml")),
        Err(LoadError::Io(_))
    ));
    let binary = dir.join("binary.toml");
    std::fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
    assert!(matches!(Baseline::load(&binary), Err(LoadError::Io(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn compare_reports_added_removed_changed_sorted() {
    let mut b = Baseline::default();
    for (k, v) in [
        ("0000:00:01.0", "1"),
        ("0000:00:02.0", "2"),
        ("0000:00:03.0", "3"),
    ] {
        b.accept(item(DeviceClass::Pci, k, &[("vendor", v)]), ann("install"));
    }
    let current = vec![
        item(DeviceClass::Pci, "0000:00:04.0", &[("vendor", "4")]), // added
        item(DeviceClass::Pci, "0000:00:02.0", &[("vendor", "9")]), // changed
        item(DeviceClass::Pci, "0000:00:01.0", &[("vendor", "1")]), // same
        item(DeviceClass::Usb, "ignored", &[]),                     // wrong class
    ];
    let diffs = compare(&b, DeviceClass::Pci, &current);
    assert_eq!(diffs.len(), 3);
    assert!(matches!(&diffs[0], ItemDiff::Changed { old, new }
        if old.key == "0000:00:02.0" && old.attr("vendor") == Some("2") && new.attr("vendor") == Some("9")));
    assert!(matches!(&diffs[1], ItemDiff::Removed(i) if i.key == "0000:00:03.0"));
    assert!(matches!(&diffs[2], ItemDiff::Added(i) if i.key == "0000:00:04.0"));
    assert!(compare(&b, DeviceClass::Pci, &[]).len() == 3);
    assert!(compare(&Baseline::default(), DeviceClass::Pci, &[]).is_empty());
}

#[test]
fn compare_suppresses_removal_of_removable_hardware_only() {
    let mut b = Baseline::default();
    let removable = [
        item(DeviceClass::Usb, "046d:c52b:ABC", &[]),
        item(DeviceClass::Block, "wwn:1", &[("removable", "1")]),
        item(
            DeviceClass::Block,
            "wwn:2",
            &[("transport", "usb"), ("removable", "0")],
        ),
        item(DeviceClass::Net, "mac:aa", &[("bus", "usb")]),
    ];
    let fixed = [
        item(
            DeviceClass::Block,
            "wwn:3",
            &[("removable", "0"), ("transport", "sata")],
        ),
        item(DeviceClass::Net, "mac:bb", &[("bus", "pci")]),
        item(DeviceClass::Pci, "0000:00:01.0", &[]),
        item(DeviceClass::Cpu, "cpu", &[]),
    ];
    for i in removable.iter().chain(&fixed) {
        b.accept(i.clone(), ann("install"));
    }
    for i in &removable {
        assert!(
            compare(&b, i.class, &[])
                .iter()
                .all(|d| d.item().key != i.key),
            "{}",
            i.key
        );
    }
    for i in &fixed {
        let diffs = compare(&b, i.class, &[]);
        assert!(
            diffs
                .iter()
                .any(|d| matches!(d, ItemDiff::Removed(r) if r.key == i.key)),
            "{}",
            i.key
        );
    }
    // Suppression is for removal only: a changed removable disk is still reported.
    let changed = item(
        DeviceClass::Block,
        "wwn:1",
        &[("removable", "1"), ("model", "x")],
    );
    let diffs = compare(&b, DeviceClass::Block, &[changed]);
    assert_eq!(diffs.len(), 2);
    assert!(matches!(&diffs[0], ItemDiff::Changed { .. }));
    assert!(matches!(&diffs[1], ItemDiff::Removed(r) if r.key == "wwn:3"));
}

#[test]
fn compare_ignores_duplicate_keys_and_unbounded_values() {
    let mut b = Baseline::default();
    b.accept(
        item(DeviceClass::Pci, "s", &[("vendor", "1")]),
        ann("install"),
    );
    // Of several items with one key the first counts.
    let one = item(DeviceClass::Pci, "s", &[("vendor", "1")]);
    let two = item(DeviceClass::Pci, "s", &[("vendor", "2")]);
    assert!(compare(&b, DeviceClass::Pci, &[one.clone(), two.clone()]).is_empty());
    assert!(matches!(
        &compare(&b, DeviceClass::Pci, &[two, one])[..],
        [ItemDiff::Changed { new, .. }] if new.attr("vendor") == Some("2")
    ));

    // A value past the bound is compared in its clamped form.
    let mut b = Baseline::default();
    b.accept(
        item(
            DeviceClass::Pci,
            "s",
            &[("vendor", &"x".repeat(DEVICE_MAX_ATTR_VALUE))],
        ),
        ann("install"),
    );
    let long = item(
        DeviceClass::Pci,
        "s",
        &[("vendor", &"x".repeat(DEVICE_MAX_ATTR_VALUE + 50))],
    );
    assert!(compare(&b, DeviceClass::Pci, &[long]).is_empty());
}

#[test]
fn changed_attrs_lists_added_removed_and_modified_names() {
    let old = item(DeviceClass::Pci, "s", &[("a", "1"), ("b", "2"), ("c", "3")]);
    let new = item(DeviceClass::Pci, "s", &[("a", "1"), ("b", "9"), ("d", "4")]);
    assert_eq!(changed_attrs(&old, &new), vec!["b", "c", "d"]);
    assert!(changed_attrs(&old, &old).is_empty());
}

fn reparse(b: &Baseline) -> Baseline {
    Baseline::parse(&b.render()).unwrap()
}

#[test]
fn diff_baselines_pairs_changes_with_fresh_audit_records() {
    let old = sample();

    // Operator accepts a new device and replaces an item; removes another.
    let mut new = old.clone();
    new.accept(usb("1111:2222:NEW", &[("product", "n")]), later("operator"));
    new.accept(
        item(DeviceClass::Pci, "0000:00:1f.3", &[("vendor", "10de")]),
        later("forced"),
    );
    assert!(new.remove(DeviceClass::Dmi, "dmi", later("operator")));
    let changes = diff_baselines(&reparse(&old), &reparse(&new));
    assert_eq!(changes.len(), 3);
    assert_eq!(
        (changes[0].class, changes[0].key.as_str()),
        (DeviceClass::Usb, "1111:2222:NEW")
    );
    assert!(changes[0].old.is_none() && changes[0].new.is_some());
    assert_eq!(changes[0].annotation, Some(later("operator")));
    assert_eq!(changes[0].note, None);
    assert_eq!(changes[1].class, DeviceClass::Pci);
    assert_eq!(changes[1].annotation, Some(later("forced")));
    assert_eq!(changes[2].class, DeviceClass::Dmi);
    assert!(changes[2].new.is_none());
    assert_eq!(changes[2].tombstone.as_ref().unwrap().basis, "operator");
    assert_eq!(changes[2].note, None);
}

#[test]
fn diff_baselines_flags_hand_edits() {
    let old = sample();
    let text = old
        .render()
        .replace("vendor = \"8086\"", "vendor = \"dead\"");
    let edited = Baseline::parse(&text).unwrap();
    let changes = diff_baselines(&old, &edited);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].annotation, None);
    assert_eq!(changes[0].note, Some("changed without a new annotation"));

    // Re-using the old annotation or backdating it is not a fresh annotation.
    let mut backdated = old.clone();
    backdated.accept(
        item(DeviceClass::Pci, "0000:00:1f.3", &[("vendor", "dead")]),
        Annotation {
            changed: "2020-01-01T00:00:00Z".into(),
            ..ann("operator")
        },
    );
    assert_eq!(
        diff_baselines(&old, &backdated)[0].note,
        Some("changed without a new annotation")
    );

    // Deleting a table by hand leaves no tombstone.
    let text = drop_table(&old.render(), "[dmi.\"dmi\"]");
    let hand_removed = Baseline::parse(&text).unwrap();
    let changes = diff_baselines(&old, &hand_removed);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].tombstone.is_none());
    assert_eq!(changes[0].note, Some("removed without a new tombstone"));

    // A hand-added table without annotation.
    let mut text = old.render();
    text.push_str("\n[usb.\"9999:9999:EVIL\"]\nvendor_id = \"9999\"\n");
    // (tombstones section absent in `old`, so appended text is still valid)
    let added = Baseline::parse(&text).unwrap();
    let changes = diff_baselines(&old, &added);
    assert_eq!(changes.len(), 1);
    assert!(changes[0].old.is_none());
    assert_eq!(changes[0].note, Some("changed without a new annotation"));

    assert!(diff_baselines(&old, &old).is_empty());
    // Annotation-only edits are not item changes.
    let mut reannotated = old.clone();
    reannotated.accept(
        usb(
            "046d:c52b:ABC",
            &[("vendor_id", "046d"), ("product", "Receiver")],
        ),
        later("operator"),
    );
    assert!(diff_baselines(&old, &reannotated).is_empty());
}
