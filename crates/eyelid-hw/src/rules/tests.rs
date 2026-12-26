use super::*;
use crate::baseline::Annotation;
use eyelid_common::device::DEVICE_MAX_ATTR_VALUE;

fn ann(basis: &str) -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: "alice".into(),
        basis: basis.into(),
        reason: "because".into(),
    }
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

fn dev(vid: &str, pid: &str, serial: Option<&str>, interfaces: &str) -> DeviceItem {
    let key = match serial {
        Some(s) => format!("{vid}:{pid}:{s}"),
        None => format!("{vid}:{pid}@1-2"),
    };
    let mut attrs = vec![
        ("vendor_id", vid),
        ("product_id", pid),
        ("port", "1-2"),
        ("interfaces", interfaces),
        ("product", "Thing"),
        ("manufacturer", "ACME"),
    ];
    if let Some(s) = serial {
        attrs.push(("serial", s));
    }
    item(DeviceClass::Usb, &key, &attrs)
}

fn all_enabled() -> DeviceRules {
    let mut r = DeviceRules::default();
    r.hardware_change.enabled = true;
    for rule in [
        &mut r.usb_unknown_device,
        &mut r.usb_new_hid,
        &mut r.usb_identity_mismatch,
        &mut r.usb_suspicious_composite,
        &mut r.usb_mass_storage,
    ] {
        rule.enabled = true;
    }
    r
}

/// `text` without the table (and its annotation) whose header is `header`: what a hand edit
/// that deletes an item leaves behind.
fn drop_table(text: &str, header: &str) -> String {
    text.split("\n\n")
        .filter(|block| !block.contains(header))
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Fails the test when a rule emitted an alert with a repeated detail key.
fn unique_keys(alerts: Vec<Alert>) -> Vec<Alert> {
    for a in &alerts {
        assert_eq!(
            a.duplicate_detail_key(),
            None,
            "rule '{}' emits a duplicate detail key",
            a.rule
        );
    }
    alerts
}

// Shadow the rule entry points so every alert a test produces is checked.
fn usb_alerts(rules: &DeviceRules, baseline: &Baseline, item: &DeviceItem) -> Vec<Alert> {
    unique_keys(super::usb_alerts(rules, baseline, item))
}

fn inventory_alerts(
    rules: &DeviceRules,
    baseline: &Baseline,
    class: DeviceClass,
    current: &[DeviceItem],
) -> Vec<Alert> {
    unique_keys(super::inventory_alerts(rules, baseline, class, current))
}

fn baseline_change_alerts(changes: &[BaselineChange]) -> Vec<Alert> {
    unique_keys(super::baseline_change_alerts(changes))
}

fn names(alerts: &[Alert]) -> Vec<&str> {
    alerts.iter().map(|a| a.rule.as_str()).collect()
}

fn baseline_of(items: &[DeviceItem]) -> Baseline {
    let mut b = Baseline::default();
    for i in items {
        b.accept(i.clone(), ann("install"));
    }
    b
}

#[test]
fn defaults_are_disabled_with_documented_severities() {
    let r = DeviceRules::default();
    assert!(!r.hardware_change.enabled);
    assert_eq!(r.hardware_change.severity, Severity::High);
    assert_eq!(
        r.hardware_change.classes,
        vec![
            DeviceClass::Pci,
            DeviceClass::Dmi,
            DeviceClass::Block,
            DeviceClass::Net,
            DeviceClass::Cpu
        ]
    );
    assert_eq!(
        r.hardware_change.baseline,
        PathBuf::from("/etc/eyelid/hardware.toml")
    );
    let usb = [
        (&r.usb_unknown_device, Severity::Medium),
        (&r.usb_new_hid, Severity::High),
        (&r.usb_identity_mismatch, Severity::Critical),
        (&r.usb_suspicious_composite, Severity::High),
        (&r.usb_mass_storage, Severity::Low),
    ];
    for (rule, severity) in usb {
        assert!(!rule.enabled && rule.allow.is_empty());
        assert_eq!(rule.severity, severity);
    }
    // Disabled rules never fire.
    let hid = dev("dead", "beef", Some("X"), "03/01/01");
    assert!(usb_alerts(&r, &Baseline::default(), &hid).is_empty());
    assert!(inventory_alerts(
        &r,
        &Baseline::default(),
        DeviceClass::Pci,
        &[item(DeviceClass::Pci, "s", &[])]
    )
    .is_empty());
}

#[test]
fn usb_match_parses_ids_and_serials() {
    let m = UsbMatch::parse("046D:C52B").unwrap();
    assert_eq!(
        (m.vendor_id.as_str(), m.product_id.as_str(), &m.serial),
        ("046d", "c52b", &None)
    );
    let m: UsbMatch = "046d:c52b:AB:CD".parse().unwrap();
    assert_eq!(m.serial.as_deref(), Some("AB:CD"));
    for bad in [
        "",
        "046d",
        "046d:",
        "046d:c52",
        "046d:c52bb",
        "04zd:c52b",
        ":c52b",
        "046d:c52b:",
        "046d:c52b:a\nb",
        "046d:c52b:\u{202e}x",
        &format!("046d:c52b:{}", "s".repeat(257)),
    ] {
        assert!(UsbMatch::parse(bad).is_err(), "{bad:?}");
    }
    let err = UsbMatch::parse("x\x1b[2J").unwrap_err();
    assert!(!err.contains('\x1b'));
}

#[test]
fn usb_match_with_and_without_serial() {
    let with = dev("046d", "c52b", Some("ABC"), "03/01/01");
    let without = dev("046d", "c52b", None, "03/01/01");
    let any: UsbMatch = "046d:c52b".parse().unwrap();
    let exact: UsbMatch = "046d:c52b:ABC".parse().unwrap();
    assert!(any.matches(&with) && any.matches(&without));
    assert!(exact.matches(&with) && !exact.matches(&without));
    assert!(
        !"046d:c52b:abc".parse::<UsbMatch>().unwrap().matches(&with),
        "serials are case-sensitive"
    );
    assert!(!"046d:0000".parse::<UsbMatch>().unwrap().matches(&with));
    assert!(!"0000:c52b".parse::<UsbMatch>().unwrap().matches(&with));
}

#[test]
fn unknown_device_fires_for_new_devices_only() {
    let rules = all_enabled();
    let d = dev("1234", "5678", Some("S1"), "ff/00/00");
    let alerts = usb_alerts(&rules, &Baseline::default(), &d);
    assert_eq!(names(&alerts), [RULE_USB_UNKNOWN_DEVICE]);
    let a = &alerts[0];
    assert_eq!(a.severity, Severity::Medium);
    assert_eq!((a.pid, a.comm.as_deref()), (None, None));
    let keys: Vec<&str> = a.details.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "key",
            "vendor_id",
            "product_id",
            "serial",
            "manufacturer",
            "product",
            "port",
            "interfaces"
        ]
    );
    assert_eq!(a.detail("key"), Some("1234:5678:S1"));
    assert_eq!(a.detail("serial"), Some("S1"));
    assert_eq!(a.detail("interfaces"), Some("ff/00/00"));
    // Known: silent.
    assert!(usb_alerts(&rules, &baseline_of(std::slice::from_ref(&d)), &d).is_empty());
    // Missing attributes render as "-".
    let bare = item(DeviceClass::Usb, "1:2@x", &[]);
    assert_eq!(
        usb_alerts(&rules, &Baseline::default(), &bare)[0].detail("product"),
        Some("-")
    );
    // Non-USB items are ignored.
    assert!(usb_alerts(
        &rules,
        &Baseline::default(),
        &item(DeviceClass::Pci, "s", &[])
    )
    .is_empty());
}

#[test]
fn allow_lists_silence_by_id_and_by_serial() {
    let mut rules = all_enabled();
    let d = dev("1234", "5678", Some("S1"), "03/01/01");
    let other_serial = dev("1234", "5678", Some("S2"), "03/01/01");
    let no_serial = dev("1234", "5678", None, "03/01/01");
    rules.usb_unknown_device.allow = vec!["1234:5678".parse().unwrap()];
    rules.usb_new_hid.allow = vec!["1234:5678:S1".parse().unwrap()];
    let b = Baseline::default();
    // vid:pid entry covers every serial, with or without one.
    for i in [&d, &other_serial, &no_serial] {
        assert!(!names(&usb_alerts(&rules, &b, i)).contains(&RULE_USB_UNKNOWN_DEVICE));
    }
    // vid:pid:serial entry covers only that serial.
    assert!(!names(&usb_alerts(&rules, &b, &d)).contains(&RULE_USB_NEW_HID));
    assert!(names(&usb_alerts(&rules, &b, &other_serial)).contains(&RULE_USB_NEW_HID));
    assert!(names(&usb_alerts(&rules, &b, &no_serial)).contains(&RULE_USB_NEW_HID));
    // Allow-lists are per rule.
    assert!(usb_alerts(&rules, &b, &d).is_empty());
}

#[test]
fn new_hid_needs_hid_interface_and_unknown_device() {
    let rules = all_enabled();
    let kbd = dev("1234", "0001", Some("K"), "03/01/01 03/00/00");
    let alerts = usb_alerts(&rules, &Baseline::default(), &kbd);
    assert_eq!(names(&alerts), [RULE_USB_UNKNOWN_DEVICE, RULE_USB_NEW_HID]);
    assert_eq!(alerts[1].severity, Severity::High);
    // Known keyboard: nothing.
    assert!(usb_alerts(&rules, &baseline_of(std::slice::from_ref(&kbd)), &kbd).is_empty());
    // Non-HID unknown: only the unknown rule.
    let other = dev("1234", "0002", Some("O"), "ff/00/00");
    assert_eq!(
        names(&usb_alerts(&rules, &Baseline::default(), &other)),
        [RULE_USB_UNKNOWN_DEVICE]
    );
    // No interfaces attribute at all.
    let bare = item(DeviceClass::Usb, "1:2@x", &[("vendor_id", "0001")]);
    assert_eq!(
        names(&usb_alerts(&rules, &Baseline::default(), &bare)),
        [RULE_USB_UNKNOWN_DEVICE]
    );
    // Class 03 must be the class field, not a subclass/protocol.
    let fake = dev("1234", "0003", Some("F"), "ff/03/03");
    assert_eq!(
        names(&usb_alerts(&rules, &Baseline::default(), &fake)),
        [RULE_USB_UNKNOWN_DEVICE]
    );
}

#[test]
fn identity_mismatch_fires_for_known_key_with_new_interfaces() {
    let rules = all_enabled();
    let original = dev("046d", "c52b", Some("ABC"), "03/01/01");
    let b = baseline_of(std::slice::from_ref(&original));
    let morphed = dev("046d", "c52b", Some("ABC"), "03/01/01 08/06/50");
    let alerts = usb_alerts(&rules, &b, &morphed);
    assert_eq!(
        names(&alerts),
        [
            RULE_USB_IDENTITY_MISMATCH,
            RULE_USB_SUSPICIOUS_COMPOSITE,
            RULE_USB_MASS_STORAGE
        ]
    );
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert!(alerts[0].summary.contains("than the baseline (03/01/01): "));
    // Interfaces attribute removed entirely also differs.
    let stripped = item(DeviceClass::Usb, &original.key, &[("vendor_id", "046d")]);
    assert_eq!(
        names(&usb_alerts(&rules, &b, &stripped)),
        [RULE_USB_IDENTITY_MISMATCH]
    );
    // Same interfaces: no mismatch; unknown key: no mismatch.
    assert!(usb_alerts(&rules, &b, &original).is_empty());
    let new = dev("046d", "c52b", Some("OTHER"), "03/01/01");
    assert!(!names(&usb_alerts(&rules, &b, &new)).contains(&RULE_USB_IDENTITY_MISMATCH));
    // Allow-listed device is trusted.
    let mut allowed = all_enabled();
    allowed.usb_identity_mismatch.allow = vec!["046d:c52b:ABC".parse().unwrap()];
    assert!(!names(&usb_alerts(&allowed, &b, &morphed)).contains(&RULE_USB_IDENTITY_MISMATCH));
}

#[test]
fn suspicious_composite_needs_hid_plus_storage_or_network() {
    let mut rules = DeviceRules::default();
    rules.usb_suspicious_composite.enabled = true;
    let b = Baseline::default();
    let fires =
        |ifs: &str| !usb_alerts(&rules, &b, &dev("1234", "5678", Some("S"), ifs)).is_empty();
    assert!(fires("03/01/01 08/06/50"));
    assert!(fires("03/01/01 02/02/01"));
    assert!(fires("03/01/01 0a/00/00"));
    assert!(fires("03/00/00 e0/01/03"));
    assert!(fires("03/01/01 ef/04/01"));
    assert!(
        !fires("03/01/01 ef/02/01"),
        "only ef/04/01 is a network class"
    );
    assert!(!fires("03/01/01 03/00/00"));
    assert!(!fires("08/06/50 e0/01/03"), "no HID");
    assert!(!fires("08/06/50"));
    assert!(!fires(""));
    assert!(!fires("garbage 03 03/01 03/01/01/extra"));
    // Fires even when the device is known.
    let d = dev("1234", "5678", Some("S"), "03/01/01 08/06/50");
    let known = baseline_of(std::slice::from_ref(&d));
    let alerts = usb_alerts(&rules, &known, &d);
    assert_eq!(names(&alerts), [RULE_USB_SUSPICIOUS_COMPOSITE]);
    assert_eq!(alerts[0].severity, Severity::High);
    assert!(alerts[0]
        .summary
        .starts_with("USB device combines input with storage interfaces: "));
    // Allow-list silences it.
    rules.usb_suspicious_composite.allow = vec!["1234:5678".parse().unwrap()];
    assert!(usb_alerts(&rules, &known, &d).is_empty());
}

#[test]
fn mass_storage_fires_for_any_storage_interface_unless_allowed() {
    let mut rules = DeviceRules::default();
    rules.usb_mass_storage.enabled = true;
    let d = dev("0781", "5581", Some("S"), "08/06/50");
    let known = baseline_of(std::slice::from_ref(&d));
    let alerts = usb_alerts(&rules, &known, &d);
    assert_eq!(names(&alerts), [RULE_USB_MASS_STORAGE]);
    assert_eq!(alerts[0].severity, Severity::Low);
    assert!(usb_alerts(&rules, &known, &dev("0781", "5581", Some("S"), "03/01/01")).is_empty());
    rules.usb_mass_storage.allow = vec!["0781:5581:S".parse().unwrap()];
    assert!(usb_alerts(&rules, &known, &d).is_empty());
    // A different serial is not covered by the serial-specific entry.
    assert_eq!(
        usb_alerts(&rules, &known, &dev("0781", "5581", Some("T"), "08/06/50")).len(),
        1
    );
}

#[test]
fn summaries_escape_untrusted_strings() {
    let rules = all_enabled();
    let evil = item(
        DeviceClass::Usb,
        "1234:5678:\x1b[2Jx",
        &[
            ("vendor_id", "1234"),
            ("product_id", "5678"),
            ("product", "Evil\n[ALERT] fake"),
            ("serial", "\x1b[2Jx"),
            ("interfaces", "03/01/01"),
        ],
    );
    let alerts = usb_alerts(&rules, &Baseline::default(), &evil);
    assert_eq!(names(&alerts), [RULE_USB_UNKNOWN_DEVICE, RULE_USB_NEW_HID]);
    for a in &alerts {
        assert!(!a.summary.chars().any(char::is_control), "{:?}", a.summary);
        assert!(
            a.summary.contains("Evil\\x0a[ALERT] fake") && a.summary.contains("serial \\x1b[2Jx"),
            "{:?}",
            a.summary
        );
    }
}

#[test]
fn usb_rule_severity_is_configurable() {
    let mut rules = all_enabled();
    rules.usb_unknown_device.severity = Severity::Critical;
    let alerts = usb_alerts(
        &rules,
        &Baseline::default(),
        &dev("1234", "5678", Some("S"), "ff/00/00"),
    );
    assert_eq!(alerts[0].severity, Severity::Critical);
}

fn pci(slot: &str, vendor: &str) -> DeviceItem {
    item(
        DeviceClass::Pci,
        slot,
        &[("vendor", vendor), ("device", "0001")],
    )
}

#[test]
fn hardware_change_alerts_per_diff_with_bounded_details() {
    let rules = all_enabled();
    let b = baseline_of(&[pci("0000:00:01.0", "8086"), pci("0000:00:02.0", "8086")]);
    let current = [pci("0000:00:01.0", "10de"), pci("0000:00:03.0", "1022")];
    let alerts = inventory_alerts(&rules, &b, DeviceClass::Pci, &current);
    assert_eq!(alerts.len(), 3);
    assert!(alerts
        .iter()
        .all(|a| a.rule == RULE_HARDWARE_CHANGE && a.severity == Severity::High));
    assert!(alerts.iter().all(|a| a.pid.is_none()));
    assert!(alerts
        .iter()
        .all(|a| a.details.iter().map(|(k, _)| k.as_str()).eq([
            "class",
            "key",
            "change",
            "changed_attrs",
            "old",
            "new"
        ])));
    let changed = &alerts[0];
    assert_eq!(changed.detail("class"), Some("pci"));
    assert_eq!(changed.detail("key"), Some("0000:00:01.0"));
    assert_eq!(changed.detail("change"), Some("changed"));
    assert_eq!(changed.detail("changed_attrs"), Some("vendor"));
    assert_eq!(changed.detail("old"), Some("vendor=8086"));
    assert_eq!(changed.detail("new"), Some("vendor=10de"));
    assert_eq!(alerts[1].detail("change"), Some("removed"));
    assert_eq!(alerts[1].detail("new"), Some("-"));
    assert_eq!(alerts[2].detail("change"), Some("added"));
    assert_eq!(alerts[2].detail("old"), Some("-"));
    assert_eq!(alerts[2].detail("new"), Some("device=0001 vendor=1022"));
    // Unchanged inventory: nothing.
    assert!(inventory_alerts(
        &rules,
        &b,
        DeviceClass::Pci,
        &[pci("0000:00:01.0", "8086"), pci("0000:00:02.0", "8086")]
    )
    .is_empty());
}

#[test]
fn hardware_change_respects_enabled_classes_and_severity() {
    let mut rules = all_enabled();
    let current = [pci("0000:00:03.0", "1022")];
    rules.hardware_change.severity = Severity::Medium;
    assert_eq!(
        inventory_alerts(&rules, &Baseline::default(), DeviceClass::Pci, &current)[0].severity,
        Severity::Medium
    );
    // USB is not covered by default, and classes can be narrowed.
    let usb = [dev("1234", "5678", Some("S"), "ff/00/00")];
    assert!(inventory_alerts(&rules, &Baseline::default(), DeviceClass::Usb, &usb).is_empty());
    rules.hardware_change.classes = vec![DeviceClass::Net];
    assert!(inventory_alerts(&rules, &Baseline::default(), DeviceClass::Pci, &current).is_empty());
    rules.hardware_change.classes = vec![DeviceClass::Pci];
    rules.hardware_change.enabled = false;
    assert!(inventory_alerts(&rules, &Baseline::default(), DeviceClass::Pci, &current).is_empty());
}

#[test]
fn dmi_changes_escalate_to_critical() {
    let mut rules = all_enabled();
    rules.hardware_change.severity = Severity::Low;
    let b = baseline_of(&[item(
        DeviceClass::Dmi,
        "dmi",
        &[("product_serial", "A1"), ("sys_vendor", "ACME")],
    )]);
    let now = [item(
        DeviceClass::Dmi,
        "dmi",
        &[("product_serial", "B2"), ("sys_vendor", "ACME")],
    )];
    let alerts = inventory_alerts(&rules, &b, DeviceClass::Dmi, &now);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(alerts[0].detail("changed_attrs"), Some("product_serial"));
}

#[test]
fn hardware_change_ignores_removal_of_removable_hardware() {
    let rules = all_enabled();
    let stick = item(DeviceClass::Block, "wwn:1", &[("removable", "1")]);
    let usb_disk = item(DeviceClass::Block, "wwn:2", &[("transport", "usb")]);
    let nic = item(DeviceClass::Net, "mac:aa", &[("bus", "usb")]);
    let b = baseline_of(&[stick.clone(), usb_disk.clone()]);
    assert!(inventory_alerts(&rules, &b, DeviceClass::Block, &[]).is_empty());
    assert!(inventory_alerts(&rules, &baseline_of(&[nic]), DeviceClass::Net, &[]).is_empty());
    // ... but a fixed disk going away is reported.
    let fixed = item(
        DeviceClass::Block,
        "wwn:3",
        &[("removable", "0"), ("transport", "sata")],
    );
    let alerts = inventory_alerts(&rules, &baseline_of(&[fixed]), DeviceClass::Block, &[]);
    assert_eq!(
        (
            alerts.len(),
            alerts[0].detail("key"),
            alerts[0].detail("change")
        ),
        (1, Some("wwn:3"), Some("removed"))
    );
    // Adding one is reported.
    let a = inventory_alerts(
        &rules,
        &b,
        DeviceClass::Block,
        &[stick, usb_disk, item(DeviceClass::Block, "wwn:9", &[])],
    );
    assert_eq!(
        (a.len(), a[0].detail("key"), a[0].detail("change")),
        (1, Some("wwn:9"), Some("added"))
    );
}

#[test]
fn hardware_change_details_are_bounded_and_summary_escaped() {
    let rules = all_enabled();
    let huge = "x".repeat(DEVICE_MAX_ATTR_VALUE);
    let many: Vec<(String, String)> = (0..24)
        .map(|i| (format!("a{i:02}"), huge.clone()))
        .collect();
    let new = DeviceItem::new(DeviceClass::Pci, "0000:00:09.0\x1b[2J", many);
    let alerts = inventory_alerts(&rules, &Baseline::default(), DeviceClass::Pci, &[new]);
    assert_eq!(alerts.len(), 1);
    let new = alerts[0].detail("new").unwrap();
    assert_eq!(new.len(), 512);
    assert!(new.starts_with("a00=xxx"));
    assert!(!alerts[0].summary.chars().any(char::is_control));
    assert!(alerts[0].summary.contains("0000:00:09.0\\x1b[2J"));
}

fn change_for(old: &Baseline, new: &Baseline) -> Vec<Alert> {
    baseline_change_alerts(&crate::baseline::diff_baselines(old, new))
}

fn later(basis: &str) -> Annotation {
    Annotation {
        changed: "2026-12-25T09:00:00Z".into(),
        ..ann(basis)
    }
}

#[test]
fn baseline_change_severities() {
    let old = baseline_of(&[pci("0000:00:01.0", "8086"), pci("0000:00:02.0", "8086")]);
    let reload = |b: &Baseline| Baseline::parse(&b.render()).unwrap();

    // operator and install annotations: medium.
    for basis in ["operator", "install"] {
        let mut new = old.clone();
        new.accept(pci("0000:00:03.0", "1022"), later(basis));
        let alerts = change_for(&old, &reload(&new));
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule, RULE_HARDWARE_BASELINE_CHANGE);
        assert_eq!(alerts[0].severity, Severity::Medium, "{basis}");
        assert_eq!(alerts[0].detail("change"), Some("added"));
        assert_eq!(alerts[0].detail("basis"), Some(basis));
        assert_eq!(alerts[0].detail("by"), Some("alice"));
        assert_eq!(alerts[0].detail("note"), None);
    }

    // forced (and unknown bases): critical.
    for basis in ["forced", "whatever"] {
        let mut new = old.clone();
        new.accept(pci("0000:00:01.0", "10de"), later(basis));
        let alerts = change_for(&old, &reload(&new));
        assert_eq!(alerts[0].severity, Severity::Critical, "{basis}");
        assert_eq!(alerts[0].detail("change"), Some("changed"));
    }

    // Audited removal: medium; hand-removed: critical with a note.
    let mut new = old.clone();
    assert!(new.remove(DeviceClass::Pci, "0000:00:02.0", later("operator")));
    let alerts = change_for(&old, &reload(&new));
    assert_eq!(
        (alerts[0].severity, alerts[0].detail("change")),
        (Severity::Medium, Some("removed"))
    );
    let hand = Baseline::parse(&drop_table(&old.render(), "[pci.\"0000:00:02.0\"]")).unwrap();
    let alerts = change_for(&old, &hand);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(
        alerts[0].detail("note"),
        Some("removed without a new tombstone")
    );
    assert_eq!(alerts[0].detail("basis"), Some("-"));

    // Hand edit of an item: critical.
    let edited = Baseline::parse(
        &old.render()
            .replace("vendor = \"8086\"", "vendor = \"dead\""),
    )
    .unwrap();
    let alerts = change_for(&old, &edited);
    assert_eq!(alerts.len(), 2);
    assert!(alerts.iter().all(|a| a.severity == Severity::Critical
        && a.detail("note") == Some("changed without a new annotation")
        && a.details.len() == 8));

    // No change, no alert.
    assert!(change_for(&old, &reload(&old)).is_empty());
}

#[test]
fn baseline_change_summary_is_escaped() {
    let old = Baseline::default();
    let mut new = Baseline::default();
    new.accept(item(DeviceClass::Usb, "a\x1b[2J\nb", &[]), ann("operator"));
    let alerts = change_for(&old, &new);
    assert!(!alerts[0].summary.chars().any(char::is_control));
    assert!(alerts[0].summary.contains("operator by alice"));
}

#[test]
fn bidi_and_zero_width_in_device_strings_are_escaped_everywhere() {
    let rules = all_enabled();
    let evil = item(
        DeviceClass::Usb,
        "1234:5678:S\u{202e}",
        &[
            ("vendor_id", "1234"),
            ("product_id", "5678"),
            ("product", "Key\u{202e}board\u{200b}"),
            ("manufacturer", "A\u{2066}CME"),
            ("serial", "S\u{202e}"),
            ("interfaces", "03/01/01 08/06/50"),
        ],
    );
    let alerts = usb_alerts(&rules, &Baseline::default(), &evil);
    assert_eq!(
        names(&alerts),
        [
            RULE_USB_UNKNOWN_DEVICE,
            RULE_USB_NEW_HID,
            RULE_USB_SUSPICIOUS_COMPOSITE,
            RULE_USB_MASS_STORAGE
        ]
    );
    for a in &alerts {
        let texts = std::iter::once(&a.summary).chain(a.details.iter().map(|(_, v)| v));
        for t in texts {
            assert!(!t.chars().any(is_deceptive_char), "{t:?}");
        }
        assert!(
            a.summary.contains("Key\\u{202e}board\\u{200b}"),
            "{}",
            a.summary
        );
    }
    // hardware_change and baseline-change alerts too.
    let pci = item(
        DeviceClass::Pci,
        "0000:00:01.0\u{202e}",
        &[("vendor", "x\u{200b}")],
    );
    let inv = inventory_alerts(&rules, &Baseline::default(), DeviceClass::Pci, &[pci]);
    assert_eq!(inv.len(), 1);
    for a in inv {
        assert!(!a.summary.chars().any(is_deceptive_char));
        assert!(a
            .details
            .iter()
            .all(|(_, v)| !v.chars().any(is_deceptive_char)));
    }
    let mut new = Baseline::default();
    new.accept(item(DeviceClass::Usb, "k\u{202e}", &[]), ann("operator"));
    let changes = change_for(&Baseline::default(), &new);
    assert_eq!(changes.len(), 1);
    for a in changes {
        assert!(!a.summary.chars().any(is_deceptive_char));
        assert!(a
            .details
            .iter()
            .all(|(_, v)| !v.chars().any(is_deceptive_char)));
    }
}
