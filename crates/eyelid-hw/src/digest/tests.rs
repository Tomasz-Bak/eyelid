use super::*;
use eyelid_common::DeviceClass;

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

fn sample() -> Vec<DeviceItem> {
    vec![
        item(DeviceClass::Pci, "0000:00:1f.3", &[("vendor", "8086")]),
        item(
            DeviceClass::Pci,
            "0000:00:02.0",
            &[("vendor", "8086"), ("device", "9a49")],
        ),
        item(DeviceClass::Pci, "0000:03:00.0", &[]),
    ]
}

#[test]
fn order_independent() {
    let a = sample();
    let mut b = sample();
    b.reverse();
    assert_eq!(class_digest(&a), class_digest(&b));
    b.swap(0, 1);
    assert_eq!(class_digest(&a), class_digest(&b));
}

#[test]
fn attribute_input_order_is_canonicalised_by_item() {
    let a = item(DeviceClass::Pci, "k", &[("a", "1"), ("b", "2")]);
    let b = item(DeviceClass::Pci, "k", &[("b", "2"), ("a", "1")]);
    assert_eq!(class_digest(&[a]), class_digest(&[b]));
}

#[test]
fn sensitive_to_every_field() {
    let base = class_digest(&sample());
    let mut v = sample();
    v[0].attrs[0].1 = "8087".into();
    assert_ne!(base, class_digest(&v));
    let mut v = sample();
    v[0].key.push('x');
    assert_ne!(base, class_digest(&v));
    let mut v = sample();
    v[2].attrs.push(("extra".into(), "1".into()));
    assert_ne!(base, class_digest(&v));
    let mut v = sample();
    v.pop();
    assert_ne!(base, class_digest(&v));
    let mut v = sample();
    v[0].class = DeviceClass::Net;
    assert_ne!(base, class_digest(&v));
    let mut v = sample();
    v.push(v[0].clone());
    assert_ne!(base, class_digest(&v));
}

#[test]
fn field_boundaries_cannot_be_shifted() {
    let a = item(DeviceClass::Usb, "ab", &[("c", "d")]);
    let b = item(DeviceClass::Usb, "a", &[("bc", "d")]);
    let c = item(DeviceClass::Usb, "a", &[("b", "cd")]);
    let da = class_digest(&[a]);
    let db = class_digest(&[b]);
    let dc = class_digest(&[c]);
    assert!(da != db && db != dc && da != dc);
}

#[test]
fn empty_inventory_is_stable_and_distinct() {
    assert_ne!(class_digest(&[]), class_digest(&sample()));
    assert_ne!(class_digest(&[]), [0u8; 32]);
}

/// Golden vectors: printed once from the current implementation and pasted, so any change to
/// the digest framing (domain string, count, field encoding, ordering) fails here.
#[test]
fn golden_digest_vectors() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(class_digest(&[])),
        "deecccc0af2e3923bf0c2555b6e47fd2261d1673878f56b27150643c1b0bfba7"
    );
    assert_eq!(
        hex(class_digest(&sample())),
        "c8ecd8c255b67fe57404151229044c18cef0dd936a4bb36368717b7ecdfef4c8"
    );
}
