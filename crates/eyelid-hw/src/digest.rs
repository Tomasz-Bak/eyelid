//! Canonical digest of one class inventory.
//!
//! The digest is BLAKE3 in `derive_key` mode over a length-prefixed encoding of the items,
//! sorted by key, so it does not depend on scan order and cannot be forged by moving bytes
//! between fields. It is what `HwInventory::digest` carries in every part of a class
//! inventory.

use eyelid_common::DeviceItem;

/// `derive_key` context of the inventory digest.
const DIGEST_CONTEXT: &str = "eyelid-hw v1 inventory";

fn put(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}

/// The digest of `items`: independent of their order, sensitive to the class, key, and every
/// attribute name and value of every item.
///
/// Encoding: `count u64`, then per item (ordered by class, key, attributes)
/// `class u8, key, attr_count u64, (name, value) x attr_count`, where every string is
/// `len u64 LE ‖ bytes`.
pub fn class_digest(items: &[DeviceItem]) -> [u8; 32] {
    let mut sorted: Vec<&DeviceItem> = items.iter().collect();
    sorted
        .sort_by(|a, b| (a.class as u8, &a.key, &a.attrs).cmp(&(b.class as u8, &b.key, &b.attrs)));
    let mut h = blake3::Hasher::new_derive_key(DIGEST_CONTEXT);
    h.update(&(sorted.len() as u64).to_le_bytes());
    for item in sorted {
        h.update(&[item.class as u8]);
        put(&mut h, item.key.as_bytes());
        h.update(&(item.attrs.len() as u64).to_le_bytes());
        for (name, value) in &item.attrs {
            put(&mut h, name.as_bytes());
            put(&mut h, value.as_bytes());
        }
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests;
