//! Helpers shared by the model's unit tests.

use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{Frame, SealCheck};
use eyelid_logfmt::reader::Item;

pub(crate) fn frame(body: Body) -> Item {
    Item::Frame(Frame {
        offset: 0,
        seq: 1,
        body,
        link: [0; 16],
        seal: SealCheck::NotApplicable,
    })
}

pub(super) fn item(
    class: eyelid_common::DeviceClass,
    key: &str,
    v: &str,
) -> eyelid_common::DeviceItem {
    eyelid_common::DeviceItem::new(class, key, vec![("model".to_string(), v.to_string())])
}

pub(super) fn usb(key: &str, v: &str) -> eyelid_common::DeviceItem {
    item(eyelid_common::DeviceClass::Usb, key, v)
}
