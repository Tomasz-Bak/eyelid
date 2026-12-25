//! Hardware inventory and device monitoring for Eyelid.
//!
//! - [`sysfs`]: reads the inventory of each [`DeviceClass`](eyelid_common::DeviceClass) from
//!   `/sys` and `/proc` (roots injectable for tests), and the identity of one device by its
//!   `DEVPATH`.
//! - [`uevent`]: the kernel uevent netlink socket and the uevent message parser.
//! - [`digest`]: the canonical BLAKE3 digest of a class inventory.
//! - [`baseline`]: the audited baseline file `/etc/eyelid/hardware.toml`.
//! - [`rules`]: the device detection rules (`hardware_change` and the `usb_*` rules).

pub mod baseline;
pub mod digest;
pub mod rules;
pub mod sysfs;
pub mod uevent;
