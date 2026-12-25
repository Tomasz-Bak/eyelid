//! Shared event schemas and common domain types for Eyelid.
//!
//! This crate defines the core telemetry types exchanged between kernel eBPF probes,
//! the userspace telemetry engine, the passive DNS observer, and output consumers.

pub mod alert;
pub mod conf;
pub mod device;
pub mod events;
pub mod journal;
pub mod proto;
pub mod util;

pub use alert::{Alert, Severity};
pub use device::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};
pub use events::{
    format_time, DnsAction, DnsEvent, EncryptedDnsBasis, EncryptedDnsEvent, EncryptedDnsKind,
    EventType, ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord,
};
