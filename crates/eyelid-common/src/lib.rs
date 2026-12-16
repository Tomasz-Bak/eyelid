//! Shared event schemas and common domain types for Eyelid.
//!
//! This crate defines the core telemetry types exchanged between kernel eBPF probes,
//! the userspace telemetry engine, the passive DNS observer, and output consumers.

pub mod events;
pub mod proto;
pub mod util;

pub use events::{
    format_time, DnsAction, DnsEvent, EncryptedDnsBasis, EncryptedDnsEvent, EncryptedDnsKind, EventType, ProcessEvent, ProcessExitEvent, SocketEvent,
    TelemetryRecord,
};
