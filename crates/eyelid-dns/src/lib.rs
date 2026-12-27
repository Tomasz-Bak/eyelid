//! Passive DNS observation for Eyelid.
//!
//! Captures plaintext DNS datagrams from the wire ([`capture`]), decodes them ([`packet`],
//! [`wire`]) and pairs queries with responses ([`observer`]). Nothing is forwarded or answered.
//! Client source ports are attributed to local processes through [`PidResolver`].

pub mod capture;
pub mod observer;
pub mod packet;
pub mod pid;
pub mod wire;

pub use capture::PacketSocket;
pub use observer::{
    Conflict, DnsSink, Observer, ATTRIBUTION_GRACE_MS, DEFAULT_LATE_WINDOW_MS,
    DEFAULT_RESPONSE_TIMEOUT_MS,
};
pub use pid::{NoopPidResolver, PidResolver};
