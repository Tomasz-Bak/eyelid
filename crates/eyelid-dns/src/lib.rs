//! Passive DNS observation for Eyelid.
//!
//! Captures plaintext DNS datagrams from the wire ([`capture`]), decodes them ([`packet`],
//! [`wire`]), pairs queries with responses ([`observer`]) and tags names on the operator's
//! [`Blocklist`]. Nothing is forwarded, answered or blocked. Client source ports are attributed
//! to local processes through [`PidResolver`].

pub mod blocklist;
pub mod capture;
pub mod observer;
pub mod packet;
pub mod pid;
pub mod wire;

pub use blocklist::Blocklist;
pub use capture::PacketSocket;
pub use observer::{Observer, ATTRIBUTION_GRACE_MS, DEFAULT_RESPONSE_TIMEOUT_MS};
pub use pid::{NoopPidResolver, PidResolver};
pub use wire::{
    build_query, parse_answer_addrs, parse_header, parse_query, parse_question, DnsHeader,
    DnsQuestion, DnsWireError, QCLASS_IN, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP,
    RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
};
