//! Embedded zero-dependency DNS proxy and policy enforcement crate for Eyelid.
//!
//! Provides RFC 1035 wire datagram parsing and response synthesis, fast in-memory
//! exact and wildcard subdomain blocklist evaluation, and client source port attribution
//! to local process IDs via [`PidResolver`].

pub mod blocklist;
pub mod proxy;
pub mod wire;

pub use blocklist::Blocklist;
pub use proxy::{
    DnsProxy, DnsProxyConfig, NoopPidResolver, PidResolver, DEFAULT_UPSTREAM_TIMEOUT_MS,
};
pub use wire::{
    build_formerr_response, build_nxdomain_response, build_query, build_servfail_response,
    build_sinkhole_response, build_sinkhole_response_with_ip, parse_answer_addrs, parse_header,
    parse_query, parse_question, DnsHeader, DnsQuestion, DnsWireError, QCLASS_IN,
    RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTIMP, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
};
