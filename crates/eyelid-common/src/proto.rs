//! Network protocol constants and helper functions.

/// IPv4 address family (Linux AF_INET).
pub const AF_INET: u8 = 2;
/// IPv6 address family (Linux AF_INET6).
pub const AF_INET6: u8 = 10;

/// TCP transport protocol number (RFC 793 / Linux IPPROTO_TCP).
pub const IPPROTO_TCP: u8 = 6;
/// UDP transport protocol number (RFC 768 / Linux IPPROTO_UDP).
pub const IPPROTO_UDP: u8 = 17;

/// Standard DNS server port (RFC 1035).
pub const DNS_PORT: u16 = 53;

/// Kernel TCP state: ESTABLISHED (Linux TCP_ESTABLISHED).
pub const TCP_ESTABLISHED: u8 = 1;
/// Kernel TCP state: SYN_RECV (Linux TCP_SYN_RECV).
pub const TCP_SYN_RECV: u8 = 3;
/// Kernel TCP state: FIN_WAIT1 (Linux TCP_FIN_WAIT1).
pub const TCP_FIN_WAIT1: u8 = 4;
/// Kernel TCP state: FIN_WAIT2 (Linux TCP_FIN_WAIT2).
pub const TCP_FIN_WAIT2: u8 = 5;
/// Kernel TCP state: TIME_WAIT (Linux TCP_TIME_WAIT).
pub const TCP_TIME_WAIT: u8 = 6;
/// Kernel TCP state: CLOSE (Linux TCP_CLOSE).
pub const TCP_CLOSE: u8 = 7;
/// Kernel TCP state: CLOSE_WAIT (Linux TCP_CLOSE_WAIT).
pub const TCP_CLOSE_WAIT: u8 = 8;
/// Kernel TCP state: LAST_ACK (Linux TCP_LAST_ACK).
pub const TCP_LAST_ACK: u8 = 9;
/// Kernel TCP state: LISTEN (Linux TCP_LISTEN).
pub const TCP_LISTEN: u8 = 10;
/// Kernel TCP state: CLOSING (Linux TCP_CLOSING).
pub const TCP_CLOSING: u8 = 11;
/// Kernel TCP state: NEW_SYN_RECV (Linux TCP_NEW_SYN_RECV).
pub const TCP_NEW_SYN_RECV: u8 = 12;
/// Kernel TCP state: SYN_SENT (Linux TCP_SYN_SENT).
pub const TCP_SYN_SENT: u8 = 2;

/// Standard DNS Query Type A (RFC 1035).
pub const QTYPE_A: u16 = 1;
/// Standard DNS Query Type NS (RFC 1035).
pub const QTYPE_NS: u16 = 2;
/// Standard DNS Query Type CNAME (RFC 1035).
pub const QTYPE_CNAME: u16 = 5;
/// Standard DNS Query Type SOA (RFC 1035).
pub const QTYPE_SOA: u16 = 6;
/// Standard DNS Query Type PTR (RFC 1035).
pub const QTYPE_PTR: u16 = 12;
/// Standard DNS Query Type MX (RFC 1035).
pub const QTYPE_MX: u16 = 15;
/// Standard DNS Query Type TXT (RFC 1035).
pub const QTYPE_TXT: u16 = 16;
/// Standard DNS Query Type AAAA (RFC 3596).
pub const QTYPE_AAAA: u16 = 28;
/// Standard DNS Query Type ANY (RFC 1035).
pub const QTYPE_ANY: u16 = 255;

/// Returns the canonical protocol name ("TCP", "UDP", or "UNKNOWN").
pub fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        IPPROTO_TCP => "TCP",
        IPPROTO_UDP => "UDP",
        _ => "UNKNOWN",
    }
}
