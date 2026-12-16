//! Classifies outbound connections that look like encrypted DNS.
//!
//! The payload is encrypted, so classification rests on the endpoint alone:
//! - port 853 is DNS over TLS (TCP) or DNS over QUIC (UDP): high confidence;
//! - port 443 to a well-known public DoH resolver, by address or by the hostname the address
//!   was resolved from: a heuristic, since those hosts also serve ordinary HTTPS.
//!
//! DoH to an unlisted resolver, and HTTP/3 (UDP 443) DoH, are not detected.

use std::net::IpAddr;

use eyelid_common::{proto, EncryptedDnsBasis, EncryptedDnsKind};

/// Port used by DNS over TLS (TCP) and DNS over QUIC (UDP), RFC 7858 / RFC 9250.
pub const ENCRYPTED_DNS_PORT: u16 = 853;

const HTTPS_PORT: u16 = 443;

/// Public DoH resolver addresses (Cloudflare, Google, Quad9, OpenDNS, AdGuard).
const DOH_ADDRS_V4: [[u8; 4]; 10] = [
    [1, 1, 1, 1],
    [1, 0, 0, 1],
    [8, 8, 8, 8],
    [8, 8, 4, 4],
    [9, 9, 9, 9],
    [149, 112, 112, 112],
    [208, 67, 222, 222],
    [208, 67, 220, 220],
    [94, 140, 14, 14],
    [94, 140, 15, 15],
];

const DOH_ADDRS_V6: [[u16; 8]; 6] = [
    [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111],
    [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001],
    [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888],
    [0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8844],
    [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x00fe],
    [0x2620, 0x00fe, 0, 0, 0, 0, 0, 0x0009],
];

/// Public DoH resolver domains; a name matches itself and any subdomain.
const DOH_DOMAINS: [&str; 9] = [
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "doh.dns.sb",
];

fn is_known_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(a) => DOH_ADDRS_V4.contains(&a.octets()),
        IpAddr::V6(a) => DOH_ADDRS_V6.contains(&a.segments()),
    }
}

fn is_known_domain(domain: &str) -> bool {
    DOH_DOMAINS.iter().any(|known| {
        domain
            .strip_suffix(known)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    })
}

/// Returns the encrypted-DNS kind and the evidence for it, or `None` for ordinary traffic.
/// `remote_domain` is the name the destination address was resolved from, if known.
pub fn classify(
    protocol: u8,
    daddr: IpAddr,
    dport: u16,
    remote_domain: Option<&str>,
) -> Option<(EncryptedDnsKind, EncryptedDnsBasis)> {
    match (protocol, dport) {
        (proto::IPPROTO_TCP, ENCRYPTED_DNS_PORT) => Some((EncryptedDnsKind::Dot, EncryptedDnsBasis::Port)),
        (proto::IPPROTO_UDP, ENCRYPTED_DNS_PORT) => Some((EncryptedDnsKind::Doq, EncryptedDnsBasis::Port)),
        (proto::IPPROTO_TCP, HTTPS_PORT) => {
            if is_known_addr(daddr) {
                Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownAddress))
            } else if remote_domain.is_some_and(is_known_domain) {
                Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownHostname))
            } else {
                None
            }
        }
        _ => None,
    }
}
