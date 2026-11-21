//! Classifies outbound connections that look like encrypted DNS.
//!
//! The payload is encrypted, so classification rests on the endpoint alone:
//! - port 853 is DNS over TLS (TCP) or DNS over QUIC (UDP): high confidence;
//! - port 443 to a well-known public DoH resolver, by address or by the hostname the address
//!   was resolved from: a heuristic, since those hosts also serve ordinary HTTPS.
//!
//! DoH to an unlisted resolver, and HTTP/3 (UDP 443) DoH, are not detected.

use std::net::IpAddr;

use eyelid_common::{proto, EncryptedDnsKind};

/// Port used by DNS over TLS (TCP) and DNS over QUIC (UDP), RFC 7858 / RFC 9250.
pub const ENCRYPTED_DNS_PORT: u16 = 853;

const HTTPS_PORT: u16 = 443;

pub const BASIS_PORT: &str = "port";
pub const BASIS_KNOWN_ADDRESS: &str = "known_address";
pub const BASIS_KNOWN_HOSTNAME: &str = "known_hostname";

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
) -> Option<(EncryptedDnsKind, &'static str)> {
    match (protocol, dport) {
        (proto::IPPROTO_TCP, ENCRYPTED_DNS_PORT) => Some((EncryptedDnsKind::Dot, BASIS_PORT)),
        (proto::IPPROTO_UDP, ENCRYPTED_DNS_PORT) => Some((EncryptedDnsKind::Doq, BASIS_PORT)),
        (proto::IPPROTO_TCP, HTTPS_PORT) => {
            if is_known_addr(daddr) {
                Some((EncryptedDnsKind::Doh, BASIS_KNOWN_ADDRESS))
            } else if remote_domain.is_some_and(is_known_domain) {
                Some((EncryptedDnsKind::Doh, BASIS_KNOWN_HOSTNAME))
            } else {
                None
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_port_853_is_dot_over_tcp_and_doq_over_udp_for_any_address() {
        assert_eq!(classify(proto::IPPROTO_TCP, ip("203.0.113.9"), 853, None), Some((EncryptedDnsKind::Dot, BASIS_PORT)));
        assert_eq!(classify(proto::IPPROTO_UDP, ip("2001:db8::1"), 853, None), Some((EncryptedDnsKind::Doq, BASIS_PORT)));
    }

    #[test]
    fn test_https_to_known_resolver_address_is_doh_in_both_families() {
        for a in ["1.1.1.1", "8.8.4.4", "149.112.112.112", "2606:4700:4700::1111", "2001:4860:4860::8844", "2620:fe::9"] {
            assert_eq!(
                classify(proto::IPPROTO_TCP, ip(a), 443, None),
                Some((EncryptedDnsKind::Doh, BASIS_KNOWN_ADDRESS)),
                "{a}"
            );
        }
    }

    #[test]
    fn test_https_to_known_resolver_hostname_is_doh_but_lookalikes_are_not() {
        let other = ip("203.0.113.9");
        for d in ["dns.google", "mozilla.cloudflare-dns.com", "a.b.dns.quad9.net"] {
            assert_eq!(
                classify(proto::IPPROTO_TCP, other, 443, Some(d)),
                Some((EncryptedDnsKind::Doh, BASIS_KNOWN_HOSTNAME)),
                "{d}"
            );
        }
        for d in ["notdns.google", "dns.google.evil.test", "google", "example.com", ""] {
            assert_eq!(classify(proto::IPPROTO_TCP, other, 443, Some(d)), None, "{d}");
        }
        assert_eq!(classify(proto::IPPROTO_TCP, other, 443, None), None);
    }

    #[test]
    fn test_ordinary_traffic_is_not_classified() {
        assert_eq!(classify(proto::IPPROTO_TCP, ip("1.1.1.1"), 80, None), None);
        assert_eq!(classify(proto::IPPROTO_TCP, ip("203.0.113.9"), 443, None), None);
        // UDP 443 (HTTP/3) is a documented blind spot.
        assert_eq!(classify(proto::IPPROTO_UDP, ip("1.1.1.1"), 443, None), None);
        assert_eq!(classify(proto::IPPROTO_TCP, ip("1.1.1.1"), 53, None), None);
    }
}
