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
        (proto::IPPROTO_TCP, ENCRYPTED_DNS_PORT) => {
            Some((EncryptedDnsKind::Dot, EncryptedDnsBasis::Port))
        }
        (proto::IPPROTO_UDP, ENCRYPTED_DNS_PORT) => {
            Some((EncryptedDnsKind::Doq, EncryptedDnsBasis::Port))
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::proto::{IPPROTO_TCP, IPPROTO_UDP};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const OTHER: &str = "203.0.113.5";

    #[test]
    fn port_853_is_dot_over_tcp_and_doq_over_udp_regardless_of_address() {
        assert_eq!(
            classify(IPPROTO_TCP, ip(OTHER), 853, None),
            Some((EncryptedDnsKind::Dot, EncryptedDnsBasis::Port))
        );
        assert_eq!(
            classify(IPPROTO_UDP, ip("2001:db8::1"), 853, Some("example.com")),
            Some((EncryptedDnsKind::Doq, EncryptedDnsBasis::Port))
        );
    }

    #[test]
    fn other_protocols_on_853_are_ignored() {
        assert_eq!(classify(1, ip(OTHER), 853, None), None);
    }

    #[test]
    fn doh_by_known_v4_and_v6_address() {
        for a in [
            "1.1.1.1",
            "1.0.0.1",
            "8.8.8.8",
            "9.9.9.9",
            "149.112.112.112",
            "94.140.15.15",
        ] {
            assert_eq!(
                classify(IPPROTO_TCP, ip(a), 443, None),
                Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownAddress)),
                "{a}"
            );
        }
        for a in ["2606:4700:4700::1111", "2001:4860:4860::8888", "2620:fe::9"] {
            assert_eq!(
                classify(IPPROTO_TCP, ip(a), 443, None),
                Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownAddress)),
                "{a}"
            );
        }
    }

    #[test]
    fn known_address_on_other_ports_or_udp_443_is_not_doh() {
        assert_eq!(classify(IPPROTO_TCP, ip("1.1.1.1"), 80, None), None);
        assert_eq!(classify(IPPROTO_TCP, ip("1.1.1.1"), 8443, None), None);
        // HTTP/3 DoH is documented as undetected.
        assert_eq!(classify(IPPROTO_UDP, ip("1.1.1.1"), 443, None), None);
    }

    #[test]
    fn doh_by_hostname_matches_name_and_subdomains_only() {
        let hit = Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownHostname));
        for d in [
            "dns.google",
            "mozilla.cloudflare-dns.com",
            "a.b.dns.quad9.net",
            "doh.dns.sb",
        ] {
            assert_eq!(classify(IPPROTO_TCP, ip(OTHER), 443, Some(d)), hit, "{d}");
        }
        for d in [
            "evildns.google",      // suffix without a label boundary
            "dns.google.evil.com", // known name is not the suffix
            "google",              // parent of a known name
            "notcloudflare-dns.com",
            "",
            "dns.google.", // trailing dot is not normalized
        ] {
            assert_eq!(
                classify(IPPROTO_TCP, ip(OTHER), 443, Some(d)),
                None,
                "{d:?}"
            );
        }
        assert_eq!(classify(IPPROTO_TCP, ip(OTHER), 443, None), None);
    }

    #[test]
    fn address_takes_precedence_over_hostname() {
        assert_eq!(
            classify(IPPROTO_TCP, ip("8.8.8.8"), 443, Some("dns.google")),
            Some((EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownAddress))
        );
    }

    #[test]
    fn ipv4_mapped_v6_of_known_address_is_not_matched() {
        // Classification is by exact address family; lookups map beforehand if they want to.
        assert_eq!(classify(IPPROTO_TCP, ip("::ffff:1.1.1.1"), 443, None), None);
    }

    #[test]
    fn known_hostname_on_non_443_or_udp_is_ignored() {
        assert_eq!(
            classify(IPPROTO_TCP, ip(OTHER), 8443, Some("dns.google")),
            None
        );
        assert_eq!(
            classify(IPPROTO_UDP, ip(OTHER), 443, Some("dns.google")),
            None
        );
    }
}
