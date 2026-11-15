//! Bounded, thread-safe DNS answer cache mapping resolved IP addresses to domains.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use eyelid_common::events::{DnsAction, DnsEvent};

/// Default capacity for the daemon IP-to-domain cache.
pub const DEFAULT_DOMAIN_CACHE_CAPACITY: usize = 16_384;

#[derive(Debug)]
struct DomainEntry {
    domain: Arc<str>,
    seen_ns: u64,
}

/// Bounded, thread-safe map from resolved IP address to the domain that produced it.
#[derive(Debug)]
pub struct DomainCache {
    inner: RwLock<HashMap<IpAddr, DomainEntry>>,
    capacity: usize,
}

impl DomainCache {
    /// Creates a new `DomainCache` with the given maximum capacity.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: RwLock::new(HashMap::with_capacity(capacity.min(DEFAULT_DOMAIN_CACHE_CAPACITY))),
            capacity,
        }
    }

    /// Records DNS query answers into the IP-to-domain map.
    ///
    /// Ignores malformed queries, queries with empty answers, or unspecified addresses. Answers
    /// for listed names are kept: they label connections to those names.
    /// Overwrites existing IP mappings (newest timestamp wins). If at capacity, evicts
    /// the entry with the oldest `seen_ns`.
    pub fn record_event(&self, event: &DnsEvent) {
        if event.action == DnsAction::Malformed || event.answers.is_empty() || self.capacity == 0 {
            return;
        }

        let domain: Arc<str> = Arc::from(event.domain.as_str());
        let mut map = self.inner.write().unwrap_or_else(|p| p.into_inner());

        for &ip in &event.answers {
            if ip.is_unspecified() {
                continue;
            }

            if let Some(entry) = map.get_mut(&ip) {
                entry.domain = Arc::clone(&domain);
                entry.seen_ns = event.timestamp_ns;
            } else {
                if map.len() >= self.capacity {
                    if let Some(oldest_ip) = map
                        .iter()
                        .min_by_key(|(_, entry)| entry.seen_ns)
                        .map(|(k, _)| *k)
                    {
                        map.remove(&oldest_ip);
                    }
                }
                map.insert(
                    ip,
                    DomainEntry {
                        domain: Arc::clone(&domain),
                        seen_ns: event.timestamp_ns,
                    },
                );
            }
        }
    }

    /// Looks up the domain associated with the given IP address.
    ///
    /// If direct lookup fails on an IPv6 address, attempts lookup using its IPv4-mapped address.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let map = self.inner.read().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = map.get(&ip) {
            return Some(entry.domain.to_string());
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if let Some(entry) = map.get(&IpAddr::V4(v4)) {
                    return Some(entry.domain.to_string());
                }
            }
        }
        None
    }

    /// Returns the number of IP-to-domain entries currently cached.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).is_empty()
    }
}

impl Default for DomainCache {
    fn default() -> Self {
        Self::new(DEFAULT_DOMAIN_CACHE_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    fn make_dns_event(
        domain: &str,
        action: DnsAction,
        answers: Vec<IpAddr>,
        timestamp_ns: u64,
    ) -> DnsEvent {
        DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53000)),
            server_addr: None,
            client_pid: Some(100),
            client_comm: Some("curl".into()),
            domain: domain.to_string(),
            qtype: 1,
            action,
            rcode: Some(0),
            latency_us: 100,
            timestamp_ns,
            answers,
        }
    }

    #[test]
    fn test_allowed_event_maps_every_answer() {
        let cache = DomainCache::new(10);
        let ip1: IpAddr = "93.184.215.14".parse().unwrap();
        let ip2: IpAddr = "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap();
        let event = make_dns_event("example.com", DnsAction::Observed, vec![ip1, ip2], 1000);
        cache.record_event(&event);

        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.lookup(ip1), Some("example.com".into()));
        assert_eq!(cache.lookup(ip2), Some("example.com".into()));
    }

    #[test]
    fn test_malformed_and_empty_answers_ignored_but_listed_answers_are_kept() {
        let cache = DomainCache::new(10);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        let malformed = make_dns_event("bad.com", DnsAction::Malformed, vec![ip], 1000);
        cache.record_event(&malformed);
        assert!(cache.is_empty());
        assert_eq!(cache.lookup(ip), None);

        let empty_event = make_dns_event("example.com", DnsAction::Observed, vec![], 1000);
        cache.record_event(&empty_event);
        assert!(cache.is_empty());

        // A listed name is only tagged, never blocked, and its addresses label connections.
        let listed = make_dns_event("tracker.com", DnsAction::Listed, vec![ip], 1000);
        cache.record_event(&listed);
        assert_eq!(cache.lookup(ip), Some("tracker.com".into()));
    }

    #[test]
    fn test_unspecified_ips_skipped() {
        let cache = DomainCache::new(10);
        let v4_unspec: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6_unspec: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let valid_ip: IpAddr = "1.1.1.1".parse().unwrap();

        let event = make_dns_event(
            "example.com",
            DnsAction::Observed,
            vec![v4_unspec, v6_unspec, valid_ip],
            1000,
        );
        cache.record_event(&event);

        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lookup(v4_unspec), None);
        assert_eq!(cache.lookup(v6_unspec), None);
        assert_eq!(cache.lookup(valid_ip), Some("example.com".into()));
    }

    #[test]
    fn test_re_resolving_same_ip_updates_domain() {
        let cache = DomainCache::new(10);
        let ip: IpAddr = "93.184.215.14".parse().unwrap();

        let event1 = make_dns_event("old.com", DnsAction::Observed, vec![ip], 1000);
        cache.record_event(&event1);
        assert_eq!(cache.lookup(ip), Some("old.com".into()));

        let event2 = make_dns_event("new.com", DnsAction::Observed, vec![ip], 2000);
        cache.record_event(&event2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lookup(ip), Some("new.com".into()));
    }

    #[test]
    fn test_capacity_evicts_oldest_seen() {
        let cache = DomainCache::new(2);
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        let ip3: IpAddr = "3.3.3.3".parse().unwrap();

        cache.record_event(&make_dns_event("first.com", DnsAction::Observed, vec![ip1], 100));
        cache.record_event(&make_dns_event("second.com", DnsAction::Observed, vec![ip2], 200));
        assert_eq!(cache.len(), 2);

        // Inserting 3rd entry at capacity 2 should evict ip1 (seen_ns: 100)
        cache.record_event(&make_dns_event("third.com", DnsAction::Observed, vec![ip3], 300));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.lookup(ip1), None);
        assert_eq!(cache.lookup(ip2), Some("second.com".into()));
        assert_eq!(cache.lookup(ip3), Some("third.com".into()));
    }

    #[test]
    fn test_ipv4_mapped_ipv6_lookup() {
        let cache = DomainCache::new(10);
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6_mapped: IpAddr = "::ffff:1.1.1.1".parse().unwrap();

        cache.record_event(&make_dns_event("one.one.one.one", DnsAction::Observed, vec![v4], 1000));
        assert_eq!(cache.lookup(v6_mapped), Some("one.one.one.one".into()));
    }

    #[test]
    fn test_zero_capacity_caches_nothing() {
        let cache = DomainCache::new(0);
        let ip1: IpAddr = "1.2.3.4".parse().unwrap();
        let ip2: IpAddr = "5.6.7.8".parse().unwrap();
        let event = make_dns_event("example.com", DnsAction::Observed, vec![ip1, ip2], 1000);
        cache.record_event(&event);

        assert_eq!(cache.len(), 0);
        assert_eq!(cache.lookup(ip1), None);
        assert_eq!(cache.lookup(ip2), None);
    }

    #[test]
    fn test_answers_exceeding_capacity_stay_bounded() {
        let cache = DomainCache::new(2);
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        let ip3: IpAddr = "3.3.3.3".parse().unwrap();
        let event = make_dns_event("multi.com", DnsAction::Observed, vec![ip1, ip2, ip3], 1000);
        cache.record_event(&event);

        assert_eq!(cache.len(), 2);
    }
}
