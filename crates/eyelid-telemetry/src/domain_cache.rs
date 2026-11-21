//! Bounded, thread-safe DNS answer cache mapping resolved IP addresses to domains.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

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

    /// Records the addresses a resolver returned for `domain` into the IP-to-domain map.
    ///
    /// Callers pass only answers from paired (solicited) exchanges: an unpaired response may be
    /// forged and would mislabel connections. Empty answers and unspecified addresses are
    /// ignored. Answers for listed names are kept: they label connections to those names.
    /// Overwrites existing IP mappings (newest timestamp wins). If at capacity, evicts
    /// the entry with the oldest `seen_ns`.
    pub fn record(&self, domain: &str, answers: &[IpAddr], seen_ns: u64) {
        if answers.is_empty() || self.capacity == 0 {
            return;
        }

        let domain: Arc<str> = Arc::from(domain);
        let mut map = self.inner.write().unwrap_or_else(|p| p.into_inner());

        for &ip in answers {
            if ip.is_unspecified() {
                continue;
            }

            if let Some(entry) = map.get_mut(&ip) {
                entry.domain = Arc::clone(&domain);
                entry.seen_ns = seen_ns;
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
                        seen_ns,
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
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_allowed_event_maps_every_answer() {
        let cache = DomainCache::new(10);
        let ip1: IpAddr = "93.184.215.14".parse().unwrap();
        let ip2: IpAddr = "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap();
        cache.record("example.com", &[ip1, ip2], 1000);

        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.lookup(ip1), Some("example.com".into()));
        assert_eq!(cache.lookup(ip2), Some("example.com".into()));
    }

    #[test]
    fn test_empty_answers_ignored_but_listed_names_are_kept() {
        let cache = DomainCache::new(10);
        let ip: IpAddr = "1.2.3.4".parse().unwrap();

        cache.record("example.com", &[], 1000);
        assert!(cache.is_empty());

        // A listed name is only tagged, never blocked, and its addresses label connections.
        cache.record("tracker.com", &[ip], 1000);
        assert_eq!(cache.lookup(ip), Some("tracker.com".into()));
    }

    #[test]
    fn test_unspecified_ips_skipped() {
        let cache = DomainCache::new(10);
        let v4_unspec: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let v6_unspec: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let valid_ip: IpAddr = "1.1.1.1".parse().unwrap();

        cache.record("example.com", &[v4_unspec, v6_unspec, valid_ip], 1000);

        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lookup(v4_unspec), None);
        assert_eq!(cache.lookup(v6_unspec), None);
        assert_eq!(cache.lookup(valid_ip), Some("example.com".into()));
    }

    #[test]
    fn test_re_resolving_same_ip_updates_domain() {
        let cache = DomainCache::new(10);
        let ip: IpAddr = "93.184.215.14".parse().unwrap();

        cache.record("old.com", &[ip], 1000);
        assert_eq!(cache.lookup(ip), Some("old.com".into()));

        cache.record("new.com", &[ip], 2000);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.lookup(ip), Some("new.com".into()));
    }

    #[test]
    fn test_capacity_evicts_oldest_seen() {
        let cache = DomainCache::new(2);
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "2.2.2.2".parse().unwrap();
        let ip3: IpAddr = "3.3.3.3".parse().unwrap();

        cache.record("first.com", &[ip1], 100);
        cache.record("second.com", &[ip2], 200);
        assert_eq!(cache.len(), 2);

        // Inserting 3rd entry at capacity 2 should evict ip1 (seen_ns: 100)
        cache.record("third.com", &[ip3], 300);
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

        cache.record("one.one.one.one", &[v4], 1000);
        assert_eq!(cache.lookup(v6_mapped), Some("one.one.one.one".into()));
    }

    #[test]
    fn test_zero_capacity_caches_nothing() {
        let cache = DomainCache::new(0);
        let ip1: IpAddr = "1.2.3.4".parse().unwrap();
        let ip2: IpAddr = "5.6.7.8".parse().unwrap();
        cache.record("example.com", &[ip1, ip2], 1000);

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
        cache.record("multi.com", &[ip1, ip2, ip3], 1000);

        assert_eq!(cache.len(), 2);
    }
}
