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
            inner: RwLock::new(HashMap::with_capacity(
                capacity.min(DEFAULT_DOMAIN_CACHE_CAPACITY),
            )),
            capacity,
        }
    }

    /// Records the addresses a resolver returned for `domain` into the IP-to-domain map.
    ///
    /// Callers pass only answers from paired (solicited) exchanges: an unpaired response may be
    /// forged and would mislabel connections. Empty answers and unspecified addresses are
    /// ignored. Overwrites existing IP mappings (newest timestamp wins). If at capacity, evicts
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
                continue;
            }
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

    /// Looks up the domain associated with the given IP address.
    ///
    /// If direct lookup fails on an IPv6 address, attempts lookup using its IPv4-mapped address.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        let map = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let mapped = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4),
            IpAddr::V4(_) => None,
        };
        map.get(&ip)
            .or_else(|| mapped.and_then(|v4| map.get(&v4)))
            .map(|entry| entry.domain.to_string())
    }

    /// Returns the number of IP-to-domain entries currently cached.
    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    /// Returns `true` if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn record_then_lookup() {
        let c = DomainCache::new(8);
        assert!(c.is_empty());
        c.record("example.com", &[ip("93.184.216.34"), ip("2606:2800::1")], 1);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c.lookup(ip("93.184.216.34")).as_deref(),
            Some("example.com")
        );
        assert_eq!(c.lookup(ip("2606:2800::1")).as_deref(), Some("example.com"));
        assert_eq!(c.lookup(ip("1.2.3.4")), None);
    }

    #[test]
    fn empty_answers_unspecified_and_zero_capacity_are_ignored() {
        let c = DomainCache::new(8);
        c.record("a.test", &[], 1);
        c.record("a.test", &[ip("0.0.0.0"), ip("::")], 1);
        assert!(c.is_empty());
        let z = DomainCache::new(0);
        z.record("a.test", &[ip("1.1.1.1")], 1);
        assert!(z.is_empty());
        assert_eq!(z.lookup(ip("1.1.1.1")), None);
    }

    #[test]
    fn unspecified_is_skipped_but_siblings_are_kept() {
        let c = DomainCache::new(8);
        c.record("a.test", &[ip("0.0.0.0"), ip("1.1.1.1")], 1);
        assert_eq!(c.len(), 1);
        assert_eq!(c.lookup(ip("1.1.1.1")).as_deref(), Some("a.test"));
    }

    #[test]
    fn rerecording_overwrites_domain_without_growing() {
        let c = DomainCache::new(8);
        c.record("old.test", &[ip("10.0.0.1")], 1);
        c.record("new.test", &[ip("10.0.0.1")], 2);
        assert_eq!(c.len(), 1);
        assert_eq!(c.lookup(ip("10.0.0.1")).as_deref(), Some("new.test"));
    }

    #[test]
    fn ipv4_mapped_v6_falls_back_to_v4_entry() {
        let c = DomainCache::new(8);
        c.record("a.test", &[ip("192.0.2.1")], 1);
        assert_eq!(c.lookup(ip("::ffff:192.0.2.1")).as_deref(), Some("a.test"));
        // The reverse direction is not mapped.
        let c = DomainCache::new(8);
        c.record("b.test", &[ip("::ffff:192.0.2.2")], 1);
        assert_eq!(c.lookup(ip("192.0.2.2")), None);
        // A direct v6 entry wins over a v4 one.
        c.record("v4.test", &[ip("192.0.2.2")], 2);
        assert_eq!(c.lookup(ip("::ffff:192.0.2.2")).as_deref(), Some("b.test"));
    }

    #[test]
    fn full_cache_evicts_entry_with_oldest_timestamp() {
        let c = DomainCache::new(2);
        c.record("a", &[ip("10.0.0.1")], 10);
        c.record("b", &[ip("10.0.0.2")], 5);
        c.record("c", &[ip("10.0.0.3")], 20);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c.lookup(ip("10.0.0.2")),
            None,
            "oldest seen_ns evicted, not oldest inserted"
        );
        assert!(c.lookup(ip("10.0.0.1")).is_some());
        assert!(c.lookup(ip("10.0.0.3")).is_some());
    }

    #[test]
    fn refreshing_an_entry_protects_it_from_eviction() {
        let c = DomainCache::new(2);
        c.record("a", &[ip("10.0.0.1")], 1);
        c.record("b", &[ip("10.0.0.2")], 2);
        c.record("a", &[ip("10.0.0.1")], 3); // refresh, no eviction at capacity
        assert_eq!(c.len(), 2);
        c.record("c", &[ip("10.0.0.3")], 4);
        assert_eq!(c.lookup(ip("10.0.0.2")), None);
        assert_eq!(c.lookup(ip("10.0.0.1")).as_deref(), Some("a"));
    }

    #[test]
    fn one_answer_set_larger_than_capacity_stays_bounded() {
        let c = DomainCache::new(2);
        let answers: Vec<IpAddr> = (1..=5).map(|i| ip(&format!("10.0.0.{i}"))).collect();
        c.record("big", &answers, 1);
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn default_cache_is_bounded_at_default_capacity() {
        let c = DomainCache::default();
        for i in 0..=DEFAULT_DOMAIN_CACHE_CAPACITY as u32 {
            c.record(
                "d.test",
                &[IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + 1 + i))],
                u64::from(i),
            );
        }
        assert_eq!(c.len(), DEFAULT_DOMAIN_CACHE_CAPACITY);
        assert_eq!(
            c.lookup(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0001))),
            None,
            "oldest evicted"
        );
    }
}
