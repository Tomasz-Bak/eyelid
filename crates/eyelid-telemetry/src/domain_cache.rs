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
                continue;
            }
            if map.len() >= self.capacity {
                if let Some(oldest_ip) = map.iter().min_by_key(|(_, entry)| entry.seen_ns).map(|(k, _)| *k) {
                    map.remove(&oldest_ip);
                }
            }
            map.insert(ip, DomainEntry { domain: Arc::clone(&domain), seen_ns });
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
        self.inner.read().unwrap_or_else(|p| p.into_inner()).is_empty()
    }
}

impl Default for DomainCache {
    fn default() -> Self {
        Self::new(DEFAULT_DOMAIN_CACHE_CAPACITY)
    }
}
