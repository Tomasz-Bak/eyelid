//! Thread-safe active socket table tracking open sockets and mapping client ports to PIDs.
//!
//! Provides the underlying lookup mechanism for [`eyelid_dns::PidResolver`], allowing the
//! DNS observer to attribute DNS queries to local processes based on client ephemeral ports.

use eyelid_common::events::SocketEvent;
use eyelid_common::proto::{AF_INET, AF_INET6, IPPROTO_UDP};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Active socket state record stored in the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub pid: u32,
    pub comm: Option<String>,
    pub protocol: u8,
    pub family: u8,
    pub local_addr: IpAddr,
    pub remote_addr: IpAddr,
    pub local_port: u16,
    pub remote_port: u16,
    pub state: u8,
    pub updated_ns: u64,
}

/// `(protocol, family, local_port)`: an IPv4 and an IPv6 socket may share a port number.
type Endpoint = (u8, u8, u16);

#[derive(Debug, Default)]
struct SocketTableInner {
    /// Maps each endpoint to the active `SocketEntry`.
    by_endpoint: HashMap<Endpoint, SocketEntry>,
    /// Index mapping `pid` to all active endpoints owned by that PID.
    by_pid: HashMap<u32, Vec<Endpoint>>,
}

impl SocketTableInner {
    /// Removes an endpoint key from a PID's index, dropping the PID entry if no endpoints remain.
    fn unindex(&mut self, pid: u32, key: Endpoint) {
        if let Some(endpoints) = self.by_pid.get_mut(&pid) {
            endpoints.retain(|&k| k != key);
            if endpoints.is_empty() {
                self.by_pid.remove(&pid);
            }
        }
    }
}

/// Thread-safe concurrent table maintaining active socket mappings with PID attribution.
#[derive(Debug, Default)]
pub struct SocketTable {
    inner: RwLock<SocketTableInner>,
}

impl SocketTable {
    // Poisoning is ignored: every mutation leaves the maps consistent between statements.
    fn read(&self) -> RwLockReadGuard<'_, SocketTableInner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, SocketTableInner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Creates a new, empty `SocketTable`.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(SocketTableInner::default()),
        }
    }

    /// Inserts or updates a socket state transition in the table.
    ///
    /// If an existing entry at `(event.protocol, event.family, event.sport)` was previously
    /// associated with another PID, it is cleanly updated and removed from the previous PID index.
    pub fn insert(&self, event: &SocketEvent, comm: Option<String>) {
        let key = (event.protocol, event.family, event.sport);
        let mut inner = self.write();

        // An endpoint previously registered to a different PID leaves that PID's index.
        if let Some(old_pid) = inner
            .by_endpoint
            .get(&key)
            .map(|e| e.pid)
            .filter(|&p| p != event.pid)
        {
            inner.unindex(old_pid, key);
        }

        let pid_endpoints = inner.by_pid.entry(event.pid).or_default();
        if !pid_endpoints.contains(&key) {
            pid_endpoints.push(key);
        }

        inner.by_endpoint.insert(
            key,
            SocketEntry {
                pid: event.pid,
                comm,
                protocol: event.protocol,
                family: event.family,
                local_addr: event.saddr,
                remote_addr: event.daddr,
                local_port: event.sport,
                remote_port: event.dport,
                state: event.new_state,
                updated_ns: event.timestamp_ns,
            },
        );
    }

    /// Retrieves an entry matching `(protocol, family, local_port)`.
    pub fn get(&self, protocol: u8, family: u8, local_port: u16) -> Option<SocketEntry> {
        let inner = self.read();
        inner
            .by_endpoint
            .get(&(protocol, family, local_port))
            .cloned()
    }

    /// Removes all socket entries associated with a terminating process ID.
    ///
    /// Returns the number of socket records evicted.
    pub fn remove_pid(&self, pid: u32) -> usize {
        let mut inner = self.write();
        let mut removed_count = 0;

        if let Some(endpoints) = inner.by_pid.remove(&pid) {
            for key in endpoints {
                if let Some(entry) = inner.by_endpoint.get(&key) {
                    if entry.pid == pid {
                        inner.by_endpoint.remove(&key);
                        removed_count += 1;
                    }
                }
            }
        }

        removed_count
    }

    /// Cleans up stale socket entries whose `updated_ns` timestamp is older than `older_than_ns`.
    ///
    /// Returns the number of stale records purged.
    pub fn cleanup_stale(&self, older_than_ns: u64) -> usize {
        let mut inner = self.write();

        let stale_keys: Vec<Endpoint> = inner
            .by_endpoint
            .iter()
            .filter(|(_, entry)| entry.updated_ns < older_than_ns)
            .map(|(&key, _)| key)
            .collect();

        let count = stale_keys.len();
        for key in stale_keys {
            if let Some(entry) = inner.by_endpoint.remove(&key) {
                inner.unindex(entry.pid, key);
            }
        }

        count
    }

    /// Returns the total count of active sockets currently tracked.
    pub fn len(&self) -> usize {
        self.read().by_endpoint.len()
    }

    /// Returns true if no sockets are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes the entry matching `(protocol, family, local_port)`.
    pub fn remove(&self, protocol: u8, family: u8, local_port: u16) -> Option<SocketEntry> {
        let mut inner = self.write();
        let key = (protocol, family, local_port);
        let entry = inner.by_endpoint.remove(&key)?;
        inner.unindex(entry.pid, key);
        Some(entry)
    }
}

impl eyelid_dns::PidResolver for SocketTable {
    /// The UDP socket bound to `client_port`, if its last routed datagram went to `server`.
    ///
    /// The family is the server's: UDP entries come from the `fib`/`fib6` routing lookups,
    /// which report the family on the wire, so a dual-stack socket sending to an IPv4 server
    /// is recorded as IPv4.
    ///
    /// In-memory only, because this runs on the single DNS thread: the pid and comm were
    /// recorded by the tap thread when the socket was inserted (from the exec event, or a
    /// `/proc` read made there). A `/proc` fallback here would block the DNS path and, once the
    /// process has exited, could return the comm of an unrelated process that reused the PID.
    fn resolve_udp_client(
        &self,
        client_port: u16,
        server: IpAddr,
    ) -> Option<(u32, Option<String>)> {
        let family = match server {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let entry = self.get(IPPROTO_UDP, family, client_port)?;
        (entry.remote_addr == server).then_some((entry.pid, entry.comm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::proto::{IPPROTO_TCP, TCP_ESTABLISHED};
    use eyelid_dns::PidResolver;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ev(pid: u32, protocol: u8, sport: u16, daddr: &str, ts: u64) -> SocketEvent {
        let daddr = ip(daddr);
        let (family, saddr) = match daddr {
            IpAddr::V4(_) => (AF_INET, ip("10.0.0.1")),
            IpAddr::V6(_) => (AF_INET6, ip("fd00::1")),
        };
        SocketEvent {
            pid,
            protocol,
            family,
            saddr,
            daddr,
            sport,
            dport: 53,
            old_state: 0,
            new_state: TCP_ESTABLISHED,
            timestamp_ns: ts,
            remote_domain: None,
        }
    }

    #[test]
    fn insert_and_get_copy_every_field() {
        let t = SocketTable::new();
        assert!(t.is_empty());
        t.insert(&ev(5, IPPROTO_UDP, 4000, "9.9.9.9", 77), Some("dig".into()));
        let e = t.get(IPPROTO_UDP, AF_INET, 4000).unwrap();
        assert_eq!(
            e,
            SocketEntry {
                pid: 5,
                comm: Some("dig".into()),
                protocol: IPPROTO_UDP,
                family: 2,
                local_addr: ip("10.0.0.1"),
                remote_addr: ip("9.9.9.9"),
                local_port: 4000,
                remote_port: 53,
                state: TCP_ESTABLISHED,
                updated_ns: 77,
            }
        );
        assert_eq!(t.len(), 1);
        assert_eq!(
            t.get(IPPROTO_TCP, AF_INET, 4000),
            None,
            "protocol is part of the key"
        );
        assert_eq!(
            t.get(IPPROTO_UDP, AF_INET6, 4000),
            None,
            "family is part of the key"
        );
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4001), None);
    }

    #[test]
    fn ipv4_and_ipv6_sockets_on_one_port_stay_apart() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), Some("v4".into()));
        t.insert(
            &ev(2, IPPROTO_UDP, 4000, "2620:fe::fe", 2),
            Some("v6".into()),
        );
        assert_eq!(t.len(), 2, "neither socket overwrites the other");
        assert_eq!(
            t.resolve_udp_client(4000, ip("9.9.9.9")),
            Some((1, Some("v4".into())))
        );
        assert_eq!(
            t.resolve_udp_client(4000, ip("2620:fe::fe")),
            Some((2, Some("v6".into())))
        );
        // Closing one family's socket leaves the other attributed.
        assert_eq!(t.remove(IPPROTO_UDP, AF_INET6, 4000).unwrap().pid, 2);
        assert_eq!(t.resolve_udp_client(4000, ip("2620:fe::fe")), None);
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4000).unwrap().pid, 1);
        assert!(!t.read().by_pid.contains_key(&2), "pid 2 fully unindexed");
        assert_eq!(t.remove_pid(2), 0);
        assert_eq!(t.remove_pid(1), 1);
        assert!(t.is_empty());
    }

    #[test]
    fn same_endpoint_new_pid_moves_ownership() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.insert(&ev(2, IPPROTO_UDP, 4000, "9.9.9.9", 2), None);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4000).unwrap().pid, 2);
        // The old PID exiting must not evict the socket now owned by the new PID.
        assert_eq!(t.remove_pid(1), 0);
        assert_eq!(t.len(), 1);
        assert_eq!(t.remove_pid(2), 1);
        assert!(t.is_empty());
    }

    #[test]
    fn reinsert_same_pid_updates_without_duplicating_index() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.insert(&ev(1, IPPROTO_UDP, 4000, "8.8.8.8", 2), Some("x".into()));
        assert_eq!(t.len(), 1);
        let e = t.get(IPPROTO_UDP, AF_INET, 4000).unwrap();
        assert_eq!(
            (e.remote_addr, e.comm.as_deref(), e.updated_ns),
            (ip("8.8.8.8"), Some("x"), 2)
        );
        assert_eq!(t.remove_pid(1), 1);
    }

    #[test]
    fn remove_pid_drops_all_its_sockets_only() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.insert(&ev(1, IPPROTO_TCP, 4001, "9.9.9.9", 1), None);
        t.insert(&ev(2, IPPROTO_UDP, 4002, "9.9.9.9", 1), None);
        assert_eq!(t.remove_pid(1), 2);
        assert_eq!(t.remove_pid(1), 0);
        assert_eq!(t.remove_pid(99), 0);
        assert_eq!(t.len(), 1);
        assert!(t.get(IPPROTO_UDP, AF_INET, 4002).is_some());
    }

    #[test]
    fn remove_returns_entry_and_unindexes_pid() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        assert_eq!(t.remove(IPPROTO_UDP, AF_INET, 4001), None);
        assert_eq!(t.remove(IPPROTO_UDP, AF_INET6, 4000), None);
        assert_eq!(t.remove(IPPROTO_UDP, AF_INET, 4000).unwrap().pid, 1);
        assert_eq!(t.remove(IPPROTO_UDP, AF_INET, 4000), None);
        assert!(t.read().by_pid.is_empty(), "pid index is cleaned");
        assert_eq!(t.remove_pid(1), 0);
    }

    #[test]
    fn cleanup_stale_is_strictly_older_than_cutoff() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 10), None);
        t.insert(&ev(2, IPPROTO_UDP, 4001, "9.9.9.9", 20), None);
        t.insert(&ev(3, IPPROTO_UDP, 4002, "9.9.9.9", 30), None);
        assert_eq!(t.cleanup_stale(10), 0, "equal timestamp is not stale");
        assert_eq!(t.cleanup_stale(21), 2);
        assert_eq!(t.len(), 1);
        assert!(t.get(IPPROTO_UDP, AF_INET, 4002).is_some());
        // Purged PIDs leave no index residue.
        let mut pids: Vec<u32> = t.read().by_pid.keys().copied().collect();
        pids.sort();
        assert_eq!(pids, [3]);
    }

    #[test]
    fn resolve_udp_client_requires_udp_and_matching_server() {
        let t = SocketTable::new();
        t.insert(&ev(8, IPPROTO_UDP, 4000, "9.9.9.9", 1), Some("dig".into()));
        t.insert(&ev(9, IPPROTO_TCP, 4001, "9.9.9.9", 1), Some("curl".into()));
        assert_eq!(
            t.resolve_udp_client(4000, ip("9.9.9.9")),
            Some((8, Some("dig".into())))
        );
        assert_eq!(
            t.resolve_udp_client(4000, ip("8.8.8.8")),
            None,
            "last datagram went elsewhere"
        );
        assert_eq!(
            t.resolve_udp_client(4001, ip("9.9.9.9")),
            None,
            "TCP sockets are not UDP clients"
        );
        assert_eq!(t.resolve_udp_client(1, ip("9.9.9.9")), None);
    }
}
