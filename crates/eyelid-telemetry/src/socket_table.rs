//! Thread-safe active socket table tracking open sockets and mapping client ports to PIDs.
//!
//! Provides the underlying lookup mechanism for [`eyelid_dns::PidResolver`], allowing the
//! DNS observer to attribute DNS queries to local processes based on client ephemeral ports.

use eyelid_common::events::SocketEvent;
use eyelid_common::proto::{AF_INET, AF_INET6, IPPROTO_UDP};
use eyelid_common::util::now_epoch_ns;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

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
    /// Set when the owning process exited: the entry stays resolvable by [`SocketTable::lookup`]
    /// until this wall-clock deadline and is invisible to [`SocketTable::get`].
    pub exited_until_ns: Option<u64>,
}

/// `(protocol, family, local_port)`: an IPv4 and an IPv6 socket may share a port number.
type Endpoint = (u8, u8, u16);

/// Exit grace of [`SocketTable::new`]: the DNS observer's default response timeout, late
/// window and attribution park.
pub const DEFAULT_EXIT_GRACE: Duration = Duration::from_millis(
    eyelid_dns::DEFAULT_RESPONSE_TIMEOUT_MS
        + eyelid_dns::DEFAULT_LATE_WINDOW_MS
        + eyelid_dns::ATTRIBUTION_GRACE_MS,
);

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
    exit_grace_ns: u64,
}

impl SocketTable {
    // Poisoning is ignored: every mutation leaves the maps consistent between statements.
    fn read(&self) -> RwLockReadGuard<'_, SocketTableInner> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, SocketTableInner> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }

    /// Creates an empty table whose exited-process entries stay resolvable for
    /// [`DEFAULT_EXIT_GRACE`].
    pub fn new() -> Self {
        Self::with_exit_grace(DEFAULT_EXIT_GRACE)
    }

    /// Creates an empty table keeping a process's entries resolvable for `grace` after its
    /// exit: long enough for the DNS observer to attribute that process's in-flight exchanges.
    pub fn with_exit_grace(grace: Duration) -> Self {
        Self {
            inner: RwLock::new(SocketTableInner::default()),
            exit_grace_ns: u64::try_from(grace.as_nanos()).unwrap_or(u64::MAX),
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
                exited_until_ns: None,
            },
        );
    }

    /// Retrieves the live entry matching `(protocol, family, local_port)`; entries of exited
    /// processes are not returned.
    pub fn get(&self, protocol: u8, family: u8, local_port: u16) -> Option<SocketEntry> {
        let inner = self.read();
        inner
            .by_endpoint
            .get(&(protocol, family, local_port))
            .filter(|e| e.exited_until_ns.is_none())
            .cloned()
    }

    /// Like [`get`](Self::get), but also returns the entry of a process that exited less than
    /// the exit grace before `now_ns`.
    pub fn lookup(
        &self,
        protocol: u8,
        family: u8,
        local_port: u16,
        now_ns: u64,
    ) -> Option<SocketEntry> {
        let inner = self.read();
        inner
            .by_endpoint
            .get(&(protocol, family, local_port))
            .filter(|e| e.exited_until_ns.is_none_or(|until| now_ns < until))
            .cloned()
    }

    /// Marks every live socket entry of a terminating process as exited at `now_ns`.
    ///
    /// The entries stay resolvable by [`lookup`](Self::lookup) for the exit grace; a new
    /// entry on the same endpoint replaces them at once, and [`cleanup_stale`](Self::cleanup_stale)
    /// drops them after the grace. Returns the number of entries marked.
    pub fn mark_exited(&self, pid: u32, now_ns: u64) -> usize {
        let until = now_ns.saturating_add(self.exit_grace_ns);
        let mut inner = self.write();
        let SocketTableInner {
            by_endpoint,
            by_pid,
        } = &mut *inner;
        let mut marked = 0;
        for key in by_pid.get(&pid).into_iter().flatten() {
            if let Some(entry) = by_endpoint.get_mut(key) {
                if entry.pid == pid && entry.exited_until_ns.is_none() {
                    entry.exited_until_ns = Some(until);
                    marked += 1;
                }
            }
        }
        marked
    }

    /// Drops exited entries whose grace ended by `now_ns` and live entries whose `updated_ns`
    /// is older than `older_than_ns`.
    ///
    /// Returns the number of records purged.
    pub fn cleanup_stale(&self, now_ns: u64, older_than_ns: u64) -> usize {
        let mut inner = self.write();

        let stale_keys: Vec<Endpoint> = inner
            .by_endpoint
            .iter()
            .filter(|(_, entry)| match entry.exited_until_ns {
                Some(until) => until <= now_ns,
                None => entry.updated_ns < older_than_ns,
            })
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

    /// Returns the count of tracked sockets, exited processes' included.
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
        let entry = self.lookup(IPPROTO_UDP, family, client_port, now_epoch_ns())?;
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
                exited_until_ns: None,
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
        assert_eq!(t.mark_exited(2, 0), 0);
        assert_eq!(t.mark_exited(1, 0), 1);
    }

    #[test]
    fn same_endpoint_new_pid_moves_ownership() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.insert(&ev(2, IPPROTO_UDP, 4000, "9.9.9.9", 2), None);
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4000).unwrap().pid, 2);
        // The old PID exiting must not evict the socket now owned by the new PID.
        assert_eq!(t.mark_exited(1, 0), 0);
        assert!(t.get(IPPROTO_UDP, AF_INET, 4000).is_some());
        assert_eq!(t.mark_exited(2, 0), 1);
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
        assert_eq!(t.mark_exited(1, 0), 1);
    }

    #[test]
    fn mark_exited_hides_all_its_sockets_only() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.insert(&ev(1, IPPROTO_TCP, 4001, "9.9.9.9", 1), None);
        t.insert(&ev(2, IPPROTO_UDP, 4002, "9.9.9.9", 1), None);
        assert_eq!(t.mark_exited(1, 0), 2);
        assert_eq!(t.mark_exited(1, 0), 0, "already exited");
        assert_eq!(t.mark_exited(99, 0), 0);
        assert!(t.get(IPPROTO_UDP, AF_INET, 4000).is_none());
        assert!(t.get(IPPROTO_TCP, AF_INET, 4001).is_none());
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
        assert_eq!(t.mark_exited(1, 0), 0);
    }

    #[test]
    fn cleanup_stale_is_strictly_older_than_cutoff() {
        let t = SocketTable::new();
        t.insert(&ev(1, IPPROTO_UDP, 4000, "9.9.9.9", 10), None);
        t.insert(&ev(2, IPPROTO_UDP, 4001, "9.9.9.9", 20), None);
        t.insert(&ev(3, IPPROTO_UDP, 4002, "9.9.9.9", 30), None);
        assert_eq!(t.cleanup_stale(0, 10), 0, "equal timestamp is not stale");
        assert_eq!(t.cleanup_stale(0, 21), 2);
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

    const SEC: u64 = 1_000_000_000;

    fn table() -> SocketTable {
        SocketTable::with_exit_grace(Duration::from_secs(10))
    }

    #[test]
    fn exited_process_resolves_within_grace_only() {
        let t = table();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), Some("dig".into()));
        assert_eq!(t.mark_exited(7, 100 * SEC), 1);
        let hit = t.lookup(IPPROTO_UDP, AF_INET, 4000, 109 * SEC).unwrap();
        assert_eq!((hit.pid, hit.comm.as_deref()), (7, Some("dig")));
        assert!(t.lookup(IPPROTO_UDP, AF_INET, 4000, 110 * SEC).is_none());
    }

    #[test]
    fn exited_entries_are_invisible_to_live_readers() {
        let t = table();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.mark_exited(7, 100 * SEC);
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4000), None);
        assert_eq!(t.len(), 1, "kept for lookup");
    }

    #[test]
    fn reused_port_replaces_exited_entry() {
        let t = table();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), Some("dig".into()));
        t.mark_exited(7, 100 * SEC);
        t.insert(&ev(8, IPPROTO_UDP, 4000, "9.9.9.9", 2), Some("curl".into()));
        let hit = t.lookup(IPPROTO_UDP, AF_INET, 4000, 101 * SEC).unwrap();
        assert_eq!((hit.pid, hit.comm.as_deref()), (8, Some("curl")));
        assert_eq!(t.get(IPPROTO_UDP, AF_INET, 4000).unwrap().pid, 8);
        // The replaced process's later cleanup must not touch the new owner.
        assert_eq!(t.cleanup_stale(1000 * SEC, 0), 0);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn same_pid_new_socket_is_live_again() {
        let t = table();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.mark_exited(7, 100 * SEC);
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 2), None);
        assert!(t.get(IPPROTO_UDP, AF_INET, 4000).is_some());
        assert!(t.lookup(IPPROTO_UDP, AF_INET, 4000, 1000 * SEC).is_some());
    }

    #[test]
    fn cleanup_drops_exited_entries_after_grace_regardless_of_age() {
        let t = table();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.mark_exited(7, 100 * SEC);
        // Old `updated_ns` alone must not cut the grace short.
        assert_eq!(t.cleanup_stale(105 * SEC, 50 * SEC), 0);
        assert_eq!(t.cleanup_stale(110 * SEC, 0), 1);
        assert!(t.is_empty());
        assert!(t.read().by_pid.is_empty());
    }

    #[test]
    fn resolve_udp_client_sees_just_exited_client() {
        let t = SocketTable::new();
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), Some("dig".into()));
        t.mark_exited(7, now_epoch_ns());
        assert_eq!(
            t.resolve_udp_client(4000, ip("9.9.9.9")),
            Some((7, Some("dig".into())))
        );
        let t = SocketTable::with_exit_grace(Duration::ZERO);
        t.insert(&ev(7, IPPROTO_UDP, 4000, "9.9.9.9", 1), None);
        t.mark_exited(7, now_epoch_ns());
        assert_eq!(t.resolve_udp_client(4000, ip("9.9.9.9")), None);
    }
}
