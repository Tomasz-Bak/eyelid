//! Thread-safe active socket table tracking open sockets and mapping client ports to PIDs.
//!
//! Provides the underlying lookup mechanism for [`eyelid_dns::PidResolver`], allowing the
//! DNS observer to attribute DNS queries to local processes based on client ephemeral ports.

use eyelid_common::events::SocketEvent;
use eyelid_common::proto::IPPROTO_UDP;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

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

#[derive(Debug, Default)]
struct SocketTableInner {
    /// Maps `(protocol, local_port)` to the active `SocketEntry`.
    by_endpoint: HashMap<(u8, u16), SocketEntry>,
    /// Index mapping `pid` to all active `(protocol, local_port)` endpoints owned by that PID.
    by_pid: HashMap<u32, Vec<(u8, u16)>>,
}

impl SocketTableInner {
    /// Removes an endpoint key from a PID's index, dropping the PID entry if no endpoints remain.
    fn unindex(&mut self, pid: u32, key: (u8, u16)) {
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
    /// Creates a new, empty `SocketTable`.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(SocketTableInner::default()),
        }
    }

    /// Inserts or updates a socket state transition in the table.
    ///
    /// If an existing entry at `(event.protocol, event.sport)` was previously associated
    /// with another PID, it is cleanly updated and removed from the previous PID index.
    pub fn insert(&self, event: &SocketEvent, comm: Option<String>) {
        let key = (event.protocol, event.sport);
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());

        // If this endpoint was previously registered to a different PID, purge it from that PID's list
        let old_pid = inner.by_endpoint.get(&key).map(|e| e.pid);
        if let Some(old_pid) = old_pid {
            if old_pid != event.pid {
                inner.unindex(old_pid, key);
            }
        }

        // Register in the PID index
        let pid_endpoints = inner.by_pid.entry(event.pid).or_default();
        if !pid_endpoints.contains(&key) {
            pid_endpoints.push(key);
        }

        // Insert or update endpoint map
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

    /// Retrieves an entry matching `(protocol, local_port)`.
    pub fn get(&self, protocol: u8, local_port: u16) -> Option<SocketEntry> {
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        inner.by_endpoint.get(&(protocol, local_port)).cloned()
    }

    /// Removes all socket entries associated with a terminating process ID.
    ///
    /// Returns the number of socket records evicted.
    pub fn remove_pid(&self, pid: u32) -> usize {
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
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
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());

        let stale_keys: Vec<(u8, u16)> = inner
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
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_endpoint
            .len()
    }

    /// Returns true if no sockets are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn remove(&self, protocol: u8, local_port: u16) -> Option<SocketEntry> {
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let key = (protocol, local_port);
        if let Some(entry) = inner.by_endpoint.remove(&key) {
            inner.unindex(entry.pid, key);
            Some(entry)
        } else {
            None
        }
    }
}

impl eyelid_dns::PidResolver for SocketTable {
    /// The UDP socket bound to `client_port`, if its last routed datagram went to `server`.
    ///
    /// In-memory only, because this runs on the single DNS thread: the pid and comm were
    /// recorded by the tap thread when the socket was inserted (from the exec event, or a
    /// `/proc` read made there). A `/proc` fallback here would block the DNS path and, once the
    /// process has exited, could return the comm of an unrelated process that reused the PID.
    fn resolve_udp_client(&self, client_port: u16, server: IpAddr) -> Option<(u32, Option<String>)> {
        let entry = self.get(IPPROTO_UDP, client_port)?;
        (entry.remote_addr == server).then_some((entry.pid, entry.comm))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_dns::PidResolver;
    use eyelid_common::proto;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    /// Destination of every socket made by `make_test_socket_event`.
    const SERVER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

    fn make_test_socket_event(
        pid: u32,
        protocol: u8,
        sport: u16,
        dport: u16,
        timestamp_ns: u64,
    ) -> SocketEvent {
        SocketEvent {
            pid,
            protocol,
            family: 2, // AF_INET
            saddr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            daddr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            sport,
            dport,
            old_state: 0,
            new_state: 1, // ESTABLISHED
            timestamp_ns,
            remote_domain: None,
        }
    }

    #[test]
    fn test_insert_and_get() {
        let table = SocketTable::new();
        assert!(table.is_empty());

        let ev = make_test_socket_event(1234, 17, 54321, 53, 1_000_000);
        table.insert(&ev, Some("dig".to_string()));

        assert!(!table.is_empty());
        assert_eq!(table.len(), 1);
        let entry = table.get(17, 54321).expect("entry must exist");
        assert_eq!(entry.pid, 1234);
        assert_eq!(entry.comm.as_deref(), Some("dig"));
        assert_eq!(entry.protocol, 17);
        assert_eq!(entry.local_port, 54321);
        assert_eq!(entry.remote_port, 53);
        assert_eq!(entry.updated_ns, 1_000_000);

        // Non-existent query
        assert!(table.get(proto::IPPROTO_TCP, 54321).is_none());
        assert!(table.get(17, 9999).is_none());
    }

    #[test]
    fn test_pid_resolver_implementation() {
        let table = Arc::new(SocketTable::new());

        let ev1 = make_test_socket_event(1001, 17, 40001, 53, 500);
        let ev2 = make_test_socket_event(1002, proto::IPPROTO_TCP, 40002, 443, 600);
        table.insert(&ev1, Some("dns-client".into()));
        table.insert(&ev2, Some("curl".into()));

        // Resolve via eyelid_dns::PidResolver trait: UDP socket by client port and server.
        assert_eq!(table.resolve_udp_client(40001, SERVER), Some((1001, Some("dns-client".to_string()))));
        assert_eq!(table.get(proto::IPPROTO_TCP, 40002).map(|e| e.pid), Some(1002));

        // A TCP socket is invisible to the UDP lookup; unmapped ports resolve to nothing.
        assert_eq!(table.resolve_udp_client(40002, SERVER), None);
        assert_eq!(table.get(proto::IPPROTO_TCP, 40001), None);
        assert_eq!(table.resolve_udp_client(9999, SERVER), None);
    }

    #[test]
    fn test_resolve_udp_client_requires_the_last_routed_server_to_match() {
        let table = SocketTable::new();
        table.insert(&make_test_socket_event(1001, 17, 40001, 53, 500), Some("dig".into()));

        let other_server = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(table.resolve_udp_client(40001, other_server), None, "socket last talked to 1.1.1.1");
        assert_eq!(table.resolve_udp_client(40001, SERVER), Some((1001, Some("dig".to_string()))));
    }

    #[test]
    fn test_port_reassignment_between_pids() {
        // An id that cannot belong to a live process.
        const UNUSED_PID: u32 = u32::MAX;
        let table = SocketTable::new();

        // Process 1 binds port 50000
        let ev1 = make_test_socket_event(UNUSED_PID, 17, 50000, 53, 100);
        table.insert(&ev1, Some("proc1".into()));
        assert_eq!(table.get(17, 50000).map(|e| e.pid), Some(UNUSED_PID));

        // Process 2 later re-binds the same port 50000
        let ev2 = make_test_socket_event(200, 17, 50000, 53, 200);
        table.insert(&ev2, Some("proc2".into()));
        assert_eq!(table.get(17, 50000).map(|e| e.pid), Some(200));
        assert_eq!(table.resolve_udp_client(50000, SERVER), Some((200, Some("proc2".to_string()))));

        // Removing process 1 must NOT remove port 50000 owned by proc2
        let removed = table.remove_pid(UNUSED_PID);
        assert_eq!(removed, 0);
        assert_eq!(table.get(17, 50000).map(|e| e.pid), Some(200));

        // Removing process 2 does remove it
        let removed2 = table.remove_pid(200);
        assert_eq!(removed2, 1);
        assert_eq!(table.get(17, 50000), None);
    }

    #[test]
    fn test_remove_pid_multiple_sockets() {
        let table = SocketTable::new();

        let s1 = make_test_socket_event(42, 17, 1001, 53, 10);
        let s2 = make_test_socket_event(42, 17, 1002, 53, 20);
        let s3 = make_test_socket_event(42, 6, 1003, 80, 30);
        let s4 = make_test_socket_event(99, 17, 1004, 53, 40);

        table.insert(&s1, None);
        table.insert(&s2, None);
        table.insert(&s3, None);
        table.insert(&s4, None);

        assert_eq!(table.len(), 4);

        // Purge PID 42
        let removed = table.remove_pid(42);
        assert_eq!(removed, 3);
        assert_eq!(table.len(), 1);

        assert_eq!(table.get(17, 1001), None);
        assert_eq!(table.get(17, 1002), None);
        assert_eq!(table.get(proto::IPPROTO_TCP, 1003), None);
        assert_eq!(table.get(17, 1004).map(|e| e.pid), Some(99));
    }

    #[test]
    fn test_cleanup_stale() {
        let table = SocketTable::new();

        let s1 = make_test_socket_event(1, 17, 100, 53, 1_000);
        let s2 = make_test_socket_event(2, 17, 200, 53, 3_000);
        let s3 = make_test_socket_event(3, 17, 300, 53, 5_000);

        table.insert(&s1, None);
        table.insert(&s2, None);
        table.insert(&s3, None);

        assert_eq!(table.len(), 3);

        // Boundary: entry updated at 1_000 is not older than 1_000
        assert_eq!(table.cleanup_stale(1_000), 0);
        assert_eq!(table.len(), 3);

        // Clean up entries older than 2_500 ns -> s1 (1_000) should be removed
        let pruned = table.cleanup_stale(2_500);
        assert_eq!(pruned, 1);
        assert_eq!(table.len(), 2);
        assert!(table.get(17, 100).is_none());
        assert!(table.get(17, 200).is_some());
        assert!(table.get(17, 300).is_some());

        // Clean up entries older than 6_000 ns -> s2 and s3 removed
        let pruned2 = table.cleanup_stale(6_000);
        assert_eq!(pruned2, 2);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn test_resolve_comm() {
        let table = SocketTable::new();
        let event = make_test_socket_event(4210, 17, 53535, 53, 100);
        table.insert(&event, Some("curl".to_string()));

        assert_eq!(table.get(17, 53535).map(|e| e.pid), Some(4210));
        assert_eq!(table.resolve_udp_client(53535, SERVER), Some((4210, Some("curl".to_string()))));
        assert_eq!(table.resolve_udp_client(53534, SERVER), None);
    }

    #[test]
    fn test_resolve_comm_never_falls_back_to_proc() {
        // The test process has a real /proc/<pid>/comm, but the table holds no comm for it.
        let me = std::process::id();
        assert!(crate::read_proc_comm(me).is_some(), "precondition: /proc entry exists");

        let table = SocketTable::new();
        table.insert(&make_test_socket_event(me, 17, 53536, 53, 100), None);
        assert_eq!(table.resolve_udp_client(53536, SERVER), Some((me, None)));

        // A port with no entry at all (e.g. the socket closed meanwhile) is None.
        assert_eq!(table.resolve_udp_client(53537, SERVER), None);
    }

    #[test]
    fn test_remove_endpoint_updates_pid_index() {
        let table = SocketTable::new();
        let ev1 = make_test_socket_event(5, 6, 1, 80, 100);
        let ev2 = make_test_socket_event(5, 6, 2, 80, 200);
        table.insert(&ev1, Some("p5".into()));
        table.insert(&ev2, Some("p5".into()));

        let removed1 = table.remove(6, 1).expect("endpoint (6, 1) should be removed");
        assert_eq!(removed1.pid, 5);
        assert!(table.get(6, 1).is_none());
        assert!(table.get(6, 2).is_some());
        assert_eq!(table.inner.read().unwrap().by_pid.get(&5), Some(&vec![(6u8, 2u16)]));

        let removed2 = table.remove(6, 2).expect("endpoint (6, 2) should be removed");
        assert_eq!(removed2.pid, 5);
        assert!(table.inner.read().unwrap().by_pid.get(&5).is_none());

        assert!(table.remove(6, 99).is_none());
    }
}
