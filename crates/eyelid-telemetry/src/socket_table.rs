//! Thread-safe active socket table tracking open sockets and mapping client ports to PIDs.
//!
//! Provides the underlying lookup mechanism for [`eyelid_dns::PidResolver`], allowing the
//! DNS observer to attribute DNS queries to local processes based on client ephemeral ports.

use eyelid_common::events::SocketEvent;
use eyelid_common::proto::IPPROTO_UDP;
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
    /// If an existing entry at `(event.protocol, event.sport)` was previously associated
    /// with another PID, it is cleanly updated and removed from the previous PID index.
    pub fn insert(&self, event: &SocketEvent, comm: Option<String>) {
        let key = (event.protocol, event.sport);
        let mut inner = self.write();

        // An endpoint previously registered to a different PID leaves that PID's index.
        if let Some(old_pid) = inner.by_endpoint.get(&key).map(|e| e.pid).filter(|&p| p != event.pid) {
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

    /// Retrieves an entry matching `(protocol, local_port)`.
    pub fn get(&self, protocol: u8, local_port: u16) -> Option<SocketEntry> {
        let inner = self.read();
        inner.by_endpoint.get(&(protocol, local_port)).cloned()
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
        self.read().by_endpoint.len()
    }

    /// Returns true if no sockets are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn remove(&self, protocol: u8, local_port: u16) -> Option<SocketEntry> {
        let mut inner = self.write();
        let key = (protocol, local_port);
        let entry = inner.by_endpoint.remove(&key)?;
        inner.unindex(entry.pid, key);
        Some(entry)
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
