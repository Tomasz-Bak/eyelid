//! Hook for attributing observed DNS queries to local processes.

use std::net::IpAddr;
use std::sync::Arc;

/// Resolves which local process owns the client socket of a DNS query.
pub trait PidResolver: Send + Sync {
    /// PID and command name of the local UDP socket bound to `client_port` whose last routed
    /// datagram went to `server`, if known.
    fn resolve_udp_client(&self, client_port: u16, server: IpAddr)
        -> Option<(u32, Option<String>)>;
}

/// No-op PID resolver returning `None` for all lookups (default/fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPidResolver;

impl PidResolver for NoopPidResolver {
    fn resolve_udp_client(
        &self,
        _client_port: u16,
        _server: IpAddr,
    ) -> Option<(u32, Option<String>)> {
        None
    }
}

impl<T: PidResolver + ?Sized> PidResolver for Arc<T> {
    fn resolve_udp_client(
        &self,
        client_port: u16,
        server: IpAddr,
    ) -> Option<(u32, Option<String>)> {
        (**self).resolve_udp_client(client_port, server)
    }
}
