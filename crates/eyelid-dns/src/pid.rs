//! Hook for attributing observed DNS queries to local processes.

use std::net::IpAddr;
use std::sync::Arc;

/// Resolves which local process owns the client socket of a DNS query.
pub trait PidResolver: Send + Sync {
    /// PID and command name of the local UDP socket bound to `client_port` whose last routed
    /// datagram went to `server`, if known.
    fn resolve_udp_client(&self, client_port: u16, server: IpAddr) -> Option<(u32, Option<String>)>;
}

/// No-op PID resolver returning `None` for all lookups (default/fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPidResolver;

impl PidResolver for NoopPidResolver {
    fn resolve_udp_client(&self, _client_port: u16, _server: IpAddr) -> Option<(u32, Option<String>)> {
        None
    }
}

impl<T: PidResolver + ?Sized> PidResolver for Arc<T> {
    fn resolve_udp_client(&self, client_port: u16, server: IpAddr) -> Option<(u32, Option<String>)> {
        (**self).resolve_udp_client(client_port, server)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    const SERVER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1));

    impl PidResolver for Fixed {
        fn resolve_udp_client(&self, client_port: u16, server: IpAddr) -> Option<(u32, Option<String>)> {
            (client_port == 5353 && server == SERVER).then(|| (4242, Some("dig".to_string())))
        }
    }

    #[test]
    fn test_noop_and_arc_delegation() {
        assert_eq!(NoopPidResolver.resolve_udp_client(5353, SERVER), None);

        let r: Arc<dyn PidResolver> = Arc::new(Fixed);
        assert_eq!(r.resolve_udp_client(5353, SERVER), Some((4242, Some("dig".to_string()))));
        assert_eq!(r.resolve_udp_client(5354, SERVER), None);
        assert_eq!(r.resolve_udp_client(5353, IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2))), None);
    }
}
