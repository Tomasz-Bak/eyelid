//! Hook for attributing observed DNS queries to local processes.

use std::sync::Arc;

use eyelid_common::proto;

/// Resolves which local process owns a socket endpoint.
pub trait PidResolver: Send + Sync {
    /// Resolves the local process ID (PID) associated with a socket endpoint.
    ///
    /// - `protocol`: IP protocol (TCP = 6, UDP = 17).
    /// - `client_port`: Ephemeral source port of the client socket.
    fn resolve_pid(&self, protocol: u8, client_port: u16) -> Option<u32>;

    /// Convenience helper for UDP DNS client port resolution (`protocol = 17`).
    fn resolve_udp_pid(&self, client_port: u16) -> Option<u32> {
        self.resolve_pid(proto::IPPROTO_UDP, client_port)
    }

    /// Resolves the process executable command name associated with a PID.
    fn resolve_comm(&self, _pid: u32) -> Option<String> {
        None
    }
}

/// No-op PID resolver returning `None` for all lookups (default/fallback).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPidResolver;

impl PidResolver for NoopPidResolver {
    fn resolve_pid(&self, _protocol: u8, _client_port: u16) -> Option<u32> {
        None
    }
}

impl<T: PidResolver + ?Sized> PidResolver for Arc<T> {
    fn resolve_pid(&self, protocol: u8, client_port: u16) -> Option<u32> {
        (**self).resolve_pid(protocol, client_port)
    }

    fn resolve_udp_pid(&self, client_port: u16) -> Option<u32> {
        (**self).resolve_udp_pid(client_port)
    }

    fn resolve_comm(&self, pid: u32) -> Option<String> {
        (**self).resolve_comm(pid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl PidResolver for Fixed {
        fn resolve_pid(&self, protocol: u8, client_port: u16) -> Option<u32> {
            (protocol == proto::IPPROTO_UDP && client_port == 5353).then_some(4242)
        }

        fn resolve_comm(&self, pid: u32) -> Option<String> {
            (pid == 4242).then(|| "dig".to_string())
        }
    }

    #[test]
    fn test_default_methods_and_arc_delegation() {
        assert_eq!(NoopPidResolver.resolve_udp_pid(5353), None);
        assert_eq!(NoopPidResolver.resolve_comm(1), None);

        let r: Arc<dyn PidResolver> = Arc::new(Fixed);
        assert_eq!(r.resolve_udp_pid(5353), Some(4242));
        assert_eq!(r.resolve_udp_pid(5354), None);
        assert_eq!(r.resolve_pid(proto::IPPROTO_TCP, 5353), None, "udp helper must not match tcp");
        assert_eq!(r.resolve_comm(4242).as_deref(), Some("dig"));
    }
}
