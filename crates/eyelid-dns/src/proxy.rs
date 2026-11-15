//! Embedded UDP DNS proxy implementing RFC 1035 query interception and PID correlation.
//!
//! Provides in-memory policy enforcement, synthesizing immediate NXDOMAIN or Sinkhole
//! responses for blocked domains while forwarding allowed queries to configured upstream resolvers.

use std::collections::VecDeque;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use eyelid_common::events::{DnsAction, DnsEvent};
use eyelid_common::proto;
use eyelid_common::util;

use crate::blocklist::Blocklist;
use crate::wire;

/// Default upstream DNS query timeout in milliseconds.
pub const DEFAULT_UPSTREAM_TIMEOUT_MS: u64 = 2000;

/// Default TTL in seconds for synthesized sinkhole DNS responses (RFC 1035).
const SINKHOLE_TTL_SECS: u32 = 300;

/// Buffer capacity in bytes for receiving UDP DNS datagrams.
const UDP_BUF_LEN: usize = 4096;

/// Timeout interval for polling shutdown signal during UDP proxy loop.
const SHUTDOWN_POLL: Duration = Duration::from_millis(250);

/// Default number of forwarding worker threads.
pub const DEFAULT_WORKERS: usize = 4;

/// Upper bound on forwarding worker threads (guards against a typo spawning thousands).
pub const MAX_WORKERS: usize = 64;

/// Queued-but-not-yet-forwarded queries allowed per worker before new ones are shed.
const FORWARD_QUEUE_PER_WORKER: usize = 16;

/// An allowed query waiting for a forwarding worker.
struct ForwardJob {
    packet: Vec<u8>,
    client_addr: SocketAddr,
    event: DnsEvent,
}

struct QueueState {
    jobs: VecDeque<ForwardJob>,
    closed: bool,
}

/// Bounded hand-off from the receive thread to the forwarding workers.
struct ForwardQueue {
    state: Mutex<QueueState>,
    ready: Condvar,
    capacity: usize,
}

impl ForwardQueue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState { jobs: VecDeque::with_capacity(capacity), closed: false }),
            ready: Condvar::new(),
            capacity,
        }
    }

    /// Queues `job`, or hands it back if the queue is full or closed.
    fn push(&self, job: ForwardJob) -> Result<(), ForwardJob> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || state.jobs.len() >= self.capacity {
            return Err(job);
        }
        state.jobs.push_back(job);
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    /// Blocks for the next job; `None` once the queue is closed.
    fn pop(&self) -> Option<ForwardJob> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            if state.closed {
                return None;
            }
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            state = self.ready.wait(state).unwrap_or_else(|p| p.into_inner());
        }
    }

    /// Closes the queue, waking all workers, and returns the jobs that were never picked up.
    fn close(&self) -> Vec<ForwardJob> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.closed = true;
        let rest = state.jobs.drain(..).collect();
        drop(state);
        self.ready.notify_all();
        rest
    }
}

/// Trait hook enabling client ephemeral port-to-PID resolution.
pub trait PidResolver: Send + Sync {
    /// Resolves the local process ID (PID) associated with a socket endpoint.
    ///
    /// - `protocol`: IP protocol (TCP = 6, UDP = 17).
    /// - `client_port`: Ephemeral source port of client socket.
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

/// Enables using closures as lightweight PID resolvers in tests and embedding.
impl<F> PidResolver for F
where
    F: Fn(u8, u16) -> Option<u32> + Send + Sync,
{
    fn resolve_pid(&self, protocol: u8, client_port: u16) -> Option<u32> {
        (self)(protocol, client_port)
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

/// Configuration parameters for [`DnsProxy`].
#[derive(Debug, Clone)]
pub struct DnsProxyConfig {
    /// Local address and port on which the UDP proxy listens (e.g. `127.0.0.1:53`).
    pub listen_addr: SocketAddr,
    /// Upstream DNS resolver address and port (e.g. `1.1.1.1:53` or `/etc/resolv.conf`).
    pub upstream_addr: SocketAddr,
    /// Action to execute when a domain matches the blocklist.
    pub action_for_blocked: DnsAction,
    /// Upstream query timeout in milliseconds. Must be > 0; eyelidd rejects 0 at config load.
    pub timeout_ms: u64,
    /// Forwarding worker threads used by `run_with_shutdown` (clamped to `1..=MAX_WORKERS`).
    /// Blocked-domain answers are served by the receive thread and never wait on them.
    pub workers: usize,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1:53".parse().expect("valid socket addr"),
            upstream_addr: "1.1.1.1:53".parse().expect("valid socket addr"),
            action_for_blocked: DnsAction::BlockedNxDomain,
            timeout_ms: DEFAULT_UPSTREAM_TIMEOUT_MS,
            workers: DEFAULT_WORKERS,
        }
    }
}

/// Embedded zero-dependency UDP DNS proxy and policy enforcement engine.
pub struct DnsProxy<R: PidResolver> {
    config: DnsProxyConfig,
    blocklist: Arc<RwLock<Blocklist>>,
    pid_resolver: Arc<R>,
    event_handler: Option<Arc<dyn Fn(DnsEvent) + Send + Sync>>,
}

impl<R: PidResolver> DnsProxy<R> {
    /// Creates a new `DnsProxy` with given configuration, blocklist, and PID resolver.
    pub fn new(config: DnsProxyConfig, blocklist: Blocklist, pid_resolver: Arc<R>) -> Self {
        Self::with_shared_blocklist(config, Arc::new(RwLock::new(blocklist)), pid_resolver)
    }

    /// Creates a new `DnsProxy` with given configuration, shared blocklist, and PID resolver.
    pub fn with_shared_blocklist(
        config: DnsProxyConfig,
        blocklist: Arc<RwLock<Blocklist>>,
        pid_resolver: Arc<R>,
    ) -> Self {
        Self {
            config,
            blocklist,
            pid_resolver,
            event_handler: None,
        }
    }

    /// Attaches an event callback invoked whenever a DNS query is processed and attributed.
    pub fn with_event_handler<F>(mut self, handler: F) -> Self
    where
        F: Fn(DnsEvent) + Send + Sync + 'static,
    {
        self.event_handler = Some(Arc::new(handler));
        self
    }

    /// Returns a reference to the active configuration.
    pub fn config(&self) -> &DnsProxyConfig {
        &self.config
    }

    /// Returns the shared in-memory blocklist.
    pub fn blocklist(&self) -> Arc<RwLock<Blocklist>> {
        Arc::clone(&self.blocklist)
    }

    /// Returns a reference to the PID resolver.
    pub fn pid_resolver(&self) -> &Arc<R> {
        &self.pid_resolver
    }

    fn attribute(&self, port: u16) -> (Option<u32>, Option<String>) {
        let pid = self.pid_resolver.resolve_udp_pid(port);
        let comm = pid.and_then(|p| self.pid_resolver.resolve_comm(p));
        (pid, comm)
    }

    /// Pure evaluation function: parses the raw query datagram, attributes client PID,
    /// evaluates against the blocklist, and synthesizes a response if blocked.
    ///
    /// - If the query is **blocked**: Returns `(Some(response_packet), dns_event)` containing
    ///   the synthesized NXDOMAIN or Sinkhole response datagram.
    /// - If the query is **allowed**: Returns `(None, dns_event)` indicating that the query
    ///   datagram must be forwarded upstream.
    /// - If the datagram is **malformed**: Returns `(Some(formerr_packet), dns_event)` with RCODE=1.
    pub fn process_query_packet(
        &self,
        packet: &[u8],
        client_addr: SocketAddr,
    ) -> (Option<Vec<u8>>, DnsEvent) {
        let start = Instant::now();
        let timestamp_ns = util::now_epoch_ns();

        let (client_pid, client_comm) = self.attribute(client_addr.port());

        let (resp_bytes, action, domain, qtype) = match wire::parse_query(packet) {
            Ok((_header, question)) => {
                let blocked = self
                    .blocklist
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_blocked(&question.domain);

                if blocked {
                    let action = self.config.action_for_blocked;
                    let resp = match action {
                        DnsAction::BlockedNxDomain => {
                            wire::build_nxdomain_response(packet, question.question_bytes_len).ok()
                        }
                        DnsAction::BlockedSinkhole => {
                            wire::build_sinkhole_response(
                                packet,
                                question.question_bytes_len,
                                question.qtype,
                                SINKHOLE_TTL_SECS,
                            )
                            .ok()
                        }
                        DnsAction::Allowed | DnsAction::Malformed | DnsAction::Overloaded => None,
                    };
                    (resp, action, question.domain, question.qtype)
                } else {
                    (None, DnsAction::Allowed, question.domain, question.qtype)
                }
            }
            Err(_) => {
                let formerr = wire::build_formerr_response(packet).ok();
                (formerr, DnsAction::Malformed, "<malformed>".to_string(), 0)
            }
        };

        let latency_us = start.elapsed().as_micros() as u64;
        let event = DnsEvent {
            client_addr,
            client_pid,
            client_comm,
            domain,
            qtype,
            action,
            latency_us,
            timestamp_ns,
            answers: Vec::new(),
        };

        (resp_bytes, event)
    }


    /// Handles an incoming UDP datagram synchronously: synthesizes an immediate response or
    /// forwards to upstream and waits for the answer.
    ///
    /// Emits a structured [`DnsEvent`] to any registered handler and returns the event record.
    /// [`run_with_shutdown`](Self::run_with_shutdown) does not use this; it keeps forwarding off
    /// the receive thread.
    pub fn handle_packet(
        &self,
        socket: &UdpSocket,
        packet: &[u8],
        client_addr: SocketAddr,
    ) -> std::io::Result<DnsEvent> {
        if packet.len() < wire::DNS_HEADER_LEN || wire::is_response(packet) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "dropped non-query datagram",
            ));
        }

        let (response_opt, event) = self.process_query_packet(packet, client_addr);
        let (result, event) = match response_opt {
            Some(resp) => (socket.send_to(&resp, client_addr).map(|_| ()), event),
            None => self.forward_and_reply(socket, packet, client_addr, event),
        };
        let event = self.finalize(event, client_addr);
        result.map(|_| event)
    }

    /// Forwards `packet` upstream and relays the reply (or SERVFAIL on failure) to the client,
    /// filling in the event's latency and answers.
    fn forward_and_reply(
        &self,
        socket: &UdpSocket,
        packet: &[u8],
        client_addr: SocketAddr,
        mut event: DnsEvent,
    ) -> (std::io::Result<()>, DnsEvent) {
        let forward_start = Instant::now();
        let result = match self.forward_to_upstream(packet) {
            Ok(upstream_resp) => {
                event.latency_us = forward_start.elapsed().as_micros() as u64;
                event.answers = wire::parse_answer_addrs(&upstream_resp);
                socket.send_to(&upstream_resp, client_addr).map(|_| ())
            }
            Err(err) => {
                // Unblock client with SERVFAIL on upstream failure
                if let Ok(servfail) = wire::build_servfail_response(packet) {
                    let _ = socket.send_to(&servfail, client_addr);
                }
                Err(err)
            }
        };
        (result, event)
    }

    /// Refreshes missing client attribution, hands the event to the handler and returns it.
    fn finalize(&self, mut event: DnsEvent, client_addr: SocketAddr) -> DnsEvent {
        if event.client_pid.is_none() || event.client_comm.is_none() {
            let (refreshed_pid, refreshed_comm) = self.attribute(client_addr.port());
            if event.client_pid.is_none() {
                event.client_pid = refreshed_pid;
            }
            if event.client_comm.is_none() {
                event.client_comm = refreshed_comm
                    .or_else(|| event.client_pid.and_then(|p| self.pid_resolver.resolve_comm(p)));
            }
        }

        if let Some(handler) = &self.event_handler {
            handler(event.clone());
        }
        event
    }

    /// Forwards an unmodified DNS query datagram to the configured upstream resolver.
    pub fn forward_to_upstream(&self, query_packet: &[u8]) -> std::io::Result<Vec<u8>> {
        if query_packet.len() < wire::DNS_HEADER_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "query shorter than DNS header",
            ));
        }

        let bind_addr = if self.config.upstream_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };

        let upstream_sock = UdpSocket::bind(bind_addr)?;
        let timeout = Duration::from_millis(self.config.timeout_ms);
        upstream_sock.set_read_timeout(Some(timeout))?;
        upstream_sock.set_write_timeout(Some(timeout))?;

        upstream_sock.connect(self.config.upstream_addr)?;
        upstream_sock.send(query_packet)?;

        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; UDP_BUF_LEN];

        loop {
            let amt = upstream_sock.recv(&mut buf)?;
            if amt >= wire::DNS_HEADER_LEN
                && buf[0..2] == query_packet[0..2]
                && wire::is_response(&buf[..amt])
            {
                return Ok(buf[..amt].to_vec());
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "no matching upstream DNS response",
                ));
            }
            upstream_sock.set_read_timeout(Some(remaining))?;
        }
    }


    /// Runs the proxy until `shutdown` is set to `true`.
    ///
    /// The calling thread receives datagrams, evaluates policy and answers blocked queries
    /// itself, so they never wait on the upstream. Allowed queries are handed to
    /// `config.workers` forwarding threads through a bounded queue; when it is full the query
    /// is answered SERVFAIL immediately and reported as [`DnsAction::Overloaded`]. On shutdown
    /// the workers finish their current upstream wait and any still-queued queries get the
    /// same SERVFAIL treatment.
    pub fn run_with_shutdown(
        &self,
        socket: &UdpSocket,
        shutdown: &AtomicBool,
    ) -> std::io::Result<()> {
        socket.set_read_timeout(Some(SHUTDOWN_POLL))?;

        let workers = self.config.workers.clamp(1, MAX_WORKERS);
        let queue = ForwardQueue::new(workers * FORWARD_QUEUE_PER_WORKER);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some(job) = queue.pop() {
                        let (_, event) =
                            self.forward_and_reply(socket, &job.packet, job.client_addr, job.event);
                        self.finalize(event, job.client_addr);
                    }
                });
            }

            let result = self.receive_loop(socket, shutdown, &queue);
            for job in queue.close() {
                self.shed(socket, job);
            }
            result
        })
    }

    fn receive_loop(
        &self,
        socket: &UdpSocket,
        shutdown: &AtomicBool,
        queue: &ForwardQueue,
    ) -> std::io::Result<()> {
        let mut buf = [0u8; UDP_BUF_LEN];
        while !shutdown.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buf) {
                Ok((amt, client_addr)) => self.dispatch(socket, &buf[..amt], client_addr, queue),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Receive-thread handling of one datagram: answer locally, or queue for forwarding.
    fn dispatch(&self, socket: &UdpSocket, packet: &[u8], client_addr: SocketAddr, queue: &ForwardQueue) {
        // Runts and responses are dropped silently, exactly as in `handle_packet`.
        if packet.len() < wire::DNS_HEADER_LEN || wire::is_response(packet) {
            return;
        }
        let (response_opt, event) = self.process_query_packet(packet, client_addr);
        if let Some(resp) = response_opt {
            let _ = socket.send_to(&resp, client_addr);
            self.finalize(event, client_addr);
            return;
        }
        let job = ForwardJob { packet: packet.to_vec(), client_addr, event };
        if let Err(job) = queue.push(job) {
            self.shed(socket, job);
        }
    }

    /// Answers a query SERVFAIL without forwarding it and records it as [`DnsAction::Overloaded`].
    fn shed(&self, socket: &UdpSocket, mut job: ForwardJob) {
        if let Ok(servfail) = wire::build_servfail_response(&job.packet) {
            let _ = socket.send_to(&servfail, job.client_addr);
        }
        job.event.action = DnsAction::Overloaded;
        self.finalize(job.event, job.client_addr);
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    struct TestPidResolver {
        pid: u32,
        comm: String,
    }

    impl PidResolver for TestPidResolver {
        fn resolve_pid(&self, _protocol: u8, _client_port: u16) -> Option<u32> {
            Some(self.pid)
        }

        fn resolve_comm(&self, pid: u32) -> Option<String> {
            if pid == self.pid {
                Some(self.comm.clone())
            } else {
                None
            }
        }
    }

    #[test]
    fn test_process_query_allowed() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("evil.com");

        let resolver = Arc::new(TestPidResolver {
            pid: 1234,
            comm: "curl".to_string(),
        });

        let config = DnsProxyConfig::default();
        let proxy = DnsProxy::new(config, blocklist, resolver);

        let client_addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let query_packet = wire::build_query(0x1001, "goodsite.org", proto::QTYPE_A, true);

        let (resp_opt, event) = proxy.process_query_packet(&query_packet, client_addr);

        assert!(resp_opt.is_none()); // Allowed -> forward upstream
        assert_eq!(event.action, DnsAction::Allowed);
        assert_eq!(event.domain, "goodsite.org");
        assert_eq!(event.qtype, proto::QTYPE_A);
        assert_eq!(event.client_pid, Some(1234));
        assert_eq!(event.client_comm.as_deref(), Some("curl"));
        assert_eq!(event.client_addr, client_addr);
    }

    #[test]
    fn test_process_query_blocked_nxdomain() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("malware.com");

        let resolver = Arc::new(NoopPidResolver);
        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedNxDomain,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, blocklist, resolver);

        let client_addr: SocketAddr = "127.0.0.1:55555".parse().unwrap();
        let query_packet = wire::build_query(0x2002, "malware.com", proto::QTYPE_A, true);

        let (resp_opt, event) = proxy.process_query_packet(&query_packet, client_addr);

        assert!(resp_opt.is_some());
        let resp_bytes = resp_opt.unwrap();
        assert_eq!(event.action, DnsAction::BlockedNxDomain);
        assert_eq!(event.domain, "malware.com");
        assert_eq!(event.client_pid, None);

        let header = wire::parse_header(&resp_bytes).expect("parse header");
        assert_eq!(header.id, 0x2002);
        assert!(header.qr);
        assert_eq!(header.rcode, wire::RCODE_NXDOMAIN);
    }

    #[test]
    fn test_process_query_blocked_sinkhole() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_wildcard("*.ads.corp");

        let resolver = Arc::new(|_proto: u8, _port: u16| Some(4321));
        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedSinkhole,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, blocklist, resolver);

        let client_addr: SocketAddr = "127.0.0.1:44444".parse().unwrap();
        let query_packet = wire::build_query(0x3003, "tracker.ads.corp", proto::QTYPE_A, true);

        let (resp_opt, event) = proxy.process_query_packet(&query_packet, client_addr);

        assert!(resp_opt.is_some());
        let resp_bytes = resp_opt.unwrap();
        assert_eq!(event.action, DnsAction::BlockedSinkhole);
        assert_eq!(event.domain, "tracker.ads.corp");
        assert_eq!(event.client_pid, Some(4321));

        let header = wire::parse_header(&resp_bytes).expect("parse header");
        assert_eq!(header.id, 0x3003);
        assert_eq!(header.rcode, wire::RCODE_NOERROR);
        assert_eq!(header.ancount, 1);
        let len = resp_bytes.len();
        assert_eq!(&resp_bytes[len - 4..len], &[0, 0, 0, 0]);
    }

    #[test]
    fn test_handle_packet_and_event_callback() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("blocked-telemetry.io");

        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let client_addr = client_sock.local_addr().unwrap();

        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedNxDomain,
            ..Default::default()
        };

        let proxy = DnsProxy::new(config, blocklist, Arc::new(NoopPidResolver))
            .with_event_handler(move |ev| {
                captured_clone.lock().unwrap().push(ev);
            });

        let query_packet = wire::build_query(0x4004, "blocked-telemetry.io", proto::QTYPE_A, true);
        let event = proxy
            .handle_packet(&proxy_sock, &query_packet, client_addr)
            .expect("handle_packet succeeds");

        assert_eq!(event.action, DnsAction::BlockedNxDomain);

        // Check client received synthesized NXDOMAIN
        let mut buf = [0u8; 512];
        let (amt, from) = client_sock.recv_from(&mut buf).expect("client receives response");
        assert_eq!(from, proxy_sock.local_addr().unwrap());

        let header = wire::parse_header(&buf[..amt]).expect("parse response header");
        assert_eq!(header.id, 0x4004);
        assert_eq!(header.rcode, wire::RCODE_NXDOMAIN);

        // Verify callback was invoked
        let records = captured.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].domain, "blocked-telemetry.io");
        assert_eq!(records[0].action, DnsAction::BlockedNxDomain);
        assert_eq!(records[0].client_addr, client_addr);
        assert_eq!(records[0].qtype, proto::QTYPE_A);
    }

    #[test]
    fn test_mock_upstream_forwarding() {
        // Setup mock upstream DNS server
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
        upstream_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let upstream_addr = upstream_sock.local_addr().unwrap();

        // Setup proxy configured with this mock upstream
        let blocklist = Blocklist::new();
        let config = DnsProxyConfig {
            upstream_addr,
            timeout_ms: 1000,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, blocklist, Arc::new(NoopPidResolver));

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let client_addr = client_sock.local_addr().unwrap();

        // Spawn mock upstream responder
        let upstream_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (amt, from) = upstream_sock.recv_from(&mut buf).unwrap();
            let question_len = wire::parse_query(&buf[..amt]).unwrap().1.question_bytes_len;
            let resp = wire::build_sinkhole_response_with_ip(
                &buf[..amt],
                question_len,
                proto::QTYPE_A,
                60,
                Ipv4Addr::new(93, 184, 215, 14),
                Ipv6Addr::UNSPECIFIED,
            )
            .unwrap();
            upstream_sock.send_to(&resp, from).unwrap();
        });

        let query = wire::build_query(0x5005, "allowed-domain.org", proto::QTYPE_A, true);
        let event = proxy.handle_packet(&proxy_sock, &query, client_addr).unwrap();
        assert_eq!(event.action, DnsAction::Allowed);
        assert_eq!(event.answers, vec![IpAddr::from([93, 184, 215, 14])]);

        // Client should receive the upstream response
        let mut client_buf = [0u8; 512];
        let (amt, _) = client_sock.recv_from(&mut client_buf).unwrap();
        let hdr = wire::parse_header(&client_buf[..amt]).unwrap();
        assert_eq!(hdr.id, 0x5005);
        assert!(hdr.qr);

        upstream_handle.join().unwrap();
    }

    #[test]
    fn test_shared_blocklist_dynamic_reload() {
        let shared_blocklist = Arc::new(RwLock::new(Blocklist::new()));
        let config = DnsProxyConfig::default();
        let proxy = DnsProxy::with_shared_blocklist(
            config,
            Arc::clone(&shared_blocklist),
            Arc::new(NoopPidResolver),
        );

        let client_addr: SocketAddr = "127.0.0.1:45678".parse().unwrap();
        let query_packet = wire::build_query(0x6006, "dynamic-block.com", proto::QTYPE_A, true);

        // Initially allowed
        let (resp_opt, event) = proxy.process_query_packet(&query_packet, client_addr);
        assert!(resp_opt.is_none());
        assert_eq!(event.action, DnsAction::Allowed);

        // Dynamically add domain to shared blocklist
        {
            let mut bl = shared_blocklist.write().unwrap();
            bl.insert_domain("dynamic-block.com");
        }

        // Now blocked
        let (resp_opt, event) = proxy.process_query_packet(&query_packet, client_addr);
        assert!(resp_opt.is_some());
        assert_eq!(event.action, DnsAction::BlockedNxDomain);
    }

    #[test]
    fn test_response_packet_is_dropped() {
        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        let client_addr = client_sock.local_addr().unwrap();
        client_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("set read timeout");

        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let config = DnsProxyConfig::default();
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver))
            .with_event_handler(move |_ev| {
                call_count_clone.fetch_add(1, Ordering::SeqCst);
            });

        // Query packet with QR bit (0x80) set in byte 2
        let mut query_packet = wire::build_query(0x1111, "example.com", proto::QTYPE_A, true);
        query_packet[2] |= 0x80;

        let res = proxy.handle_packet(&proxy_sock, &query_packet, client_addr);
        assert!(res.is_err());

        let mut buf = [0u8; 512];
        let recv_res = client_sock.recv(&mut buf);
        assert!(recv_res.is_err());
        let err = recv_res.unwrap_err();
        assert!(
            err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut
        );

        assert_eq!(call_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_upstream_mismatched_id_ignored() {
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").expect("bind upstream");
        upstream_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let upstream_addr = upstream_sock.local_addr().unwrap();

        let config = DnsProxyConfig {
            upstream_addr,
            timeout_ms: 1000,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver));

        let upstream_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (amt, from) = upstream_sock.recv_from(&mut buf).unwrap();
            let q_len = wire::parse_query(&buf[..amt]).unwrap().1.question_bytes_len;
            let good_resp = wire::build_sinkhole_response_with_ip(
                &buf[..amt],
                q_len,
                proto::QTYPE_A,
                60,
                Ipv4Addr::new(93, 184, 215, 14),
                Ipv6Addr::UNSPECIFIED,
            )
            .unwrap();

            // First answer with mismatched ID (xor 0xFFFF)
            let mut bad_resp = good_resp.clone();
            bad_resp[0] ^= 0xFF;
            bad_resp[1] ^= 0xFF;
            upstream_sock.send_to(&bad_resp, from).unwrap();

            // Second answer with correct ID
            upstream_sock.send_to(&good_resp, from).unwrap();
        });

        let query = wire::build_query(0x2222, "forward-test.com", proto::QTYPE_A, true);
        let resp = proxy.forward_to_upstream(&query).expect("forward succeeds");
        assert_eq!(&resp[0..2], &query[0..2]);
        assert_eq!(wire::parse_answer_addrs(&resp), vec![IpAddr::from([93, 184, 215, 14])]);

        upstream_handle.join().unwrap();
    }

    #[test]
    fn test_upstream_failure_still_emits_event() {
        // Bound silent socket: never answers
        let silent_sock = UdpSocket::bind("127.0.0.1:0").expect("bind silent upstream");
        let upstream_addr = silent_sock.local_addr().unwrap();

        let config = DnsProxyConfig {
            upstream_addr,
            timeout_ms: 200,
            ..Default::default()
        };

        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let last_action = Arc::new(std::sync::Mutex::new(None));

        let call_count_clone = Arc::clone(&call_count);
        let last_action_clone = Arc::clone(&last_action);

        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver))
            .with_event_handler(move |ev| {
                call_count_clone.fetch_add(1, Ordering::SeqCst);
                *last_action_clone.lock().unwrap() = Some(ev.action);
            });

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let client_addr = client_sock.local_addr().unwrap();

        let query = wire::build_query(0x3333, "unreachable.org", proto::QTYPE_A, true);
        let res = proxy.handle_packet(&proxy_sock, &query, client_addr);
        assert!(res.is_err());

        assert_eq!(call_count.load(Ordering::SeqCst), 1);
        assert_eq!(*last_action.lock().unwrap(), Some(DnsAction::Allowed));

        // Client receives SERVFAIL
        let mut buf = [0u8; 512];
        let (amt, _) = client_sock.recv_from(&mut buf).expect("client receives SERVFAIL");
        let hdr = wire::parse_header(&buf[..amt]).expect("parse response header");
        assert_eq!(hdr.id, 0x3333);
        assert_eq!(hdr.rcode, wire::RCODE_SERVFAIL);
    }

    #[test]
    fn test_udp_attribution_has_no_tcp_fallback() {
        let resolver = Arc::new(|proto: u8, _port: u16| {
            if proto == 6 {
                Some(77)
            } else {
                None
            }
        });

        let config = DnsProxyConfig::default();
        let proxy = DnsProxy::new(config, Blocklist::new(), resolver);

        let client_addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let query = wire::build_query(0x4444, "test-fallback.com", proto::QTYPE_A, true);

        let (_resp, event) = proxy.process_query_packet(&query, client_addr);
        assert_eq!(event.client_pid, None);
    }

    #[test]
    fn test_malformed_query_gets_formerr() {
        let config = DnsProxyConfig::default();
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver));

        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x7777u16.to_be_bytes());
        let flags = wire::pack_flags(false, 0, false, false, true, false, 0, 0);
        pkt.extend_from_slice(&flags.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

        let client_addr: SocketAddr = "127.0.0.1:53535".parse().unwrap();
        let (resp_opt, event) = proxy.process_query_packet(&pkt, client_addr);
        assert_eq!(event.action, DnsAction::Malformed);

        let resp_bytes = resp_opt.expect("malformed query should receive FORMERR response");
        let header = wire::parse_header(&resp_bytes).expect("parse response header");
        assert_eq!(header.id, 0x7777);
        assert_eq!(header.rcode, wire::RCODE_FORMERR);
    }

    #[test]
    fn test_handle_packet_drops_runt_datagram() {
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        let proxy = DnsProxy::new(
            DnsProxyConfig::default(),
            Blocklist::new(),
            Arc::new(NoopPidResolver),
        )
        .with_event_handler(move |_| {
            counter_clone.fetch_add(1, Ordering::SeqCst);
        });

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client_sock
            .set_read_timeout(Some(Duration::from_millis(200)))
            .expect("set read timeout");
        let client_addr = client_sock.local_addr().unwrap();

        let err = proxy
            .handle_packet(&proxy_sock, &[0x12, 0x34, 0x56], client_addr)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        assert_eq!(counter.load(Ordering::SeqCst), 0);

        let mut buf = [0u8; 512];
        let recv_err = client_sock.recv(&mut buf).unwrap_err();
        assert!(
            recv_err.kind() == std::io::ErrorKind::WouldBlock
                || recv_err.kind() == std::io::ErrorKind::TimedOut,
            "expected WouldBlock or TimedOut, got {:?}",
            recv_err
        );
    }

    #[test]
    fn test_run_with_shutdown_serves_and_stops() {
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("shutdown-test.org");

        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedNxDomain,
            ..Default::default()
        };
        let proxy = Arc::new(DnsProxy::new(config, blocklist, Arc::new(NoopPidResolver)));

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let proxy_sock_clone = proxy_sock.try_clone().expect("clone proxy socket");
        let proxy_addr = proxy_sock.local_addr().unwrap();

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let proxy_clone = Arc::clone(&proxy);

        let handle = std::thread::spawn(move || {
            proxy_clone.run_with_shutdown(&proxy_sock_clone, &shutdown_clone)
        });

        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");

        let query = wire::build_query(0x4321, "shutdown-test.org", proto::QTYPE_A, true);
        client_sock
            .send_to(&query, proxy_addr)
            .expect("send query to proxy");

        let mut buf = [0u8; 512];
        let (amt, _) = client_sock.recv_from(&mut buf).expect("client recv response");
        let hdr = wire::parse_header(&buf[..amt]).expect("parse response header");
        assert_eq!(hdr.id, 0x4321);
        assert_eq!(hdr.rcode, wire::RCODE_NXDOMAIN);

        let shutdown_start = Instant::now();
        shutdown.store(true, Ordering::SeqCst);
        let res = handle.join().expect("join proxy thread");
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(2),
            "shutdown took {:?}, expected < 2s",
            shutdown_start.elapsed()
        );
        assert!(res.is_ok(), "run_with_shutdown failed: {:?}", res);
    }

    #[test]
    fn test_forward_to_upstream_ipv6() {
        let upstream_sock = UdpSocket::bind("[::1]:0").expect("bind ipv6 mock upstream");
        upstream_sock
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");
        let upstream_addr = upstream_sock.local_addr().unwrap();

        let config = DnsProxyConfig {
            upstream_addr,
            timeout_ms: 2000,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver));

        let upstream_handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (amt, from) = upstream_sock.recv_from(&mut buf).expect("upstream recv");
            buf[2] |= 0x80; // set QR bit
            upstream_sock.send_to(&buf[..amt], from).expect("upstream send");
        });

        let query = wire::build_query(0xAAAA, "ipv6.test", proto::QTYPE_AAAA, true);
        let resp = proxy
            .forward_to_upstream(&query)
            .expect("forward_to_upstream succeeds");

        upstream_handle.join().expect("upstream thread join");

        let hdr = wire::parse_header(&resp).expect("parse response header");
        assert_eq!(hdr.id, 0xAAAA);
        assert!(wire::is_response(&resp));
    }

    #[test]
    fn test_handle_packet_refreshes_attribution() {
        struct RefreshResolver {
            call_count: AtomicUsize,
        }

        impl PidResolver for RefreshResolver {
            fn resolve_pid(&self, _protocol: u8, _client_port: u16) -> Option<u32> {
                if self.call_count.fetch_add(1, Ordering::SeqCst) == 0 {
                    None
                } else {
                    Some(7777)
                }
            }

            fn resolve_comm(&self, pid: u32) -> Option<String> {
                if pid == 7777 {
                    Some("refreshed".to_string())
                } else {
                    None
                }
            }
        }

        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("blocked-refresh.test");

        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedNxDomain,
            ..Default::default()
        };
        let resolver = Arc::new(RefreshResolver {
            call_count: AtomicUsize::new(0),
        });
        let proxy = DnsProxy::new(config, blocklist, resolver);

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let client_sock = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        let client_addr = client_sock.local_addr().unwrap();

        let query = wire::build_query(0x7777, "blocked-refresh.test", proto::QTYPE_A, true);
        let event = proxy
            .handle_packet(&proxy_sock, &query, client_addr)
            .expect("handle_packet succeeds");

        assert_eq!(event.client_pid, Some(7777));
        assert_eq!(event.client_comm.as_deref(), Some("refreshed"));
    }

    #[test]
    fn test_pid_resolver_default_resolve_comm() {
        let resolver = NoopPidResolver;
        assert_eq!(resolver.resolve_comm(1234), None);
    }

    #[test]
    fn test_arc_pid_resolver_resolve_pid() {
        let resolver: Arc<dyn PidResolver> = Arc::new(TestPidResolver {
            pid: 4242,
            comm: "target_comm".into(),
        });
        assert_eq!(resolver.resolve_pid(17, 5353), Some(4242));
        assert_eq!(resolver.resolve_udp_pid(5353), Some(4242));
    }

    #[test]
    fn test_dns_proxy_config_getter() {
        let config = DnsProxyConfig {
            listen_addr: "127.0.0.1:15353".parse().unwrap(),
            upstream_addr: "9.9.9.9:53".parse().unwrap(),
            action_for_blocked: DnsAction::BlockedNxDomain,
            timeout_ms: 1234,
            workers: 3,
        };
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver));
        assert_eq!(proxy.config().upstream_addr, "9.9.9.9:53".parse().unwrap());
        assert_eq!(proxy.config().timeout_ms, 1234);
        assert_eq!(proxy.config().workers, 3);
    }

    #[test]
    fn test_dns_proxy_blocklist_getter() {
        let mut bl = Blocklist::new();
        bl.insert_domain("evil.com");
        let proxy = DnsProxy::new(DnsProxyConfig::default(), bl, Arc::new(NoopPidResolver));
        assert!(proxy.blocklist().read().unwrap().is_blocked("evil.com"));
        let bl1 = proxy.blocklist();
        let bl2 = proxy.blocklist();
        assert!(Arc::ptr_eq(&bl1, &bl2));
    }

    #[test]
    fn test_handle_packet_exact_header_len() {
        let proxy = DnsProxy::new(
            DnsProxyConfig::default(),
            Blocklist::new(),
            Arc::new(NoopPidResolver),
        );
        let proxy_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        client_sock
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        // 12-byte header with QDCOUNT=0 (query, not response)
        let header_only = [0x55, 0x55, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let res = proxy.handle_packet(&proxy_sock, &header_only, client_addr);
        assert!(res.is_ok(), "12-byte header should not be dropped as runt");

        let mut buf = [0u8; 512];
        let (len, _) = client_sock.recv_from(&mut buf).unwrap();
        assert!(len >= 12);
    }

    #[test]
    fn test_handle_packet_refreshes_comm_when_pid_known() {
        struct CommRefreshResolver {
            comm_calls: AtomicUsize,
        }
        impl PidResolver for CommRefreshResolver {
            fn resolve_pid(&self, _protocol: u8, _client_port: u16) -> Option<u32> {
                Some(8888)
            }
            fn resolve_comm(&self, pid: u32) -> Option<String> {
                if pid == 8888 && self.comm_calls.fetch_add(1, Ordering::SeqCst) > 0 {
                    Some("delayed_comm".to_string())
                } else {
                    None
                }
            }
        }

        let mut blocklist = Blocklist::new();
        blocklist.insert_domain("blocked-refresh-comm.test");
        let config = DnsProxyConfig {
            action_for_blocked: DnsAction::BlockedNxDomain,
            ..Default::default()
        };
        let resolver = Arc::new(CommRefreshResolver {
            comm_calls: AtomicUsize::new(0),
        });
        let proxy = DnsProxy::new(config, blocklist, resolver);

        let proxy_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        let query = wire::build_query(0x8888, "blocked-refresh-comm.test", proto::QTYPE_A, true);
        let event = proxy.handle_packet(&proxy_sock, &query, client_addr).unwrap();
        assert_eq!(event.client_pid, Some(8888));
        assert_eq!(event.client_comm.as_deref(), Some("delayed_comm"));
    }

    #[test]
    fn test_forward_to_upstream_runt_packet() {
        let proxy = DnsProxy::new(
            DnsProxyConfig::default(),
            Blocklist::new(),
            Arc::new(NoopPidResolver),
        );
        let err = proxy.forward_to_upstream(&[1, 2, 3]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_forward_to_upstream_exact_header_len() {
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").expect("bind mock upstream");
        let upstream_addr = upstream_sock.local_addr().unwrap();

        let config = DnsProxyConfig {
            upstream_addr,
            timeout_ms: 1000,
            ..Default::default()
        };
        let proxy = DnsProxy::new(config, Blocklist::new(), Arc::new(NoopPidResolver));

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (len, client) = upstream_sock.recv_from(&mut buf).unwrap();
            assert_eq!(len, 12);
            buf[2] |= 0x80; // set QR bit so it is recognized as a response
            upstream_sock.send_to(&buf[..len], client).unwrap();
        });

        let header_only = [0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let res = proxy.forward_to_upstream(&header_only);
        assert!(res.is_ok(), "forward_to_upstream should allow 12-byte header");
        let resp = res.unwrap();
        assert_eq!(resp.len(), 12);
        handle.join().unwrap();
    }

    #[test]
    fn test_run_with_shutdown_fatal_socket_error() {
        use std::os::unix::io::{FromRawFd, IntoRawFd};

        let proxy = DnsProxy::new(
            DnsProxyConfig::default(),
            Blocklist::new(),
            Arc::new(NoopPidResolver),
        );
        // Create an unconnected TCP listener wrapped in UdpSocket.
        // setsockopt(SO_RCVTIMEO) succeeds on TCP sockets, but recvfrom returns ENOTCONN.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp listener");
        let fd = listener.into_raw_fd();
        let sock = unsafe { UdpSocket::from_raw_fd(fd) };

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);

        // Watchdog thread to prevent infinite loop in mutants where match guard is true or inverted
        let watchdog = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            shutdown_clone.store(true, Ordering::SeqCst);
        });

        let res = proxy.run_with_shutdown(&sock, &shutdown);
        watchdog.join().unwrap();

        assert!(
            res.is_err(),
            "expected run_with_shutdown to return Err on fatal socket error, got {:?}",
            res
        );
        let err = res.unwrap_err();
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::NotConnected,
            "expected NotConnected error, got {:?}",
            err
        );
    }

    fn job(id: u16) -> ForwardJob {
        let client_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let event = DnsEvent {
            client_addr,
            client_pid: None,
            client_comm: None,
            domain: format!("q{id}.example"),
            qtype: proto::QTYPE_A,
            action: DnsAction::Allowed,
            latency_us: 0,
            timestamp_ns: 0,
            answers: Vec::new(),
        };
        ForwardJob { packet: vec![id as u8], client_addr, event }
    }

    #[test]
    fn test_forward_queue_is_bounded_fifo_and_closes_with_leftovers() {
        let q = ForwardQueue::new(2);
        assert!(q.push(job(1)).is_ok());
        assert!(q.push(job(2)).is_ok());
        let rejected = q.push(job(3)).err().expect("third push must be rejected when full");
        assert_eq!(rejected.packet, vec![3]);

        assert_eq!(q.pop().unwrap().packet, vec![1]);
        assert!(q.push(job(4)).is_ok(), "popping frees a slot");

        let rest = q.close();
        assert_eq!(rest.iter().map(|j| j.packet[0]).collect::<Vec<_>>(), vec![2, 4]);
        assert!(q.pop().is_none(), "closed queue yields nothing");
        assert!(q.push(job(5)).is_err(), "closed queue accepts nothing");
    }

    #[test]
    fn test_forward_queue_pop_blocks_until_push_or_close() {
        let q = Arc::new(ForwardQueue::new(4));
        let q2 = Arc::clone(&q);
        let waiter = std::thread::spawn(move || q2.pop().map(|j| j.packet[0]));
        std::thread::sleep(Duration::from_millis(50));
        assert!(q.push(job(7)).is_ok());
        assert_eq!(waiter.join().unwrap(), Some(7));

        let q3 = Arc::clone(&q);
        let waiter = std::thread::spawn(move || q3.pop().map(|j| j.packet[0]));
        std::thread::sleep(Duration::from_millis(50));
        q.close();
        assert_eq!(waiter.join().unwrap(), None);
    }

    /// Starts `run_with_shutdown` against a silent upstream (it receives but never answers).
    /// Returns the proxy address, shutdown flag, captured events, proxy thread and the upstream
    /// socket (kept alive so forwards wait for their timeout instead of failing fast).
    #[allow(clippy::type_complexity)]
    fn start_proxy_with_silent_upstream(
        workers: usize,
        timeout_ms: u64,
        blocked: &str,
    ) -> (
        SocketAddr,
        Arc<AtomicBool>,
        Arc<Mutex<Vec<DnsEvent>>>,
        std::thread::JoinHandle<std::io::Result<()>>,
        UdpSocket,
    ) {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("bind silent upstream");
        let mut blocklist = Blocklist::new();
        blocklist.insert_domain(blocked);
        let config = DnsProxyConfig {
            upstream_addr: upstream.local_addr().unwrap(),
            timeout_ms,
            workers,
            ..Default::default()
        };
        let events: Arc<Mutex<Vec<DnsEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let proxy = Arc::new(
            DnsProxy::new(config, blocklist, Arc::new(NoopPidResolver))
                .with_event_handler(move |e| sink.lock().unwrap().push(e)),
        );
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind proxy socket");
        let addr = sock.local_addr().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (p, s) = (Arc::clone(&proxy), Arc::clone(&shutdown));
        let handle = std::thread::spawn(move || p.run_with_shutdown(&sock, &s));
        (addr, shutdown, events, handle, upstream)
    }

    #[test]
    fn test_blocked_query_is_answered_while_a_forward_waits_on_a_silent_upstream() {
        let (addr, shutdown, _events, handle, _upstream) =
            start_proxy_with_silent_upstream(1, 1500, "blocked.example");
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        // Occupies the only worker for the full 1.5 s upstream timeout.
        client.send_to(&wire::build_query(1, "slow.example", proto::QTYPE_A, true), addr).unwrap();
        std::thread::sleep(Duration::from_millis(100));

        let start = Instant::now();
        client.send_to(&wire::build_query(2, "blocked.example", proto::QTYPE_A, true), addr).unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = client.recv_from(&mut buf).expect("blocked answer");
        let hdr = wire::parse_header(&buf[..n]).unwrap();
        assert_eq!(hdr.id, 2);
        assert_eq!(hdr.rcode, wire::RCODE_NXDOMAIN);
        assert!(
            start.elapsed() < Duration::from_millis(700),
            "blocked query waited {:?} behind a stalled forward",
            start.elapsed()
        );

        shutdown.store(true, Ordering::SeqCst);
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn test_full_queue_sheds_servfail_and_reports_overloaded_events() {
        let (addr, shutdown, events, handle, _upstream) =
            start_proxy_with_silent_upstream(1, 2000, "unused.example");
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_millis(300))).unwrap();

        // 1 in the worker + 16 queued fit; the remaining 13 must be shed.
        let total = 30u16;
        for id in 1..=total {
            let q = wire::build_query(id, &format!("q{id}.example"), proto::QTYPE_A, true);
            client.send_to(&q, addr).unwrap();
        }

        let mut servfails = 0;
        let mut buf = [0u8; 512];
        while let Ok((n, _)) = client.recv_from(&mut buf) {
            if wire::parse_header(&buf[..n]).map(|h| h.rcode) == Ok(wire::RCODE_SERVFAIL) {
                servfails += 1;
            }
        }
        assert!(servfails >= 12, "clients must get an immediate SERVFAIL for shed queries, got {servfails}");
        let shed_now = events
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.action == DnsAction::Overloaded)
            .count();
        assert!(shed_now >= 12, "every shed query must be reported, saw {shed_now}");

        // Shutdown while the worker is still waiting on upstream: the 16 queued queries are
        // shed too (SERVFAIL + event), and the one in flight completes as a normal event.
        shutdown.store(true, Ordering::SeqCst);
        handle.join().unwrap().unwrap();
        let events = events.lock().unwrap();
        let overloaded = events.iter().filter(|e| e.action == DnsAction::Overloaded).count();
        let allowed = events.iter().filter(|e| e.action == DnsAction::Allowed).count();
        assert_eq!(overloaded, usize::from(total) - 1);
        assert_eq!(allowed, 1);
        assert!(events.iter().all(|e| e.domain.starts_with('q')));
    }
}
