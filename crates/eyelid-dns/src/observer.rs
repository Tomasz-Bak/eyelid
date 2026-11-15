//! Passive DNS observer: pairs captured queries with their responses and turns each exchange
//! into one [`DnsEvent`]. Nothing is forwarded, answered or blocked.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eyelid_common::{DnsAction, DnsEvent};

use crate::blocklist::Blocklist;
use crate::capture::PacketSocket;
use crate::packet::{decode_udp, Datagram};
use crate::pid::PidResolver;
use crate::wire;

/// How long a query waits for its response before it is reported as unanswered.
pub const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 5000;

/// Upper bound on queries waiting for a response; the oldest is reported as unanswered first.
pub const MAX_PENDING: usize = 4096;

/// Domain reported for datagrams that are not a parseable DNS message.
const MALFORMED_DOMAIN: &str = "<malformed>";

/// How often kernel drop counters are polled.
const STATS_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    client: SocketAddr,
    server: SocketAddr,
    id: u16,
}

struct Pending {
    domain: String,
    qtype: u16,
    seen_at: Instant,
    timestamp_ns: u64,
}

pub struct Observer<R: PidResolver> {
    pending: HashMap<Key, Pending>,
    /// Keys in arrival order. Entries may be stale (answered already); `seen_at` disambiguates.
    order: VecDeque<(Key, Instant)>,
    blocklist: Arc<RwLock<Blocklist>>,
    resolver: Arc<R>,
    timeout: Duration,
}

impl<R: PidResolver> Observer<R> {
    pub fn new(blocklist: Arc<RwLock<Blocklist>>, resolver: Arc<R>, timeout: Duration) -> Self {
        Self { pending: HashMap::new(), order: VecDeque::new(), blocklist, resolver, timeout }
    }

    /// Number of queries still waiting for a response.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Feeds one captured datagram; returns the events it completes (usually zero or one).
    pub fn on_datagram(&mut self, d: &Datagram<'_>, now: Instant, now_ns: u64) -> Vec<DnsEvent> {
        let mut out = Vec::new();
        let header = match wire::parse_header(d.payload) {
            Ok(h) => h,
            Err(_) => {
                out.push(self.malformed(d, now_ns));
                return out;
            }
        };
        if header.qr {
            self.on_response(d, header.id, header.rcode, now, now_ns, &mut out);
        } else {
            self.on_query(d, header.id, now, now_ns, &mut out);
        }
        out
    }

    fn on_query(&mut self, d: &Datagram<'_>, id: u16, now: Instant, now_ns: u64, out: &mut Vec<DnsEvent>) {
        let question = match wire::parse_query(d.payload) {
            Ok((_, q)) => q,
            Err(_) => {
                out.push(self.malformed(d, now_ns));
                return;
            }
        };
        let key = Key { client: d.src, server: d.dst, id };
        // A retransmission keeps the first sighting so latency covers the whole wait.
        if self.pending.contains_key(&key) {
            return;
        }
        while self.pending.len() >= MAX_PENDING {
            match self.pop_oldest() {
                Some(ev) => out.push(ev),
                None => break,
            }
        }
        self.order.push_back((key.clone(), now));
        self.pending.insert(
            key,
            Pending { domain: question.domain, qtype: question.qtype, seen_at: now, timestamp_ns: now_ns },
        );
    }

    fn on_response(&mut self, d: &Datagram<'_>, id: u16, rcode: u8, now: Instant, now_ns: u64, out: &mut Vec<DnsEvent>) {
        let key = Key { client: d.dst, server: d.src, id };
        let answers = wire::parse_answer_addrs(d.payload);
        let latency = |seen: Instant| now.saturating_duration_since(seen).as_micros() as u64;
        match self.pending.remove(&key) {
            Some(p) => out.push(self.finish(key.client, key.server, p.domain, p.qtype, Some(rcode), latency(p.seen_at), p.timestamp_ns, answers)),
            None => {
                // Query not seen (started before capture, or lost): the response repeats the
                // question, so it still yields a useful event. Latency is unknown.
                if let Ok(q) = wire::parse_question(d.payload, wire::DNS_HEADER_LEN) {
                    out.push(self.finish(key.client, key.server, q.domain, q.qtype, Some(rcode), 0, now_ns, answers));
                }
            }
        }
    }

    /// Reports queries that have waited longer than the response timeout.
    pub fn expire(&mut self, now: Instant) -> Vec<DnsEvent> {
        let mut out = Vec::new();
        while let Some((_, seen)) = self.order.front() {
            if now.saturating_duration_since(*seen) < self.timeout {
                break;
            }
            if let Some((key, seen)) = self.order.pop_front() {
                out.extend(self.unanswered(&key, seen));
            }
        }
        out
    }

    /// Reports every query still waiting (used at shutdown).
    pub fn drain(&mut self) -> Vec<DnsEvent> {
        let mut out = Vec::new();
        while let Some(ev) = self.pop_oldest() {
            out.push(ev);
        }
        out
    }

    /// Pops the oldest live pending query as an unanswered event, discarding stale order entries.
    fn pop_oldest(&mut self) -> Option<DnsEvent> {
        while let Some((key, seen)) = self.order.pop_front() {
            if let Some(ev) = self.unanswered(&key, seen) {
                return Some(ev);
            }
        }
        None
    }

    /// Removes the pending query for `key` if it is still the one first seen at `seen` (an
    /// answered query leaves a stale order entry behind) and reports it as unanswered.
    fn unanswered(&mut self, key: &Key, seen: Instant) -> Option<DnsEvent> {
        if self.pending.get(key)?.seen_at != seen {
            return None;
        }
        let p = self.pending.remove(key)?;
        Some(self.finish(key.client, key.server, p.domain, p.qtype, None, 0, p.timestamp_ns, Vec::new()))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        client: SocketAddr,
        server: SocketAddr,
        domain: String,
        qtype: u16,
        rcode: Option<u8>,
        latency_us: u64,
        timestamp_ns: u64,
        answers: Vec<std::net::IpAddr>,
    ) -> DnsEvent {
        let listed = self.blocklist.read().map(|b| b.is_blocked(&domain)).unwrap_or(false);
        let client_pid = self.resolver.resolve_udp_pid(client.port());
        let client_comm = client_pid.and_then(|pid| self.resolver.resolve_comm(pid));
        DnsEvent {
            client_addr: client,
            server_addr: Some(server),
            client_pid,
            client_comm,
            domain,
            qtype,
            action: if listed { DnsAction::Listed } else { DnsAction::Observed },
            rcode,
            latency_us,
            timestamp_ns,
            answers,
        }
    }

    fn malformed(&self, d: &Datagram<'_>, now_ns: u64) -> DnsEvent {
        // The side talking to port 53 is the client; a datagram from port 53 is the reply.
        let (client, server) = if d.src.port() == crate::capture::DNS_PORT && d.dst.port() != crate::capture::DNS_PORT {
            (d.dst, d.src)
        } else {
            (d.src, d.dst)
        };
        DnsEvent {
            client_addr: client,
            server_addr: Some(server),
            client_pid: self.resolver.resolve_udp_pid(client.port()),
            client_comm: None,
            domain: MALFORMED_DOMAIN.to_string(),
            qtype: 0,
            action: DnsAction::Malformed,
            rcode: None,
            latency_us: 0,
            timestamp_ns: now_ns,
            answers: Vec::new(),
        }
    }
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

fn wait_readable(fd: RawFd, timeout_ms: i32) {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // Interrupted or failed polls just fall through to a read attempt.
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
}

/// Capture loop: reads packets until `shutdown` is set, emitting finished events through `emit`
/// and kernel packet-drop counts through `on_loss`. Returns on a fatal socket error.
pub fn run<R: PidResolver>(
    socket: &PacketSocket,
    observer: &mut Observer<R>,
    shutdown: &AtomicBool,
    mut emit: impl FnMut(DnsEvent),
    mut on_loss: impl FnMut(u32),
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut last_stats = Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        wait_readable(socket.as_raw_fd(), 100);
        while let Some(c) = socket.recv(&mut buf)? {
            if let Some(d) = decode_udp(&buf[..c.len]) {
                for ev in observer.on_datagram(&d, Instant::now(), now_ns()) {
                    emit(ev);
                }
            }
        }
        let now = Instant::now();
        for ev in observer.expire(now) {
            emit(ev);
        }
        if now.duration_since(last_stats) >= STATS_INTERVAL {
            last_stats = now;
            let drops = socket.take_drops()?;
            if drops > 0 {
                on_loss(drops);
            }
        }
    }
    for ev in observer.drain() {
        emit(ev);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pid::NoopPidResolver;
    use std::net::IpAddr;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn observer(list: &[&str]) -> Observer<NoopPidResolver> {
        let mut b = Blocklist::new();
        for d in list {
            b.insert_domain(d);
        }
        Observer::new(Arc::new(RwLock::new(b)), Arc::new(NoopPidResolver), Duration::from_secs(5))
    }

    fn dg<'a>(src: &str, dst: &str, payload: &'a [u8]) -> Datagram<'a> {
        Datagram { src: sa(src), dst: sa(dst), payload }
    }

    /// Minimal response: copies the query, sets QR and `rcode`, and appends one A answer if given.
    fn response(query: &[u8], rcode: u8, a: Option<[u8; 4]>) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80;
        r[3] = (r[3] & 0xf0) | rcode;
        if let Some(ip) = a {
            r[6..8].copy_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&wire::QNAME_PTR);
            r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            r.extend_from_slice(&ip);
        }
        r
    }

    const CLIENT: &str = "10.0.0.2:40000";
    const SERVER: &str = "10.0.0.1:53";

    #[test]
    fn test_query_and_response_pair_into_one_event_with_latency_rcode_and_answers() {
        let mut o = observer(&[]);
        let q = wire::build_query(0x1234, "Example.COM", 1, true);
        let r = response(&q, 0, Some([93, 184, 216, 34]));
        let t0 = Instant::now();

        assert!(o.on_datagram(&dg(CLIENT, SERVER, &q), t0, 1_000).is_empty());
        assert_eq!(o.pending_len(), 1);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &r), t0 + Duration::from_micros(2500), 9_000);

        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.domain, "example.com");
        assert_eq!(e.qtype, 1);
        assert_eq!(e.client_addr, sa(CLIENT));
        assert_eq!(e.server_addr, Some(sa(SERVER)));
        assert_eq!(e.rcode, Some(0));
        assert_eq!(e.latency_us, 2500);
        assert_eq!(e.timestamp_ns, 1_000, "timestamp is the query time, not the response time");
        assert_eq!(e.answers, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(e.action, DnsAction::Observed);
        assert_eq!(o.pending_len(), 0);
    }

    #[test]
    fn test_response_pairs_only_with_matching_id_client_and_server() {
        let mut o = observer(&[]);
        let q = wire::build_query(7, "a.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);

        let mut wrong_id = response(&q, 0, None);
        wrong_id[1] ^= 1;
        // Different id, different server and different client port each leave the query pending
        // (and yield an event from the response's own question, with unknown latency).
        for (src, dst, payload) in [
            (SERVER, CLIENT, wrong_id),
            ("10.0.0.9:53", CLIENT, response(&q, 0, None)),
            (SERVER, "10.0.0.2:40001", response(&q, 0, None)),
        ] {
            let evs = o.on_datagram(&dg(src, dst, &payload), t, 2);
            assert_eq!(evs.len(), 1);
            assert_eq!(evs[0].latency_us, 0);
            assert_eq!(o.pending_len(), 1, "original query must still be waiting");
        }
    }

    #[test]
    fn test_unsolicited_response_yields_event_from_its_question() {
        let mut o = observer(&[]);
        let q = wire::build_query(9, "late.test", 28, true);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 3, None)), Instant::now(), 5);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].domain, "late.test");
        assert_eq!(evs[0].qtype, 28);
        assert_eq!(evs[0].rcode, Some(3));
        assert_eq!(evs[0].client_addr, sa(CLIENT));
        assert_eq!(evs[0].server_addr, Some(sa(SERVER)));
        assert_eq!(evs[0].latency_us, 0);
    }

    #[test]
    fn test_unanswered_query_expires_after_timeout_with_no_rcode() {
        let mut o = observer(&[]);
        let q = wire::build_query(1, "dead.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 77);

        assert!(o.expire(t + Duration::from_millis(4999)).is_empty(), "not yet due");
        let evs = o.expire(t + Duration::from_secs(5));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].domain, "dead.test");
        assert_eq!(evs[0].rcode, None);
        assert_eq!(evs[0].latency_us, 0);
        assert_eq!(evs[0].timestamp_ns, 77);
        assert_eq!(o.pending_len(), 0);
        assert!(o.expire(t + Duration::from_secs(60)).is_empty(), "reported once");
    }

    #[test]
    fn test_answered_query_is_not_reported_again_by_expiry() {
        let mut o = observer(&[]);
        let q = wire::build_query(1, "ok.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        assert_eq!(o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2).len(), 1);
        assert!(o.expire(t + Duration::from_secs(60)).is_empty());
    }

    #[test]
    fn test_reused_id_after_answer_is_a_new_exchange() {
        let mut o = observer(&[]);
        let q = wire::build_query(1, "ok.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2);
        // Same key again, later: the stale entry for the first exchange must not expire it early.
        let t2 = t + Duration::from_secs(4);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t2, 3);
        assert!(o.expire(t + Duration::from_secs(6)).is_empty(), "second query is only 2s old");
        assert_eq!(o.expire(t2 + Duration::from_secs(5)).len(), 1);
    }

    #[test]
    fn test_retransmission_keeps_first_sighting_for_latency() {
        let mut o = observer(&[]);
        let q = wire::build_query(3, "slow.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t + Duration::from_secs(1), 2);
        assert_eq!(o.pending_len(), 1);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t + Duration::from_secs(2), 3);
        assert_eq!(evs[0].latency_us, 2_000_000);
    }

    #[test]
    fn test_listed_domains_and_subdomains_are_tagged_but_still_reported() {
        let mut o = observer(&["tracker.test"]);
        let t = Instant::now();
        for (id, name, listed) in [(1u16, "tracker.test", true), (2, "ok.test", false), (3, "tracker.test.evil", false)] {
            let q = wire::build_query(id, name, 1, true);
            o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
            let evs = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2);
            assert_eq!(evs[0].action.is_listed(), listed, "{name}");
        }
    }

    #[test]
    fn test_malformed_datagrams_are_reported_with_client_side_inferred() {
        let mut o = observer(&[]);
        let t = Instant::now();
        let evs = o.on_datagram(&dg(CLIENT, SERVER, b"junk"), t, 1);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].action, DnsAction::Malformed);
        assert_eq!(evs[0].domain, MALFORMED_DOMAIN);
        assert_eq!(evs[0].client_addr, sa(CLIENT));

        // Garbage coming back from port 53: the other end is the client.
        let evs = o.on_datagram(&dg(SERVER, CLIENT, b"junk"), t, 2);
        assert_eq!(evs[0].client_addr, sa(CLIENT));
        assert_eq!(evs[0].server_addr, Some(sa(SERVER)));

        // Valid header, query with a broken question section.
        let mut q = wire::build_query(1, "a.test", 1, true);
        q.truncate(wire::DNS_HEADER_LEN + 2);
        let evs = o.on_datagram(&dg(CLIENT, SERVER, &q), t, 3);
        assert_eq!(evs[0].action, DnsAction::Malformed);
        assert_eq!(o.pending_len(), 0);
    }

    #[test]
    fn test_pending_table_is_bounded_and_evicted_queries_are_reported() {
        let mut o = observer(&[]);
        let t = Instant::now();
        let mut evicted = Vec::new();
        for i in 0..(MAX_PENDING + 3) {
            let src = format!("10.0.0.2:{}", 1000 + i);
            let q = wire::build_query(1, &format!("n{i}.test"), 1, true);
            evicted.extend(o.on_datagram(&dg(&src, SERVER, &q), t + Duration::from_micros(i as u64), 1));
        }
        assert_eq!(o.pending_len(), MAX_PENDING);
        let names: Vec<_> = evicted.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(names, ["n0.test", "n1.test", "n2.test"], "oldest first");
        assert!(evicted.iter().all(|e| e.rcode.is_none()));
    }

    #[test]
    fn test_drain_reports_all_pending_oldest_first() {
        let mut o = observer(&[]);
        let t = Instant::now();
        for (i, name) in ["a.test", "b.test"].into_iter().enumerate() {
            let q = wire::build_query(i as u16, name, 1, true);
            o.on_datagram(&dg(CLIENT, SERVER, &q), t + Duration::from_millis(i as u64), 1);
        }
        let names: Vec<_> = o.drain().into_iter().map(|e| e.domain).collect();
        assert_eq!(names, ["a.test", "b.test"]);
        assert!(o.drain().is_empty());
    }

    #[test]
    fn test_events_are_attributed_by_client_port() {
        struct ByPort;
        impl PidResolver for ByPort {
            fn resolve_pid(&self, _p: u8, port: u16) -> Option<u32> {
                (port == 40000).then_some(4321)
            }
            fn resolve_comm(&self, pid: u32) -> Option<String> {
                (pid == 4321).then(|| "dig".to_string())
            }
        }
        let mut o = Observer::new(Arc::new(RwLock::new(Blocklist::new())), Arc::new(ByPort), Duration::from_secs(5));
        let t = Instant::now();
        let q = wire::build_query(1, "a.test", 1, true);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        let e = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2).remove(0);
        assert_eq!((e.client_pid, e.client_comm.as_deref()), (Some(4321), Some("dig")));

        let q2 = wire::build_query(2, "b.test", 1, true);
        o.on_datagram(&dg("10.0.0.2:40001", SERVER, &q2), t, 3);
        let e = o.on_datagram(&dg(SERVER, "10.0.0.2:40001", &response(&q2, 0, None)), t, 4).remove(0);
        assert_eq!((e.client_pid, e.client_comm), (None, None));
    }
}
