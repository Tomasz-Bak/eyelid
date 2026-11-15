//! Passive DNS observer: pairs captured queries with their responses and turns each exchange
//! into one [`DnsEvent`]. Nothing is forwarded, answered or blocked.

use std::collections::{HashMap, VecDeque};
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use eyelid_common::{DnsAction, DnsEvent};

use crate::blocklist::Blocklist;
use crate::capture::PacketSocket;
use crate::packet::{decode_udp, Datagram};
use crate::pid::PidResolver;
use crate::wire::{self, DnsHeader};

/// How long a query waits for its response before it is reported as unanswered.
pub const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 5000;

/// Upper bound on queries waiting for a response; the oldest is reported as unanswered first.
pub const MAX_PENDING: usize = 4096;

/// How long an event whose client process is not known yet may wait for the socket table to
/// learn the socket (the tap thread can lag behind the packet capture).
pub const ATTRIBUTION_GRACE_MS: u64 = 250;

/// Domain reported for datagrams that are not a parseable DNS message.
const MALFORMED_DOMAIN: &str = "<malformed>";

/// How often kernel drop counters are polled.
const STATS_INTERVAL: Duration = Duration::from_secs(5);

/// A query with the same (server, id, name, type) as one already waiting, seen this soon after
/// it, is taken to be a NAT/bridge copy of the same packet rather than a new query.
const NAT_COPY_WINDOW: Duration = Duration::from_secs(2);

/// At most one malformed event per (client, server) flow in this interval; the rest are counted.
const MALFORMED_INTERVAL: Duration = Duration::from_secs(60);

/// The malformed-flow table is cleared when it reaches this many flows.
const MALFORMED_MAX_FLOWS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    client: SocketAddr,
    server: SocketAddr,
    id: u16,
}

/// What a query asks, independent of who asks: the same question seen with different client
/// addresses is the same packet after NAT.
#[derive(Debug, PartialEq, Eq, Hash)]
struct QuestionKey {
    server: SocketAddr,
    id: u16,
    domain: String,
    qtype: u16,
}

struct Pending {
    question: QuestionKey,
    seen_at: Instant,
    timestamp_ns: u64,
    /// Client addresses of NAT/bridge copies of this query seen within `NAT_COPY_WINDOW`: the
    /// only other destinations a response to it may legitimately carry.
    aliases: Vec<SocketAddr>,
}

/// Bound on `Pending::aliases`: one per hop between the client and the uplink is plenty.
const MAX_ALIASES: usize = 4;

/// Everything an event is built from.
struct Exchange {
    client: SocketAddr,
    server: SocketAddr,
    domain: String,
    qtype: u16,
    rcode: Option<u8>,
    latency_us: u64,
    timestamp_ns: u64,
    answers: Vec<IpAddr>,
    truncated: bool,
    unsolicited: bool,
}

/// How a response relates to the queries seen so far.
enum Match {
    /// Pairs with `pending`, stored under `key`. `alias` is the response's own key when it
    /// differs from the query's (NAT).
    Paired { key: Key, alias: Option<Key>, pending: Pending },
    /// Another copy of a response already handled.
    Duplicate,
    /// No query seen for this question.
    Unsolicited(QuestionKey),
    /// The response repeats no parseable question.
    Unusable,
}

pub struct Observer<R: PidResolver> {
    pending: HashMap<Key, Pending>,
    /// Keys in arrival order. Entries may be stale (answered already); `seen_at` disambiguates.
    order: VecDeque<(Key, Instant)>,
    /// Pending queries by question; kept in lockstep with `pending` by `remove_pending`.
    by_question: HashMap<QuestionKey, Key>,
    /// Keys of exchanges completed within the last `timeout`: later copies are duplicates.
    /// The flag is false for unsolicited responses: those only suppress later copies of the
    /// same response, never a genuine query reusing the key.
    recent: HashMap<Key, (Instant, bool)>,
    recent_order: VecDeque<(Key, Instant)>,
    /// Events waiting for the socket table to learn their client, with their deadline.
    parked: VecDeque<(DnsEvent, Instant)>,
    /// Domain/answers of exchanges paired since the last `take_fresh_answers`.
    fresh_answers: Vec<(String, Vec<IpAddr>, u64)>,
    malformed_last: HashMap<(SocketAddr, SocketAddr), Instant>,
    malformed_suppressed: u64,
    blocklist: Arc<RwLock<Blocklist>>,
    resolver: Arc<R>,
    timeout: Duration,
    attribution_grace: Duration,
}

impl<R: PidResolver> Observer<R> {
    pub fn new(
        blocklist: Arc<RwLock<Blocklist>>,
        resolver: Arc<R>,
        timeout: Duration,
        attribution_grace: Duration,
    ) -> Self {
        Self {
            pending: HashMap::new(),
            order: VecDeque::new(),
            by_question: HashMap::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
            parked: VecDeque::new(),
            fresh_answers: Vec::new(),
            malformed_last: HashMap::new(),
            malformed_suppressed: 0,
            blocklist,
            resolver,
            timeout,
            attribution_grace,
        }
    }

    /// Number of queries still waiting for a response.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Number of events held back until their client process is known (or their grace ends).
    pub fn parked_len(&self) -> usize {
        self.parked.len()
    }

    /// Domain, answers and query time of every exchange paired since the last call. Only
    /// responses that matched a query seen on the wire are included, so a forged or stray
    /// response cannot feed the IP-to-domain cache.
    pub fn take_fresh_answers(&mut self) -> Vec<(String, Vec<IpAddr>, u64)> {
        mem::take(&mut self.fresh_answers)
    }

    /// Malformed datagrams withheld by the rate limit since the last call.
    pub fn take_malformed_suppressed(&mut self) -> u64 {
        mem::take(&mut self.malformed_suppressed)
    }

    /// Feeds one captured datagram; returns the events it completes (usually zero or one).
    /// `now_ns` is the packet's capture time (nanoseconds since the epoch); `now` only orders
    /// and expires entries.
    pub fn on_datagram(&mut self, d: &Datagram<'_>, now: Instant, now_ns: u64) -> Vec<DnsEvent> {
        let mut out = Vec::new();
        let header = match wire::parse_header(d.payload) {
            Ok(h) => h,
            Err(_) => {
                out.extend(self.malformed(d, now, now_ns));
                return out;
            }
        };
        if header.qr {
            self.on_response(d, &header, now, now_ns, &mut out);
        } else {
            self.on_query(d, header.id, now, now_ns, &mut out);
        }
        out
    }

    fn on_query(&mut self, d: &Datagram<'_>, id: u16, now: Instant, now_ns: u64, out: &mut Vec<DnsEvent>) {
        let question = match wire::parse_query(d.payload) {
            Ok((_, q)) => q,
            Err(_) => {
                out.extend(self.malformed(d, now, now_ns));
                return;
            }
        };
        let key = Key { client: d.src, server: d.dst, id };
        // A retransmission keeps the first sighting so latency covers the whole wait; a copy of
        // an answered query is a duplicate capture of the same packet.
        if self.pending.contains_key(&key) || self.is_recent(&key, now, true) {
            return;
        }
        let question = QuestionKey { server: d.dst, id, domain: question.domain, qtype: question.qtype };
        // The same question moments after another client's: NAT/bridge copy of one query. Its
        // client address is remembered so the NAT'd response can be paired (and only that one).
        if let Some(original) = self.by_question.get(&question) {
            if let Some(p) = self.pending.get_mut(original) {
                if now.saturating_duration_since(p.seen_at) < NAT_COPY_WINDOW {
                    if p.aliases.len() < MAX_ALIASES && !p.aliases.contains(&d.src) {
                        p.aliases.push(d.src);
                    }
                    return;
                }
            }
        }
        while self.pending.len() >= MAX_PENDING {
            if !self.pop_oldest(now, out) {
                break;
            }
        }
        self.order.push_back((key.clone(), now));
        self.by_question.insert(QuestionKey { domain: question.domain.clone(), ..question }, key.clone());
        self.pending.insert(key, Pending { question, seen_at: now, timestamp_ns: now_ns, aliases: Vec::new() });
    }

    fn on_response(&mut self, d: &Datagram<'_>, header: &DnsHeader, now: Instant, now_ns: u64, out: &mut Vec<DnsEvent>) {
        let answers = wire::parse_answer_addrs(d.payload);
        let (client, server, domain, qtype, latency_us, timestamp_ns, unsolicited) = match self.match_response(d, header.id, now) {
            Match::Paired { key, alias, pending } => {
                self.remember(key.clone(), now, true);
                if let Some(alias) = alias {
                    self.remember(alias, now, true);
                }
                if !answers.is_empty() {
                    self.fresh_answers.push((pending.question.domain.clone(), answers.clone(), pending.timestamp_ns));
                }
                let QuestionKey { domain, qtype, .. } = pending.question;
                let latency_us = now_ns.saturating_sub(pending.timestamp_ns) / 1000;
                (key.client, key.server, domain, qtype, latency_us, pending.timestamp_ns, false)
            }
            // Query not seen (started before capture, lost, or forged): the response repeats the
            // question, so it still yields an event. Latency is unknown.
            Match::Unsolicited(q) => (d.dst, d.src, q.domain, q.qtype, 0, now_ns, true),
            Match::Duplicate | Match::Unusable => return,
        };
        out.extend(self.finish(
            Exchange {
                client,
                server,
                domain,
                qtype,
                rcode: Some(header.rcode),
                latency_us,
                timestamp_ns,
                answers,
                truncated: header.tc,
                unsolicited,
            },
            now,
        ));
    }

    /// Finds the query a response answers: the exact (client, server, id) one, else, for a copy
    /// seen after NAT, the pending query with the same (server, id, name, type).
    fn match_response(&mut self, d: &Datagram<'_>, id: u16, now: Instant) -> Match {
        let key = Key { client: d.dst, server: d.src, id };
        if let Some(pending) = self.remove_pending(&key) {
            return Match::Paired { key, alias: None, pending };
        }
        if self.is_recent(&key, now, false) {
            return Match::Duplicate;
        }
        let Ok(q) = wire::parse_question(d.payload, wire::DNS_HEADER_LEN) else {
            return Match::Unusable;
        };
        let question = QuestionKey { server: d.src, id, domain: q.domain, qtype: q.qtype };
        // Only a response addressed to a recorded NAT copy of the query pairs here: matching on
        // (server, id, name, type) alone would let an off-path host guess the 16-bit id.
        let original = self
            .by_question
            .get(&question)
            .filter(|k| self.pending.get(*k).is_some_and(|p| p.aliases.contains(&d.dst)))
            .cloned();
        if let Some(original) = original {
            if let Some(pending) = self.remove_pending(&original) {
                return Match::Paired { key: original, alias: Some(key), pending };
            }
        }
        self.remember(key, now, false);
        Match::Unsolicited(question)
    }

    /// Removes a pending query and its `by_question` entry.
    fn remove_pending(&mut self, key: &Key) -> Option<Pending> {
        let pending = self.pending.remove(key)?;
        if self.by_question.get(&pending.question) == Some(key) {
            self.by_question.remove(&pending.question);
        }
        Some(pending)
    }

    /// Whether `key` completed an exchange less than `timeout` ago.
    /// With `solicited_only`, entries left by unsolicited responses do not count.
    fn is_recent(&self, key: &Key, now: Instant, solicited_only: bool) -> bool {
        self.recent
            .get(key)
            .is_some_and(|(at, solicited)| (*solicited || !solicited_only) && now.saturating_duration_since(*at) < self.timeout)
    }

    fn remember(&mut self, key: Key, now: Instant, solicited: bool) {
        while self.recent_order.len() >= 4 * MAX_PENDING {
            self.pop_recent();
        }
        self.recent_order.push_back((key.clone(), now));
        self.recent.insert(key, (now, solicited));
    }

    /// Drops the oldest `recent_order` entry (and its map entry unless it was refreshed since).
    fn pop_recent(&mut self) {
        if let Some((key, at)) = self.recent_order.pop_front() {
            if self.recent.get(&key).is_some_and(|(t, _)| *t == at) {
                self.recent.remove(&key);
            }
        }
    }

    /// Reports queries that have waited longer than the response timeout, and releases parked
    /// events whose client is now known or whose grace has run out.
    pub fn expire(&mut self, now: Instant) -> Vec<DnsEvent> {
        let mut out = Vec::new();
        for (mut ev, deadline) in mem::take(&mut self.parked) {
            if self.attribute(&mut ev) || now >= deadline {
                out.push(ev);
            } else {
                self.parked.push_back((ev, deadline));
            }
        }
        while let Some((_, seen)) = self.order.front() {
            if now.saturating_duration_since(*seen) < self.timeout {
                break;
            }
            if let Some((key, seen)) = self.order.pop_front() {
                self.unanswered(&key, seen, now, &mut out);
            }
        }
        while let Some((_, at)) = self.recent_order.front() {
            if now.saturating_duration_since(*at) < self.timeout {
                break;
            }
            self.pop_recent();
        }
        out
    }

    /// Reports every query and parked event still waiting (used at shutdown).
    pub fn drain(&mut self) -> Vec<DnsEvent> {
        let now = Instant::now();
        let mut out = Vec::new();
        while self.pop_oldest(now, &mut out) {}
        for (mut ev, _) in mem::take(&mut self.parked) {
            self.attribute(&mut ev);
            out.push(ev);
        }
        out
    }

    /// Reports the oldest live pending query as unanswered, discarding stale order entries.
    /// Returns whether there was one.
    fn pop_oldest(&mut self, now: Instant, out: &mut Vec<DnsEvent>) -> bool {
        while let Some((key, seen)) = self.order.pop_front() {
            if self.unanswered(&key, seen, now, out) {
                return true;
            }
        }
        false
    }

    /// Removes the pending query for `key` if it is still the one first seen at `seen` (an
    /// answered query leaves a stale order entry behind) and reports it as unanswered.
    /// Returns whether it was.
    fn unanswered(&mut self, key: &Key, seen: Instant, now: Instant, out: &mut Vec<DnsEvent>) -> bool {
        if self.pending.get(key).map(|p| p.seen_at) != Some(seen) {
            return false;
        }
        let Some(p) = self.remove_pending(key) else {
            return false;
        };
        let QuestionKey { domain, qtype, .. } = p.question;
        out.extend(self.finish(
            Exchange {
                client: key.client,
                server: key.server,
                domain,
                qtype,
                rcode: None,
                latency_us: 0,
                timestamp_ns: p.timestamp_ns,
                answers: Vec::new(),
                truncated: false,
                unsolicited: false,
            },
            now,
        ));
        true
    }

    /// Fills in the client process if the resolver knows it; returns whether it did.
    fn attribute(&self, ev: &mut DnsEvent) -> bool {
        let Some(server) = ev.server_addr else {
            return false;
        };
        match self.resolver.resolve_udp_client(ev.client_addr.port(), server.ip()) {
            Some((pid, comm)) => {
                ev.client_pid = Some(pid);
                ev.client_comm = comm;
                true
            }
            None => false,
        }
    }

    /// Builds the event; returns `None` when it was parked to wait for attribution instead.
    fn finish(&mut self, x: Exchange, now: Instant) -> Option<DnsEvent> {
        let listed = self.blocklist.read().map(|b| b.is_blocked(&x.domain)).unwrap_or(false);
        let mut ev = DnsEvent {
            client_addr: x.client,
            server_addr: Some(x.server),
            client_pid: None,
            client_comm: None,
            domain: x.domain,
            qtype: x.qtype,
            action: if listed { DnsAction::Listed } else { DnsAction::Observed },
            rcode: x.rcode,
            latency_us: x.latency_us,
            timestamp_ns: x.timestamp_ns,
            answers: x.answers,
            truncated: x.truncated,
            unsolicited: x.unsolicited,
        };
        if !self.attribute(&mut ev) && !self.attribution_grace.is_zero() && self.parked.len() < MAX_PENDING {
            self.parked.push_back((ev, now + self.attribution_grace));
            return None;
        }
        Some(ev)
    }

    /// A malformed-datagram event, unless this flow already produced one recently (non-DNS
    /// traffic on port 53 would otherwise yield one event per packet).
    fn malformed(&mut self, d: &Datagram<'_>, now: Instant, now_ns: u64) -> Option<DnsEvent> {
        // The side talking to port 53 is the client; a datagram from port 53 is the reply.
        let (client, server) = if d.src.port() == crate::capture::DNS_PORT && d.dst.port() != crate::capture::DNS_PORT {
            (d.dst, d.src)
        } else {
            (d.src, d.dst)
        };
        let flow = (client, server);
        if self.malformed_last.get(&flow).is_some_and(|last| now.saturating_duration_since(*last) < MALFORMED_INTERVAL) {
            self.malformed_suppressed += 1;
            return None;
        }
        if self.malformed_last.len() >= MALFORMED_MAX_FLOWS {
            self.malformed_last.clear();
        }
        self.malformed_last.insert(flow, now);
        let mut ev = DnsEvent {
            client_addr: client,
            server_addr: Some(server),
            client_pid: None,
            client_comm: None,
            domain: MALFORMED_DOMAIN.to_string(),
            qtype: 0,
            action: DnsAction::Malformed,
            rcode: None,
            latency_us: 0,
            timestamp_ns: now_ns,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        self.attribute(&mut ev);
        Some(ev)
    }
}

fn wait_readable(fd: RawFd, timeout_ms: i32) {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // Interrupted or failed polls just fall through to a read attempt.
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
}

/// Capture loop: reads packets until `shutdown` is set, emitting finished events through `emit`,
/// the domain and answers of every paired exchange through `on_answers`, and operational
/// notices (kernel packet drops, suppressed malformed datagrams) through `on_notice`.
/// Returns on a fatal socket error.
pub fn run<R: PidResolver>(
    socket: &PacketSocket,
    observer: &mut Observer<R>,
    shutdown: &AtomicBool,
    mut emit: impl FnMut(DnsEvent),
    mut on_answers: impl FnMut(&str, &[IpAddr], u64),
    mut on_notice: impl FnMut(String),
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut last_stats = Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        // Short enough that parked events are released close to their deadline.
        wait_readable(socket.as_raw_fd(), 50);
        while let Some(c) = socket.recv(&mut buf)? {
            if let Some(d) = decode_udp(&buf[..c.len]) {
                for ev in observer.on_datagram(&d, Instant::now(), c.timestamp_ns) {
                    emit(ev);
                }
                for (domain, answers, ts) in observer.take_fresh_answers() {
                    on_answers(&domain, &answers, ts);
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
                on_notice(format!("DNS capture dropped {drops} packets: the observer is not keeping up"));
            }
            let suppressed = observer.take_malformed_suppressed();
            if suppressed > 0 {
                on_notice(format!(
                    "suppressed {suppressed} malformed datagrams on UDP port 53 (non-DNS traffic, e.g. a VPN using port 53)"
                ));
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
    use std::sync::Mutex;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn observer(list: &[&str]) -> Observer<NoopPidResolver> {
        let mut b = Blocklist::new();
        for d in list {
            b.insert_domain(d);
        }
        Observer::new(Arc::new(RwLock::new(b)), Arc::new(NoopPidResolver), Duration::from_secs(5), Duration::ZERO)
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

        assert!(o.on_datagram(&dg(CLIENT, SERVER, &q), t0, 1_000_000).is_empty());
        assert_eq!(o.pending_len(), 1);
        // Latency comes from the packets' capture times, not from when they were processed.
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &r), t0, 3_500_000);

        assert_eq!(evs.len(), 1);
        let e = &evs[0];
        assert_eq!(e.domain, "example.com");
        assert_eq!(e.qtype, 1);
        assert_eq!(e.client_addr, sa(CLIENT));
        assert_eq!(e.server_addr, Some(sa(SERVER)));
        assert_eq!(e.rcode, Some(0));
        assert_eq!(e.latency_us, 2500);
        assert_eq!(e.timestamp_ns, 1_000_000, "timestamp is the query time, not the response time");
        assert_eq!(e.answers, vec!["93.184.216.34".parse::<IpAddr>().unwrap()]);
        assert_eq!(e.action, DnsAction::Observed);
        assert!(!e.truncated && !e.unsolicited);
        assert_eq!(o.pending_len(), 0);
    }

    #[test]
    fn test_response_pairs_only_with_matching_id_and_server() {
        let mut o = observer(&[]);
        let q = wire::build_query(7, "a.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);

        let mut wrong_id = response(&q, 0, None);
        wrong_id[1] ^= 1;
        // A different id or a different server each leave the query pending (and yield an
        // unsolicited event from the response's own question, with unknown latency).
        for (src, payload) in [(SERVER, wrong_id), ("10.0.0.9:53", response(&q, 0, None))] {
            let evs = o.on_datagram(&dg(src, CLIENT, &payload), t, 2);
            assert_eq!(evs.len(), 1);
            assert!(evs[0].unsolicited);
            assert_eq!(evs[0].latency_us, 0);
            assert_eq!(o.pending_len(), 1, "original query must still be waiting");
        }
    }

    #[test]
    fn test_unsolicited_response_yields_flagged_event_from_its_question() {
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
        assert_eq!(evs[0].timestamp_ns, 5);
        assert!(evs[0].unsolicited);
    }

    #[test]
    fn test_truncated_response_is_flagged() {
        let mut o = observer(&[]);
        let q = wire::build_query(4, "big.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        let mut r = response(&q, 0, None);
        r[2] |= 0x02; // TC
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &r), t, 2);
        assert_eq!(evs.len(), 1);
        assert!(evs[0].truncated);
        assert!(!evs[0].unsolicited);
    }

    #[test]
    fn test_only_paired_responses_feed_fresh_answers() {
        let mut o = observer(&[]);
        let t = Instant::now();
        let q = wire::build_query(1, "paired.test", 1, true);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 10);
        o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, Some([10, 0, 0, 9]))), t, 20);
        assert_eq!(
            o.take_fresh_answers(),
            vec![("paired.test".to_string(), vec!["10.0.0.9".parse::<IpAddr>().unwrap()], 10)]
        );
        assert!(o.take_fresh_answers().is_empty(), "taken once");

        // A paired response without addresses and an unsolicited one with addresses add nothing.
        let q2 = wire::build_query(2, "empty.test", 1, true);
        o.on_datagram(&dg(CLIENT, SERVER, &q2), t, 11);
        o.on_datagram(&dg(SERVER, CLIENT, &response(&q2, 3, None)), t, 12);
        let q3 = wire::build_query(3, "forged.test", 1, true);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &response(&q3, 0, Some([6, 6, 6, 6]))), t, 13);
        assert!(evs[0].unsolicited);
        assert!(o.take_fresh_answers().is_empty());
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
        assert!(!evs[0].unsolicited);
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
    fn test_reused_id_after_answer_window_is_a_new_exchange() {
        let mut o = observer(&[]);
        let q = wire::build_query(1, "ok.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2);
        // Same key again once the duplicate window (the timeout) has passed: a new exchange, and
        // the stale entry for the first one must not expire it early.
        let t2 = t + Duration::from_secs(6);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t2, 3);
        assert_eq!(o.pending_len(), 1);
        assert!(o.expire(t + Duration::from_secs(8)).is_empty(), "second query is only 2s old");
        assert_eq!(o.expire(t2 + Duration::from_secs(5)).len(), 1);
    }

    #[test]
    fn test_retransmission_keeps_first_sighting_for_latency() {
        let mut o = observer(&[]);
        let q = wire::build_query(3, "slow.test", 1, true);
        let t = Instant::now();
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1_000);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t + Duration::from_secs(1), 1_000_001_000);
        assert_eq!(o.pending_len(), 1);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t + Duration::from_secs(2), 2_000_001_000);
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

        // Garbage coming back from port 53: the other end is the client (same flow, so only
        // reported once the rate-limit interval has passed).
        let t2 = t + MALFORMED_INTERVAL;
        let evs = o.on_datagram(&dg(SERVER, CLIENT, b"junk"), t2, 2);
        assert_eq!(evs[0].client_addr, sa(CLIENT));
        assert_eq!(evs[0].server_addr, Some(sa(SERVER)));

        // Valid header, query with a broken question section.
        let mut q = wire::build_query(1, "a.test", 1, true);
        q.truncate(wire::DNS_HEADER_LEN + 2);
        let evs = o.on_datagram(&dg(CLIENT, SERVER, &q), t2 + MALFORMED_INTERVAL, 3);
        assert_eq!(evs[0].action, DnsAction::Malformed);
        assert_eq!(o.pending_len(), 0);
    }

    #[test]
    fn test_malformed_flood_on_one_flow_is_rate_limited_and_counted() {
        let mut o = observer(&[]);
        let t = Instant::now();
        let mut events = Vec::new();
        for i in 0..10u64 {
            events.extend(o.on_datagram(&dg(CLIENT, SERVER, b"wireguard"), t + Duration::from_millis(i), i));
        }
        assert_eq!(events.len(), 1);
        assert_eq!(o.take_malformed_suppressed(), 9);
        assert_eq!(o.take_malformed_suppressed(), 0, "taken once");

        // Another flow has its own budget; the first flow is reported again after the interval.
        assert_eq!(o.on_datagram(&dg("10.0.0.3:40000", SERVER, b"wireguard"), t, 11).len(), 1);
        assert_eq!(o.on_datagram(&dg(CLIENT, SERVER, b"wireguard"), t + MALFORMED_INTERVAL, 12).len(), 1);
        assert_eq!(o.take_malformed_suppressed(), 0);
    }

    #[test]
    fn test_malformed_flow_table_is_bounded() {
        let mut o = observer(&[]);
        let t = Instant::now();
        for i in 0..(MALFORMED_MAX_FLOWS + 5) {
            let src = format!("10.1.{}.{}:40000", i / 250, i % 250);
            assert_eq!(o.on_datagram(&dg(&src, SERVER, b"junk"), t, 1).len(), 1);
        }
        assert!(o.malformed_last.len() <= MALFORMED_MAX_FLOWS);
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
        assert_eq!(o.by_question.len(), MAX_PENDING, "question index stays in lockstep");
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
        assert!(o.by_question.is_empty());
    }

    #[test]
    fn test_events_are_attributed_by_client_port_and_server() {
        struct ByPort;
        impl PidResolver for ByPort {
            fn resolve_udp_client(&self, port: u16, server: IpAddr) -> Option<(u32, Option<String>)> {
                (port == 40000 && server == "10.0.0.1".parse::<IpAddr>().unwrap()).then(|| (4321, Some("dig".to_string())))
            }
        }
        let mut o = Observer::new(Arc::new(RwLock::new(Blocklist::new())), Arc::new(ByPort), Duration::from_secs(5), Duration::ZERO);
        let t = Instant::now();
        let q = wire::build_query(1, "a.test", 1, true);
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1);
        let e = o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2).remove(0);
        assert_eq!((e.client_pid, e.client_comm.as_deref()), (Some(4321), Some("dig")));

        let q2 = wire::build_query(2, "b.test", 1, true);
        o.on_datagram(&dg("10.0.0.2:40001", SERVER, &q2), t, 3);
        let e = o.on_datagram(&dg(SERVER, "10.0.0.2:40001", &response(&q2, 0, None)), t, 4).remove(0);
        assert_eq!((e.client_pid, e.client_comm), (None, None), "other port");

        // Same port, but the socket last talked to a different server.
        let q3 = wire::build_query(3, "c.test", 1, true);
        o.on_datagram(&dg(CLIENT, "10.0.0.9:53", &q3), t, 5);
        let e = o.on_datagram(&dg("10.0.0.9:53", CLIENT, &response(&q3, 0, None)), t, 6).remove(0);
        assert_eq!((e.client_pid, e.client_comm), (None, None), "other server");
    }

    /// Resolver that only knows the client once `learn` has been called (the tap thread racing
    /// the packet capture).
    #[derive(Default)]
    struct Lagging(Mutex<bool>);

    impl Lagging {
        fn learn(&self) {
            *self.0.lock().unwrap() = true;
        }
    }

    impl PidResolver for Lagging {
        fn resolve_udp_client(&self, port: u16, _server: IpAddr) -> Option<(u32, Option<String>)> {
            (*self.0.lock().unwrap() && port == 40000).then(|| (77, Some("late".to_string())))
        }
    }

    fn lagging_observer(grace: Duration) -> (Observer<Lagging>, Arc<Lagging>) {
        let resolver = Arc::new(Lagging::default());
        let o = Observer::new(Arc::new(RwLock::new(Blocklist::new())), Arc::clone(&resolver), Duration::from_secs(5), grace);
        (o, resolver)
    }

    fn exchange(o: &mut Observer<Lagging>, t: Instant) -> Vec<DnsEvent> {
        let q = wire::build_query(1, "late.test", 1, true);
        assert!(o.on_datagram(&dg(CLIENT, SERVER, &q), t, 1).is_empty());
        o.on_datagram(&dg(SERVER, CLIENT, &response(&q, 0, None)), t, 2)
    }

    #[test]
    fn test_parked_event_is_released_with_pid_once_the_socket_is_learned() {
        let (mut o, resolver) = lagging_observer(Duration::from_millis(250));
        let t = Instant::now();
        assert!(exchange(&mut o, t).is_empty(), "held back for attribution");
        assert_eq!(o.parked_len(), 1);
        assert_eq!(o.pending_len(), 0);

        assert!(o.expire(t + Duration::from_millis(10)).is_empty(), "still unknown, still within grace");
        assert_eq!(o.parked_len(), 1);

        resolver.learn();
        let evs = o.expire(t + Duration::from_millis(20));
        assert_eq!(evs.len(), 1);
        assert_eq!((evs[0].client_pid, evs[0].client_comm.as_deref()), (Some(77), Some("late")));
        assert_eq!(o.parked_len(), 0);
    }

    #[test]
    fn test_parked_event_is_emitted_unattributed_at_the_deadline() {
        let (mut o, _resolver) = lagging_observer(Duration::from_millis(250));
        let t = Instant::now();
        assert!(exchange(&mut o, t).is_empty());

        assert!(o.expire(t + Duration::from_millis(249)).is_empty());
        let evs = o.expire(t + Duration::from_millis(250));
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].domain, "late.test");
        assert_eq!(evs[0].client_pid, None);
        assert_eq!(o.parked_len(), 0);
    }

    #[test]
    fn test_drain_flushes_parked_events_and_zero_grace_never_parks() {
        let (mut o, resolver) = lagging_observer(Duration::from_secs(10));
        let t = Instant::now();
        assert!(exchange(&mut o, t).is_empty());
        resolver.learn();
        let evs = o.drain();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].client_pid, Some(77), "drain retries attribution once");
        assert_eq!(o.parked_len(), 0);

        let (mut o, _resolver) = lagging_observer(Duration::ZERO);
        let evs = exchange(&mut o, t);
        assert_eq!(evs.len(), 1, "no grace: emitted at once");
        assert_eq!(evs[0].client_pid, None);
        assert_eq!(o.parked_len(), 0);
    }

    #[test]
    fn test_malformed_events_are_never_parked() {
        let (mut o, _resolver) = lagging_observer(Duration::from_secs(10));
        let evs = o.on_datagram(&dg(CLIENT, SERVER, b"junk"), Instant::now(), 1);
        assert_eq!(evs.len(), 1);
        assert_eq!(o.parked_len(), 0);
    }

    #[test]
    fn test_duplicate_copies_of_query_and_response_yield_one_event() {
        let mut o = observer(&[]);
        let q = wire::build_query(0x55, "dup.test", 1, true);
        let r = response(&q, 0, Some([10, 0, 0, 7]));
        let t = Instant::now();

        let mut events = Vec::new();
        // The same packets captured on two interfaces: q q r r, then again q r (late copies).
        for (i, (src, dst, payload)) in [
            (CLIENT, SERVER, &q),
            (CLIENT, SERVER, &q),
            (SERVER, CLIENT, &r),
            (SERVER, CLIENT, &r),
            (CLIENT, SERVER, &q),
            (SERVER, CLIENT, &r),
        ]
        .into_iter()
        .enumerate()
        {
            events.extend(o.on_datagram(&dg(src, dst, payload), t + Duration::from_millis(i as u64), 1_000 * i as u64));
        }
        assert_eq!(events.len(), 1, "got {events:?}");
        assert!(!events[0].unsolicited);
        assert_eq!(o.pending_len(), 0);
        assert_eq!(o.take_fresh_answers().len(), 1, "one exchange feeds the cache once");
    }

    #[test]
    fn test_nat_copy_of_a_container_query_is_merged_into_the_original_client() {
        let mut o = observer(&[]);
        let container = "172.17.0.2:40000";
        let natted = "192.168.1.5:61000";
        let q = wire::build_query(0x77, "nat.test", 1, true);
        let r = response(&q, 0, Some([10, 0, 0, 8]));
        let t = Instant::now();

        let mut events = Vec::new();
        events.extend(o.on_datagram(&dg(container, SERVER, &q), t, 1_000_000));
        events.extend(o.on_datagram(&dg(natted, SERVER, &q), t + Duration::from_millis(1), 1_100_000));
        assert_eq!(o.pending_len(), 1, "NAT copy of the query is not a second query");
        events.extend(o.on_datagram(&dg(SERVER, natted, &r), t + Duration::from_millis(3), 3_000_000));
        events.extend(o.on_datagram(&dg(SERVER, container, &r), t + Duration::from_millis(4), 4_000_000));

        assert_eq!(events.len(), 1, "got {events:?}");
        let e = &events[0];
        assert_eq!(e.client_addr, sa(container));
        assert!(!e.unsolicited);
        assert_eq!(e.latency_us, 2000);
        assert_eq!(e.answers, vec!["10.0.0.8".parse::<IpAddr>().unwrap()]);
        assert_eq!(o.pending_len(), 0);
        assert!(o.by_question.is_empty());
    }

    #[test]
    fn test_forged_response_to_an_unrelated_address_does_not_pair_or_feed_the_cache() {
        let mut o = observer(&[]);
        let q = wire::build_query(0x99, "spoof.test", 1, true);
        let forged = response(&q, 0, Some([6, 6, 6, 6]));
        let t = Instant::now();

        o.on_datagram(&dg("172.17.0.2:40000", SERVER, &q), t, 1_000);
        o.on_datagram(&dg("192.168.1.5:61000", SERVER, &q), t, 2_000);
        // Right server, id and question, but addressed to a host that never sent the query.
        let evs = o.on_datagram(&dg(SERVER, "192.168.1.77:5555", &forged), t, 3_000);
        assert_eq!(evs.len(), 1);
        assert!(evs[0].unsolicited);
        assert_eq!(evs[0].client_addr, sa("192.168.1.77:5555"));
        assert!(o.take_fresh_answers().is_empty(), "forged answers must not reach the domain cache");
        assert_eq!(o.pending_len(), 1, "the real query is still waiting");

        let evs = o.on_datagram(&dg(SERVER, "192.168.1.5:61000", &response(&q, 0, Some([10, 0, 0, 8]))), t, 4_000);
        assert_eq!(evs.len(), 1);
        assert!(!evs[0].unsolicited);
        assert_eq!(evs[0].client_addr, sa("172.17.0.2:40000"));
    }

    #[test]
    fn test_duplicate_copies_of_an_unsolicited_response_are_one_event_and_do_not_block_a_later_query() {
        let mut o = observer(&[]);
        let q = wire::build_query(0x55, "late.test", 1, true);
        let r = response(&q, 0, Some([10, 0, 0, 9]));
        let t = Instant::now();

        let first = o.on_datagram(&dg(SERVER, CLIENT, &r), t, 1_000);
        let copy = o.on_datagram(&dg(SERVER, CLIENT, &r), t, 2_000);
        assert_eq!(first.len(), 1);
        assert!(first[0].unsolicited);
        assert!(copy.is_empty(), "second capture of the same response is a duplicate");

        // A genuine query with the same key afterwards is still tracked and pairs normally.
        o.on_datagram(&dg(CLIENT, SERVER, &q), t, 3_000);
        assert_eq!(o.pending_len(), 1);
        let evs = o.on_datagram(&dg(SERVER, CLIENT, &r), t, 4_000);
        assert_eq!(evs.len(), 1);
        assert!(!evs[0].unsolicited);
    }

    #[test]
    fn test_different_name_with_same_server_and_id_is_not_merged() {
        let mut o = observer(&[]);
        let other_client = "10.0.0.3:41000";
        let qa = wire::build_query(5, "a.test", 1, true);
        let qb = wire::build_query(5, "b.test", 1, true);
        let t = Instant::now();

        o.on_datagram(&dg(CLIENT, SERVER, &qa), t, 1);
        o.on_datagram(&dg(other_client, SERVER, &qb), t, 2);
        assert_eq!(o.pending_len(), 2, "different questions are different queries");

        let mut names: Vec<_> = Vec::new();
        for (client, q) in [(other_client, &qb), (CLIENT, &qa)] {
            let evs = o.on_datagram(&dg(SERVER, client, &response(q, 0, None)), t, 3);
            assert_eq!(evs.len(), 1);
            assert!(!evs[0].unsolicited);
            assert_eq!(evs[0].client_addr, sa(client));
            names.push(evs[0].domain.clone());
        }
        assert_eq!(names, ["b.test", "a.test"]);
        assert_eq!(o.pending_len(), 0);
    }
}
