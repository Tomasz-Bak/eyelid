//! Passive DNS observer: pairs captured queries with their responses and turns each exchange
//! into one [`DnsEvent`]. Nothing is forwarded or answered.

use std::collections::{HashMap, VecDeque};
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eyelid_common::proto::DNS_PORT;
use eyelid_common::{DnsAction, DnsEvent};

use crate::capture::PacketSocket;
use crate::packet::{decode_udp, Datagram};
use crate::pid::PidResolver;
use crate::wire::{self, DnsHeader};

/// How long a query waits for its response before it is reported as unanswered.
pub const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 5000;

/// How long an unanswered query is still recognised after its timeout, so a late response
/// pairs with it instead of counting as unsolicited.
pub const DEFAULT_LATE_WINDOW_MS: u64 = 30_000;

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
    late: bool,
}

/// What a response says, to tell a copy of it from a different response to the same query.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResponseSig {
    domain: String,
    qtype: u16,
    rcode: u8,
    /// Sorted, without repeats.
    answers: Vec<IpAddr>,
}

/// A completed exchange, remembered for `timeout` so later copies are recognised.
struct Recent {
    at: Instant,
    /// False for unsolicited responses: those only suppress later copies of the same
    /// response, never a genuine query reusing the key.
    solicited: bool,
    /// The response that completed it, when its question parsed.
    sig: Option<ResponseSig>,
    /// A conflicting response was already reported for it.
    conflicted: bool,
}

/// Two different responses to one exchange (same client, server and id, same question):
/// one of them is not from the server, the signature of an off-path cache poisoning attempt
/// that won or lost the race. Copies of one response are not conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conflict {
    pub client: SocketAddr,
    pub server: SocketAddr,
    pub client_pid: Option<u32>,
    pub client_comm: Option<String>,
    pub domain: String,
    pub qtype: u16,
    /// The response that completed the exchange.
    pub first_rcode: u8,
    pub first_answers: Vec<IpAddr>,
    /// The later, different one.
    pub second_rcode: u8,
    pub second_answers: Vec<IpAddr>,
    /// Capture time of the second response.
    pub timestamp_ns: u64,
}

/// How a response relates to the queries seen so far.
enum Match {
    /// Pairs with `pending`, stored under `key`. `alias` is the response's own key when it
    /// differs from the query's (NAT).
    Paired {
        key: Key,
        alias: Option<Key>,
        pending: Pending,
    },
    /// Pairs with a query already reported unanswered, within the late window.
    Late { key: Key, pending: Pending },
    /// Another response for an exchange already completed under `Key`.
    Duplicate(Key),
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
    recent: HashMap<Key, Recent>,
    recent_order: VecDeque<(Key, Instant)>,
    /// Queries reported unanswered less than `late_window` ago, with the time they were.
    expired: HashMap<Key, (Instant, Pending)>,
    expired_order: VecDeque<(Key, Instant)>,
    /// Conflicting responses seen since the last `take_conflicts`.
    conflicts: Vec<Conflict>,
    /// Events waiting for the socket table to learn their client, with their deadline.
    parked: VecDeque<(DnsEvent, Instant)>,
    /// Domain/answers of exchanges paired since the last `take_fresh_answers`.
    fresh_answers: Vec<(String, Vec<IpAddr>, u64)>,
    malformed_last: HashMap<(SocketAddr, SocketAddr), Instant>,
    malformed_suppressed: u64,
    resolver: Arc<R>,
    timeout: Duration,
    late_window: Duration,
    attribution_grace: Duration,
}

impl<R: PidResolver> Observer<R> {
    /// An observer without a late window (see [`with_late_window`](Self::with_late_window)).
    pub fn new(resolver: Arc<R>, timeout: Duration, attribution_grace: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            order: VecDeque::new(),
            by_question: HashMap::new(),
            recent: HashMap::new(),
            recent_order: VecDeque::new(),
            expired: HashMap::new(),
            expired_order: VecDeque::new(),
            conflicts: Vec::new(),
            parked: VecDeque::new(),
            fresh_answers: Vec::new(),
            malformed_last: HashMap::new(),
            malformed_suppressed: 0,
            resolver,
            timeout,
            late_window: Duration::ZERO,
            attribution_grace,
        }
    }

    /// Keeps unanswered queries for `window` after their timeout: a response arriving then
    /// still pairs with its query (reported as a second, answered event of it with `late` set,
    /// its latency beyond the timeout) instead of counting as unsolicited. Zero turns it off.
    pub fn with_late_window(mut self, window: Duration) -> Self {
        self.late_window = window;
        self
    }

    /// Conflicting responses seen since the last call.
    pub fn take_conflicts(&mut self) -> Vec<Conflict> {
        mem::take(&mut self.conflicts)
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
        let Ok(header) = wire::parse_header(d.payload) else {
            out.extend(self.malformed(d, now, now_ns));
            return out;
        };
        if header.qr {
            self.on_response(d, &header, now, now_ns, &mut out);
        } else {
            self.on_query(d, header.id, now, now_ns, &mut out);
        }
        out
    }

    fn on_query(
        &mut self,
        d: &Datagram<'_>,
        id: u16,
        now: Instant,
        now_ns: u64,
        out: &mut Vec<DnsEvent>,
    ) {
        let Ok((_, question)) = wire::parse_query(d.payload) else {
            out.extend(self.malformed(d, now, now_ns));
            return;
        };
        let key = Key {
            client: d.src,
            server: d.dst,
            id,
        };
        // A retransmission keeps the first sighting so latency covers the whole wait; a copy of
        // an answered query is a duplicate capture of the same packet.
        if self.pending.contains_key(&key) || self.is_recent(&key, now, true) {
            return;
        }
        let question = QuestionKey {
            server: d.dst,
            id,
            domain: question.domain,
            qtype: question.qtype,
        };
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
        self.by_question.insert(
            QuestionKey {
                domain: question.domain.clone(),
                ..question
            },
            key.clone(),
        );
        self.pending.insert(
            key,
            Pending {
                question,
                seen_at: now,
                timestamp_ns: now_ns,
                aliases: Vec::new(),
            },
        );
    }

    fn on_response(
        &mut self,
        d: &Datagram<'_>,
        header: &DnsHeader,
        now: Instant,
        now_ns: u64,
        out: &mut Vec<DnsEvent>,
    ) {
        let answers = wire::parse_answer_addrs(d.payload);
        let sig = wire::parse_question(d.payload, wire::DNS_HEADER_LEN)
            .ok()
            .map(|q| {
                let mut sorted = answers.clone();
                sorted.sort_unstable();
                sorted.dedup();
                ResponseSig {
                    domain: q.domain,
                    qtype: q.qtype,
                    rcode: header.rcode,
                    answers: sorted,
                }
            });
        let exchange =
            |client, server, domain, qtype, latency_us, timestamp_ns, answers, unsolicited| {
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
                    late: false,
                }
            };
        let x = match self.match_response(d, header.id, now, &sig) {
            Match::Paired {
                key,
                alias,
                pending,
            } => {
                self.remember(key.clone(), now, true, sig.clone());
                if let Some(alias) = alias {
                    self.remember(alias, now, true, sig);
                }
                if !answers.is_empty() {
                    self.fresh_answers.push((
                        pending.question.domain.clone(),
                        answers.clone(),
                        pending.timestamp_ns,
                    ));
                }
                let QuestionKey { domain, qtype, .. } = pending.question;
                let latency_us = now_ns.saturating_sub(pending.timestamp_ns) / 1000;
                exchange(
                    key.client,
                    key.server,
                    domain,
                    qtype,
                    latency_us,
                    pending.timestamp_ns,
                    answers,
                    false,
                )
            }
            Match::Late { key, pending } => {
                self.remember(key.clone(), now, true, sig);
                if !answers.is_empty() {
                    self.fresh_answers.push((
                        pending.question.domain.clone(),
                        answers.clone(),
                        pending.timestamp_ns,
                    ));
                }
                let QuestionKey { domain, qtype, .. } = pending.question;
                let latency_us = now_ns.saturating_sub(pending.timestamp_ns) / 1000;
                Exchange {
                    late: true,
                    ..exchange(
                        key.client,
                        key.server,
                        domain,
                        qtype,
                        latency_us,
                        pending.timestamp_ns,
                        answers,
                        false,
                    )
                }
            }
            // Query not seen (started before capture, lost, or forged): the response repeats the
            // question, so it still yields an event. Latency is unknown.
            Match::Unsolicited(q) => {
                exchange(d.dst, d.src, q.domain, q.qtype, 0, now_ns, answers, true)
            }
            Match::Duplicate(key) => {
                self.check_conflict(&key, sig, now_ns);
                return;
            }
            Match::Unusable => return,
        };
        out.extend(self.finish(x, now));
    }

    /// Records a conflict when `sig`, another response for the completed exchange `key`, asks
    /// the same question but answers differently. Reported once per exchange.
    fn check_conflict(&mut self, key: &Key, sig: Option<ResponseSig>, now_ns: u64) {
        let Some(second) = sig else {
            return;
        };
        let Some(recent) = self.recent.get_mut(key) else {
            return;
        };
        let Some(first) = &recent.sig else {
            return;
        };
        if recent.conflicted
            || first.domain != second.domain
            || first.qtype != second.qtype
            || (first.rcode == second.rcode && first.answers == second.answers)
        {
            return;
        }
        recent.conflicted = true;
        let first = first.clone();
        let (client_pid, client_comm) = self
            .resolver
            .resolve_udp_client(key.client.port(), key.server.ip())
            .map_or((None, None), |(pid, comm)| (Some(pid), comm));
        self.conflicts.push(Conflict {
            client: key.client,
            server: key.server,
            client_pid,
            client_comm,
            domain: second.domain,
            qtype: second.qtype,
            first_rcode: first.rcode,
            first_answers: first.answers,
            second_rcode: second.rcode,
            second_answers: second.answers,
            timestamp_ns: now_ns,
        });
    }

    /// Finds the query a response answers: the exact (client, server, id) one, else, for a copy
    /// seen after NAT, the pending query with the same (server, id, name, type), else a query
    /// reported unanswered within the late window that asked the same question.
    fn match_response(
        &mut self,
        d: &Datagram<'_>,
        id: u16,
        now: Instant,
        sig: &Option<ResponseSig>,
    ) -> Match {
        let key = Key {
            client: d.dst,
            server: d.src,
            id,
        };
        if let Some(pending) = self.remove_pending(&key) {
            return Match::Paired {
                key,
                alias: None,
                pending,
            };
        }
        if self.is_recent(&key, now, false) {
            return Match::Duplicate(key);
        }
        let Ok(q) = wire::parse_question(d.payload, wire::DNS_HEADER_LEN) else {
            return Match::Unusable;
        };
        let question = QuestionKey {
            server: d.src,
            id,
            domain: q.domain,
            qtype: q.qtype,
        };
        // Only a response addressed to a recorded NAT copy of the query pairs here: matching on
        // (server, id, name, type) alone would let an off-path host guess the 16-bit id.
        let original = self
            .by_question
            .get(&question)
            .filter(|k| {
                self.pending
                    .get(*k)
                    .is_some_and(|p| p.aliases.contains(&d.dst))
            })
            .cloned();
        if let Some(original) = original {
            if let Some(pending) = self.remove_pending(&original) {
                return Match::Paired {
                    key: original,
                    alias: Some(key),
                    pending,
                };
            }
        }
        // A late response must repeat the question: the window is long, so the key alone
        // (a 16-bit id and a port) is not enough to accept it.
        if self
            .expired
            .get(&key)
            .is_some_and(|(_, p)| p.question == question)
        {
            if let Some((_, pending)) = self.expired.remove(&key) {
                return Match::Late { key, pending };
            }
        }
        self.remember(key, now, false, sig.clone());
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
        self.recent.get(key).is_some_and(|r| {
            (r.solicited || !solicited_only) && now.saturating_duration_since(r.at) < self.timeout
        })
    }

    fn remember(&mut self, key: Key, now: Instant, solicited: bool, sig: Option<ResponseSig>) {
        while self.recent_order.len() >= 4 * MAX_PENDING {
            self.pop_recent();
        }
        self.recent_order.push_back((key.clone(), now));
        self.recent.insert(
            key,
            Recent {
                at: now,
                solicited,
                sig,
                conflicted: false,
            },
        );
    }

    /// Drops the oldest `recent_order` entry (and its map entry unless it was refreshed since).
    fn pop_recent(&mut self) {
        if let Some((key, at)) = self.recent_order.pop_front() {
            if self.recent.get(&key).is_some_and(|r| r.at == at) {
                self.recent.remove(&key);
            }
        }
    }

    /// Keeps an unanswered query for the late window.
    fn keep_expired(&mut self, key: Key, pending: Pending, now: Instant) {
        if self.late_window.is_zero() {
            return;
        }
        while self.expired_order.len() >= 4 * MAX_PENDING {
            self.pop_expired();
        }
        self.expired_order.push_back((key.clone(), now));
        self.expired.insert(key, (now, pending));
    }

    /// Drops the oldest `expired_order` entry (and its map entry unless it was replaced since).
    fn pop_expired(&mut self) {
        if let Some((key, at)) = self.expired_order.pop_front() {
            if self.expired.get(&key).is_some_and(|(t, _)| *t == at) {
                self.expired.remove(&key);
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
        while let Some((_, at)) = self.expired_order.front() {
            if now.saturating_duration_since(*at) < self.late_window {
                break;
            }
            self.pop_expired();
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
    fn unanswered(
        &mut self,
        key: &Key,
        seen: Instant,
        now: Instant,
        out: &mut Vec<DnsEvent>,
    ) -> bool {
        if self.pending.get(key).map(|p| p.seen_at) != Some(seen) {
            return false;
        }
        let Some(p) = self.remove_pending(key) else {
            return false;
        };
        let domain = p.question.domain.clone();
        let qtype = p.question.qtype;
        let timestamp_ns = p.timestamp_ns;
        self.keep_expired(key.clone(), p, now);
        out.extend(self.finish(
            Exchange {
                client: key.client,
                server: key.server,
                domain,
                qtype,
                rcode: None,
                latency_us: 0,
                timestamp_ns,
                answers: Vec::new(),
                truncated: false,
                late: false,
                unsolicited: false,
            },
            now,
        ));
        true
    }

    /// Fills in the client process if the resolver knows it; returns whether it did.
    fn attribute(&self, ev: &mut DnsEvent) -> bool {
        match self
            .resolver
            .resolve_udp_client(ev.client_addr.port(), ev.server_addr.ip())
        {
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
        let mut ev = DnsEvent {
            client_addr: x.client,
            server_addr: x.server,
            client_pid: None,
            client_comm: None,
            domain: x.domain,
            qtype: x.qtype,
            action: DnsAction::Observed,
            rcode: x.rcode,
            latency_us: x.latency_us,
            timestamp_ns: x.timestamp_ns,
            answers: x.answers,
            truncated: x.truncated,
            unsolicited: x.unsolicited,
            late: x.late,
        };
        if !self.attribute(&mut ev)
            && !self.attribution_grace.is_zero()
            && self.parked.len() < MAX_PENDING
        {
            self.parked.push_back((ev, now + self.attribution_grace));
            return None;
        }
        Some(ev)
    }

    /// A malformed-datagram event, unless this flow already produced one recently (non-DNS
    /// traffic on port 53 would otherwise yield one event per packet).
    fn malformed(&mut self, d: &Datagram<'_>, now: Instant, now_ns: u64) -> Option<DnsEvent> {
        // The side talking to port 53 is the client; a datagram from port 53 is the reply.
        let (client, server) = if d.src.port() == DNS_PORT && d.dst.port() != DNS_PORT {
            (d.dst, d.src)
        } else {
            (d.src, d.dst)
        };
        let flow = (client, server);
        if self
            .malformed_last
            .get(&flow)
            .is_some_and(|last| now.saturating_duration_since(*last) < MALFORMED_INTERVAL)
        {
            self.malformed_suppressed += 1;
            return None;
        }
        if self.malformed_last.len() >= MALFORMED_MAX_FLOWS {
            self.malformed_last.clear();
        }
        self.malformed_last.insert(flow, now);
        let mut ev = DnsEvent {
            client_addr: client,
            server_addr: server,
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
            late: false,
        };
        self.attribute(&mut ev);
        Some(ev)
    }
}

fn wait_readable(fd: RawFd, timeout_ms: i32) {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // Interrupted or failed polls just fall through to a read attempt.
    unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
}

/// Where the capture loop delivers what it finds.
pub trait DnsSink {
    /// A finished exchange.
    fn event(&mut self, event: DnsEvent);
    /// Domain and answers of an exchange whose query was seen on the wire.
    fn answers(&mut self, domain: &str, answers: &[IpAddr], timestamp_ns: u64);
    /// Two different responses to one exchange.
    fn conflict(&mut self, conflict: Conflict);
    /// An operational notice (kernel packet drops, suppressed malformed datagrams).
    fn notice(&mut self, message: String);
    /// Called about once per second, also without traffic.
    fn tick(&mut self);
}

/// How often [`DnsSink::tick`] runs.
const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Capture loop: reads packets until `shutdown` is set and hands what it finds to `sink`.
/// `liveness` is incremented on every pass (at least every 50 ms) for watchdog supervision.
/// Returns on a fatal socket error.
pub fn run<R: PidResolver>(
    socket: &PacketSocket,
    observer: &mut Observer<R>,
    shutdown: &AtomicBool,
    liveness: &AtomicU64,
    sink: &mut impl DnsSink,
) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut last_stats = Instant::now();
    let mut last_tick = Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        // One tick per pass: the wait below is bounded, so a stalled counter means a stuck loop.
        liveness.fetch_add(1, Ordering::Relaxed);
        // Short enough that parked events are released close to their deadline.
        wait_readable(socket.as_raw_fd(), 50);
        while let Some(c) = socket.recv(&mut buf)? {
            if let Some(d) = decode_udp(&buf[..c.len]) {
                for ev in observer.on_datagram(&d, Instant::now(), c.timestamp_ns) {
                    sink.event(ev);
                }
                for (domain, answers, ts) in observer.take_fresh_answers() {
                    sink.answers(&domain, &answers, ts);
                }
                for conflict in observer.take_conflicts() {
                    sink.conflict(conflict);
                }
            }
        }
        let now = Instant::now();
        for ev in observer.expire(now) {
            sink.event(ev);
        }
        if now.duration_since(last_tick) >= TICK_INTERVAL {
            last_tick = now;
            sink.tick();
        }
        if now.duration_since(last_stats) >= STATS_INTERVAL {
            last_stats = now;
            let drops = socket.take_drops()?;
            if drops > 0 {
                sink.notice(format!(
                    "DNS capture dropped {drops} packets: the observer is not keeping up"
                ));
            }
            let suppressed = observer.take_malformed_suppressed();
            if suppressed > 0 {
                sink.notice(format!(
                    "suppressed {suppressed} malformed datagrams on UDP port 53 (non-DNS traffic, e.g. a VPN using port 53)"
                ));
            }
        }
    }
    for ev in observer.drain() {
        sink.event(ev);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
