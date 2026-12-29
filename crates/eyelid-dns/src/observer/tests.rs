use super::*;
use std::collections::HashMap as Map;
use std::net::Ipv4Addr;
use std::sync::Mutex;

use eyelid_common::proto::{QTYPE_A, QTYPE_AAAA};

/// Resolver with a mutable client-port table, so tests can model the socket table catching up.
#[derive(Default)]
struct TableResolver(Mutex<Map<u16, (u32, Option<String>)>>);

impl TableResolver {
    fn learn(&self, port: u16, pid: u32, comm: &str) {
        self.0
            .lock()
            .unwrap()
            .insert(port, (pid, Some(comm.to_string())));
    }
}

impl PidResolver for TableResolver {
    fn resolve_udp_client(&self, port: u16, _server: IpAddr) -> Option<(u32, Option<String>)> {
        self.0.lock().unwrap().get(&port).cloned()
    }
}

const TIMEOUT: Duration = Duration::from_secs(5);

fn sock(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, last)), port)
}

fn client() -> SocketAddr {
    sock(2, 40000)
}

fn server() -> SocketAddr {
    sock(1, 53)
}

fn observer() -> Observer<TableResolver> {
    Observer::new(Arc::new(TableResolver::default()), TIMEOUT, Duration::ZERO)
}

fn name(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for l in s.split('.') {
        out.push(l.len() as u8);
        out.extend_from_slice(l.as_bytes());
    }
    out.push(0);
    out
}

fn dns(id: u16, flags: u16, domain: &str, qtype: u16, answers: &[[u8; 4]]) -> Vec<u8> {
    let mut p = Vec::new();
    for v in [id, flags, 1, answers.len() as u16, 0, 0] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p.extend(name(domain));
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    for a in answers {
        p.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4]);
        p.extend_from_slice(a);
    }
    p
}

fn query(id: u16, domain: &str) -> Vec<u8> {
    dns(id, 0x0100, domain, QTYPE_A, &[])
}

fn reply(id: u16, domain: &str, answers: &[[u8; 4]]) -> Vec<u8> {
    dns(id, 0x8180, domain, QTYPE_A, answers)
}

fn feed(
    o: &mut Observer<TableResolver>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    now: Instant,
    ns: u64,
) -> Vec<DnsEvent> {
    o.on_datagram(&Datagram { src, dst, payload }, now, ns)
}

#[test]
fn query_response_pair_yields_one_event() {
    let mut o = observer();
    let t0 = Instant::now();
    assert!(feed(
        &mut o,
        client(),
        server(),
        &query(7, "Example.com"),
        t0,
        1_000_000
    )
    .is_empty());
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(7, "example.com", &[[1, 2, 3, 4]]),
        t0 + Duration::from_millis(12),
        1_000_000 + 12_345_000,
    );
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert_eq!((ev.client_addr, ev.server_addr), (client(), server()));
    assert_eq!(ev.domain, "example.com");
    assert_eq!(ev.qtype, QTYPE_A);
    assert_eq!(ev.rcode, Some(0));
    assert_eq!(ev.latency_us, 12_345);
    assert_eq!(ev.timestamp_ns, 1_000_000, "timestamp is the query's");
    assert_eq!(ev.answers, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);
    assert!(!ev.truncated && !ev.unsolicited);
    assert_eq!(ev.action, DnsAction::Observed);

    let fresh = o.take_fresh_answers();
    assert_eq!(
        fresh,
        vec![(
            "example.com".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            1_000_000
        )]
    );
    assert!(o.take_fresh_answers().is_empty(), "taken once");
    // Nothing left pending.
    assert!(o.expire(t0 + TIMEOUT * 3).is_empty());
}

#[test]
fn response_clock_going_backwards_gives_zero_latency() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "a.test"), t0, 5_000);
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(1, "a.test", &[]),
        t0,
        1_000,
    );
    assert_eq!(evs[0].latency_us, 0);
}

#[test]
fn nxdomain_and_truncated_flags_are_reported_without_cache_feed() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "gone.test"), t0, 1);
    let evs = feed(
        &mut o,
        server(),
        client(),
        &dns(1, 0x8183 | 0x0200, "gone.test", QTYPE_A, &[[9, 9, 9, 9]]),
        t0,
        2,
    );
    assert_eq!(evs[0].rcode, Some(3));
    assert!(evs[0].truncated);
    assert!(
        evs[0].answers.is_empty(),
        "answers of a failed response are ignored"
    );
    assert!(o.take_fresh_answers().is_empty());
}

#[test]
fn aaaa_qtype_is_preserved() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(
        &mut o,
        client(),
        server(),
        &dns(1, 0x0100, "v6.test", QTYPE_AAAA, &[]),
        t0,
        1,
    );
    let evs = feed(
        &mut o,
        server(),
        client(),
        &dns(1, 0x8180, "v6.test", QTYPE_AAAA, &[]),
        t0,
        2,
    );
    assert_eq!(evs[0].qtype, QTYPE_AAAA);
}

#[test]
fn unanswered_query_expires_exactly_at_timeout() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(9, "slow.test"), t0, 777);
    assert!(o.expire(t0 + TIMEOUT - Duration::from_millis(1)).is_empty());
    let evs = o.expire(t0 + TIMEOUT);
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert_eq!(ev.domain, "slow.test");
    assert_eq!((ev.rcode, ev.latency_us, ev.timestamp_ns), (None, 0, 777));
    assert!(ev.answers.is_empty() && !ev.unsolicited);
    assert!(o.expire(t0 + TIMEOUT * 2).is_empty(), "reported only once");
}

#[test]
fn answered_query_is_not_reported_unanswered_later() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(9, "x.test"), t0, 1);
    assert_eq!(
        feed(&mut o, server(), client(), &reply(9, "x.test", &[]), t0, 2).len(),
        1
    );
    assert!(o.expire(t0 + TIMEOUT * 2).is_empty());
    assert!(o.drain().is_empty());
}

#[test]
fn retransmission_keeps_first_sighting() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(3, "r.test"), t0, 1_000);
    assert!(feed(
        &mut o,
        client(),
        server(),
        &query(3, "r.test"),
        t0 + Duration::from_secs(1),
        2_000_000_000
    )
    .is_empty());
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(3, "r.test", &[]),
        t0 + Duration::from_secs(2),
        3_000_000_000,
    );
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].timestamp_ns, 1_000);
    assert_eq!(evs[0].latency_us, (3_000_000_000 - 1_000) / 1000);
}

#[test]
fn duplicate_response_and_late_duplicate_query_are_suppressed() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(4, "d.test"), t0, 1);
    assert_eq!(
        feed(&mut o, server(), client(), &reply(4, "d.test", &[]), t0, 2).len(),
        1
    );
    // Second copy of the response (e.g. seen on two interfaces).
    assert!(feed(&mut o, server(), client(), &reply(4, "d.test", &[]), t0, 3).is_empty());
    // A duplicate capture of the query after it was answered is not a new query.
    assert!(feed(&mut o, client(), server(), &query(4, "d.test"), t0, 4).is_empty());
    assert!(o.expire(t0 + TIMEOUT * 2).is_empty());
    // After the memory window the same key is a genuine new query.
    feed(
        &mut o,
        client(),
        server(),
        &query(4, "d.test"),
        t0 + TIMEOUT * 2,
        5,
    );
    assert_eq!(o.expire(t0 + TIMEOUT * 4).len(), 1);
}

#[test]
fn unsolicited_response_is_reported_once_with_unknown_latency() {
    let mut o = observer();
    let t0 = Instant::now();
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(5, "late.test", &[[7, 7, 7, 7]]),
        t0,
        42,
    );
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert!(ev.unsolicited);
    assert_eq!((ev.client_addr, ev.server_addr), (client(), server()));
    assert_eq!(
        (ev.domain.as_str(), ev.latency_us, ev.timestamp_ns),
        ("late.test", 0, 42)
    );
    assert_eq!(
        ev.answers,
        vec![IpAddr::V4(Ipv4Addr::new(7, 7, 7, 7))],
        "answers still shown"
    );
    assert!(
        o.take_fresh_answers().is_empty(),
        "unsolicited answers must not feed the IP-to-domain cache"
    );
    // A repeat of the same unsolicited response is a duplicate.
    assert!(feed(
        &mut o,
        server(),
        client(),
        &reply(5, "late.test", &[[7, 7, 7, 7]]),
        t0,
        43
    )
    .is_empty());
}

#[test]
fn unsolicited_response_does_not_block_a_real_query_with_same_key() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, server(), client(), &reply(5, "k.test", &[]), t0, 1);
    assert!(feed(&mut o, client(), server(), &query(5, "k.test"), t0, 2).is_empty());
    let evs = feed(&mut o, server(), client(), &reply(5, "k.test", &[]), t0, 3);
    assert_eq!(evs.len(), 1);
    assert!(!evs[0].unsolicited);
}

#[test]
fn response_with_wrong_id_or_server_does_not_pair() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(10, "p.test"), t0, 1);
    let wrong_id = feed(&mut o, server(), client(), &reply(11, "p.test", &[]), t0, 2);
    assert!(wrong_id[0].unsolicited);
    let wrong_server = feed(
        &mut o,
        sock(66, 53),
        client(),
        &reply(10, "p.test", &[[6, 6, 6, 6]]),
        t0,
        3,
    );
    assert!(wrong_server[0].unsolicited);
    assert!(o.take_fresh_answers().is_empty());
    // The genuine query is still waiting and still pairs.
    let evs = feed(&mut o, server(), client(), &reply(10, "p.test", &[]), t0, 4);
    assert!(!evs[0].unsolicited);
}

#[test]
fn response_without_parseable_question_is_ignored() {
    let mut o = observer();
    let t0 = Instant::now();
    // QR set, qdcount 0, nothing after the header.
    let mut p = vec![0u8; 12];
    p[0] = 0;
    p[1] = 8;
    p[2] = 0x81;
    p[3] = 0x80;
    assert!(feed(&mut o, server(), client(), &p, t0, 1).is_empty());
}

#[test]
fn nat_copy_pairs_only_with_recorded_alias() {
    let mut o = observer();
    let t0 = Instant::now();
    let inner = sock(2, 40000);
    let outer = sock(9, 61000);
    feed(&mut o, inner, server(), &query(21, "nat.test"), t0, 100);
    // Same question from another address 10 ms later: a copy, no event, no new pending query.
    assert!(feed(
        &mut o,
        outer,
        server(),
        &query(21, "nat.test"),
        t0 + Duration::from_millis(10),
        200
    )
    .is_empty());
    assert_eq!(o.pending.len(), 1);
    // The response to a stranger is unsolicited.
    let stranger = feed(
        &mut o,
        server(),
        sock(8, 5),
        &reply(21, "nat.test", &[]),
        t0,
        300,
    );
    assert!(stranger[0].unsolicited);
    // The response to the NAT'd address pairs with the original query.
    let evs = feed(
        &mut o,
        server(),
        outer,
        &reply(21, "nat.test", &[[3, 3, 3, 3]]),
        t0 + Duration::from_millis(20),
        5_000_100,
    );
    assert_eq!(evs.len(), 1);
    assert!(!evs[0].unsolicited);
    assert_eq!(
        evs[0].client_addr, inner,
        "reported under the original client"
    );
    assert_eq!(evs[0].timestamp_ns, 100);
    // Both the original and the NAT'd response key are now remembered: copies are duplicates.
    assert!(feed(
        &mut o,
        server(),
        inner,
        &reply(21, "nat.test", &[[3, 3, 3, 3]]),
        t0,
        6
    )
    .is_empty());
    assert!(feed(
        &mut o,
        server(),
        outer,
        &reply(21, "nat.test", &[[3, 3, 3, 3]]),
        t0,
        7
    )
    .is_empty());
    assert!(o.pending.is_empty() && o.by_question.is_empty());
}

#[test]
fn nat_copy_after_window_is_a_new_query() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, sock(2, 1000), server(), &query(1, "w.test"), t0, 1);
    feed(
        &mut o,
        sock(3, 1000),
        server(),
        &query(1, "w.test"),
        t0 + NAT_COPY_WINDOW,
        2,
    );
    // Both queries are independent and each times out on its own.
    let evs = o.expire(t0 + NAT_COPY_WINDOW + TIMEOUT);
    assert_eq!(
        evs.iter().map(|e| e.client_addr).collect::<Vec<_>>(),
        [sock(2, 1000), sock(3, 1000)]
    );
}

#[test]
fn nat_aliases_are_bounded_and_deduplicated() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, sock(2, 1000), server(), &query(1, "a.test"), t0, 1);
    // The same alias repeated counts once.
    for _ in 0..3 {
        feed(&mut o, sock(100, 1), server(), &query(1, "a.test"), t0, 2);
    }
    for i in 0..10u8 {
        feed(
            &mut o,
            sock(101 + i, 1),
            server(),
            &query(1, "a.test"),
            t0,
            2,
        );
    }
    let key = Key {
        client: sock(2, 1000),
        server: server(),
        id: 1,
    };
    assert_eq!(o.pending[&key].aliases.len(), MAX_ALIASES);
    // The fifth distinct copy (beyond the cap) cannot pair.
    let evs = feed(
        &mut o,
        server(),
        sock(104, 1),
        &reply(1, "a.test", &[]),
        t0,
        3,
    );
    assert!(evs[0].unsolicited);
    // sock(103, 1) is the 4th distinct alias: stored only if the three copies of
    // sock(100, 1) counted once.
    let evs = feed(
        &mut o,
        server(),
        sock(103, 1),
        &reply(1, "a.test", &[]),
        t0,
        4,
    );
    assert!(!evs[0].unsolicited);
}

#[test]
fn pending_table_is_bounded_and_evicts_oldest_first() {
    let mut o = observer();
    let t0 = Instant::now();
    for i in 0..MAX_PENDING {
        let dom = format!("h{i}.test");
        assert!(feed(
            &mut o,
            sock(2, 1024 + i as u16),
            server(),
            &query(i as u16, &dom),
            t0 + Duration::from_micros(i as u64),
            i as u64
        )
        .is_empty());
    }
    assert_eq!(o.pending.len(), MAX_PENDING);
    let evs = feed(
        &mut o,
        sock(2, 9),
        server(),
        &query(9, "new.test"),
        t0 + Duration::from_millis(100),
        1,
    );
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].domain, "h0.test");
    assert_eq!(evs[0].rcode, None);
    assert_eq!(o.pending.len(), MAX_PENDING);
    assert_eq!(o.by_question.len(), MAX_PENDING);
}

#[test]
fn drain_reports_everything_pending_in_arrival_order() {
    let mut o = observer();
    let t0 = Instant::now();
    for (i, d) in ["a.test", "b.test", "c.test"].iter().enumerate() {
        feed(
            &mut o,
            sock(2, 2000 + i as u16),
            server(),
            &query(i as u16, d),
            t0 + Duration::from_millis(i as u64),
            1,
        );
    }
    // b is answered, so it must not appear.
    feed(
        &mut o,
        server(),
        sock(2, 2001),
        &reply(1, "b.test", &[]),
        t0,
        2,
    );
    let domains: Vec<_> = o.drain().into_iter().map(|e| e.domain).collect();
    assert_eq!(domains, ["a.test", "c.test"]);
    assert!(o.drain().is_empty());
}

#[test]
fn malformed_datagram_makes_one_event_per_flow_per_interval() {
    let mut o = observer();
    let t0 = Instant::now();
    let junk = [1u8, 2, 3];
    let evs = feed(&mut o, client(), server(), &junk, t0, 55);
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert_eq!(ev.action, DnsAction::Malformed);
    assert_eq!(ev.domain, "<malformed>");
    assert_eq!(
        (ev.client_addr, ev.server_addr, ev.qtype, ev.timestamp_ns),
        (client(), server(), 0, 55)
    );
    assert_eq!(ev.rcode, None);

    // Same flow within the interval: suppressed and counted.
    assert!(feed(
        &mut o,
        client(),
        server(),
        &junk,
        t0 + Duration::from_secs(59),
        56
    )
    .is_empty());
    assert!(feed(
        &mut o,
        client(),
        server(),
        &junk,
        t0 + Duration::from_secs(59),
        57
    )
    .is_empty());
    // A different client is a different flow.
    assert_eq!(
        feed(&mut o, sock(3, 40000), server(), &junk, t0, 58).len(),
        1
    );
    assert_eq!(o.take_malformed_suppressed(), 2);
    assert_eq!(o.take_malformed_suppressed(), 0);
    // Interval over: reported again.
    assert_eq!(
        feed(
            &mut o,
            client(),
            server(),
            &junk,
            t0 + MALFORMED_INTERVAL,
            59
        )
        .len(),
        1
    );
}

#[test]
fn malformed_reply_from_port_53_is_attributed_to_the_receiving_client() {
    let mut o = observer();
    let t0 = Instant::now();
    let evs = feed(&mut o, server(), client(), &[0xFF; 5], t0, 1);
    assert_eq!(
        (evs[0].client_addr, evs[0].server_addr),
        (client(), server())
    );
    // The same flow in the other direction shares the rate limit.
    assert!(feed(&mut o, client(), server(), &[0xFF; 5], t0, 2).is_empty());
    assert_eq!(o.take_malformed_suppressed(), 1);
    // Port 53 on both sides: the source is treated as the client.
    let evs = feed(&mut o, sock(5, 53), sock(6, 53), &[0], t0, 3);
    assert_eq!(evs[0].client_addr, sock(5, 53));
}

#[test]
fn unparseable_queries_are_malformed() {
    let mut o = observer();
    let t0 = Instant::now();
    // Two questions.
    let mut two = query(1, "a.test");
    two[5] = 2;
    assert_eq!(
        feed(&mut o, sock(2, 1), server(), &two, t0, 1)[0].action,
        DnsAction::Malformed
    );
    // Header only, qdcount 0.
    let zero = [0u8, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        feed(&mut o, sock(2, 2), server(), &zero, t0, 2)[0].action,
        DnsAction::Malformed
    );
    // Compression in the question.
    let mut ptr = query(1, "a.test");
    ptr[12] = 0xC0;
    assert_eq!(
        feed(&mut o, sock(2, 3), server(), &ptr, t0, 3)[0].action,
        DnsAction::Malformed
    );
    // Truncated name.
    let cut = query(1, "a.test");
    assert_eq!(
        feed(&mut o, sock(2, 4), server(), &cut[..16], t0, 4)[0].action,
        DnsAction::Malformed
    );
    assert!(o.pending.is_empty(), "malformed queries are never tracked");
}

#[test]
fn malformed_flow_table_is_cleared_when_full() {
    let mut o = observer();
    let t0 = Instant::now();
    for i in 0..MALFORMED_MAX_FLOWS {
        feed(&mut o, sock(2, i as u16 + 1), server(), &[0], t0, 1);
    }
    assert_eq!(o.malformed_last.len(), MALFORMED_MAX_FLOWS);
    // The first flow is still rate limited...
    assert!(feed(&mut o, sock(2, 1), server(), &[0], t0, 2).is_empty());
    // ...but a new flow at capacity resets the table, forgetting it.
    assert_eq!(feed(&mut o, sock(7, 7), server(), &[0], t0, 3).len(), 1);
    assert_eq!(o.malformed_last.len(), 1);
    assert_eq!(feed(&mut o, sock(2, 1), server(), &[0], t0, 4).len(), 1);
}

#[test]
fn attribution_fills_pid_and_comm_when_known() {
    let res = Arc::new(TableResolver::default());
    res.learn(40000, 1234, "curl");
    let mut o = Observer::new(res, TIMEOUT, Duration::from_millis(ATTRIBUTION_GRACE_MS));
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "p.test"), t0, 1);
    let ev = feed(&mut o, server(), client(), &reply(1, "p.test", &[]), t0, 2).remove(0);
    assert_eq!(
        (ev.client_pid, ev.client_comm.as_deref()),
        (Some(1234), Some("curl"))
    );
    // Malformed events are attributed too.
    let ev = feed(&mut o, client(), server(), &[0], t0, 3).remove(0);
    assert_eq!(ev.client_pid, Some(1234));
}

#[test]
fn unattributed_event_is_parked_until_known_or_grace_expires() {
    let res = Arc::new(TableResolver::default());
    let mut o = Observer::new(res.clone(), TIMEOUT, Duration::from_millis(250));
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "park.test"), t0, 1);
    assert!(
        feed(
            &mut o,
            server(),
            client(),
            &reply(1, "park.test", &[]),
            t0,
            2
        )
        .is_empty(),
        "parked"
    );

    // Still unknown inside the grace period: stays parked.
    assert!(o.expire(t0 + Duration::from_millis(100)).is_empty());
    // The socket table learns the client: released with attribution, before the deadline.
    res.learn(40000, 77, "dig");
    let evs = o.expire(t0 + Duration::from_millis(150));
    assert_eq!(evs.len(), 1);
    assert_eq!(
        (evs[0].client_pid, evs[0].client_comm.as_deref()),
        (Some(77), Some("dig"))
    );
    assert!(o.expire(t0 + Duration::from_secs(1)).is_empty());

    // A client that never shows up is released unattributed at its deadline.
    let other = sock(2, 40001);
    feed(&mut o, other, server(), &query(2, "lost.test"), t0, 1);
    feed(&mut o, server(), other, &reply(2, "lost.test", &[]), t0, 2);
    assert!(o.expire(t0 + Duration::from_millis(249)).is_empty());
    let evs = o.expire(t0 + Duration::from_millis(250));
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].client_pid, None);
}

#[test]
fn drain_releases_parked_events() {
    let res = Arc::new(TableResolver::default());
    let mut o = Observer::new(res.clone(), TIMEOUT, Duration::from_secs(10));
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "park.test"), t0, 1);
    feed(
        &mut o,
        server(),
        client(),
        &reply(1, "park.test", &[]),
        t0,
        2,
    );
    res.learn(40000, 5, "late");
    let evs = o.drain();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].client_pid, Some(5));
}

#[test]
fn unanswered_query_is_also_parked_for_attribution() {
    let mut o = Observer::new(
        Arc::new(TableResolver::default()),
        TIMEOUT,
        Duration::from_millis(100),
    );
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(1, "u.test"), t0, 1);
    // Expired and parked in the same pass; released once the grace elapses.
    assert!(o.expire(t0 + TIMEOUT).is_empty());
    assert_eq!(o.expire(t0 + TIMEOUT + Duration::from_millis(100)).len(), 1);
}

const LATE: Duration = Duration::from_secs(30);

fn late_observer() -> Observer<TableResolver> {
    observer().with_late_window(LATE)
}

#[test]
fn a_late_response_pairs_with_its_unanswered_query_within_the_window() {
    let mut o = late_observer();
    let t0 = Instant::now();
    feed(
        &mut o,
        client(),
        server(),
        &query(4, "slow.test"),
        t0,
        1_000,
    );
    let unanswered = o.expire(t0 + TIMEOUT);
    assert_eq!(unanswered.len(), 1);
    assert_eq!(unanswered[0].rcode, None);
    // Ten seconds after the query: past the timeout, inside the late window.
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(4, "slow.test", &[[5, 6, 7, 8]]),
        t0 + Duration::from_secs(10),
        1_000 + 10_000_000_000,
    );
    assert_eq!(evs.len(), 1);
    let ev = &evs[0];
    assert!(!ev.unsolicited, "a late response is not unsolicited");
    assert!(ev.late, "the second event is flagged late");
    assert!(!unanswered[0].late, "the unanswered event is not");
    assert_eq!(ev.rcode, Some(0));
    assert_eq!(ev.timestamp_ns, 1_000, "timestamp is the query's");
    assert_eq!(ev.latency_us, 10_000_000);
    assert_eq!(ev.answers, vec![IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))]);
    // It answered a query seen on the wire, so its answers may feed the domain cache.
    assert_eq!(o.take_fresh_answers().len(), 1);
    // A copy of it is a duplicate, not another late pairing.
    assert!(feed(
        &mut o,
        server(),
        client(),
        &reply(4, "slow.test", &[[5, 6, 7, 8]]),
        t0 + Duration::from_secs(10),
        2
    )
    .is_empty());
}

#[test]
fn late_responses_outside_the_window_or_for_another_question_stay_unsolicited() {
    let t0 = Instant::now();
    // Without a late window.
    let mut o = observer();
    feed(&mut o, client(), server(), &query(4, "slow.test"), t0, 1);
    o.expire(t0 + TIMEOUT);
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(4, "slow.test", &[]),
        t0 + Duration::from_secs(6),
        2,
    );
    assert!(evs[0].unsolicited);

    // After the window has run out.
    let mut o = late_observer();
    feed(&mut o, client(), server(), &query(4, "slow.test"), t0, 1);
    o.expire(t0 + TIMEOUT);
    o.expire(t0 + TIMEOUT + LATE);
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(4, "slow.test", &[]),
        t0 + TIMEOUT + LATE,
        2,
    );
    assert!(evs[0].unsolicited);

    // Same client, server and id but another question: the key alone does not pair it.
    let mut o = late_observer();
    feed(&mut o, client(), server(), &query(4, "slow.test"), t0, 1);
    o.expire(t0 + TIMEOUT);
    let evs = feed(
        &mut o,
        server(),
        client(),
        &reply(4, "other.test", &[]),
        t0 + Duration::from_secs(6),
        2,
    );
    assert!(evs[0].unsolicited);
    assert_eq!(evs[0].domain, "other.test");
}

#[test]
fn a_different_second_response_is_a_conflict_and_copies_are_not() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(9, "bank.test"), t0, 1);
    let genuine = reply(9, "bank.test", &[[1, 2, 3, 4], [1, 2, 3, 5]]);
    assert_eq!(feed(&mut o, server(), client(), &genuine, t0, 2).len(), 1);
    // Copies (another interface, a resend) are not conflicts, nor is the same set in another
    // order.
    assert!(feed(&mut o, server(), client(), &genuine, t0, 3).is_empty());
    let reordered = reply(9, "bank.test", &[[1, 2, 3, 5], [1, 2, 3, 4]]);
    assert!(feed(&mut o, server(), client(), &reordered, t0, 3).is_empty());
    assert!(o.take_conflicts().is_empty());
    // A response to another question under the same key is not a second answer to this one.
    let other = reply(9, "other.test", &[[6, 6, 6, 6]]);
    assert!(feed(&mut o, server(), client(), &other, t0, 4).is_empty());
    assert!(o.take_conflicts().is_empty());

    let forged = reply(9, "bank.test", &[[6, 6, 6, 6]]);
    assert!(feed(&mut o, server(), client(), &forged, t0, 5).is_empty());
    let conflicts = o.take_conflicts();
    assert_eq!(conflicts.len(), 1);
    let c = &conflicts[0];
    assert_eq!((c.client, c.server), (client(), server()));
    assert_eq!((c.domain.as_str(), c.qtype), ("bank.test", QTYPE_A));
    assert_eq!((c.first_rcode, c.second_rcode), (0, 0));
    assert_eq!(
        c.first_answers,
        [
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 5))
        ]
    );
    assert_eq!(c.second_answers, [IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))]);
    assert_eq!(c.timestamp_ns, 5);
    // One report per exchange: more forgeries add nothing.
    let forged2 = reply(9, "bank.test", &[[7, 7, 7, 7]]);
    feed(&mut o, server(), client(), &forged2, t0, 6);
    assert!(o.take_conflicts().is_empty());
}

#[test]
fn a_different_response_code_is_a_conflict_and_the_window_is_the_timeout() {
    let mut o = observer();
    let t0 = Instant::now();
    feed(&mut o, client(), server(), &query(3, "x.test"), t0, 1);
    // NOERROR without addresses (NODATA) first: only the response code tells the two apart.
    feed(&mut o, server(), client(), &reply(3, "x.test", &[]), t0, 2);
    let nxdomain = dns(3, 0x8183, "x.test", QTYPE_A, &[]);
    feed(
        &mut o,
        server(),
        client(),
        &nxdomain,
        t0 + Duration::from_millis(5),
        3,
    );
    let c = o.take_conflicts();
    assert_eq!(c.len(), 1);
    assert_eq!((c[0].first_rcode, c[0].second_rcode), (0, 3));

    // Once the exchange is forgotten (after the timeout), a different response is merely
    // unsolicited.
    let mut o = observer();
    feed(&mut o, client(), server(), &query(3, "x.test"), t0, 1);
    feed(
        &mut o,
        server(),
        client(),
        &reply(3, "x.test", &[[1, 1, 1, 1]]),
        t0,
        2,
    );
    o.expire(t0 + TIMEOUT);
    let evs = feed(&mut o, server(), client(), &nxdomain, t0 + TIMEOUT, 3);
    assert!(evs[0].unsolicited);
    assert!(o.take_conflicts().is_empty());
}
