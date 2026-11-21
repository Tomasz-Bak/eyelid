//! Root-only integration tests: real `AF_PACKET` capture of real UDP traffic on loopback.
//!
//! Run by `docker/stages.sh taps` (`--ignored --test-threads=1`: the tests bind port 53).

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eyelid_dns::packet::decode_udp;
use eyelid_dns::{wire, Blocklist, NoopPidResolver, Observer, PacketSocket};

const ANSWER: [u8; 4] = [10, 1, 2, 3];

/// One captured UDP datagram.
struct Seen {
    src: SocketAddr,
    dst: SocketAddr,
    payload: Vec<u8>,
    timestamp_ns: u64,
}

/// Answers one query on `addr` (port 53) with a single A record, then exits.
fn spawn_responder(addr: &str) -> thread::JoinHandle<()> {
    let server = UdpSocket::bind(addr).unwrap_or_else(|e| panic!("bind {addr} (needs root and a free port): {e}"));
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        let Ok((n, from)) = server.recv_from(&mut buf) else { return };
        let mut r = buf[..n].to_vec();
        r[2] |= 0x80; // QR
        r[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT
        r.extend_from_slice(&wire::QNAME_PTR);
        r.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        r.extend_from_slice(&ANSWER);
        let _ = server.send_to(&r, from);
    })
}

/// Reads packets for `window`, returning every UDP datagram seen.
fn capture_for(socket: &PacketSocket, window: Duration) -> Vec<Seen> {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let end = Instant::now() + window;
    while Instant::now() < end {
        match socket.recv(&mut buf).expect("recv") {
            Some(c) => {
                if let Some(d) = decode_udp(&buf[..c.len]) {
                    seen.push(Seen { src: d.src, dst: d.dst, payload: d.payload.to_vec(), timestamp_ns: c.timestamp_ns });
                }
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    }
    seen
}

/// Sends one query from an ephemeral loopback client to the responder at `server` (port 53) and
/// checks the capture socket delivers each datagram exactly once, with kernel timestamps, and
/// that the observer pairs them into one event.
fn exchange_is_captured_once_and_paired(server: &str, client_bind: &str) {
    let socket = PacketSocket::open().expect("open capture socket (needs CAP_NET_RAW)");
    // The kernel switches packet timestamping on lazily after the first `SO_TIMESTAMPNS`;
    // packets arriving in that first moment are stamped when read instead of when received.
    thread::sleep(Duration::from_millis(100));
    let responder = spawn_responder(server);

    let client = UdpSocket::bind(client_bind).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let query = wire::build_query(0x4242, "capture.example", 1, true);
    client.send_to(&query, server).unwrap();
    let mut buf = [0u8; 512];
    client.recv_from(&mut buf).expect("response from the test responder");
    responder.join().unwrap();

    let seen = capture_for(&socket, Duration::from_millis(300));
    // The kernel hands loopback traffic to packet sockets twice (outgoing and incoming); the
    // capture socket must collapse that to one copy per packet.
    let flows: Vec<_> = seen.iter().map(|s| (s.src, s.dst)).collect();
    assert_eq!(seen.len(), 2, "one query and one response, got {flows:?}");

    let now_ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    for s in &seen {
        assert!(
            s.timestamp_ns > now_ns - 60_000_000_000 && s.timestamp_ns <= now_ns,
            "packet timestamp {} is not a recent epoch time (now {now_ns})",
            s.timestamp_ns
        );
    }

    let mut observer = Observer::new(
        Arc::new(RwLock::new(Blocklist::new())),
        Arc::new(NoopPidResolver),
        Duration::from_secs(5),
        Duration::ZERO,
    );
    let mut events = Vec::new();
    for s in &seen {
        let d = eyelid_dns::packet::Datagram { src: s.src, dst: s.dst, payload: &s.payload };
        events.extend(observer.on_datagram(&d, Instant::now(), s.timestamp_ns));
    }
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.domain, "capture.example");
    assert_eq!(e.rcode, Some(0));
    assert_eq!(e.server_addr, Some(server.parse().unwrap()));
    assert_eq!(e.client_addr, client.local_addr().unwrap());
    assert_eq!(e.answers, vec![IpAddr::from(ANSWER)]);
    assert!(!e.unsolicited && !e.truncated);
    let (query_ns, response_ns) = (seen[0].timestamp_ns, seen[1].timestamp_ns);
    assert!(response_ns > query_ns, "response stamped at {response_ns}, not after its query at {query_ns}");
    assert_eq!(e.latency_us, (response_ns - query_ns) / 1000, "latency comes from the kernel timestamps");
    assert_eq!(observer.pending_len(), 0);
    assert_eq!(observer.take_fresh_answers().len(), 1);
}

#[test]
#[ignore = "requires root"]
fn exchange_on_loopback_is_captured_once_and_paired() {
    exchange_is_captured_once_and_paired("127.0.0.1:53", "127.0.0.1:0");
}

#[test]
#[ignore = "requires root"]
fn exchange_on_ipv6_loopback_is_captured_once_and_paired() {
    exchange_is_captured_once_and_paired("[::1]:53", "[::1]:0");
}

#[test]
#[ignore = "requires root"]
fn only_port_53_udp_is_captured_and_the_filter_is_locked() {
    let socket = PacketSocket::open().expect("open capture socket (needs CAP_NET_RAW)");

    let sink_other = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sink_dns = UdpSocket::bind("127.0.0.1:53").expect("bind 127.0.0.1:53 (needs root and a free port)");
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.send_to(b"not dns, other port", sink_other.local_addr().unwrap()).unwrap();
    sender.send_to(b"to port 53", "127.0.0.1:53").unwrap();

    let seen = capture_for(&socket, Duration::from_millis(300));
    assert_eq!(seen.len(), 1, "only the port-53 datagram may be captured, got {} datagrams", seen.len());
    assert_eq!(seen[0].payload, b"to port 53");
    drop(sink_dns);

    // SO_LOCK_FILTER: the process must not be able to widen or remove the filter.
    let rc = unsafe {
        libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_DETACH_FILTER, (&0 as *const libc::c_int).cast(), 4)
    };
    assert_eq!(rc, -1, "detaching a locked filter must fail");
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
}
