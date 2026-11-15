use eyelid_bpf::Taps;
use eyelid_common::TelemetryRecord;
use std::time::{Duration, Instant};

fn collect(taps: &mut Taps, mut until: impl FnMut(&[TelemetryRecord]) -> bool) -> Vec<TelemetryRecord> {
    let mut records = Vec::new();
    let start = Instant::now();
    let deadline = Duration::from_secs(5);
    while !until(&records) {
        if start.elapsed() > deadline {
            panic!("timed out waiting for events");
        }
        let _ = taps.poll(100, |rec| records.push(rec));
    }
    records
}

#[test]
#[ignore = "requires root"]
fn root_exec_and_exit_events() {
    let mut taps = Taps::load().expect("Taps::load (run as root)");
    let mut child = std::process::Command::new("/bin/sh")
        .args(["-c", "exit 3"])
        .spawn()
        .expect("spawn sh");
    let pid = child.id();
    let _ = child.wait().expect("wait child");
    let records = collect(&mut taps, |recs| {
        let has_exec = recs
            .iter()
            .any(|r| matches!(r, TelemetryRecord::ProcessExec(e) if e.pid == pid));
        let has_exit = recs
            .iter()
            .any(|r| matches!(r, TelemetryRecord::ProcessExit(e) if e.pid == pid));
        has_exec && has_exit
    });
    let exec = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::ProcessExec(e) if e.pid == pid => Some(e),
            _ => None,
        })
        .unwrap();
    let exit = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::ProcessExit(e) if e.pid == pid => Some(e),
            _ => None,
        })
        .unwrap();
    assert_eq!(exec.filename, "/bin/sh");
    assert_eq!(exec.ppid, std::process::id());
    assert_eq!(exec.uid, 0);
    assert_eq!(exit.exit_code, 3);
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    assert!((exec.timestamp_ns as i64 - now_ns as i64).abs() < 60_000_000_000);
    assert!((exit.timestamp_ns as i64 - now_ns as i64).abs() < 60_000_000_000);
    assert!(exit.timestamp_ns >= exec.timestamp_ns);
}

#[test]
#[ignore = "requires root"]
fn root_signal_exit_status() {
    let mut taps = Taps::load().expect("Taps::load (run as root)");
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = child.id();
    child.kill().expect("kill sleep");
    let _ = child.wait().expect("wait child");
    let records = collect(&mut taps, |recs| {
        recs.iter()
            .any(|r| matches!(r, TelemetryRecord::ProcessExit(e) if e.pid == pid))
    });
    let exit = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::ProcessExit(e) if e.pid == pid => Some(e),
            _ => None,
        })
        .unwrap();
    assert_eq!(exit.exit_code, 137);
}

#[test]
#[ignore = "requires root"]
fn root_tcp_connect_socket_event() {
    let mut taps = Taps::load().expect("Taps::load (run as root)");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let lport = listener.local_addr().unwrap().port();
    let stream = std::net::TcpStream::connect(("127.0.0.1", lport)).expect("connect stream");
    let cport = stream.local_addr().unwrap().port();
    let records = collect(&mut taps, |recs| {
        let has_syn = recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.new_state == 2 && s.dport == lport),
        );
        let has_est = recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.new_state == 1 && s.sport == cport),
        );
        has_syn && has_est
    });
    let syn = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.new_state == 2 && s.dport == lport => Some(s),
            _ => None,
        })
        .unwrap();
    let est = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.new_state == 1 && s.sport == cport => Some(s),
            _ => None,
        })
        .unwrap();
    let my_pid = std::process::id();
    assert_eq!(syn.pid, my_pid);
    assert_eq!(syn.protocol, 6);
    assert_eq!(syn.family, 2);
    assert_eq!(
        syn.saddr,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        syn.daddr,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(est.pid, my_pid);
    assert_eq!(est.protocol, 6);
    assert_eq!(est.family, 2);
    assert_eq!(est.sport, cport);
    assert_eq!(est.dport, lport);
    assert_eq!(
        est.saddr,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    );
    assert_eq!(
        est.daddr,
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))
    );
}

#[test]
#[ignore = "requires root"]
fn root_passive_connection_attributed_to_listener() {
    let mut taps = Taps::load().expect("Taps::load");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    let records = collect(&mut taps, |recs| {
        recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.sport == port && s.old_state == 3 && s.new_state == 1),
        )
    });
    let state_ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.sport == port && s.old_state == 3 && s.new_state == 1 => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(state_ev.pid, std::process::id());
}

#[test]
#[ignore = "requires root"]
fn root_preexisting_listener_seeded() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut taps = Taps::load().expect("Taps::load");
    let _stream = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (_accepted, _) = listener.accept().unwrap();
    let records = collect(&mut taps, |recs| {
        recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.sport == port && s.old_state == 3 && s.new_state == 1),
        )
    });
    let state_ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.sport == port && s.old_state == 3 && s.new_state == 1 => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(state_ev.pid, std::process::id());
}

#[test]
#[ignore = "requires root"]
fn root_preexisting_established_socket_seeded() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let lport = listener.local_addr().unwrap().port();
    let client = std::net::TcpStream::connect(("127.0.0.1", lport)).expect("connect client");
    let cport = client.local_addr().unwrap().port();
    let (_accepted, _) = listener.accept().expect("accept stream");

    let mut taps = Taps::load().expect("Taps::load");
    drop(client);

    let records = collect(&mut taps, |recs| {
        recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.sport == cport),
        )
    });
    let ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.sport == cport => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(ev.pid, std::process::id());
}

#[test]
#[ignore = "requires root"]
fn root_tcp_close_event_attributed() {
    let mut taps = Taps::load().expect("Taps::load");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let lport = listener.local_addr().unwrap().port();
    let client = std::net::TcpStream::connect(("127.0.0.1", lport)).expect("connect client");
    let cport = client.local_addr().unwrap().port();
    let (accepted, _) = listener.accept().expect("accept stream");

    drop(client);
    drop(accepted);

    let records = collect(&mut taps, |recs| {
        recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.sport == cport && s.new_state == 7),
        )
    });
    let close_ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.sport == cport && s.new_state == 7 => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(close_ev.pid, std::process::id());
    assert_eq!(close_ev.protocol, 6);
}

#[test]
#[ignore = "requires root"]
fn root_ipv6_tcp_connect_socket_event() {
    let mut taps = Taps::load().expect("Taps::load (run as root)");
    let listener = std::net::TcpListener::bind("[::1]:0").expect("bind listener");
    let lport = listener.local_addr().unwrap().port();
    let stream = std::net::TcpStream::connect(("::1", lport)).expect("connect stream");
    let cport = stream.local_addr().unwrap().port();
    let records = collect(&mut taps, |recs| {
        let has_syn = recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.new_state == 2 && s.dport == lport),
        );
        let has_est = recs.iter().any(
            |r| matches!(r, TelemetryRecord::SocketState(s) if s.new_state == 1 && s.sport == cport),
        );
        has_syn && has_est
    });
    let est = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.new_state == 1 && s.sport == cport => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(est.family, 10);
    assert_eq!(est.saddr, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    assert_eq!(est.daddr, std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
    assert_eq!(est.pid, std::process::id());
}

#[test]
#[ignore = "requires root"]
fn root_thread_exit_not_reported() {
    let mut taps = Taps::load().expect("Taps::load");
    let handle = std::thread::spawn(|| {
        unsafe { libc::syscall(libc::SYS_gettid) as u32 }
    });
    let tid = handle.join().expect("join thread");

    let mut sentinel = std::process::Command::new("/bin/true")
        .spawn()
        .expect("spawn true");
    let sentinel_pid = sentinel.id();
    let _ = sentinel.wait().expect("wait sentinel");

    let records = collect(&mut taps, |recs| {
        recs.iter().any(
            |r| matches!(r, TelemetryRecord::ProcessExit(e) if e.pid == sentinel_pid),
        )
    });

    assert_ne!(tid, std::process::id());
    assert!(!records.iter().any(
        |r| matches!(r, TelemetryRecord::ProcessExit(e) if e.pid == tid),
    ));
}

#[test]
#[ignore = "requires root"]
fn root_udp_dns_routing_lookup_event() {
    let mut taps = Taps::load().expect("Taps::load");
    assert!(taps.fib_attached(), "fib probes attach on this kernel");
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp socket");
    let sport = sock.local_addr().expect("local addr").port();
    let _ = sock.send_to(b"q", "127.0.0.1:53");

    let records = collect(&mut taps, |recs| {
        recs.iter().any(|r| {
            matches!(
                r,
                TelemetryRecord::SocketState(s)
                    if s.protocol == 17 && s.dport == 53 && s.sport == sport
            )
        })
    });

    let ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s)
                if s.protocol == 17 && s.dport == 53 && s.sport == sport =>
            {
                Some(s)
            }
            _ => None,
        })
        .unwrap();

    assert_eq!(ev.pid, std::process::id());
    assert_eq!(ev.family, 2);
    assert_eq!(ev.new_state, 1);
    assert_eq!(
        ev.daddr,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap()
    );
}

#[test]
#[ignore = "requires root"]
fn root_seed_listener_port_collision_tolerated() {
    let l_v4 = std::net::TcpListener::bind("127.0.0.1:0").expect("bind v4 listener");
    let p = l_v4.local_addr().expect("local addr v4").port();
    let l_v6 = std::net::TcpListener::bind(format!("[::1]:{p}")).expect("bind v6 listener on same port");

    let mut taps = Taps::load().expect("Taps::load");
    assert!(
        taps.seed_result().is_ok(),
        "seed_result should be ok: {:?}",
        taps.seed_result()
    );

    let _stream = std::net::TcpStream::connect(format!("[::1]:{p}")).expect("connect v6");
    let (_accepted, _) = l_v6.accept().expect("accept v6 stream");

    let records = collect(&mut taps, |recs| {
        recs.iter().any(|r| {
            matches!(
                r,
                TelemetryRecord::SocketState(s) if s.sport == p && s.new_state == 1
            )
        })
    });

    let ev = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::SocketState(s) if s.sport == p && s.new_state == 1 => Some(s),
            _ => None,
        })
        .unwrap();

    assert_eq!(ev.pid, std::process::id());
}

#[test]
#[ignore = "requires root"]
fn root_event_timestamps_are_wall_clock() {
    let mut taps = Taps::load().expect("Taps::load (run as root)");
    let before = eyelid_common::util::now_epoch_ns();
    let mut child = std::process::Command::new("/bin/true").spawn().expect("spawn true");
    let pid = child.id();
    let _ = child.wait().expect("wait child");
    let records = collect(&mut taps, |recs| {
        recs.iter().any(|r| matches!(r, TelemetryRecord::ProcessExec(e) if e.pid == pid))
    });
    let after = eyelid_common::util::now_epoch_ns();
    let ts = records
        .iter()
        .find_map(|r| match r {
            TelemetryRecord::ProcessExec(e) if e.pid == pid => Some(e.timestamp_ns),
            _ => None,
        })
        .expect("exec record");
    // Boot-time probe clock + REALTIME-BOOTTIME offset must land inside the observed wall-clock
    // window (small slack for the two clock reads inside the offset).
    let slack = 100 * eyelid_common::util::NANOS_PER_MILLI;
    assert!(ts + slack >= before && ts <= after + slack, "exec ts {ts} outside [{before}, {after}]");
}
