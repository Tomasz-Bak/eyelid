use super::*;
use crate::model::support::*;
use eyelid_logfmt::decoder::Anomaly;

#[test]
fn anomaly_counts_and_markers_do_not() {
    let mut m = Model::new();
    m.ingest(Item::Anomaly(Anomaly::TruncatedTail { offset: 9, have: 3 }));
    assert_eq!(m.counters.anomalies, 1);
    m.ingest(frame(Body::Reload(eyelid_logfmt::body::Reload {
        timestamp_ns: 1,
        target: "t".into(),
        rules: 1,
        elapsed_ms: 1,
        path: "p".into(),
    })));
    assert_eq!(m.counters.reloads, 1);
    assert_eq!(m.counters.anomalies, 1);
}

/// Asserts `conns` and `pid_conns` describe exactly the same set of connections.
fn assert_index_consistent(m: &Model) {
    let indexed: usize = m.pid_conns.values().map(Vec::len).sum();
    assert_eq!(indexed, m.conns.len(), "index size differs from conns");
    for (pid, keys) in &m.pid_conns {
        assert!(!keys.is_empty(), "empty index entry for pid {pid}");
        for k in keys {
            assert_eq!(m.conns.get(k).map(|c| c.pid), Some(*pid));
        }
    }
}

#[test]
fn exec_tracks_process_and_counts() {
    let mut m = Model::new();
    let mut e = exec_ev(10, 1, 500, false);
    e.exe_hash = Some([7; 32]);
    e.exe_path = Some("/usr/bin/x".into());
    m.apply(TelemetryRecord::ProcessExec(e));
    let p = &m.procs[&10];
    assert_eq!((p.pid, p.ppid, p.uid, p.started_ns), (10, 1, 1000, 500));
    assert_eq!(p.comm, "c10");
    assert_eq!(p.filename, "/bin/c10");
    assert_eq!(p.exe_hash, Some([7; 32]));
    assert_eq!(p.exe_path.as_deref(), Some("/usr/bin/x"));
    assert_eq!(m.counters.exec, 1);
    assert_eq!(m.events.len(), 1);
    assert_eq!(m.total_events(), 1);
}

#[test]
fn snapshot_exec_fills_table_but_not_counters_or_feed() {
    let mut m = Model::new();
    m.apply(TelemetryRecord::ProcessExec(exec_ev(5, 1, 1, true)));
    assert!(m.procs.contains_key(&5));
    assert_eq!(m.counters, Counters::default());
    assert!(m.events.is_empty());
    assert_eq!(m.total_events(), 0);
}

#[test]
fn loaded_taps_snapshot_drops_unlisted_processes_started_before_boot_only() {
    let boot = |taps_loaded| eyelid_logfmt::body::Boot {
        timestamp_ns: 1000,
        daemon_pid: 1,
        version: "t".into(),
        bpf: true,
        observe: false,
        taps_loaded,
        boot_id: None,
        boot_time_ns: None,
        seal: None,
    };
    for (taps_loaded, expect) in [(true, vec![5, 6]), (false, vec![5, 6, 7])] {
        let mut m = Model::new();
        m.apply(exec(7, 500));
        m.begin_run(&boot(taps_loaded));
        m.apply(TelemetryRecord::ProcessExec(exec_ev(5, 1, 100, true)));
        m.apply(exec(6, 1010));
        let mut pids: Vec<u32> = m.procs.keys().copied().collect();
        pids.sort_unstable();
        assert_eq!(pids, expect, "taps_loaded={taps_loaded}");
    }
}

#[test]
fn re_exec_of_same_pid_replaces_entry() {
    let mut m = Model::new();
    m.apply(exec(10, 100));
    let mut e = exec_ev(10, 2, 200, false);
    e.comm = "new".into();
    m.apply(TelemetryRecord::ProcessExec(e));
    assert_eq!(m.procs.len(), 1);
    assert_eq!(
        (
            m.procs[&10].comm.as_str(),
            m.procs[&10].ppid,
            m.procs[&10].started_ns
        ),
        ("new", 2, 200)
    );
    assert_eq!(m.counters.exec, 2);
}

#[test]
fn exit_removes_process_and_only_its_connections() {
    let mut m = Model::new();
    m.apply(exec(10, 1));
    m.apply(exec(11, 1));
    m.apply(sock(10, 1000, 2, TCP_ESTABLISHED, 5));
    m.apply(sock(10, 1001, 2, TCP_ESTABLISHED, 6));
    m.apply(sock(11, 2000, 2, TCP_ESTABLISHED, 7));
    m.apply(exit(10, 9));
    assert!(!m.procs.contains_key(&10));
    assert!(m.procs.contains_key(&11));
    assert_eq!(m.conns.len(), 1);
    assert!(m.conns.contains_key(&key_of(2000)));
    assert!(!m.pid_conns.contains_key(&10));
    assert_index_consistent(&m);
    assert_eq!(m.counters.exit, 1);
}

#[test]
fn exit_of_unknown_pid_is_harmless_but_counted() {
    let mut m = Model::new();
    m.apply(exit(999, 1));
    assert_eq!(m.counters.exit, 1);
    assert_eq!(m.events.len(), 1);
    assert!(m.procs.is_empty());
}

#[test]
fn established_adds_connection_with_domain() {
    let mut m = Model::new();
    let mut s = sock_ev(10, 40000, 2, TCP_ESTABLISHED, 77);
    s.remote_domain = Some("example.com".into());
    m.apply(TelemetryRecord::SocketState(s));
    let c = &m.conns[&key_of(40000)];
    assert_eq!((c.pid, c.since_ns), (10, 77));
    assert_eq!(c.remote_domain.as_deref(), Some("example.com"));
    assert_eq!(m.pid_conns[&10], vec![key_of(40000)]);
    assert_eq!(m.counters.socket, 1);
    assert_index_consistent(&m);
}

#[test]
fn leaving_established_or_reaching_close_removes_connection() {
    let mut m = Model::new();
    for (sport, old, new) in [
        (1u16, TCP_ESTABLISHED, 4u8),
        (2, 4, TCP_CLOSE),
        (3, 8, TCP_CLOSE),
    ] {
        m.apply(sock(10, sport, 2, TCP_ESTABLISHED, 1));
        assert!(m.conns.contains_key(&key_of(sport)));
        m.apply(sock(10, sport, old, new, 2));
        assert!(!m.conns.contains_key(&key_of(sport)), "sport {sport}");
    }
    assert!(m.conns.is_empty());
    assert!(m.pid_conns.is_empty());
    assert_eq!(m.counters.socket, 6);
}

#[test]
fn other_transitions_leave_connections_alone() {
    let mut m = Model::new();
    m.apply(sock(10, 1, 2, TCP_ESTABLISHED, 1));
    // SYN_SENT -> SYN_RECV, LISTEN transitions and unrelated closes of other keys.
    m.apply(sock(10, 1, 2, 3, 2));
    m.apply(sock(10, 99, 2, 3, 2));
    m.apply(sock(10, 99, 4, TCP_CLOSE, 2));
    assert_eq!(m.conns.len(), 1);
    assert_index_consistent(&m);
    assert_eq!(m.events.len(), 4);
}

#[test]
fn reestablishing_same_key_updates_owner_without_stale_index() {
    let mut m = Model::new();
    m.apply(sock(10, 1, 2, TCP_ESTABLISHED, 1));
    m.apply(sock(20, 1, 2, TCP_ESTABLISHED, 2));
    assert_eq!(m.conns.len(), 1);
    assert_eq!(m.conns[&key_of(1)].pid, 20);
    assert!(!m.pid_conns.contains_key(&10));
    assert_index_consistent(&m);
    // The old owner exiting must not kill the connection now owned by pid 20.
    m.apply(exit(10, 3));
    assert_eq!(m.conns.len(), 1);
    // Same owner again: still a single index entry.
    m.apply(sock(20, 1, 2, TCP_ESTABLISHED, 4));
    assert_eq!(m.pid_conns[&20].len(), 1);
    assert_index_consistent(&m);
}

#[test]
fn connection_table_evicts_oldest_at_capacity() {
    let mut m = Model::new();
    // since_ns = sport + 1000, so port 0 is the oldest; ports are distinct per conn.
    for i in 0..MAX_CONNS {
        m.apply(sock(
            i as u32 % 7,
            i as u16,
            2,
            TCP_ESTABLISHED,
            1000 + i as u64,
        ));
    }
    assert_eq!(m.conns.len(), MAX_CONNS);
    // Refreshing an existing key never evicts.
    m.apply(sock(1, 5, 2, TCP_ESTABLISHED, 99_999));
    assert_eq!(m.conns.len(), MAX_CONNS);
    assert!(m.conns.contains_key(&key_of(0)));
    // A new key at capacity evicts the oldest one (port 0 is oldest; key_of(5) was refreshed).
    let mut s = sock_ev(1, 0, 2, TCP_ESTABLISHED, 200_000);
    s.dport = 8080;
    m.apply(TelemetryRecord::SocketState(s));
    assert_eq!(m.conns.len(), MAX_CONNS);
    assert!(!m.conns.contains_key(&key_of(0)));
    assert!(m.conns.contains_key(&key_of(1)));
    assert_index_consistent(&m);
}

#[test]
fn process_table_evicts_oldest_at_capacity() {
    let mut m = Model::new();
    for pid in 0..MAX_PROCS as u32 {
        m.apply(exec(pid, 1000 + u64::from(pid)));
    }
    assert_eq!(m.procs.len(), MAX_PROCS);
    // Re-exec of a present pid does not evict.
    m.apply(exec(3, 9_000_000));
    assert_eq!(m.procs.len(), MAX_PROCS);
    assert!(m.procs.contains_key(&0));
    m.apply(exec(MAX_PROCS as u32 + 1, 9_000_001));
    assert_eq!(m.procs.len(), MAX_PROCS);
    assert!(!m.procs.contains_key(&0));
    assert!(m.procs.contains_key(&1));
}

#[test]
fn evict_oldest_picks_smallest_age_and_skips_present_keys() {
    let mut map: HashMap<&str, u64> = HashMap::from([("a", 30), ("b", 10), ("c", 20)]);
    assert_eq!(evict_oldest(&mut map, &"a", 3, |v| *v), None);
    assert_eq!(map.len(), 3);
    assert_eq!(evict_oldest(&mut map, &"d", 4, |v| *v), None);
    assert_eq!(evict_oldest(&mut map, &"d", 3, |v| *v), Some(10));
    assert!(!map.contains_key("b"));
    let mut empty: HashMap<&str, u64> = HashMap::new();
    assert_eq!(evict_oldest(&mut empty, &"x", 0, |v| *v), None);
}

#[test]
fn dns_aggregates_per_domain_and_keeps_recent() {
    let mut m = Model::new();
    m.apply(dns("a.test", 10));
    m.apply(dns("a.test", 30));
    m.apply(dns("b.test", 20));
    assert_eq!(m.counters.dns, 3);
    assert_eq!(m.domains["a.test"].queries, 2);
    assert_eq!(m.domains["a.test"].last_ns, 30);
    assert_eq!(m.domains["b.test"].queries, 1);
    assert_eq!(m.dns_recent.back().unwrap().domain, "b.test");
    assert_eq!(m.dns_recent.front().unwrap().timestamp_ns, 10);
    assert_eq!(m.events.len(), 3);
}

#[test]
fn a_late_dns_answer_is_listed_but_not_counted_as_a_query() {
    let mut m = Model::new();
    m.apply(dns("a.test", 10));
    let mut late = dns("a.test", 10);
    if let TelemetryRecord::DnsQuery(d) = &mut late {
        d.late = true;
    }
    m.apply(late);
    assert_eq!(m.counters.dns, 1);
    assert_eq!(m.domains["a.test"].queries, 1);
    assert_eq!(m.dns_recent.len(), 2);
    assert!(m.dns_recent[1].late);
}

#[test]
fn dns_recent_ring_drops_oldest() {
    let mut m = Model::new();
    for i in 0..MAX_DNS_RECENT as u64 + 5 {
        m.apply(dns("d.test", i));
    }
    assert_eq!(m.dns_recent.len(), MAX_DNS_RECENT);
    assert_eq!(m.dns_first_seq, SEQ_BASE + 5);
    assert_eq!(m.dns_recent.front().unwrap().timestamp_ns, 5);
    assert_eq!(
        m.dns_recent.back().unwrap().timestamp_ns,
        MAX_DNS_RECENT as u64 + 4
    );
    assert_eq!(m.domains["d.test"].queries, MAX_DNS_RECENT as u64 + 5);
}

#[test]
fn domain_table_evicts_least_recently_queried() {
    let mut m = Model::new();
    for i in 0..MAX_DOMAINS as u64 {
        m.apply(dns(&format!("d{i}.test"), 100 + i));
    }
    // Refresh the would-be victim, so the next-oldest goes instead.
    m.apply(dns("d0.test", 50_000));
    assert_eq!(m.domains.len(), MAX_DOMAINS);
    m.apply(dns("new.test", 60_000));
    assert_eq!(m.domains.len(), MAX_DOMAINS);
    assert!(m.domains.contains_key("d0.test"));
    assert!(!m.domains.contains_key("d1.test"));
    assert!(m.domains.contains_key("new.test"));
}

#[test]
fn event_feed_is_bounded_and_newest_last() {
    let mut m = Model::new();
    for i in 0..MAX_EVENTS as u64 + 3 {
        m.apply(enc_dns(i));
    }
    assert_eq!(m.events.len(), MAX_EVENTS);
    assert_eq!(m.events.front().unwrap().timestamp_ns(), 3);
    assert_eq!(
        m.events.back().unwrap().timestamp_ns(),
        MAX_EVENTS as u64 + 2
    );
    assert_eq!(m.counters.encrypted_dns, MAX_EVENTS as u64 + 3);
    assert_eq!(
        m.events_first_seq,
        SEQ_BASE + 3,
        "row identity advances with each eviction"
    );
}

#[test]
fn total_events_sums_event_kinds_only() {
    let mut m = Model::new();
    m.apply(exec(1, 1));
    m.apply(exit(1, 2));
    m.apply(sock(1, 1, 2, TCP_ESTABLISHED, 3));
    m.apply(dns("x.test", 4));
    m.apply(enc_dns(5));
    m.counters.reloads = 40;
    m.counters.anomalies = 50;
    assert_eq!(m.total_events(), 5);
}

#[test]
fn ingest_routes_records_and_ignores_housekeeping_frames() {
    let mut m = Model::new();
    m.ingest(frame(Body::Record(exec(3, 1))));
    assert!(m.procs.contains_key(&3));
    m.ingest(frame(Body::Heartbeat(eyelid_logfmt::body::Heartbeat {
        timestamp_ns: 1,
        beat: 1,
    })));
    assert_eq!(
        m.counters,
        Counters {
            exec: 1,
            ..Default::default()
        }
    );
    assert_eq!(m.events.len(), 1);
    assert!(m.alerts.is_empty());
    assert_eq!(m.notice, None);
}

#[test]
fn notice_frame_sets_and_replaces_header_notice() {
    use eyelid_logfmt::body::{Notice, NoticeLevel};
    let mut m = Model::new();
    let n = |msg: &str| {
        frame(Body::Notice(Notice {
            timestamp_ns: 1,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: msg.into(),
        }))
    };
    m.ingest(n("exe helper lost"));
    assert_eq!(m.notice.as_deref(), Some("exe helper lost"));
    m.ingest(n("second"));
    assert_eq!(m.notice.as_deref(), Some("second"));
}

mod devices {
    use super::*;
    use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem};

    fn event(action: DeviceAction, devpath: &str, item: Option<DeviceItem>, ts: u64) -> Item {
        frame(Body::DeviceEvent(DeviceEvent {
            timestamp_ns: ts,
            action,
            class: DeviceClass::Usb,
            devpath: devpath.into(),
            item,
        }))
    }

    #[test]
    fn events_are_bounded_and_never_touch_the_header_notice_or_rate() {
        let mut m = Model::new();
        for i in 0..(MAX_DEVICE_EVENTS as u64 + 10) {
            m.ingest(event(DeviceAction::Bind, "/devices/x", None, i));
        }
        assert_eq!(m.device_events.len(), MAX_DEVICE_EVENTS);
        assert_eq!(m.device_events.front().unwrap().timestamp_ns, 10);
        assert_eq!(m.counters.device_events, MAX_DEVICE_EVENTS as u64 + 10);
        assert_eq!(m.notice, None);
        assert_eq!(m.total_events(), 0);
    }
}

mod notices {
    use super::*;
    use eyelid_logfmt::body::{Notice, NoticeLevel};

    fn notice(msg: &str, severity: eyelid_common::Severity) -> Item {
        frame(Body::Notice(Notice {
            timestamp_ns: 1,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity,
            message: msg.into(),
        }))
    }

    #[test]
    fn only_notices_of_medium_or_higher_severity_raise_the_header_notice() {
        use eyelid_common::Severity::{Critical, High, Low, Medium};
        let mut m = Model::new();
        m.ingest(notice(
            "manifest /etc/eyelid/manifest.toml: 12 entries, fingerprint 0123456789abcdef",
            Low,
        ));
        m.ingest(notice(
            "hardware baseline /etc/eyelid/hardware.toml: 3 entries, fingerprint 0123456789abcdef",
            Low,
        ));
        m.ingest(notice(
            "DNS resolvers: 192.0.2.53 (from /etc/resolv.conf)",
            Low,
        ));
        assert_eq!(m.notice, None);
        assert_eq!(m.daemon_baseline.as_ref().unwrap().entries, 3);
        // The wording does not matter, the configured severity does.
        m.ingest(notice(
            "manifest changed while the daemon was stopped",
            Medium,
        ));
        assert_eq!(
            m.notice.as_deref(),
            Some("manifest changed while the daemon was stopped")
        );
        m.ingest(notice("exe helper lost", High));
        assert_eq!(m.notice.as_deref(), Some("exe helper lost"));
        m.ingest(notice(
            "DNS resolvers: 192.0.2.54 (from /etc/resolv.conf)",
            Low,
        ));
        assert_eq!(m.notice.as_deref(), Some("exe helper lost"));
        m.ingest(notice("seal key could not be saved", Critical));
        assert_eq!(m.notice.as_deref(), Some("seal key could not be saved"));
    }
}
