use super::*;
use eyelid_logfmt::body::{Reload, Retire, RetireReason, SegmentEnd, SegmentStart, TamperOps};
use eyelid_logfmt::kind::FrameKind;

fn corrupt(offset: u64) -> Anomaly {
    Anomaly::Corrupt {
        offset,
        skipped: 3,
        reason: "bad crc".into(),
    }
}

#[test]
fn anomalies_are_counted_per_name_with_five_examples() {
    let mut b = SummaryBuilder::new(5);
    for i in 0..4 {
        b.add_anomaly("a.log", &corrupt(i * 10));
    }
    b.add_anomaly("b.log", &Anomaly::ChainBreak { offset: 7, seq: 9 });
    b.add_anomaly(
        "b.log",
        &Anomaly::TruncatedTail {
            offset: 99,
            have: 4,
        },
    );
    b.add_anomaly(
        "b.log",
        &Anomaly::Undecodable {
            offset: 1,
            kind: FrameKind::Boot,
            reason: "x".into(),
        },
    );
    let s = b.finish();
    let counts: Vec<(&str, u64)> = s
        .integrity
        .by_name
        .iter()
        .map(|c| (c.key.as_str(), c.count))
        .collect();
    assert_eq!(
        counts,
        [
            ("corrupt", 4),
            ("chain-break", 1),
            ("undecodable", 1),
            ("seq-gap", 0),
            ("bad-seq", 0),
            ("truncated-tail", 1),
        ]
    );
    assert_eq!(s.integrity.total, 7);
    assert_eq!(s.integrity.examples.len(), 5);
    assert_eq!(s.integrity.examples[4].source, "b.log");
    assert_eq!(s.integrity.examples[4].offset, 7);
    let text = s.to_string();
    assert!(text.contains("  a.log:30  corrupt data at 30"));
    assert!(!text.contains("b.log:99"));
}

#[test]
fn segment_markers_are_counted() {
    let mut b = SummaryBuilder::new(5);
    b.add_body(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 1,
        segment: 1,
        prev: None,
        prev_unreadable: false,
    }));
    b.add_body(&Body::SegmentEnd(SegmentEnd {
        timestamp_ns: 2,
        next_segment: 2,
    }));
    b.add_body(&Body::SegmentStart(SegmentStart {
        timestamp_ns: 3,
        segment: 2,
        prev: None,
        prev_unreadable: false,
    }));
    for (segment, bytes) in [(1, 100), (0, 50)] {
        b.add_body(&Body::Retire(Retire {
            timestamp_ns: 4,
            segment,
            bytes,
            last_ts: 2,
            reason: RetireReason::RetainBytes,
        }));
    }
    let s = b.finish();
    assert_eq!(
        s.segments,
        SegmentStats {
            segments: 2,
            rotations: 1,
            retired: 2,
            retired_bytes: 150
        }
    );
    assert!(s
        .to_string()
        .contains("2 segments, 1 rotations, 2 retired (150 bytes)"));
}

#[test]
fn markers_feed_reloads_and_tamper() {
    let mut b = SummaryBuilder::new(5);
    b.add_body(&Body::Reload(Reload {
        timestamp_ns: 1,
        target: "rules".into(),
        rules: 1,
        elapsed_ms: 1,
        path: "/x".into(),
    }));
    b.add_body(&Body::LogTamper(LogTamper {
        timestamp_ns: 5,
        pid: 42,
        ops: TamperOps::CLOSE_WRITE | TamperOps::DELETE,
        comm: Some("evil".into()),
        path: "/var/log/eyelid".into(),
    }));
    let s = b.finish();
    assert_eq!(s.reloads, 1);
    assert_eq!(s.log_tamper_total, 1);
    assert_eq!(s.log_tamper[0].ops, ["close_write", "delete"]);
    assert!(s.to_string().contains("pid 42 evil  close_write,delete"));
}

#[test]
fn alerts_are_listed_in_time_order_and_escaped() {
    let mut b = SummaryBuilder::new(5);
    let alert = |ts: u64, comm: &str| Alert {
        timestamp_ns: ts,
        rule: "hash_mismatch".into(),
        severity: eyelid_common::Severity::Critical,
        pid: Some(7),
        comm: Some(comm.into()),
        summary: "binary /usr/bin/ls does not match the manifest".into(),
        details: Vec::new(),
    };
    b.add_body(&Body::Alert(alert(9, "late")));
    b.add_body(&Body::Alert(alert(3, "ev\x1bil")));
    let s = b.finish();
    assert_eq!(s.alerts_total, 2);
    assert_eq!(s.alerts[0].timestamp_ns, 3);
    let text = s.to_string();
    assert!(
        text.contains("CRITICAL  hash_mismatch  pid 7 ev\\x1bil  binary /usr/bin/ls"),
        "{text}"
    );
    assert!(!text.contains('\x1b'));
}

mod more {
    use super::*;
    use crate::fixtures::{dns, enc_dns, exec, exit, proc_event, snapshot, sock, sock_domain, SEC};
    use eyelid_logfmt::body::{Boot, Heartbeat, Notice, NoticeLevel, Shutdown};

    fn feed(b: &mut SummaryBuilder, procs: &mut ProcIndex, rec: &TelemetryRecord) {
        procs.observe(rec);
        b.add_body(&Body::Record(rec.clone()));
        b.add_record(rec, procs);
    }

    fn keys(rows: &[Count]) -> Vec<(&str, u64)> {
        rows.iter().map(|c| (c.key.as_str(), c.count)).collect()
    }

    fn boot(ts: u64, id: Option<&str>) -> Body {
        Body::Boot(Boot {
            timestamp_ns: ts,
            daemon_pid: 1,
            version: "1.2.3".into(),
            bpf: true,
            observe: false,
            taps_loaded: false,
            boot_id: id.map(str::to_owned),
            boot_time_ns: None,
            seal: None,
        })
    }

    fn shutdown(ts: u64) -> Body {
        Body::Shutdown(Shutdown {
            timestamp_ns: ts,
            boot_id: None,
        })
    }

    fn beat(ts: u64, n: u64) -> Body {
        Body::Heartbeat(Heartbeat {
            timestamp_ns: ts,
            beat: n,
        })
    }

    fn dns_with(f: impl FnOnce(&mut eyelid_common::events::DnsEvent)) -> TelemetryRecord {
        let TelemetryRecord::DnsQuery(mut e) = dns(Some(5), Some("resolver"), "a.example", 10)
        else {
            unreachable!()
        };
        f(&mut e);
        TelemetryRecord::DnsQuery(e)
    }

    #[test]
    fn tally_orders_by_count_then_key_and_truncates() {
        let mut t = Tally::default();
        for k in ["b", "a", "c", "c", "b", "d"] {
            t.add(k);
        }
        assert_eq!(
            keys(&t.into_sorted(None)),
            [("b", 2), ("c", 2), ("a", 1), ("d", 1)]
        );
        let mut t = Tally::default();
        for k in ["z", "y", "x", "x"] {
            t.add(k);
        }
        assert_eq!(keys(&t.into_sorted(Some(2))), [("x", 2), ("y", 1)]);
        assert!(Tally::default().into_sorted(Some(0)).is_empty());
    }

    #[test]
    fn latency_percentiles_use_nearest_rank() {
        assert_eq!(latency(&[]), None);
        assert_eq!(
            latency(&[7]),
            Some(Latency {
                p50: 7,
                p95: 7,
                max: 7,
                samples: 1
            })
        );
        assert_eq!(
            latency(&[10, 20]),
            Some(Latency {
                p50: 10,
                p95: 20,
                max: 20,
                samples: 2
            })
        );
        assert_eq!(
            latency(&[1, 2, 3]),
            Some(Latency {
                p50: 2,
                p95: 3,
                max: 3,
                samples: 3
            })
        );
        let v: Vec<u64> = (1..=20).collect();
        assert_eq!(
            latency(&v),
            Some(Latency {
                p50: 10,
                p95: 19,
                max: 20,
                samples: 20
            })
        );
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(
            latency(&v),
            Some(Latency {
                p50: 50,
                p95: 95,
                max: 100,
                samples: 100
            })
        );
    }

    #[test]
    fn latency_samples_are_sorted_and_skip_unanswered_and_unsolicited() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        for us in [300, 100, 200] {
            feed(&mut b, &mut procs, &dns_with(|e| e.latency_us = us));
        }
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.rcode = None;
                e.latency_us = 9_999;
            }),
        );
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.unsolicited = true;
                e.latency_us = 8_888;
            }),
        );
        let s = b.finish();
        assert_eq!(
            s.dns_latency_us,
            Some(Latency {
                p50: 200,
                p95: 300,
                max: 300,
                samples: 3
            })
        );
        assert!(s
            .to_string()
            .contains("\nDNS latency (us)\n  p50 200  p95 300  max 300  samples 3\n"));
    }

    #[test]
    fn exec_tallies_prefer_exe_path_and_exclude_snapshots() {
        let mut b = SummaryBuilder::new(2);
        let mut procs = ProcIndex::default();
        for (pid, comm, path) in [
            (1, "sh", "/bin/sh"),
            (2, "sh", "/bin/sh"),
            (3, "sh", "/bin/sh"),
            (4, "ls", "/bin/ls"),
            (5, "ls", "/bin/ls"),
            (6, "cat", "/bin/cat"),
            (7, "cat", "/bin/cat"),
            (8, "awk", "/bin/awk"),
        ] {
            feed(
                &mut b,
                &mut procs,
                &exec(pid, 1, comm, path, 100 + u64::from(pid)),
            );
        }
        let mut p = proc_event(9, 1, "py", "python", 200);
        p.exe_path = Some("/usr/bin/python3".into());
        feed(&mut b, &mut procs, &TelemetryRecord::ProcessExec(p));
        feed(
            &mut b,
            &mut procs,
            &snapshot(10, 1, "init", "/sbin/init", 5),
        );
        let s = b.finish();
        assert_eq!(s.records, 10);
        assert_eq!(keys(&s.by_type)[0], ("process_exec", 10));
        assert_eq!(s.snapshot_execs, 1);
        assert_eq!(keys(&s.top_exec_paths), [("/bin/sh", 3), ("/bin/cat", 2)]);
        assert_eq!(keys(&s.top_exec_comms), [("sh", 3), ("cat", 2)]);
        // The snapshot's start time (5) still widens the span.
        assert_eq!((s.first_ns, s.last_ns), (Some(5), Some(200)));
        let text = s.to_string();
        assert!(
            text.contains("\nSnapshot execs\n           1  already-running"),
            "{text}"
        );
        assert!(
            text.contains("\nTop exec paths\n           3  /bin/sh\n           2  /bin/cat\n\n")
        );
    }

    #[test]
    fn exec_without_exe_path_falls_back_to_filename() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        feed(&mut b, &mut procs, &exec(1, 0, "x", "./rel", 1));
        let mut p = proc_event(2, 0, "y", "/proc/self/fd/3", 2);
        p.exe_path = Some("/real/y".into());
        feed(&mut b, &mut procs, &TelemetryRecord::ProcessExec(p));
        assert_eq!(
            keys(&b.finish().top_exec_paths),
            [("./rel", 1), ("/real/y", 1)]
        );
    }

    #[test]
    fn exit_codes_ignore_success_and_attribute_failures_to_known_comms() {
        let mut b = SummaryBuilder::new(1);
        let mut procs = ProcIndex::default();
        feed(&mut b, &mut procs, &exec(1, 0, "sh", "/bin/sh", 1));
        feed(&mut b, &mut procs, &exec(2, 0, "ls", "/bin/ls", 2));
        for (pid, code, ts) in [
            (1, 0, 10),
            (1, 1, 11),
            (1, 1, 12),
            (2, 2, 13),
            (99, 139, 14),
            (99, -1, 15),
        ] {
            feed(&mut b, &mut procs, &exit(pid, code, ts));
        }
        let s = b.finish();
        assert_eq!(keys(&s.by_type)[1], ("process_exit", 6));
        // Exit codes are not subject to top-N: all four distinct codes stay, count desc then key.
        assert_eq!(
            keys(&s.exit_codes),
            [("1", 2), ("-1", 1), ("139", 1), ("2", 1)]
        );
        // top_n = 1: "?" (pid 99, never exec'd) ties "sh" at 2; key order puts "?" first.
        assert_eq!(keys(&s.top_failing_comms), [("?", 2)]);
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        feed(&mut b, &mut procs, &exec(1, 0, "sh", "/bin/sh", 1));
        feed(&mut b, &mut procs, &exit(1, 3, 2));
        feed(&mut b, &mut procs, &exit(7, 3, 3));
        assert_eq!(keys(&b.finish().top_failing_comms), [("?", 1), ("sh", 1)]);
    }

    #[test]
    fn dns_tallies_flags_and_client_resolution() {
        let mut b = SummaryBuilder::new(10);
        let mut procs = ProcIndex::default();
        feed(
            &mut b,
            &mut procs,
            &exec(5, 1, "indexed", "/bin/indexed", 1),
        );
        // Explicit client comm wins over the process index.
        feed(
            &mut b,
            &mut procs,
            &dns(Some(5), Some("explicit"), "a.example", 2),
        );
        // No comm: resolved through the pid.
        feed(&mut b, &mut procs, &dns(Some(5), None, "a.example", 3));
        // Neither comm nor known pid.
        feed(&mut b, &mut procs, &dns(Some(77), None, "b.example", 4));
        feed(&mut b, &mut procs, &dns(None, None, "b.example", 5));
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.rcode = Some(3);
                e.truncated = true;
            }),
        );
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.rcode = Some(99);
                e.unsolicited = true;
            }),
        );
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.rcode = None;
                e.action = DnsAction::Malformed;
            }),
        );
        let s = b.finish();
        assert_eq!(keys(&s.by_type)[3], ("dns_query", 7));
        assert_eq!(keys(&s.top_domains), [("a.example", 5), ("b.example", 2)]);
        assert_eq!(
            keys(&s.top_dns_clients),
            [("resolver", 3), ("?", 2), ("explicit", 1), ("indexed", 1)]
        );
        assert_eq!(
            keys(&s.rcodes),
            [
                ("NOERROR", 4),
                ("NO-RESPONSE", 1),
                ("NXDOMAIN", 1),
                ("OTHER", 1)
            ]
        );
        assert_eq!(
            (s.dns_malformed, s.dns_unsolicited, s.dns_truncated),
            (1, 1, 1)
        );
        let text = s.to_string();
        assert!(text.contains(
            "\nDNS anomalies\n           1  malformed datagrams\n           1  unsolicited responses\n           0  late answers\n           1  truncated responses\n"
        ), "{text}");
    }

    #[test]
    fn a_late_answer_is_not_a_second_query() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.rcode = None;
                e.latency_us = 0;
            }),
        );
        feed(
            &mut b,
            &mut procs,
            &dns_with(|e| {
                e.late = true;
                e.latency_us = 7_000_000;
            }),
        );
        let s = b.finish();
        assert_eq!(s.dns_late, 1);
        assert_eq!(keys(&s.rcodes), [("NO-RESPONSE", 1)]);
        assert_eq!(s.top_domains.iter().map(|c| c.count).sum::<u64>(), 1);
        assert_eq!(s.dns_latency_us, None);
        assert!(s.to_string().contains("           1  late answers\n"));
    }

    #[test]
    fn socket_tallies_count_only_established_and_flag_unattributed() {
        let mut b = SummaryBuilder::new(10);
        let mut procs = ProcIndex::default();
        feed(&mut b, &mut procs, &exec(5, 1, "curl", "/usr/bin/curl", 1));
        let est = proto::TCP_ESTABLISHED;
        feed(&mut b, &mut procs, &sock(5, 1000, 80, 0, est, 2));
        feed(&mut b, &mut procs, &sock(5, 1001, 80, 0, est, 3));
        feed(&mut b, &mut procs, &sock(5, 1002, 80, est, 0, 4)); // closing: not counted
        feed(&mut b, &mut procs, &sock(0, 1003, 22, 0, est, 5)); // unattributed
        feed(&mut b, &mut procs, &sock(0, 1004, 22, est, 0, 6));
        feed(&mut b, &mut procs, &sock_domain(5, "example.com", 7));
        feed(&mut b, &mut procs, &sock(1234, 1005, 25, 0, est, 8)); // pid never exec'd
        let s = b.finish();
        assert_eq!(keys(&s.by_type)[2], ("socket_state", 7));
        assert_eq!(s.unattributed_sockets, 2);
        assert_eq!(
            keys(&s.top_remote_endpoints),
            [
                ("10.0.0.2:80", 2),
                ("10.0.0.2:22", 1),
                ("10.0.0.2:25", 1),
                ("10.0.0.2:443 (example.com)", 1),
            ]
        );
        assert_eq!(keys(&s.top_connecting_comms), [("curl", 3), ("?", 2)]);
        assert!(s
            .to_string()
            .contains("\nUnattributed sockets\n           2  pid 0\n"));
    }

    #[test]
    fn encrypted_dns_rows_name_kind_comm_destination_and_basis() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        feed(&mut b, &mut procs, &enc_dns(1, Some("curl"), None, 1));
        feed(
            &mut b,
            &mut procs,
            &enc_dns(1, Some("curl"), Some("one.one.one.one"), 2),
        );
        feed(&mut b, &mut procs, &enc_dns(2, None, None, 3));
        let s = b.finish();
        assert_eq!(keys(&s.by_type)[4], ("encrypted_dns", 3));
        assert_eq!(
            keys(&s.encrypted_dns),
            [
                ("dot curl -> 1.1.1.1:853 [port]", 2),
                ("dot ? -> 1.1.1.1:853 [port]", 1)
            ]
        );
        assert!(s.to_string().ends_with(
            "\nEncrypted DNS\n           2  dot curl -> 1.1.1.1:853 [port]\n           1  dot ? -> 1.1.1.1:853 [port]\n"
        ));
    }

    #[test]
    fn span_tracks_min_and_max_regardless_of_order() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        for ts in [50 * SEC, 10 * SEC, 90 * SEC, 30 * SEC] {
            feed(&mut b, &mut procs, &exec(1, 0, "x", "/x", ts));
        }
        let s = b.finish();
        assert_eq!((s.first_ns, s.last_ns), (Some(10 * SEC), Some(90 * SEC)));
        assert!(s
            .to_string()
            .starts_with("Span: 1970-01-01T00:00:10.000Z .. 1970-01-01T00:01:30.000Z\n"));
    }

    #[test]
    fn empty_log_renders_every_section_empty() {
        let text = SummaryBuilder::new(3).finish().to_string();
        let expected = "\
Span: (no records)

Records
           0  process_exec
           0  process_exit
           0  socket_state
           0  dns_query
           0  encrypted_dns

Integrity
  (none)

Segments
  0 segments, 0 rotations, 0 retired (0 bytes)

Notices
  (none)

Reloads
           0  reload markers

Daemon starts
  (none)

Coverage gaps
  (no heartbeat records; coverage not checkable)

Log tamper events
  (none)

Alerts
  (none)

Devices
  (none)

Snapshot execs
           0  already-running processes seen at daemon start (not in the exec lists below)

Top exec paths
  (none)

Top exec comms
  (none)

Exit codes (non-zero)
  (none)

Top failing comms
  (none)

Top DNS domains
  (none)

Top DNS clients
  (none)

DNS response codes
  (none)

DNS anomalies
           0  malformed datagrams
           0  unsolicited responses
           0  late answers
           0  truncated responses

DNS latency (us)
  (none)

Top remote endpoints (established)
  (none)

Top connecting comms
  (none)

Unattributed sockets
           0  pid 0

Encrypted DNS
  (none)
";
        assert_eq!(text, expected);
    }

    #[test]
    fn boots_classify_how_the_previous_run_ended() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&boot(SEC, Some("0123456789abcdef")));
        b.add_body(&shutdown(2 * SEC));
        b.add_body(&boot(3 * SEC, None));
        b.add_body(&boot(4 * SEC, Some("abc")));
        let s = b.finish();
        let kinds: Vec<StartKind> = s.daemon_starts.iter().map(|d| d.previous).collect();
        assert_eq!(
            kinds,
            [
                StartKind::First,
                StartKind::AfterShutdown,
                StartKind::Unclean
            ]
        );
        assert_eq!(s.unclean_starts, 1);
        assert_eq!(s.shutdowns, 1);
        assert_eq!(
            s.daemon_starts[0].boot_id.as_deref(),
            Some("0123456789abcdef")
        );
        let text = s.to_string();
        assert!(text.contains(concat!(
            "\nDaemon starts\n  3 starts, 1 unclean, 1 clean shutdowns\n",
            "  1970-01-01T00:00:01.000Z  boot 01234567  v1.2.3  first in log\n",
            "  1970-01-01T00:00:03.000Z  boot ?  v1.2.3  after clean shutdown\n",
            "  1970-01-01T00:00:04.000Z  boot abc  v1.2.3  unclean: no shutdown recorded before this start\n"
        )), "{text}");
    }

    #[test]
    fn shutdown_before_any_boot_makes_next_start_after_shutdown() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&shutdown(1));
        b.add_body(&boot(2, None));
        let s = b.finish();
        assert_eq!(s.daemon_starts[0].previous, StartKind::AfterShutdown);
        assert_eq!(s.unclean_starts, 0);
    }

    #[test]
    fn heartbeats_are_counted_and_enable_coverage_checking() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&boot(0, None));
        for i in 1..=4 {
            b.add_body(&beat(i * SEC, i));
        }
        let s = b.finish();
        assert_eq!(s.heartbeats, 4);
        assert_eq!(s.coverage_gaps_total, 0);
        let text = s.to_string();
        assert!(text.contains("\nCoverage gaps\n  (none)\n"), "{text}");
        assert!(!text.contains("coverage not checkable"));
    }

    #[test]
    fn silence_after_the_last_heartbeat_is_a_listed_gap() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        b.add_body(&boot(0, None));
        for i in 1..=4 {
            b.add_body(&beat(i * SEC, i));
        }
        // A record far after the last heartbeat, with no heartbeat in between.
        feed(&mut b, &mut procs, &exec(1, 0, "x", "/x", 100 * SEC));
        let s = b.finish();
        assert_eq!(s.coverage_gaps_total, 1);
        let g = &s.coverage_gaps[0];
        assert_eq!((g.start_ns, g.end_ns), (4 * SEC, 100 * SEC));
        assert_eq!(g.detail, "no heartbeat for 1m36s (expected every 1s)");
        let text = s.to_string();
        assert!(text.contains(
            "\nCoverage gaps\n  1970-01-01T00:00:04.000Z .. 1970-01-01T00:01:40.000Z  heartbeat_gap  no heartbeat for 1m36s (expected every 1s)\n"
        ), "{text}");
    }

    #[test]
    fn coverage_rows_are_capped_with_a_remainder_line() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        for run in 0..22u64 {
            let t = run * 1000 * SEC;
            b.add_body(&boot(t, None));
            for i in 1..=3 {
                b.add_body(&beat(t + i * SEC, i));
            }
            feed(&mut b, &mut procs, &exec(1, 0, "x", "/x", t + 500 * SEC));
        }
        let s = b.finish();
        assert_eq!(s.coverage_gaps_total, 22);
        let text = s.to_string();
        let rows = text
            .lines()
            .filter(|l| l.contains("  heartbeat_gap  "))
            .count();
        assert_eq!(rows, 20);
        assert!(text.contains("\n  ... and 2 more\n"), "{text}");
    }

    #[test]
    fn notices_and_reloads_are_rendered() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::Reload(Reload {
            timestamp_ns: 1,
            target: "rules".into(),
            rules: 1,
            elapsed_ms: 1,
            path: "/x".into(),
        }));
        for (category, severity, m) in [
            ("general", eyelid_common::Severity::Medium, "first"),
            ("dns_resolvers", eyelid_common::Severity::Low, "second"),
        ] {
            b.add_body(&Body::Notice(Notice {
                timestamp_ns: 1,
                level: NoticeLevel::Warning,
                category: category.into(),
                severity,
                message: m.into(),
            }));
        }
        let s = b.finish();
        assert_eq!(
            s.notices
                .iter()
                .map(|n| n.message.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert!(s.to_string().contains(
            "\nNotices\n  [general medium] first\n  [dns_resolvers low] second\n\nReloads\n           1  reload markers\n"
        ));
    }

    fn tamper(ts: u64, comm: Option<&str>) -> Body {
        Body::LogTamper(LogTamper {
            timestamp_ns: ts,
            pid: 9,
            ops: TamperOps::DELETE,
            comm: comm.map(str::to_owned),
            path: "/p".into(),
        })
    }

    #[test]
    fn tamper_list_is_capped_keeps_earliest_and_reports_remainder() {
        let mut b = SummaryBuilder::new(5);
        for ts in (1..=60u64).rev() {
            b.add_body(&tamper(ts, None));
        }
        let s = b.finish();
        assert_eq!(s.log_tamper_total, 60);
        assert_eq!(s.log_tamper.len(), MAX_TAMPER_KEPT);
        let kept: Vec<u64> = s.log_tamper.iter().map(|t| t.timestamp_ns).collect();
        assert_eq!(kept, (1..=50).collect::<Vec<u64>>());
        let text = s.to_string();
        assert!(text.contains("  pid 9 ?  delete\n"), "{text}");
        assert!(text.contains("\n  ... and 10 more\n"));
    }

    #[test]
    fn tamper_ties_keep_arrival_order() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&tamper(5, Some("first")));
        b.add_body(&tamper(5, Some("second")));
        let s = b.finish();
        let comms: Vec<_> = s
            .log_tamper
            .iter()
            .map(|t| t.comm.as_deref().unwrap())
            .collect();
        assert_eq!(comms, ["first", "second"]);
    }

    #[test]
    fn tamper_comm_and_ops_are_escaped_in_text_but_raw_in_data() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&tamper(1, Some("a\nb\x1b[2J\x7f\u{85}")));
        let s = b.finish();
        assert_eq!(
            s.log_tamper[0].comm.as_deref(),
            Some("a\nb\x1b[2J\x7f\u{85}")
        );
        let text = s.to_string();
        assert!(
            text.contains("pid 9 a\\x0ab\\x1b[2J\\x7f\\x85  delete\n"),
            "{text}"
        );
        assert!(!text.contains('\x1b') && !text.contains('\u{85}') && !text.contains('\x7f'));
    }

    #[test]
    fn alerts_without_pid_or_comm_render_compactly_and_cap_with_remainder() {
        let alert = |ts: u64, pid: Option<u32>, comm: Option<&str>| Alert {
            timestamp_ns: ts,
            rule: "r\tule".into(),
            severity: eyelid_common::Severity::Low,
            pid,
            comm: comm.map(str::to_owned),
            summary: "sum\r\nmary".into(),
            details: Vec::new(),
        };
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::Alert(alert(SEC, None, None)));
        b.add_body(&Body::Alert(alert(2 * SEC, Some(3), None)));
        let s = b.finish();
        let text = s.to_string();
        assert!(
            text.contains(
                "\nAlerts\n  1970-01-01T00:00:01.000Z  LOW  r\\x09ule  sum\\x0d\\x0amary\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("  1970-01-01T00:00:02.000Z  LOW  r\\x09ule  pid 3 sum\\x0d\\x0amary\n"),
            "{text}"
        );

        let mut b = SummaryBuilder::new(5);
        for ts in (1..=53u64).rev() {
            b.add_body(&Body::Alert(alert(ts, None, None)));
        }
        let s = b.finish();
        assert_eq!(s.alerts_total, 53);
        assert_eq!(s.alerts.len(), MAX_ALERTS_KEPT);
        assert_eq!(s.alerts.last().unwrap().timestamp_ns, 50);
        assert!(s.to_string().contains("\n  ... and 3 more\n"));
    }

    /// Exec comms and paths, DNS names and notices come from the monitored host: the text
    /// report must not pass their control characters through to the terminal.
    #[test]
    fn top_lists_and_notices_escape_control_characters() {
        let mut b = SummaryBuilder::new(5);
        let mut procs = ProcIndex::default();
        feed(
            &mut b,
            &mut procs,
            &exec(7, 1, "ev\x1b[2Jil", "/tmp/x\ny", SEC),
        );
        feed(
            &mut b,
            &mut procs,
            &dns(Some(7), Some("c\u{9b}31m"), "a\x07.example", 2 * SEC),
        );
        b.add_body(&Body::Notice(Notice {
            timestamp_ns: 3 * SEC,
            level: NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: "bad path /tmp/\x1b]0;t\x07".into(),
        }));
        let s = b.finish();
        assert_eq!(keys(&s.top_exec_comms), [("ev\x1b[2Jil", 1)]);
        let text = s.to_string();
        for (section, row) in [
            ("Top exec paths", "           1  /tmp/x\\x0ay\n"),
            ("Top exec comms", "           1  ev\\x1b[2Jil\n"),
            ("Top DNS domains", "           1  a\\x07.example\n"),
            ("Top DNS clients", "           1  c\\x9b31m\n"),
        ] {
            assert!(
                text.contains(&format!("\n{section}\n{row}")),
                "{section}: {text}"
            );
        }
        assert!(text.contains("\nNotices\n  "), "{text}");
        assert!(
            text.contains("[general medium] bad path /tmp/\\x1b]0;t\\x07\n"),
            "{text}"
        );
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
    }

    #[test]
    fn integrity_section_lists_only_nonzero_names_then_examples() {
        let mut b = SummaryBuilder::new(5);
        b.add_anomaly("x.log", &Anomaly::ChainBreak { offset: 7, seq: 9 });
        let text = b.finish().to_string();
        assert!(
            text.contains("\nIntegrity\n           1  chain-break\n  x.log:7  "),
            "{text}"
        );
        assert!(!text.contains("corrupt"));
    }

    #[test]
    fn only_markers_without_records_leave_the_span_empty() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&boot(5 * SEC, None));
        b.add_body(&shutdown(6 * SEC));
        let s = b.finish();
        assert_eq!((s.first_ns, s.last_ns, s.records), (None, None, 0));
        assert!(s.to_string().starts_with("Span: (no records)\n"));
    }
}

mod devices {
    use super::*;
    use crate::fixtures::*;
    use eyelid_common::DeviceClass::{Pci, Usb};
    use eyelid_common::{DeviceAction, DeviceClass};

    fn feed(b: &mut SummaryBuilder, bodies: Vec<Body>) {
        for body in bodies {
            b.add_body(&body);
        }
    }

    fn inv(ts: u64, class: DeviceClass, chunks: &[Vec<eyelid_common::DeviceItem>]) -> Vec<Body> {
        inventory(ts, class, chunks)
            .into_iter()
            .map(Body::HwInventory)
            .collect()
    }

    #[test]
    fn counts_usb_device_events_by_class_and_action() {
        let mut b = SummaryBuilder::new(5);
        feed(
            &mut b,
            vec![
                Body::Boot(boot(10 * SEC)),
                Body::DeviceEvent(usb_event(true, "046d:c52b:X", "Receiver", 11 * SEC)),
                Body::DeviceEvent(usb_event(false, "046d:c52b:X", "Receiver", 15 * SEC)),
                Body::DeviceEvent(usb_event(true, "046d:c52b:X", "Receiver", 20 * SEC)),
                Body::DeviceEvent(usb_event(true, "0781:5581:Y", "Cruzer", 12 * SEC)),
                Body::DeviceEvent(device_event(
                    DeviceAction::Add,
                    Pci,
                    "/devices/pci0000:00/0000:00:1f.3",
                    None,
                    13 * SEC,
                )),
            ],
        );
        let s = b.finish();
        let d = &s.devices;
        assert_eq!(d.events_total, 5);
        assert_eq!(
            d.by_class_action,
            vec![
                (Usb, DeviceAction::Add, 3),
                (Usb, DeviceAction::Remove, 1),
                (Pci, DeviceAction::Add, 1)
            ]
        );
        assert_eq!(d.usb.len(), 2);
        let rx = d.usb.iter().find(|u| u.key == "046d:c52b:X").unwrap();
        assert_eq!(
            (rx.first_ns, rx.last_ns, rx.adds, rx.removes),
            (11 * SEC, 20 * SEC, 2, 1)
        );
        assert_eq!(rx.product.as_deref(), Some("Receiver"));
        let text = s.to_string();
        assert!(text.contains("\nDevices\n  5 device events\n"), "{text}");
        assert!(text.contains("  3  usb add"), "{text}");
        assert!(text.contains("USB devices seen: 2"), "{text}");
        assert!(
            text.contains("046d:c52b:X  \"Receiver\"  first 1970-01-01T00:00:11.000Z  last 1970-01-01T00:00:20.000Z  added 2  removed 1"),
            "{text}"
        );
        assert!(text.contains("Inventory: (none logged)"), "{text}");
    }

    #[test]
    fn usb_list_is_bounded_with_an_and_more_line() {
        let mut b = SummaryBuilder::new(5);
        for i in 0..(MAX_USB_ROWS_FOR_TEST + 7) {
            b.add_body(&Body::DeviceEvent(usb_event(
                true,
                &format!("dev:{i:03}"),
                "P",
                (i as u64 + 1) * SEC,
            )));
        }
        let s = b.finish();
        assert_eq!(s.devices.usb.len(), MAX_USB_ROWS_FOR_TEST + 7);
        let text = s.to_string();
        let rows = text.lines().filter(|l| l.starts_with("    dev:")).count();
        assert_eq!(rows, MAX_USB_ROWS_FOR_TEST);
        assert!(text.contains("    ... and 7 more"), "{text}");
        assert!(text.contains(&format!("USB devices seen: {}", MAX_USB_ROWS_FOR_TEST + 7)));
    }
    const MAX_USB_ROWS_FOR_TEST: usize = super::super::devices::MAX_USB_ROWS;

    #[test]
    fn inventory_digest_changes_between_runs_are_marked() {
        let a = vec![usb_item("a:1", "A")];
        let ab = vec![usb_item("a:1", "A"), usb_item("b:2", "B")];
        let mut b = SummaryBuilder::new(5);
        feed(&mut b, vec![Body::Boot(boot(10 * SEC))]);
        feed(&mut b, inv(11 * SEC, Usb, std::slice::from_ref(&a)));
        feed(
            &mut b,
            inv(11 * SEC, Pci, &[vec![item(Pci, "0000:00:00.0", &[])]]),
        );
        feed(&mut b, vec![Body::Boot(boot(100 * SEC))]);
        feed(&mut b, inv(101 * SEC, Usb, std::slice::from_ref(&ab)));
        feed(
            &mut b,
            inv(101 * SEC, Pci, &[vec![item(Pci, "0000:00:00.0", &[])]]),
        );
        feed(&mut b, vec![Body::Boot(boot(200 * SEC))]);
        // Same content as run 2, split in two parts.
        feed(
            &mut b,
            inv(201 * SEC, Usb, &[vec![ab[0].clone()], vec![ab[1].clone()]]),
        );
        let s = b.finish();
        let runs = &s.devices.runs;
        assert_eq!(runs.len(), 3);
        let usb_changed: Vec<bool> = runs
            .iter()
            .map(|r| r.classes.iter().find(|c| c.class == Usb).unwrap().changed)
            .collect();
        assert_eq!(usb_changed, [false, true, false]);
        let pci_changed: Vec<bool> = runs
            .iter()
            .filter_map(|r| r.classes.iter().find(|c| c.class == Pci))
            .map(|c| c.changed)
            .collect();
        assert_eq!(pci_changed, [false, false]);
        assert_eq!(runs[2].classes[0].items, 2);
        assert_eq!(runs[2].classes[0].parts_seen, 2);
        let text = s.to_string();
        assert_eq!(
            text.matches("CHANGED since the previous run").count(),
            1,
            "{text}"
        );
        assert!(
            text.contains("run 2  started 1970-01-01T00:01:40.000Z"),
            "{text}"
        );
        assert!(text.contains("usb    2 items  digest "), "{text}");
        // USB items in inventories count as seen devices too.
        assert_eq!(s.devices.usb.len(), 2);
    }

    #[test]
    fn incomplete_inventory_and_old_runs_are_bounded_in_text() {
        let mut b = SummaryBuilder::new(5);
        for run in 0..(super::super::devices::MAX_RUN_ROWS as u64 + 3) {
            feed(&mut b, vec![Body::Boot(boot((run + 1) * 100 * SEC))]);
            let mut parts = inv(
                (run + 1) * 100 * SEC + SEC,
                Usb,
                &[vec![usb_item("a:1", "A")], vec![usb_item("b:2", "B")]],
            );
            parts.truncate(1);
            feed(&mut b, parts);
        }
        let text = b.finish().to_string();
        assert!(text.contains("... 3 earlier runs not shown"), "{text}");
        assert_eq!(
            text.matches("incomplete: 1/2 parts").count(),
            super::super::devices::MAX_RUN_ROWS
        );
    }

    #[test]
    fn hostile_strings_are_escaped() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::DeviceEvent(usb_event(
            true,
            "k\x1b[31m",
            "p\nq",
            SEC,
        )));
        let text = b.finish().to_string();
        assert!(!text.contains('\x1b'));
        assert!(text.contains("k\\x1b[31m  \"p\\x0aq\""), "{text}");
    }

    #[test]
    fn bidi_characters_are_escaped() {
        let mut b = SummaryBuilder::new(5);
        b.add_body(&Body::DeviceEvent(usb_event(
            true,
            "k\u{202e}x",
            "p\u{200b}q",
            SEC,
        )));
        let text = b.finish().to_string();
        assert!(!text.contains('\u{202e}') && !text.contains('\u{200b}'));
        assert!(text.contains("k\\u{202e}x  \"p\\u{200b}q\""), "{text}");
    }
}
