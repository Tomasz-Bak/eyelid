use super::*;
use crate::fixtures::*;
use eyelid_common::proto;
use eyelid_common::EventType;

/// 2023-11-14T22:13:20Z
const T0: u64 = 1_700_000_000 * SEC;

fn run(selector: Selector, filter: Filter, recs: &[TelemetryRecord]) -> Vec<ProcessInstance> {
    let mut b = TimelineBuilder::new(selector, filter);
    for r in recs {
        b.add(r);
    }
    b.finish()
}

fn by_pid(pid: u32) -> Selector {
    Selector {
        pid: Some(pid),
        ..Selector::default()
    }
}

fn by_comm(comm: &str) -> Selector {
    Selector {
        comm: Some(comm.into()),
        ..Selector::default()
    }
}

fn types(inst: &ProcessInstance) -> Vec<EventType> {
    inst.events
        .iter()
        .map(TelemetryRecord::event_type)
        .collect()
}

#[test]
fn selector_is_empty_only_without_criteria() {
    assert!(Selector::default().is_empty());
    assert!(!by_pid(0).is_empty());
    assert!(!by_comm("").is_empty());
    assert!(!Selector {
        exe: Some("x".into()),
        ..Selector::default()
    }
    .is_empty());
    assert!(!Selector {
        exe_hash: Some("ab".into()),
        ..Selector::default()
    }
    .is_empty());
}

#[test]
fn full_lifetime_collects_exec_sockets_dns_and_exit() {
    let out = run(
        by_pid(10),
        Filter::default(),
        &[
            exec(10, 1, "curl", "/usr/bin/curl", T0),
            dns(Some(10), Some("curl"), "example.com", T0 + SEC),
            sock(10, 5000, 443, 0, proto::TCP_ESTABLISHED, T0 + 2 * SEC),
            exec(11, 1, "other", "/bin/other", T0 + 2 * SEC),
            sock(11, 6000, 80, 0, proto::TCP_ESTABLISHED, T0 + 2 * SEC),
            exit_after(10, 3, 5000, T0 + 5 * SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    let i = &out[0];
    assert_eq!((i.pid, i.ppid), (10, Some(1)));
    assert_eq!(i.comm.as_deref(), Some("curl"));
    assert_eq!(i.exe.as_deref(), Some("/usr/bin/curl"));
    assert_eq!(i.start_ns, Some(T0));
    assert_eq!(i.end_ns, Some(T0 + 5 * SEC));
    assert_eq!((i.exit_code, i.duration_ms), (Some(3), Some(5000)));
    assert_eq!(
        types(i),
        [
            EventType::ProcessExec,
            EventType::DnsQuery,
            EventType::SocketState,
            EventType::ProcessExit
        ]
    );
}

#[test]
fn comm_selector_ignores_other_processes_entirely() {
    let out = run(
        by_comm("curl"),
        Filter::default(),
        &[
            exec(1, 0, "sh", "/bin/sh", T0),
            exec(2, 1, "curl", "/bin/curl", T0 + SEC),
            dns(Some(1), Some("sh"), "a.b", T0 + SEC),
            dns(Some(2), Some("curl"), "a.b", T0 + 2 * SEC),
            exit(1, 0, T0 + 3 * SEC),
            exit(2, 0, T0 + 3 * SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].pid, 2);
    assert_eq!(out[0].events.len(), 3);
    assert_eq!(out[0].end_ns, Some(T0 + 3 * SEC));
}

#[test]
fn process_that_execs_into_the_selected_comm_starts_at_that_exec() {
    let out = run(
        by_comm("curl"),
        Filter::default(),
        &[
            exec(5, 1, "sh", "/bin/sh", T0),
            exec(5, 1, "curl", "/bin/curl", T0 + SEC),
            exit(5, 0, T0 + 2 * SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].start_ns, Some(T0 + SEC));
    assert_eq!(out[0].events.len(), 2);
}

#[test]
fn exec_in_place_updates_the_image_of_one_instance() {
    let out = run(
        by_pid(5),
        Filter::default(),
        &[
            exec(5, 1, "sh", "/bin/sh", T0),
            exec(5, 1, "curl", "/bin/curl", T0 + SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].comm.as_deref(), Some("curl"));
    assert_eq!(out[0].exe.as_deref(), Some("/bin/curl"));
    assert_eq!(out[0].start_ns, Some(T0), "start stays at the first exec");
    assert_eq!(out[0].events.len(), 2);
}

#[test]
fn exe_path_wins_over_filename_for_exe_selection() {
    let mut p = proc_event(5, 1, "x", "./rel", T0);
    p.exe_path = Some("/opt/real/tool".into());
    let sel = Selector {
        exe: Some("real/tool".into()),
        ..Selector::default()
    };
    let out = run(sel, Filter::default(), &[TelemetryRecord::ProcessExec(p)]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].exe.as_deref(), Some("/opt/real/tool"));
    let miss = Selector {
        exe: Some("rel".into()),
        ..Selector::default()
    };
    let mut p = proc_event(5, 1, "x", "./rel", T0);
    p.exe_path = Some("/opt/real/tool".into());
    assert!(run(miss, Filter::default(), &[TelemetryRecord::ProcessExec(p)]).is_empty());
}

#[test]
fn exe_hash_selector_is_a_case_insensitive_prefix() {
    let mut h = [0u8; 32];
    h[0] = 0xab;
    let recs = [exec_hashed(5, "x", "/x", h, T0), exec(6, 1, "y", "/y", T0)];
    let sel = |p: &str| Selector {
        exe_hash: Some(p.into()),
        ..Selector::default()
    };
    assert_eq!(run(sel("AB"), Filter::default(), &recs).len(), 1);
    assert_eq!(run(sel("ab00"), Filter::default(), &recs).len(), 1);
    assert!(run(sel("ac"), Filter::default(), &recs).is_empty());
    assert!(run(sel("zz"), Filter::default(), &recs).is_empty());
}

#[test]
fn combined_selector_requires_every_criterion() {
    let sel = Selector {
        pid: Some(5),
        comm: Some("curl".into()),
        exe: Some("bin".into()),
        exe_hash: None,
    };
    assert_eq!(
        run(
            sel.clone(),
            Filter::default(),
            &[exec(5, 1, "curl", "/usr/bin/curl", T0)]
        )
        .len(),
        1
    );
    assert!(run(
        sel.clone(),
        Filter::default(),
        &[exec(6, 1, "curl", "/usr/bin/curl", T0)]
    )
    .is_empty());
    assert!(run(
        sel.clone(),
        Filter::default(),
        &[exec(5, 1, "wget", "/usr/bin/curl", T0)]
    )
    .is_empty());
    assert!(run(
        sel,
        Filter::default(),
        &[exec(5, 1, "curl", "/opt/curl", T0)]
    )
    .is_empty());
}

#[test]
fn pid_reuse_yields_separate_instances_in_start_order() {
    let out = run(
        by_pid(7),
        Filter::default(),
        &[
            exec(7, 1, "first", "/first", T0),
            exit(7, 0, T0 + SEC),
            exec(7, 1, "second", "/second", T0 + 2 * SEC),
            sock(7, 1, 2, 0, proto::TCP_ESTABLISHED, T0 + 3 * SEC),
            exit(7, 9, T0 + 4 * SEC),
        ],
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].comm.as_deref(), Some("first"));
    assert_eq!(out[0].events.len(), 2);
    assert_eq!(out[1].comm.as_deref(), Some("second"));
    assert_eq!(out[1].exit_code, Some(9));
    assert_eq!(out[1].events.len(), 3);
}

#[test]
fn record_without_exec_starts_an_implicit_instance_for_pid_selector() {
    let out = run(
        by_pid(42),
        Filter::default(),
        &[
            sock(42, 1, 2, 0, proto::TCP_ESTABLISHED, T0),
            sock(42, 1, 2, proto::TCP_ESTABLISHED, proto::TCP_CLOSE, T0 + SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    let i = &out[0];
    assert_eq!(
        (i.ppid, i.comm.as_deref(), i.exe.as_deref(), i.start_ns),
        (None, None, None, None)
    );
    assert_eq!(i.events.len(), 2);
}

#[test]
fn exit_without_exec_is_an_implicit_closed_instance() {
    let out = run(by_pid(42), Filter::default(), &[exit_after(42, 2, 10, T0)]);
    assert_eq!(out.len(), 1);
    assert_eq!(
        (out[0].exit_code, out[0].duration_ms, out[0].end_ns),
        (Some(2), Some(10), Some(T0))
    );
    assert!(out[0].start_ns.is_none());
    // Not for pid 0, which is unattributed.
    assert!(run(by_pid(0), Filter::default(), &[exit(0, 0, T0)]).is_empty());
}

#[test]
fn implicit_instances_need_a_pid_selector_with_agreeing_comm() {
    let sock_rec = sock(42, 1, 2, 0, proto::TCP_ESTABLISHED, T0);
    let dns_rec = dns(Some(42), Some("curl"), "a.b", T0);
    // comm alone, pid+exe, pid+hash: an exec is required.
    assert!(run(
        by_comm("curl"),
        Filter::default(),
        std::slice::from_ref(&dns_rec)
    )
    .is_empty());
    let exe_only = Selector {
        pid: Some(42),
        exe: Some("x".into()),
        ..Selector::default()
    };
    assert!(run(exe_only, Filter::default(), std::slice::from_ref(&dns_rec)).is_empty());
    let hash_only = Selector {
        pid: Some(42),
        exe_hash: Some("ab".into()),
        ..Selector::default()
    };
    assert!(run(hash_only, Filter::default(), std::slice::from_ref(&dns_rec)).is_empty());
    // pid+comm: the record's own comm must agree; a socket carries none.
    let both = |c: &str| Selector {
        pid: Some(42),
        comm: Some(c.into()),
        ..Selector::default()
    };
    assert_eq!(
        run(
            both("curl"),
            Filter::default(),
            std::slice::from_ref(&dns_rec)
        )
        .len(),
        1
    );
    assert!(run(both("wget"), Filter::default(), &[dns_rec]).is_empty());
    assert!(run(both("curl"), Filter::default(), &[sock_rec]).is_empty());
}

#[test]
fn records_of_a_pid_whose_exec_did_not_match_are_not_adopted() {
    let sel = Selector {
        pid: Some(5),
        comm: Some("curl".into()),
        ..Selector::default()
    };
    let out = run(
        sel,
        Filter::default(),
        &[
            exec(5, 1, "sh", "/bin/sh", T0),
            dns(Some(5), Some("curl"), "a.b", T0 + SEC),
            exit(5, 0, T0 + 2 * SEC),
        ],
    );
    assert!(out.is_empty());
}

#[test]
fn unattributed_records_are_skipped() {
    let out = run(
        Selector::default(),
        Filter::default(),
        &[
            dns(None, Some("x"), "a.b", T0),
            sock(0, 1, 2, 0, 1, T0),
            enc_dns(0, None, None, T0),
        ],
    );
    assert!(out.is_empty());
}

#[test]
fn event_filter_limits_events_but_not_instances() {
    let filter = Filter {
        types: vec![EventType::DnsQuery],
        ..Filter::default()
    };
    let out = run(
        by_pid(10),
        filter,
        &[
            exec(10, 1, "curl", "/bin/curl", T0),
            dns(Some(10), None, "a.b", T0 + SEC),
            exit_after(10, 4, 8, T0 + 2 * SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(types(&out[0]), [EventType::DnsQuery]);
    assert_eq!(
        out[0].exit_code,
        Some(4),
        "exit metadata is kept although the exit record is filtered out"
    );
}

#[test]
fn event_filter_time_window_applies_to_events() {
    let filter = Filter {
        since_ns: Some(T0 + SEC),
        until_ns: Some(T0 + 2 * SEC),
        ..Filter::default()
    };
    let out = run(
        by_pid(10),
        filter,
        &[
            exec(10, 1, "curl", "/bin/curl", T0),
            dns(Some(10), None, "a.b", T0 + SEC),
            dns(Some(10), None, "c.d", T0 + 3 * SEC),
        ],
    );
    assert_eq!(types(&out[0]), [EventType::DnsQuery]);
    assert_eq!(out[0].events[0].timestamp_ns(), T0 + SEC);
}

#[test]
fn event_filter_domain_keeps_only_matching_records() {
    let filter = Filter {
        domain: Some("example.com".into()),
        ..Filter::default()
    };
    let out = run(
        by_pid(10),
        filter,
        &[
            exec(10, 1, "curl", "/bin/curl", T0),
            dns(Some(10), None, "www.example.com", T0 + SEC),
            dns(Some(10), None, "evil-example.com", T0 + 2 * SEC),
            sock_domain(10, "api.example.com", T0 + 3 * SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(
        types(&out[0]),
        [EventType::DnsQuery, EventType::SocketState]
    );
}

#[test]
fn events_are_time_sorted_and_instances_ordered_by_start_then_pid() {
    let out = run(
        by_comm("w"),
        Filter::default(),
        &[
            exec(30, 1, "w", "/w", T0 + SEC),
            exec(20, 1, "w", "/w", T0 + SEC),
            exec(40, 1, "w", "/w", T0),
            // Out-of-order arrival within pid 20.
            dns(Some(20), Some("w"), "late.example", T0 + 4 * SEC),
            dns(Some(20), Some("w"), "early.example", T0 + 2 * SEC),
        ],
    );
    assert_eq!(out.iter().map(|i| i.pid).collect::<Vec<_>>(), [40, 20, 30]);
    let stamps: Vec<u64> = out[1]
        .events
        .iter()
        .map(TelemetryRecord::timestamp_ns)
        .collect();
    assert_eq!(stamps, [T0 + SEC, T0 + 2 * SEC, T0 + 4 * SEC]);
}

#[test]
fn record_stamped_exactly_at_exit_is_attached_after_the_exit_was_seen() {
    let out = run(
        by_pid(10),
        Filter::default(),
        &[
            exec(10, 1, "curl", "/bin/curl", T0),
            exit(10, 0, T0 + SEC),
            dns(Some(10), None, "a.b", T0 + SEC),
        ],
    );
    assert_eq!(out.len(), 1);
    assert_eq!(
        types(&out[0]),
        [
            EventType::ProcessExec,
            EventType::ProcessExit,
            EventType::DnsQuery
        ]
    );
}

#[test]
fn exit_of_unmatched_instance_is_dropped() {
    let out = run(
        by_comm("curl"),
        Filter::default(),
        &[exec(3, 1, "sh", "/bin/sh", T0), exit(3, 0, T0 + SEC)],
    );
    assert!(out.is_empty());
}

#[test]
fn render_text_escapes_comm_and_exe() {
    let hostile = ProcessInstance {
        pid: 12,
        comm: Some("x\x1b]0;t\x07".into()),
        exe: Some("/tmp/a\nb".into()),
        events: vec![exec(12, 1, "x\x1b]0;t\x07", "/tmp/a\nb", T0)],
        ..ProcessInstance::default()
    };
    let mut buf = Vec::new();
    render_text(&[hostile], &mut buf).unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert!(
        text.starts_with("== pid 12 ppid ? x\\x1b]0;t\\x07 /tmp/a\\x0ab  "),
        "{text}"
    );
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
}

#[test]
fn render_text_formats_complete_and_partial_instances() {
    let mut buf = Vec::new();
    render_text(&[], &mut buf).unwrap();
    assert!(buf.is_empty(), "no instances, no output");

    let done = ProcessInstance {
        pid: 10,
        ppid: Some(1),
        comm: Some("curl".into()),
        exe: Some("/bin/curl".into()),
        start_ns: Some(T0),
        end_ns: Some(T0 + 1_500_000_000),
        exit_code: Some(-1),
        duration_ms: Some(1500),
        events: vec![exit(10, -1, T0 + 1_500_000_000)],
    };
    let running = ProcessInstance {
        pid: 11,
        ..ProcessInstance::default()
    };
    render_text(&[done, running], &mut buf).unwrap();
    let text = String::from_utf8(buf).unwrap();
    let mut lines = text.lines();
    assert_eq!(
        lines.next().unwrap(),
        "== pid 10 ppid 1 curl /bin/curl  2023-11-14T22:13:20.000Z .. 2023-11-14T22:13:21.500Z  exit -1  1500ms"
    );
    let ev = lines.next().unwrap();
    assert!(
        ev.starts_with("  [") && ev.contains("[EXIT]") && ev.contains("EXIT_CODE: -1"),
        "{ev}"
    );
    assert_eq!(lines.next().unwrap(), "");
    assert_eq!(
        lines.next().unwrap(),
        "== pid 11 ppid ? ? ?  ? .. running  exit ?  ?ms"
    );
    assert_eq!(lines.next().unwrap(), "");
    assert!(lines.next().is_none());
}
