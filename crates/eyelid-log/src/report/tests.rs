use super::boot::{detect_boots, same_boot, BootModel, SysBoot};
use super::builder::{Life, Session};
use super::*;
use crate::fixtures::*;
use eyelid_common::{proto, TelemetryRecord};
use eyelid_logfmt::body::{Boot, Heartbeat, Shutdown};

/// One input item, fed to the builder in order.
enum Ev {
    Rec(TelemetryRecord),
    Boot(Boot),
    Down(u64),
    Beat(u64, u64),
}

fn s(n: u64) -> u64 {
    n * SEC
}

fn ex(pid: u32, ppid: u32, comm: &str, t: u64) -> Ev {
    Ev::Rec(exec(pid, ppid, comm, &format!("/bin/{comm}"), s(t)))
}

fn snap(pid: u32, ppid: u32, comm: &str, t: u64) -> Ev {
    Ev::Rec(snapshot(pid, ppid, comm, &format!("/bin/{comm}"), s(t)))
}

fn xt(pid: u32, code: i32, t: u64) -> Ev {
    Ev::Rec(exit(pid, code, s(t)))
}

fn rec(r: TelemetryRecord) -> Ev {
    Ev::Rec(r)
}

fn boot_ev(t: u64, id: Option<&str>, boot_time: Option<u64>) -> Ev {
    Ev::Boot(Boot {
        timestamp_ns: s(t),
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: id.map(str::to_owned),
        boot_time_ns: boot_time.map(s),
        seal: None,
    })
}

const ID_A: &str = "aaaaaaaa-1111-2222-3333-444444444444";
const ID_B: &str = "bbbbbbbb-1111-2222-3333-444444444444";

fn feed(b: &mut ReportBuilder, evs: &[Ev]) {
    for e in evs {
        match e {
            Ev::Rec(r) => b.add(r),
            Ev::Boot(x) => b.add_boot(x),
            Ev::Down(t) => b.add_shutdown(&Shutdown {
                timestamp_ns: s(*t),
                boot_id: None,
            }),
            Ev::Beat(t, n) => b.add_heartbeat(&Heartbeat {
                timestamp_ns: s(*t),
                beat: *n,
            }),
        }
    }
}

/// Report for `pid` at `at` seconds with a 10 s window.
fn build(pid: u32, at: u64, evs: &[Ev]) -> Report {
    let mut b = ReportBuilder::new(pid, s(at), s(10));
    feed(&mut b, evs);
    b.finish()
}

fn text(r: &Report) -> String {
    let mut buf = Vec::new();
    r.render_text(&mut buf).unwrap();
    String::from_utf8(buf).unwrap()
}

fn pids(list: &[ProcRef]) -> Vec<u32> {
    list.iter().map(|p| p.pid).collect()
}

// ---- builder / finish: target resolution -------------------------------------------------

#[test]
fn empty_log_and_unknown_pid_report_not_found() {
    let r = build(5, 10, &[]);
    assert!(r.target.is_none() && r.boot.is_none() && r.events.is_empty());
    assert_eq!((r.pid, r.at_ns, r.window_ns), (5, s(10), s(10)));
    assert_eq!(text(&r), "no instance of pid 5 found\n");

    let r = build(5, 10, &[ex(6, 1, "other", 1), xt(6, 0, 2)]);
    assert!(r.target.is_none());
    assert_eq!(r.ancestry_depth, DEFAULT_DEPTH);
}

#[test]
fn lifetime_starting_after_t_is_not_found() {
    let r = build(5, 10, &[ex(5, 1, "late", 50)]);
    assert!(r.target.is_none(), "no instance at or before T");
}

#[test]
fn live_process_at_t_reports_age_and_exit_details() {
    let r = build(
        100,
        20,
        &[
            ex(1, 0, "init", 1),
            ex(100, 1, "app", 10),
            rec(exit_after(100, 7, 25_000, s(35))),
        ],
    );
    let t = r.target.as_ref().unwrap();
    assert!(!r.nearest && t.alive_at_t);
    assert_eq!(
        (t.ppid, t.comm.as_deref(), t.exe.as_deref()),
        (Some(1), Some("app"), Some("/bin/app"))
    );
    assert_eq!((t.start_ns, t.end_ns), (Some(s(10)), Some(s(35))));
    assert_eq!((t.exit_code, t.duration_ms), (Some(7), Some(25_000)));
    assert_eq!(t.age_at_t_ms, Some(10_000));
}

#[test]
fn t_after_exit_shows_nearest_earlier_instance_as_not_alive() {
    let r = build(100, 50, &[ex(100, 1, "app", 10), xt(100, 0, 20)]);
    let t = r.target.as_ref().unwrap();
    assert!(r.nearest && !t.alive_at_t);
    assert_eq!(t.age_at_t_ms, None);
    let out = text(&r);
    assert!(out.starts_with("note: no instance of pid 100 at 1970-01-01T00:00:50.000Z; showing nearest earlier instance\n"));
    assert!(out.contains("  not alive at 1970-01-01T00:00:50.000Z\n"));
}

#[test]
fn t_equal_to_start_and_end_counts_as_alive() {
    let evs = [ex(100, 1, "app", 10), xt(100, 0, 20)];
    assert!(build(100, 10, &evs).target.unwrap().alive_at_t);
    assert!(build(100, 20, &evs).target.unwrap().alive_at_t);
    assert!(build(100, 21, &evs).nearest);
    assert!(build(100, 9, &evs).target.is_none());
}

#[test]
fn pid_without_exec_is_built_from_its_other_records() {
    let r = build(
        77,
        15,
        &[
            ex(1, 0, "init", 1),
            rec(dns(Some(77), Some("resolver"), "a.example", s(10))),
            rec(sock(77, 5000, 443, 0, proto::TCP_ESTABLISHED, s(12))),
        ],
    );
    let t = r.target.as_ref().unwrap();
    assert_eq!(
        (t.comm.as_deref(), t.ppid, t.start_ns, t.exe.as_deref()),
        (Some("resolver"), None, None, None)
    );
    assert!(t.alive_at_t, "an implicit lifetime has no known bounds");
    assert_eq!(t.age_at_t_ms, None, "age needs a known start");
    assert!(r.ancestry.is_empty());
    assert_eq!(r.exec_chain.len(), 1);
    assert_eq!(r.events.len(), 2);
    let out = text(&r);
    assert!(out.contains("  pid 77  ppid ?  resolver  ?\n"), "{out}");
    assert!(out.contains("  ? .. running  exit ?  ?ms\n"), "{out}");
}

#[test]
fn exit_without_exec_is_a_lifetime_that_predates_the_log() {
    let r = build(
        77,
        5,
        &[ex(1, 0, "init", 1), rec(exit_after(77, 2, 9, s(30)))],
    );
    let t = r.target.as_ref().unwrap();
    assert!(t.alive_at_t);
    assert_eq!(
        (t.start_ns, t.end_ns, t.exit_code, t.duration_ms),
        (None, Some(s(30)), Some(2), Some(9))
    );
    let late = build(77, 40, &[rec(exit(77, 2, s(30)))]);
    assert!(late.nearest, "T after the exit of an implicit lifetime");
}

#[test]
fn second_exit_of_a_closed_pid_does_not_overwrite_the_first() {
    let r = build(5, 3, &[ex(5, 1, "a", 1), xt(5, 1, 2), xt(5, 9, 4)]);
    let t = r.target.unwrap();
    assert_eq!((t.exit_code, t.end_ns), (Some(1), Some(s(2))));
}

#[test]
fn pid_reuse_without_exit_closes_the_old_lifetime_at_the_new_exec() {
    let evs = [ex(5, 1, "old", 10), ex(5, 2, "new", 30)];
    let at_old = build(5, 20, &evs);
    let t = at_old.target.as_ref().unwrap();
    assert_eq!(
        (t.comm.as_deref(), t.ppid, t.end_ns),
        (Some("old"), Some(1), Some(s(30)))
    );
    assert!(t.alive_at_t);
    let at_new = build(5, 40, &evs);
    let t = at_new.target.as_ref().unwrap();
    assert_eq!(
        (t.comm.as_deref(), t.ppid, t.end_ns),
        (Some("new"), Some(2), None)
    );
    assert!(!at_new.nearest);
}

#[test]
fn records_after_the_exit_stay_with_that_lifetime_until_the_pid_is_reused() {
    let evs = [
        ex(5, 1, "first", 10),
        xt(5, 0, 20),
        rec(dns(Some(5), Some("first"), "late.example", s(25))),
        ex(5, 1, "second", 40),
        rec(dns(Some(5), Some("second"), "now.example", s(45))),
    ];
    let first = build(5, 15, &evs);
    let doms: Vec<_> = first.events.iter().map(|r| r.format_plain()).collect();
    assert_eq!(first.events.len(), 3, "exec, exit, late DNS: {doms:?}");
    assert_eq!(first.events_after_window, 0);
    let mut b = ReportBuilder::new(5, s(45), s(100));
    feed(&mut b, &evs);
    assert_eq!(
        b.finish().events.len(),
        2,
        "second lifetime only: exec and its DNS"
    );
}

// ---- exec chains -------------------------------------------------------------------------

#[test]
fn exec_in_place_builds_an_image_trail() {
    let r = build(
        9,
        50,
        &[
            ex(1, 0, "init", 1),
            ex(9, 1, "sh", 10),
            ex(9, 1, "sh", 11), // identical image: nothing to record
            ex(9, 1, "curl", 12),
        ],
    );
    let t = r.target.as_ref().unwrap();
    assert_eq!(
        (t.comm.as_deref(), t.exe.as_deref(), t.start_ns),
        (Some("curl"), Some("/bin/curl"), Some(s(10)))
    );
    let hop = r.exec_chain.last().unwrap();
    assert_eq!(
        (hop.comm.as_deref(), hop.exe.as_deref()),
        (Some("sh"), Some("/bin/sh"))
    );
    assert_eq!(hop.execs.len(), 1);
    assert_eq!(
        (
            hop.execs[0].comm.as_str(),
            hop.execs[0].exe.as_str(),
            hop.execs[0].timestamp_ns
        ),
        ("curl", "/bin/curl", s(12))
    );
    assert_eq!(hop.execs_dropped, 0);
    let out = text(&r);
    assert!(
        out.contains("      exec -> /bin/curl  curl  1970-01-01T00:00:12.000Z\n"),
        "{out}"
    );
}

#[test]
fn exe_path_change_alone_counts_as_a_new_image() {
    let mut p = proc_event(9, 1, "tool", "tool", s(2));
    p.exe_path = Some("/opt/a/tool".into());
    let mut q = proc_event(9, 1, "tool", "tool", s(3));
    q.exe_path = Some("/opt/b/tool".into());
    let r = build(
        9,
        5,
        &[
            ex(1, 0, "init", 1),
            rec(TelemetryRecord::ProcessExec(p)),
            rec(TelemetryRecord::ProcessExec(q)),
        ],
    );
    let hop = r.exec_chain.last().unwrap();
    assert_eq!(hop.exe.as_deref(), Some("/opt/a/tool"));
    assert_eq!(hop.execs.len(), 1);
    assert_eq!(hop.execs[0].exe, "/opt/b/tool");
}

/// Comms, paths and DNS names come from the monitored host: no line of the report may carry
/// their control characters to the terminal.
#[test]
fn render_escapes_host_controlled_names() {
    let evs = [
        ex(1, 0, "init", 1),
        Ev::Rec(exec(100, 1, "a\x1b[2J", "/tmp/x\ny", s(2))),
        Ev::Rec(exec(100, 1, "b\u{9b}31m", "/tmp/\rz", s(3))),
        sk(5000, 443, proto::TCP_ESTABLISHED, 4),
        rec(sock_domain(100, "ev\x07il.example", s(5))),
    ];
    let out = text(&build(100, 6, &evs));
    assert!(
        out.contains("  pid 100  ppid 1  b\\x9b31m  /tmp/\\x0dz\n"),
        "{out}"
    );
    assert!(
        out.contains("  pid 100  a\\x1b[2J  /tmp/x\\x0ay  ?  "),
        "{out}"
    );
    assert!(
        out.contains("      exec -> /tmp/\\x0dz  b\\x9b31m  "),
        "{out}"
    );
    assert!(out.contains("  (ev\\x07il.example)  since"), "{out}");
    assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
}

#[test]
fn exec_trail_is_capped_keeping_first_and_latest_images() {
    let mut evs = vec![ex(1, 0, "init", 1)];
    for i in 0..70u64 {
        evs.push(ex(9, 1, &format!("img{i}"), 10 + i));
    }
    let r = build(9, 200, &evs);
    let hop = r.exec_chain.last().unwrap();
    assert_eq!(hop.comm.as_deref(), Some("img0"));
    assert_eq!(hop.execs.len(), MAX_EXEC_STEPS - 1);
    assert_eq!(hop.execs_dropped, 70 - MAX_EXEC_STEPS as u64);
    assert_eq!(hop.execs.last().unwrap().comm, "img69");
    assert_eq!(
        hop.execs[0].comm, "img7",
        "the oldest middle steps are the ones dropped"
    );
    let out = text(&r);
    assert!(
        out.contains("      ... 6 intermediate execs omitted\n"),
        "{out}"
    );
}

#[test]
fn exec_in_place_updates_hash_and_keeps_hash_of_first_image_in_hop() {
    let mut h1 = [0u8; 32];
    h1[0] = 0x11;
    let mut h2 = [0u8; 32];
    h2[0] = 0x22;
    let r = build(
        9,
        20,
        &[
            ex(1, 0, "init", 1),
            rec(exec_hashed(9, "a", "/bin/a", h1, s(2))),
            rec(exec_hashed(9, "b", "/bin/b", h2, s(3))),
        ],
    );
    assert_eq!(r.target.as_ref().unwrap().exe_hash, Some(h2));
    let hop = r.exec_chain.last().unwrap();
    assert_eq!(hop.exe_hash, Some(h1));
    assert_eq!(hop.execs[0].exe_hash, Some(h2));
    assert!(text(&r)
        .contains("  hash 2200000000000000000000000000000000000000000000000000000000000000\n"));
}

// ---- ancestry ----------------------------------------------------------------------------

fn chain() -> Vec<Ev> {
    vec![
        ex(1, 0, "init", 1),
        ex(50, 1, "login", 2),
        ex(60, 50, "bash", 3),
        ex(70, 60, "vim", 4),
    ]
}

#[test]
fn ancestry_walks_to_pid_1_and_orders_the_exec_chain_root_first() {
    let r = build(70, 10, &chain());
    assert_eq!(
        r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(),
        [60, 50, 1]
    );
    assert!(!r.ancestry_truncated && r.ancestry.iter().all(|a| !a.unknown));
    assert_eq!(r.ancestry[0].comm.as_deref(), Some("bash"));
    assert_eq!(r.ancestry[0].ppid, Some(50));
    assert_eq!(
        r.exec_chain.iter().map(|h| h.pid).collect::<Vec<_>>(),
        [1, 50, 60, 70]
    );
}

#[test]
fn ancestry_depth_limit_truncates_and_is_clamped() {
    let mut b = ReportBuilder::new(70, s(10), s(10)).with_depth(2);
    feed(&mut b, &chain());
    let r = b.finish();
    assert_eq!(
        r.ancestry.iter().map(|a| a.pid).collect::<Vec<_>>(),
        [60, 50]
    );
    assert!(r.ancestry_truncated);
    assert_eq!(
        r.exec_chain.iter().map(|h| h.pid).collect::<Vec<_>>(),
        [50, 60, 70]
    );
    let out = text(&r);
    assert_eq!(
        out.matches("... (truncated at depth 2)").count(),
        2,
        "ancestry and exec chain: {out}"
    );

    // The chain ends exactly at the limit: not truncated.
    let mut b = ReportBuilder::new(70, s(10), s(10)).with_depth(3);
    feed(&mut b, &chain());
    let r = b.finish();
    assert_eq!(r.ancestry.len(), 3);
    assert!(!r.ancestry_truncated);

    let low = ReportBuilder::new(70, s(10), s(10)).with_depth(0);
    let high = ReportBuilder::new(70, s(10), s(10)).with_depth(10_000);
    assert_eq!(low.finish().ancestry_depth, 1);
    assert_eq!(high.finish().ancestry_depth, MAX_DEPTH);
}

#[test]
fn missing_parent_is_listed_as_unknown() {
    let r = build(70, 10, &[ex(70, 999, "orphan", 4)]);
    assert_eq!(r.ancestry.len(), 1);
    assert!(r.ancestry[0].unknown && r.ancestry[0].pid == 999);
    assert!(r.exec_chain[0].unknown && r.exec_chain[0].comm.is_none());
    let out = text(&r);
    assert!(out.contains("  pid 999  (no exec/exit record in log)\n"));
    assert!(out.contains("  pid 999  ?  ?  ?  (no exec/exit record in log)\n"));
}

#[test]
fn snapshot_process_with_unlisted_parent_is_a_root() {
    let r = build(
        70,
        10,
        &[boot_ev(5, None, None), snap(70, 999, "daemonized", 1)],
    );
    assert!(r.ancestry.is_empty() && !r.ancestry_truncated);
    assert_eq!(r.exec_chain.len(), 1);
    assert!(r.exec_chain[0].snapshot);
}

#[test]
fn parent_that_started_after_its_child_is_unknown() {
    let r = build(100, 10, &[ex(100, 50, "child", 5), ex(50, 1, "reused", 9)]);
    assert!(
        r.ancestry[0].unknown,
        "pid 50 only exists after the child started"
    );
}

#[test]
fn parent_lifetime_is_the_one_current_when_the_child_started() {
    let evs = [
        ex(50, 1, "p1", 1),
        xt(50, 0, 5),
        ex(100, 50, "early-child", 3),
        ex(50, 1, "p2", 10),
        ex(200, 50, "late-child", 12),
    ];
    assert_eq!(build(100, 4, &evs).ancestry[0].comm.as_deref(), Some("p1"));
    assert_eq!(build(200, 13, &evs).ancestry[0].comm.as_deref(), Some("p2"));
}

#[test]
fn self_parent_and_pid_zero_parent_end_the_chain() {
    let r = build(10, 6, &[ex(10, 10, "weird", 5)]);
    assert!(r.ancestry.is_empty() && !r.ancestry_truncated);
    let r = build(2, 6, &[ex(2, 0, "kthreadd", 5)]);
    assert!(r.ancestry.is_empty());
}

// ---- children and siblings ---------------------------------------------------------------

#[test]
fn children_are_those_started_at_or_after_t_within_the_lifetime() {
    let r = build(
        100,
        20,
        &[
            ex(100, 1, "parent", 10),
            ex(101, 100, "before", 15), // before T
            ex(102, 100, "at-t", 20),
            ex(103, 100, "later-b", 30),
            ex(104, 100, "later-a", 25),
            xt(100, 0, 40),
            ex(105, 100, "after-exit", 50),
            ex(106, 7, "not-mine", 30),
        ],
    );
    assert_eq!(pids(&r.children), [102, 104, 103], "sorted by start");
    assert_eq!(r.children_total, 3);
}

#[test]
fn children_and_siblings_lists_are_capped_but_totals_are_exact() {
    let mut evs = vec![ex(100, 1, "parent", 1)];
    for i in 0..25u32 {
        evs.push(ex(1000 + i, 100, "kid", 10 + u64::from(i)));
        evs.push(ex(2000 + i, 1, "sib", 10 + u64::from(i)));
    }
    let r = build(100, 5, &evs);
    assert_eq!((r.children_total, r.children.len()), (25, MAX_CHILDREN));
    assert_eq!((r.siblings_total, r.siblings.len()), (25, MAX_SIBLINGS));
    assert_eq!(r.children[0].pid, 1000);
    let out = text(&r);
    assert_eq!(out.matches("  ... and 5 more\n").count(), 2, "{out}");
}

#[test]
fn siblings_exclude_the_target_and_other_parents_and_report_proc_details() {
    let r = build(
        100,
        20,
        &[
            ex(1, 0, "init", 1),
            ex(100, 1, "me", 10),
            ex(101, 1, "sib-b", 12),
            ex(102, 1, "sib-a", 11),
            ex(103, 2, "cousin", 11),
            xt(102, 3, 15),
        ],
    );
    assert_eq!(pids(&r.siblings), [102, 101]);
    assert_eq!(r.siblings[0].exit_code, Some(3));
    assert_eq!(r.siblings[1].exit_code, None);
    assert_eq!(r.siblings[0].exe.as_deref(), Some("/bin/sib-a"));
    let out = text(&r);
    assert!(
        out.contains("  pid 102  sib-a  /bin/sib-a  1970-01-01T00:00:11.000Z  exit 3\n"),
        "{out}"
    );
    assert!(
        out.contains("  pid 101  sib-b  /bin/sib-b  1970-01-01T00:00:12.000Z  exit ?\n"),
        "{out}"
    );
}

#[test]
fn target_without_known_parent_has_no_siblings() {
    let r = build(
        100,
        20,
        &[
            rec(dns(Some(100), Some("x"), "a.b", s(10))),
            ex(101, 1, "other", 11),
        ],
    );
    assert!(r.siblings.is_empty());
    assert_eq!(
        r.boot_start_ns,
        Some(s(10)),
        "falls back to the first record of the log"
    );
}

fn pid_run(first: u32, count: u32, start_s: u64) -> Vec<Ev> {
    (0..count)
        .map(|i| ex(first + i, 1, "svc", start_s + u64::from(i)))
        .collect()
}

#[test]
fn siblings_stay_within_the_inferred_boot_when_pids_reset() {
    let mut evs = pid_run(5000, 3, 1);
    evs.extend(pid_run(10, 6, 100));
    let r = build(12, 200, &evs);
    assert!(r.boot_inferred);
    assert_eq!(r.boot_start_ns, Some(s(100)));
    assert_eq!(pids(&r.siblings), [10, 11, 13, 14, 15]);
    let out = text(&r);
    assert!(
        out.contains("  since inferred boot 1970-01-01T00:01:40.000Z  (boot inferred)\n"),
        "{out}"
    );

    // The earlier boot sees only its own processes.
    let r = build(5001, 3, &evs);
    assert!(
        !r.boot_inferred && r.boot_start_ns == Some(s(1)),
        "no reset before this target"
    );
    assert_eq!(pids(&r.siblings), [5000, 5002]);
    assert!(text(&r).contains("  since start of log 1970-01-01T00:00:01.000Z\n"));
}

#[test]
fn detect_boots_needs_confirmation_and_a_large_drop() {
    let life = |pid: u32, t: u64| Life {
        pid,
        start_ns: Some(s(t)),
        ..Life::default()
    };
    let seq = |pids: &[u32]| -> Vec<Life> {
        pids.iter()
            .enumerate()
            .map(|(i, &p)| life(p, i as u64 + 1))
            .collect()
    };

    assert_eq!(detect_boots(&seq(&[5000, 5001, 10, 11, 12, 13])), [s(3)]);
    // One old process re-execing is not a boot: the lifetimes after it are high again.
    assert!(detect_boots(&seq(&[5000, 5001, 10, 5002, 5003, 5004])).is_empty());
    // Boundary: needs pid < max/2 and max - pid > 1000.
    assert!(
        detect_boots(&seq(&[2000, 1000, 1001, 1002, 1003])).is_empty(),
        "1000 is not below 2000/2"
    );
    assert!(
        detect_boots(&seq(&[1500, 500])).is_empty(),
        "drop of exactly 1000 is not enough"
    );
    assert_eq!(detect_boots(&seq(&[1501, 500])), [s(2)]);
    assert_eq!(detect_boots(&seq(&[1510, 500, 501, 502, 503])), [s(2)]);
    assert!(
        detect_boots(&seq(&[1510, 500, 501, 502, 800])).is_empty(),
        "a confirming lifetime that is not far enough below the old maximum vetoes the boot"
    );
    assert!(detect_boots(&seq(&[10, 11, 12])).is_empty());
    assert!(detect_boots(&[]).is_empty());
    // A boot too close to the end of the log to confirm still counts (nothing contradicts it).
    assert_eq!(detect_boots(&seq(&[5000, 5001, 10])), [s(3)]);
    // Lifetimes without a known exec are ignored.
    let mut v = seq(&[5000, 5001]);
    v.push(Life {
        pid: 10,
        ..Life::default()
    });
    assert!(detect_boots(&v).is_empty());
    // Each reset starts a new pid sequence: two boundaries, in time order.
    let two = detect_boots(&seq(&[
        9000, 9001, 20, 21, 22, 23, 9000, 9001, 9002, 9003, 9004, 30, 31, 32, 33,
    ]));
    assert_eq!(two, [s(3), s(12)]);
}

// ---- sockets -----------------------------------------------------------------------------

fn sk(sport: u16, dport: u16, new: u8, t: u64) -> Ev {
    rec(sock(100, sport, dport, 0, new, s(t)))
}

#[test]
fn sockets_at_t_are_the_last_known_open_state_per_connection() {
    let evs = [
        ex(100, 1, "app", 1),
        sk(5000, 443, proto::TCP_ESTABLISHED, 10),
        sk(5001, 80, proto::TCP_SYN_SENT, 11),
        sk(5000, 443, proto::TCP_CLOSE, 30),
        sk(5002, 22, proto::TCP_ESTABLISHED, 12),
        sk(5002, 22, proto::TCP_TIME_WAIT, 13),
        sk(5003, 25, proto::TCP_ESTABLISHED, 50),
        rec(sock_domain(100, "example.com", s(14))),
    ];
    let r = build(100, 20, &evs);
    let remotes: Vec<_> = r.sockets_at_t.iter().map(|x| x.remote.port()).collect();
    assert_eq!(
        remotes,
        [80, 443, 443],
        "sorted by remote address; closed, TIME_WAIT and future ones dropped"
    );
    assert_eq!(r.sockets_at_t[0].state, "SYN_SENT");
    assert_eq!(r.sockets_at_t[0].since_ns, s(11));
    assert_eq!(r.sockets_at_t[0].protocol, "TCP");
    assert_eq!(r.sockets_at_t[1].local.port(), 1000);
    assert_eq!(
        r.sockets_at_t[1].remote_domain.as_deref(),
        Some("example.com")
    );
    assert_eq!(r.sockets_at_t[2].local.port(), 5000);
    let out = text(&r);
    assert!(
        out.contains(
            "  TCP  10.0.0.1:5001 -> 10.0.0.2:80  SYN_SENT  since 1970-01-01T00:00:11.000Z\n"
        ),
        "{out}"
    );
    assert!(out.contains("  (example.com)  since"), "{out}");
    assert!(out.contains("  (unattributed pid 0 sockets are not included)\n"));

    let later = build(100, 40, &evs);
    assert_eq!(later.sockets_at_t.len(), 2, "5000 closed at 30");
    let late = build(100, 60, &evs);
    assert_eq!(late.sockets_at_t.len(), 3);
}

#[test]
fn dead_process_has_no_sockets_at_t() {
    let r = build(
        100,
        50,
        &[
            ex(100, 1, "app", 1),
            sk(5000, 443, proto::TCP_ESTABLISHED, 10),
            xt(100, 0, 20),
        ],
    );
    assert!(r.nearest);
    assert!(r.sockets_at_t.is_empty());
    assert!(text(&r).contains("Sockets at T\n  (none)\n"));
}

// ---- events window -----------------------------------------------------------------------

#[test]
fn events_are_windowed_sorted_and_the_rest_counted() {
    let evs = [
        ex(100, 1, "app", 1),
        rec(dns(Some(100), None, "five.example", s(5))),
        rec(dns(Some(100), None, "late.example", s(60))),
        rec(dns(Some(100), None, "inside-b.example", s(52))),
        rec(dns(Some(100), None, "inside-a.example", s(45))),
        rec(dns(Some(100), None, "edge-lo.example", s(40))),
        rec(dns(Some(100), None, "edge-hi.example", s(60))),
        rec(dns(Some(101), None, "other.example", s(50))),
    ];
    let r = build(100, 50, &evs);
    let stamps: Vec<u64> = r.events.iter().map(TelemetryRecord::timestamp_ns).collect();
    assert_eq!(
        stamps,
        [s(40), s(45), s(52), s(60), s(60)],
        "window is inclusive at both ends"
    );
    assert_eq!((r.events_before_window, r.events_after_window), (2, 0));
    assert!(text(&r)
        .contains("  (2 earlier and 0 later events of this instance are outside the window)\n"));
}

#[test]
fn zero_window_keeps_only_records_at_t() {
    let mut b = ReportBuilder::new(100, s(50), 0);
    feed(
        &mut b,
        &[
            ex(100, 1, "app", 1),
            rec(dns(Some(100), None, "a.example", s(50))),
            rec(dns(Some(100), None, "b.example", s(51))),
        ],
    );
    let r = b.finish();
    assert_eq!(r.events.len(), 1);
    assert_eq!((r.events_before_window, r.events_after_window), (1, 1));
}

#[test]
fn huge_window_does_not_overflow() {
    let mut b = ReportBuilder::new(100, s(50), u64::MAX);
    feed(
        &mut b,
        &[
            ex(100, 1, "app", 1),
            rec(dns(Some(100), None, "a.example", s(500))),
        ],
    );
    let r = b.finish();
    assert_eq!(r.events.len(), 2);
}

#[test]
fn time_marker_is_placed_between_events_around_t() {
    let evs = [
        ex(100, 1, "app", 10),
        rec(dns(Some(100), None, "before.example", s(15))),
        rec(dns(Some(100), None, "after.example", s(25))),
    ];
    let out = text(&build(100, 20, &evs));
    let (a, m, b) = (
        out.find("before.example").unwrap(),
        out.find("---- T = 1970-01-01T00:00:20.000Z ----").unwrap(),
        out.find("after.example").unwrap(),
    );
    assert!(a < m && m < b, "{out}");

    // T after every event in the window: the marker closes the list.
    let mut b = ReportBuilder::new(100, s(30), s(100));
    feed(&mut b, &evs);
    let out = text(&b.finish());
    let tail = out.split("Events\n").nth(1).unwrap();
    assert!(
        tail.trim_end()
            .ends_with("---- T = 1970-01-01T00:00:30.000Z ----"),
        "{tail}"
    );

    let out = text(&build(100, 12, &evs[..1]));
    assert!(out.contains("Events\n  ["), "{out}");
}

#[test]
fn no_events_in_window_renders_none_without_marker() {
    let mut b = ReportBuilder::new(100, s(500), s(1));
    feed(&mut b, &[ex(100, 1, "app", 10)]);
    let r = b.finish();
    assert!(r.events.is_empty());
    let out = text(&r);
    assert!(out.contains("Events\n  (none)\n"), "{out}");
    assert!(!out.contains("---- T ="));
    assert!(out.contains("(1 earlier and 0 later events"));
}

// ---- daemon boots, segments, gaps --------------------------------------------------------

fn multi_boot() -> Vec<Ev> {
    vec![
        ex(5, 1, "early", 10),
        ex(6, 1, "early2", 20),
        boot_ev(100, Some(ID_A), Some(90)),
        snap(1, 0, "init", 90),
        ex(100, 1, "app", 120),
        Ev::Down(200),
        boot_ev(300, Some(ID_A), Some(90)),
        ex(101, 1, "app2", 310),
        boot_ev(1000, Some(ID_B), Some(950)),
        snap(1, 0, "init", 950),
        ex(200, 1, "b-app", 1010),
    ]
}

#[test]
fn boot_info_groups_daemon_restarts_by_boot_id() {
    let r = build(100, 150, &multi_boot());
    let b = r.boot.as_ref().unwrap();
    assert_eq!(b.system_boot_ns, Some(s(90)));
    assert_eq!(b.boot_id.as_deref(), Some(ID_A));
    assert_eq!(b.daemon_starts, 2);
    assert_eq!(b.origin, Some(TargetOrigin::Live));
    assert!(!b.daemon_down_at_t);
    assert_eq!(b.gaps_total, 2);
    let (g0, g1) = (&b.gaps[0], &b.gaps[1]);
    assert_eq!(
        (g0.from_ns, g0.to_ns, g0.unclean),
        (s(200), Some(s(300)), false)
    );
    assert_eq!(
        (g1.from_ns, g1.to_ns, g1.unclean),
        (s(310), Some(s(1000)), true),
        "unclean run ends at the last record before the next boot"
    );
    assert_eq!(r.boot_start_ns, Some(s(90)));
    assert!(!r.boot_inferred);
    assert_eq!(
        pids(&r.siblings),
        [101],
        "pid 200 belongs to the next system boot"
    );
}

#[test]
fn target_in_the_second_boot_does_not_see_earlier_gaps_or_siblings() {
    let r = build(200, 1020, &multi_boot());
    let b = r.boot.as_ref().unwrap();
    assert_eq!(
        (b.system_boot_ns, b.boot_id.as_deref(), b.daemon_starts),
        (Some(s(950)), Some(ID_B), 1)
    );
    assert_eq!(b.gaps_total, 0);
    assert!(r.siblings.is_empty());
    assert_eq!(r.boot_start_ns, Some(s(950)));
}

#[test]
fn t_inside_a_daemon_down_period_is_flagged_even_for_a_short_lived_target() {
    let evs = multi_boot();
    let r = build(100, 250, &evs);
    let b = r.boot.as_ref().unwrap();
    assert!(b.daemon_down_at_t);
    let out = text(&r);
    assert!(out.contains("  note: daemon not running at T (1970-01-01T00:04:10.000Z); activity around T may be missing\n"), "{out}");
    assert!(
        out.contains("  daemon down 1970-01-01T00:03:20.000Z .. 1970-01-01T00:05:00.000Z\n"),
        "{out}"
    );
    assert!(
        out.contains("(unclean stop; start of gap is the last record seen)"),
        "{out}"
    );
    // Gap end is exclusive.
    assert!(!build(100, 300, &evs).boot.unwrap().daemon_down_at_t);
    assert!(build(100, 200, &evs).boot.unwrap().daemon_down_at_t);
}

#[test]
fn snapshot_process_reports_its_origin_and_boot_from_the_scanning_run() {
    let r = build(1, 150, &multi_boot());
    let b = r.boot.as_ref().unwrap();
    assert_eq!(b.origin, Some(TargetOrigin::Snapshot));
    assert_eq!(b.system_boot_ns, Some(s(90)));
    // pid 1 was re-scanned by the daemon of the next boot: a new lifetime, the old one ended there.
    let t = r.target.as_ref().unwrap();
    assert_eq!(t.end_ns, Some(s(950)));
    let later = build(1, 1020, &multi_boot());
    assert_eq!(later.boot.as_ref().unwrap().system_boot_ns, Some(s(950)));
    assert_eq!(later.target.as_ref().unwrap().start_ns, Some(s(950)));
    let out = text(&r);
    assert!(
        out.contains("  started before daemon (snapshot)\n"),
        "{out}"
    );
    assert!(out.contains("[snapshot]\n"), "{out}");
}

#[test]
fn target_before_the_first_marker_has_no_system_boot() {
    let r = build(5, 15, &multi_boot());
    let b = r.boot.as_ref().unwrap();
    assert_eq!(
        (b.system_boot_ns, b.boot_id.as_deref(), b.daemon_starts),
        (None, None, 0)
    );
    assert_eq!(b.origin, Some(TargetOrigin::Live));
    assert_eq!(r.boot_start_ns, Some(s(10)), "start of the log");
    assert_eq!(
        pids(&r.siblings),
        [6],
        "only processes before the first boot"
    );
    let out = text(&r);
    assert!(
        out.contains("  boot: before the first daemon boot marker\n"),
        "{out}"
    );
    assert!(!out.contains("started after daemon start"), "{out}");
    assert!(
        out.contains("  since start of log 1970-01-01T00:00:10.000Z\n"),
        "{out}"
    );
}

#[test]
fn live_target_after_a_marker_renders_boot_lines() {
    let out = text(&build(100, 150, &multi_boot()));
    assert!(
        out.contains(
            "  boot 1970-01-01T00:01:30.000Z  id aaaaaaaa  2 daemon start(s) in this boot\n"
        ),
        "{out}"
    );
    assert!(out.contains("  started after daemon start\n"), "{out}");
    assert!(
        out.contains("  since system boot 1970-01-01T00:01:30.000Z  (boot aaaaaaaa)\n"),
        "{out}"
    );
}

#[test]
fn shutdown_at_the_end_leaves_an_open_ended_gap() {
    let evs = [
        boot_ev(100, None, None),
        ex(100, 1, "app", 110),
        Ev::Down(200),
    ];
    let r = build(100, 300, &evs);
    let b = r.boot.as_ref().unwrap();
    assert!(b.daemon_down_at_t);
    assert_eq!(
        (b.gaps[0].from_ns, b.gaps[0].to_ns, b.gaps[0].unclean),
        (s(200), None, false)
    );
    assert!(text(&r).contains("  daemon down 1970-01-01T00:03:20.000Z .. end of log\n"));
    assert!(!build(100, 150, &evs).boot.unwrap().daemon_down_at_t);
}

#[test]
fn running_daemon_at_end_of_log_has_no_gap() {
    let r = build(
        100,
        150,
        &[boot_ev(100, None, None), ex(100, 1, "app", 110)],
    );
    let b = r.boot.unwrap();
    assert_eq!(b.gaps_total, 0);
    assert_eq!(
        b.system_boot_ns,
        Some(s(100)),
        "without a boot time the marker is the boot"
    );
}

#[test]
fn snapshot_start_times_can_pull_the_system_boot_earlier() {
    let r = build(
        7,
        150,
        &[
            boot_ev(100, None, None),
            snap(7, 1, "old", 40),
            snap(8, 1, "older", 20),
        ],
    );
    assert_eq!(r.boot.unwrap().system_boot_ns, Some(s(20)));
}

#[test]
fn daemon_down_periods_are_listed_up_to_the_cap() {
    let mut evs = vec![ex(100, 1, "app", 1)];
    for i in 0..12u64 {
        evs.push(boot_ev(10 + i * 100, Some(ID_A), Some(0)));
        evs.push(Ev::Down(50 + i * 100));
    }
    evs.push(boot_ev(2000, Some(ID_A), Some(0)));
    let r = build(100, 5, &evs);
    let b = r.boot.as_ref().unwrap();
    assert_eq!(b.gaps_total, 12);
    assert_eq!(b.gaps.len(), MAX_GAPS);
    assert_eq!(b.daemon_starts, 13);
    assert!(text(&r).contains("  ... and 2 more daemon-down periods\n"));
}

#[test]
fn restart_without_shutdown_closes_the_run_at_the_last_record() {
    // Boot marker earlier than the previous run's last record can never produce a negative gap.
    let evs = [
        boot_ev(100, None, Some(50)),
        ex(100, 1, "app", 110),
        boot_ev(105, None, Some(50)),
    ];
    let r = build(100, 110, &evs);
    assert_eq!(
        r.boot.unwrap().gaps_total,
        0,
        "end is clamped to the next start; no gap"
    );
}

// ---- boot model --------------------------------------------------------------------------

fn session(start: u64, id: Option<&str>, boot_time: Option<u64>) -> Session {
    Session {
        start_ns: s(start),
        end_ns: None,
        clean: false,
        boot_id: id.map(str::to_owned),
        boot_time_ns: boot_time.map(s),
        snapshot_min_ns: None,
    }
}

#[test]
fn same_boot_prefers_ids_and_falls_back_to_boot_time_tolerance() {
    assert!(same_boot(
        &session(0, Some("x"), None),
        &session(1, Some("x"), Some(999))
    ));
    assert!(
        !same_boot(
            &session(0, Some("x"), Some(5)),
            &session(1, Some("y"), Some(5))
        ),
        "differing ids win over equal times"
    );
    assert!(
        same_boot(
            &session(0, Some("x"), Some(100)),
            &session(1, None, Some(102))
        ),
        "2 s apart"
    );
    assert!(
        !same_boot(
            &session(0, None, Some(100)),
            &session(1, Some("x"), Some(103))
        ),
        "3 s apart"
    );
    let mut a = session(0, None, None);
    a.boot_time_ns = Some(1_000_000_000_000);
    let mut b = session(1, None, None);
    b.boot_time_ns = Some(1_000_000_000_000 + 2_000_000_001);
    assert!(!same_boot(&a, &b), "just past the tolerance");
    b.boot_time_ns = Some(1_000_000_000_000 - 2_000_000_000);
    assert!(
        same_boot(&a, &b),
        "exactly at the tolerance, in either direction"
    );
    assert!(
        !same_boot(&session(0, None, None), &session(1, None, None)),
        "nothing to tie them together"
    );
    assert!(!same_boot(
        &session(0, None, Some(1)),
        &session(1, None, None)
    ));
}

#[test]
fn boot_model_orders_boots_by_time_and_maps_sessions() {
    let mut late_snap = session(500, Some("c"), None);
    late_snap.snapshot_min_ns = Some(s(100));
    let sessions = [
        session(10, Some("a"), Some(5000)),
        session(20, Some("b"), Some(1000)),
        late_snap,
    ];
    let m = BootModel::new(&sessions);
    let starts: Vec<u64> = m.sys.iter().map(|b: &SysBoot| b.start_ns).collect();
    assert_eq!(
        starts,
        [s(100), s(1000), s(5000)],
        "no boot time: earliest snapshot; sorted ascending"
    );
    assert_eq!(m.session_boot, [2, 1, 0]);
    assert_eq!(m.boot_at(s(99)), None);
    assert_eq!(m.boot_at(s(100)), Some(0));
    assert_eq!(m.boot_at(s(4999)), Some(1));
    assert_eq!(m.boot_at(u64::MAX), Some(2));
}

#[test]
fn boot_model_merges_restarts_and_fills_in_missing_boot_data() {
    let mut s2 = session(60, None, Some(1));
    s2.snapshot_min_ns = Some(s(3));
    let sessions = [
        session(50, Some("a"), None),
        s2,
        session(70, Some("a"), Some(2)),
        session(80, Some("z"), None),
    ];
    let m = BootModel::new(&sessions);
    assert_eq!(
        m.sys.len(),
        3,
        "second run has no id but no boot time on the first: not the same boot"
    );
    let sessions = [
        session(50, Some("a"), Some(1)),
        session(60, None, Some(1)),
        session(70, Some("a"), Some(2)),
    ];
    let m = BootModel::new(&sessions);
    assert_eq!(m.sys.len(), 1);
    assert_eq!((m.sys[0].daemon_starts, m.sys[0].start_ns), (3, s(1)));
    assert_eq!(m.sys[0].boot_id.as_deref(), Some("a"));
}

#[test]
fn boot_model_gaps_distinguish_clean_unclean_and_open_ends() {
    let mut a = session(10, None, None);
    a.end_ns = Some(s(20));
    a.clean = true;
    let mut b = session(30, None, None);
    b.end_ns = Some(s(40));
    let mut c = session(40, None, None);
    c.end_ns = Some(s(50));
    c.clean = true;
    let m = BootModel::new(&[a, b, c]);
    assert_eq!(
        m.gaps.len(),
        2,
        "b ends exactly when c starts: no gap; c is the last and ends the log"
    );
    assert_eq!(
        (m.gaps[0].from_ns, m.gaps[0].to_ns, m.gaps[0].unclean),
        (s(20), Some(s(30)), false)
    );
    assert_eq!(
        (m.gaps[1].from_ns, m.gaps[1].to_ns, m.gaps[1].unclean),
        (s(50), None, false)
    );
    assert!(
        m.gaps[0].contains(s(20)) && !m.gaps[0].contains(s(30)) && m.gaps[1].contains(u64::MAX)
    );
}

// ---- snapshot re-scans -------------------------------------------------------------------

#[test]
fn rescan_in_the_same_boot_keeps_one_lifetime_with_the_earliest_start() {
    let evs = [
        boot_ev(100, Some(ID_A), Some(90)),
        snap(1, 0, "init", 91),
        snap(20, 1, "svc", 95),
        boot_ev(200, Some(ID_A), Some(90)),
        snap(1, 0, "init", 90), // earlier: pulls the start back
        snap(20, 1, "svc", 96), // drifted later, same parent and comm: same process
    ];
    let r = build(20, 300, &evs);
    let t = r.target.as_ref().unwrap();
    assert_eq!(t.start_ns, Some(s(95)));
    assert_eq!(t.end_ns, None);
    assert_eq!(build(1, 300, &evs).target.unwrap().start_ns, Some(s(90)));
    assert_eq!(r.boot.unwrap().daemon_starts, 2);
}

#[test]
fn rescan_with_a_different_parent_is_a_reused_pid() {
    let evs = [
        boot_ev(100, Some(ID_A), Some(90)),
        snap(20, 1, "svc", 95),
        boot_ev(200, Some(ID_A), Some(90)),
        snap(20, 2, "svc", 150),
    ];
    let old = build(20, 120, &evs);
    assert_eq!(old.target.as_ref().unwrap().end_ns, Some(s(150)));
    let new = build(20, 300, &evs);
    assert_eq!(new.target.as_ref().unwrap().ppid, Some(2));
}

#[test]
fn rescan_across_boots_is_a_new_process_even_with_equal_parent_and_comm() {
    let evs = [
        boot_ev(100, Some(ID_A), Some(90)),
        snap(1, 0, "init", 91),
        boot_ev(1000, Some(ID_B), Some(950)),
        snap(1, 0, "init", 951),
    ];
    let first = build(1, 500, &evs);
    assert_eq!(first.target.as_ref().unwrap().end_ns, Some(s(951)));
    assert_eq!(first.boot.as_ref().unwrap().boot_id.as_deref(), Some(ID_A));
    let second = build(1, 1500, &evs);
    assert_eq!(second.boot.as_ref().unwrap().boot_id.as_deref(), Some(ID_B));
}

#[test]
fn snapshot_siblings_belong_to_the_boot_that_scanned_them() {
    let evs = [
        boot_ev(1000, Some(ID_A), Some(100)),
        snap(20, 1, "a1", 50), // scanned by boot A though it started before the boot time
        snap(21, 1, "a2", 60),
        ex(30, 1, "live-a", 1500),
        boot_ev(2500, Some(ID_B), Some(2000)),
        snap(22, 1, "b1", 1900),
        ex(40, 1, "live-b", 2600),
    ];
    let r = build(20, 1200, &evs);
    assert_eq!(pids(&r.siblings), [21, 30]);
    let r = build(22, 2700, &evs);
    assert_eq!(pids(&r.siblings), [40]);
}

// ---- heartbeat coverage ------------------------------------------------------------------

fn beats_with_silence() -> Vec<Ev> {
    vec![
        boot_ev(0, None, None),
        ex(100, 1, "app", 5),
        Ev::Beat(10, 1),
        Ev::Beat(20, 2),
        Ev::Beat(30, 3),
        Ev::Beat(100, 4),
        Ev::Down(110),
    ]
}

#[test]
fn heartbeat_silence_over_t_is_reported_as_a_coverage_gap() {
    let r = build(100, 50, &beats_with_silence());
    assert_eq!(r.coverage_gaps_at_t.len(), 1);
    let g = &r.coverage_gaps_at_t[0];
    assert_eq!(
        (g.kind.as_str(), g.start_ns, g.end_ns),
        ("heartbeat_gap", s(30), s(100))
    );
    assert_eq!((r.coverage_gaps_total, r.coverage_gaps.len()), (1, 1));
    let out = text(&r);
    assert!(
        out.contains("  note: log coverage gap at T (heartbeat_gap, no heartbeat 1970-01-01T00:00:30.000Z .. 1970-01-01T00:01:40.000Z)\n"),
        "{out}"
    );
    assert!(out.contains("  coverage gap 1970-01-01T00:00:30.000Z .. 1970-01-01T00:01:40.000Z  heartbeat_gap  no heartbeat for"), "{out}");
}

#[test]
fn coverage_gap_overlapping_the_lifetime_is_listed_but_not_at_t() {
    let r = build(100, 15, &beats_with_silence());
    assert!(r.coverage_gaps_at_t.is_empty());
    assert_eq!(
        r.coverage_gaps_total, 1,
        "the process (still running) lived through the gap"
    );
    let out = text(&r);
    assert!(!out.contains("note: log coverage gap at T"));
    assert!(out.contains("  coverage gap "));
}

#[test]
fn coverage_gap_before_the_target_started_is_not_listed() {
    let mut evs = beats_with_silence();
    evs.push(ex(200, 1, "later", 105));
    let r = build(200, 106, &evs);
    assert_eq!(r.coverage_gaps_total, 0);
    assert!(r.coverage_gaps.is_empty());
}

#[test]
fn coverage_gap_list_is_capped_with_an_exact_total() {
    let mut evs = vec![boot_ev(0, None, None), ex(100, 1, "app", 1)];
    let mut t = 10;
    let mut beat = 1;
    evs.push(Ev::Beat(t, beat));
    // 12 long silences, each followed by regular beats so the median interval stays 10 s.
    for _ in 0..12 {
        t += 1000;
        for k in 0..4 {
            beat += 1;
            evs.push(Ev::Beat(t + 10 * k, beat));
        }
        t += 30;
    }
    let r = build(100, 50, &evs);
    assert_eq!(r.coverage_gaps_total, 12);
    assert_eq!(r.coverage_gaps.len(), MAX_GAPS);
    assert!(text(&r).contains("  ... and 2 more coverage gaps\n"));
}

// ---- rendering ---------------------------------------------------------------------------

#[test]
fn render_sections_appear_in_order() {
    let r = build(70, 10, &chain());
    let out = text(&r);
    let mut at = 0;
    for h in [
        "Process\n",
        "\nAncestry\n",
        "\nExec chain\n",
        "\nChildren\n",
        "\nSiblings\n",
        "\nSockets at T\n",
        "\nEvents\n",
    ] {
        let i = out[at..]
            .find(h)
            .unwrap_or_else(|| panic!("missing {h:?} in {out}"));
        at += i + h.len();
    }
    assert!(out.contains("  pid 70  ppid 60  vim  /bin/vim\n"));
    assert!(out.contains("  1970-01-01T00:00:04.000Z .. running  exit ?  ?ms\n"));
    assert!(out.contains("  alive at 1970-01-01T00:00:10.000Z  age 6000ms\n"));
    assert!(out.contains("Children\n  (none)\n"));
    assert!(out.contains("  pid 60  bash  /bin/bash  1970-01-01T00:00:03.000Z .. running\n"));
}

#[test]
fn render_exec_chain_shows_short_hash_and_unknown_fields_as_placeholders() {
    let mut h = [0u8; 32];
    h[0] = 0xde;
    h[1] = 0xad;
    h[2] = 0xbe;
    h[3] = 0xef;
    h[4] = 0x01;
    let r = build(9, 10, &[rec(exec_hashed(9, "x", "/bin/x", h, s(2)))]);
    let out = text(&r);
    assert!(
        out.contains("  pid 9  x  /bin/x  deadbeef  1970-01-01T00:00:02.000Z\n"),
        "{out}"
    );
    let r = build(9, 10, &[ex(9, 1, "x", 2)]);
    assert!(
        text(&r).contains("  pid 9  x  /bin/x  ?  1970-01-01T00:00:02.000Z"),
        "no hash shows ?"
    );
}

#[test]
fn render_event_lines_use_the_plain_record_format() {
    let evs = [
        ex(100, 1, "app", 1),
        rec(dns(Some(100), Some("app"), "x.example", s(5))),
    ];
    let r = build(100, 5, &evs);
    assert_eq!(r.events.len(), 2);
    let out = text(&r);
    assert!(
        out.contains(
            "Events\n  [00:00:01.000] [EXEC]      PID: 100    PPID: 1     COMM: app          PATH: /bin/app\n\
---- T = 1970-01-01T00:00:05.000Z ----\n  [00:00:05.000] [DNS-SEEN]  PID: 100    COMM: app   SRV: 10.0.0.53:53 Q: x.example (A) -> NOERROR (120µs)\n"
        ),
        "{out}"
    );
}

// ---- device events near T ----------------------------------------------------------------

mod devices {
    use super::*;
    use eyelid_common::DeviceClass;

    fn report_with(events: Vec<eyelid_common::DeviceEvent>) -> Report {
        let mut b = ReportBuilder::new(7, s(100), s(10));
        feed(&mut b, &[ex(7, 1, "tool", 50)]);
        for e in &events {
            b.add_device_event(e);
        }
        b.finish()
    }

    #[test]
    fn only_events_inside_the_window_are_listed_around_the_t_marker() {
        let r = report_with(vec![
            usb_event(true, "early:1", "Early", s(80)),
            usb_event(true, "in:1", "Before", s(95)),
            usb_event(false, "in:2", "After", s(104)),
            usb_event(true, "late:1", "Late", s(120)),
        ]);
        assert_eq!(r.devices_total, 2);
        assert_eq!(r.devices.len(), 2);
        let t = text(&r);
        let section = &t[t.find("Devices near T").expect("section")..];
        let before = section.find("add usb in:1").unwrap();
        let marker = section.find("---- T = ").unwrap();
        let after = section.find("remove usb in:2").unwrap();
        assert!(before < marker && marker < after, "{section}");
        assert!(!t.contains("early:1") && !t.contains("late:1"), "{t}");
        assert!(section.contains("[DEVICE]"), "{section}");
    }

    #[test]
    fn no_device_events_keep_the_report_unchanged() {
        let r = report_with(vec![usb_event(true, "far:1", "Far", s(500))]);
        assert_eq!((r.devices_total, r.devices.len()), (0, 0));
        assert!(!text(&r).contains("Devices near T"));
    }

    #[test]
    fn listing_keeps_the_events_nearest_to_t_and_counts_the_rest() {
        let events: Vec<_> = (0..30u64)
            .map(|i| usb_event(true, &format!("k{i:02}"), "P", s(91 + i % 19)))
            .collect();
        let r = report_with(events);
        assert_eq!(r.devices_total, 30);
        assert_eq!(r.devices.len(), super::super::MAX_DEVICES);
        let ts: Vec<u64> = r.devices.iter().map(|e| e.timestamp_ns).collect();
        assert!(ts.windows(2).all(|w| w[0] <= w[1]), "time order");
        let worst = r
            .devices
            .iter()
            .map(|e| e.timestamp_ns.abs_diff(s(100)))
            .max()
            .unwrap();
        // Distances from T: 0 s x2, 1 s x4, 2..=9 s x3 each; the 20 nearest are all of 0..=5 s
        // (18 events) plus two of the 6 s ones.
        assert_eq!(worst, s(6));
        assert_eq!(
            r.devices
                .iter()
                .filter(|e| e.timestamp_ns.abs_diff(s(100)) <= s(5))
                .count(),
            18
        );
        assert!(text(&r).contains("... and 10 more within the window"));
    }

    #[test]
    fn nearest_events_arriving_last_displace_farther_ones() {
        // 40 far events first, then 20 events within 1 s of T.
        let mut events: Vec<_> = (0..40u64)
            .map(|i| usb_event(true, &format!("far{i:02}"), "P", s(91) + i))
            .collect();
        events.extend((0..20u64).map(|i| usb_event(true, &format!("near{i:02}"), "P", s(100) + i)));
        let r = report_with(events);
        assert_eq!(r.devices_total, 60);
        assert_eq!(r.devices.len(), super::super::MAX_DEVICES);
        assert!(r
            .devices
            .iter()
            .all(|e| e.item.as_ref().unwrap().key.starts_with("near")));
    }

    #[test]
    fn hostile_device_strings_are_escaped() {
        let ev = device_event(
            eyelid_common::DeviceAction::Add,
            DeviceClass::Usb,
            "/devices/x\x1b[2J",
            Some(usb_item("k\x1b[31m", "p\nq")),
            s(99),
        );
        let t = text(&report_with(vec![ev]));
        assert!(!t.contains('\x1b'), "{t:?}");
        assert!(t.contains("Devices near T"), "{t:?}");
        assert!(t.contains("k\\x1b[31m"), "{t:?}");
    }
}
