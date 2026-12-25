use super::*;
use crate::fixtures::*;
use eyelid_common::DeviceClass;
use eyelid_logfmt::kind::{FrameKind, KindMask};

fn hash(first: u8, second: u8) -> [u8; 32] {
    let mut h = [0u8; 32];
    h[0] = first;
    h[1] = second;
    h
}

/// Index with pid 10 = `curl` (hash ab cd ..) and pid 20 = `sh` (no hash).
fn index() -> ProcIndex {
    let mut idx = ProcIndex::default();
    idx.observe(&exec_hashed(
        10,
        "curl",
        "/usr/bin/curl",
        hash(0xab, 0xcd),
        SEC,
    ));
    idx.observe(&exec(20, 1, "sh", "/bin/sh", SEC));
    idx
}

fn hits(f: &Filter, rec: &TelemetryRecord) -> bool {
    f.matches(rec, &index())
}

#[test]
fn index_tracks_only_execs_and_prefers_exe_path() {
    let mut idx = ProcIndex::default();
    idx.observe(&exit(5, 0, SEC));
    idx.observe(&dns(Some(5), Some("x"), "a.b", SEC));
    assert!(idx.get(5).is_none());

    let mut p = proc_event(5, 1, "tool", "./relative", SEC);
    p.exe_path = Some("/opt/tool".into());
    idx.observe(&TelemetryRecord::ProcessExec(p));
    assert_eq!(idx.get(5).unwrap().filename, "/opt/tool");

    idx.observe(&exec(5, 1, "other", "./plain", 2 * SEC));
    let info = idx.get(5).unwrap();
    assert_eq!(
        (info.comm.as_str(), info.filename.as_str()),
        ("other", "./plain")
    );
    assert!(
        info.exe_hash.is_none(),
        "pid reuse overwrites the whole entry"
    );
}

#[test]
fn record_pid_per_type_and_zero_is_unattributed() {
    assert_eq!(record_pid(&exec(7, 1, "a", "/a", 0)), Some(7));
    assert_eq!(record_pid(&exit(8, 0, 0)), Some(8));
    assert_eq!(record_pid(&sock(9, 1, 2, 0, 1, 0)), Some(9));
    assert_eq!(record_pid(&dns(Some(11), None, "a.b", 0)), Some(11));
    assert_eq!(record_pid(&enc_dns(12, None, None, 0)), Some(12));
    assert_eq!(record_pid(&dns(None, None, "a.b", 0)), None);
    assert_eq!(record_pid(&dns(Some(0), None, "a.b", 0)), None);
    assert_eq!(record_pid(&sock(0, 1, 2, 0, 1, 0)), None);
    assert_eq!(record_pid(&enc_dns(0, None, None, 0)), None);
}

#[test]
fn default_filter_matches_everything() {
    let f = Filter::default();
    for r in [
        exec(1, 0, "a", "/a", 0),
        exit(1, 0, u64::MAX),
        sock(0, 1, 2, 0, 1, 5),
        dns(None, None, "x.y", 5),
        enc_dns(0, None, None, 5),
    ] {
        assert!(hits(&f, &r));
    }
}

#[test]
fn type_filter_selects_listed_types_only() {
    let f = Filter {
        types: vec![EventType::DnsQuery, EventType::ProcessExit],
        ..Filter::default()
    };
    assert!(hits(&f, &dns(None, None, "a.b", 1)));
    assert!(hits(&f, &exit(1, 0, 1)));
    assert!(!hits(&f, &exec(1, 0, "a", "/a", 1)));
    assert!(!hits(&f, &sock(1, 1, 2, 0, 1, 1)));
    assert!(!hits(&f, &enc_dns(1, None, None, 1)));
}

#[test]
fn time_bounds_are_inclusive() {
    let f = Filter {
        since_ns: Some(10),
        until_ns: Some(20),
        ..Filter::default()
    };
    assert!(!hits(&f, &exit(1, 0, 9)));
    assert!(hits(&f, &exit(1, 0, 10)));
    assert!(hits(&f, &exit(1, 0, 20)));
    assert!(!hits(&f, &exit(1, 0, 21)));
    let since_only = Filter {
        since_ns: Some(10),
        ..Filter::default()
    };
    assert!(hits(&since_only, &exit(1, 0, u64::MAX)));
    let until_only = Filter {
        until_ns: Some(0),
        ..Filter::default()
    };
    assert!(hits(&until_only, &exit(1, 0, 0)));
    assert!(!hits(&until_only, &exit(1, 0, 1)));
}

#[test]
fn pid_filter_matches_own_pid_and_exec_parent() {
    let f = Filter {
        pid: Some(10),
        ..Filter::default()
    };
    assert!(hits(&f, &exec(10, 1, "a", "/a", 1)));
    assert!(hits(&f, &exit(10, 0, 1)));
    assert!(hits(&f, &sock(10, 1, 2, 0, 1, 1)));
    assert!(hits(&f, &dns(Some(10), None, "a.b", 1)));
    assert!(hits(&f, &enc_dns(10, None, None, 1)));
    // A child exec is selected through its ppid, but its exit is not.
    assert!(hits(&f, &exec(55, 10, "child", "/c", 1)));
    assert!(!hits(&f, &exit(55, 0, 1)));
    assert!(!hits(&f, &exec(11, 1, "a", "/a", 1)));
    assert!(!hits(&f, &dns(None, None, "a.b", 1)));
}

#[test]
fn pid_zero_filter_never_matches_unattributed_records() {
    let f = Filter {
        pid: Some(0),
        ..Filter::default()
    };
    assert!(!hits(&f, &sock(0, 1, 2, 0, 1, 1)));
    assert!(!hits(&f, &dns(None, None, "a.b", 1)));
    assert!(!hits(&f, &dns(Some(0), None, "a.b", 1)));
    // ...except an exec whose ppid is 0 (kernel threads' children).
    assert!(hits(&f, &exec(2, 0, "kthreadd", "", 1)));
}

#[test]
fn comm_filter_uses_own_comm_then_index() {
    let f = Filter {
        comm: Some("curl".into()),
        ..Filter::default()
    };
    assert!(hits(&f, &exec(99, 1, "curl", "/x", 1)));
    assert!(
        !hits(&f, &exec(10, 1, "wget", "/x", 1)),
        "an exec carries its own comm, not the stale index entry"
    );
    // Joined through the index by pid.
    assert!(hits(&f, &exit(10, 0, 1)));
    assert!(hits(&f, &sock(10, 1, 2, 0, 1, 1)));
    assert!(!hits(&f, &exit(20, 0, 1)));
    assert!(!hits(&f, &exit(77, 0, 1)), "unknown pid has no comm");
    // DNS: its own client_comm wins, the index fills in when absent.
    assert!(hits(&f, &dns(Some(10), None, "a.b", 1)));
    assert!(!hits(&f, &dns(Some(10), Some("firefox"), "a.b", 1)));
    assert!(hits(&f, &dns(Some(99), Some("curl"), "a.b", 1)));
    assert!(hits(&f, &enc_dns(10, None, None, 1)));
    assert!(!hits(&f, &dns(None, None, "a.b", 1)));
}

#[test]
fn comm_filter_is_exact() {
    let prefix = Filter {
        comm: Some("cur".into()),
        ..Filter::default()
    };
    let upper = Filter {
        comm: Some("CURL".into()),
        ..Filter::default()
    };
    let r = exec(10, 1, "curl", "/x", 1);
    assert!(!hits(&prefix, &r));
    assert!(!hits(&upper, &r));
}

#[test]
fn exe_hash_filter_matches_prefix_via_exec_or_index() {
    let f = Filter {
        exe_hash: Some("abcd".into()),
        ..Filter::default()
    };
    assert!(hits(&f, &exec_hashed(50, "x", "/x", hash(0xab, 0xcd), 1)));
    assert!(hits(&f, &sock(10, 1, 2, 0, 1, 1)));
    assert!(hits(&f, &exit(10, 0, 1)));
    assert!(!hits(&f, &exit(20, 0, 1)), "pid 20 has no hash");
    assert!(!hits(&f, &exec(50, 1, "x", "/x", 1)), "exec without hash");
    assert!(!hits(&f, &exec_hashed(50, "x", "/x", hash(0xab, 0xce), 1)));
    // An exec's own hash is authoritative even when the index holds another one for the pid.
    assert!(!hits(&f, &exec_hashed(10, "x", "/x", hash(0x00, 0x00), 1)));
    assert!(hits(
        &Filter {
            exe_hash: Some("ABC".into()),
            ..Filter::default()
        },
        &exit(10, 0, 1)
    ));
    assert!(!hits(
        &Filter {
            exe_hash: Some("zz".into()),
            ..Filter::default()
        },
        &exit(10, 0, 1)
    ));
    assert!(!hits(
        &Filter {
            exe_hash: Some("ab".repeat(33)),
            ..Filter::default()
        },
        &exit(10, 0, 1)
    ));
}

#[test]
fn domain_filter_matches_on_label_boundary_case_insensitively() {
    let f = Filter {
        domain: Some("example.com".into()),
        ..Filter::default()
    };
    for ok in [
        "example.com",
        "www.example.com",
        "A.B.EXAMPLE.COM",
        "example.com.",
        "www.example.com.",
    ] {
        assert!(hits(&f, &dns(None, None, ok, 1)), "{ok}");
    }
    for bad in [
        "evil-example.com",
        "notexample.com",
        "example.com.evil.org",
        "com",
        "xample.com",
        "",
    ] {
        assert!(!hits(&f, &dns(None, None, bad, 1)), "{bad}");
    }
    let dotted = Filter {
        domain: Some("Example.COM.".into()),
        ..Filter::default()
    };
    assert!(hits(&dotted, &dns(None, None, "www.example.com", 1)));
}

#[test]
fn domain_filter_reads_socket_and_encrypted_dns_domains_only() {
    let f = Filter {
        domain: Some("example.com".into()),
        ..Filter::default()
    };
    assert!(hits(&f, &sock_domain(10, "api.example.com", 1)));
    assert!(!hits(&f, &sock_domain(10, "api.example.org", 1)));
    assert!(!hits(&f, &sock(10, 1, 2, 0, 1, 1)));
    assert!(hits(&f, &enc_dns(10, None, Some("example.com"), 1)));
    assert!(!hits(&f, &enc_dns(10, None, None, 1)));
    assert!(!hits(&f, &exec(10, 1, "example.com", "/example.com", 1)));
    assert!(!hits(&f, &exit(10, 0, 1)));
}

#[test]
fn all_criteria_must_hold() {
    let f = Filter {
        types: vec![EventType::DnsQuery],
        devices: KindMask::empty(),
        pid: Some(10),
        comm: Some("curl".into()),
        domain: Some("example.com".into()),
        exe_hash: Some("ab".into()),
        since_ns: Some(5),
        until_ns: Some(15),
    };
    let ok = dns(Some(10), None, "x.example.com", 10);
    assert!(hits(&f, &ok));
    assert!(!hits(&f, &dns(Some(10), None, "x.example.com", 4)));
    assert!(!hits(&f, &dns(Some(10), None, "x.example.com", 16)));
    assert!(!hits(&f, &dns(Some(10), None, "x.example.org", 10)));
    assert!(!hits(&f, &dns(Some(20), None, "x.example.com", 10)));
    assert!(!hits(&f, &exit(10, 0, 10)));
    assert!(!Filter {
        exe_hash: Some("ff".into()),
        ..f
    }
    .matches(&ok, &index()));
}

fn devices(kinds: &[FrameKind]) -> Filter {
    let mut f = Filter::default();
    for k in kinds {
        f.devices.insert(*k);
    }
    f
}

#[test]
fn hardware_frames_are_shown_only_when_selected() {
    let ev = usb_event(true, "a:1", "A", 10 * SEC);
    let inv = &inventory(10 * SEC, DeviceClass::Usb, &[vec![usb_item("a:1", "A")]])[0];
    let none = Filter::default();
    assert!(!none.matches_device_event(&ev) && !none.matches_hw_inventory(inv));

    let only_events = devices(&[FrameKind::DeviceEvent]);
    assert!(only_events.matches_device_event(&ev));
    assert!(!only_events.matches_hw_inventory(inv));
    let only_inv = devices(&[FrameKind::HwInventory]);
    assert!(only_inv.matches_hw_inventory(inv) && !only_inv.matches_device_event(&ev));
    let both = devices(&[FrameKind::DeviceEvent, FrameKind::HwInventory]);
    assert!(both.matches_device_event(&ev) && both.matches_hw_inventory(inv));
}

#[test]
fn selecting_only_hardware_kinds_excludes_records_and_naming_both_keeps_them() {
    let f = devices(&[FrameKind::DeviceEvent]);
    assert!(!hits(&f, &exec(10, 1, "x", "/x", SEC)));
    let mut both = devices(&[FrameKind::DeviceEvent]);
    both.types.push(EventType::ProcessExec);
    assert!(hits(&both, &exec(10, 1, "x", "/x", SEC)));
    assert!(!hits(&both, &exit(10, 0, SEC)));
    assert!(hits(&Filter::default(), &exec(10, 1, "x", "/x", SEC)));
}

#[test]
fn hardware_frames_follow_the_time_window_and_never_match_process_criteria() {
    let ev = usb_event(true, "a:1", "A", 10 * SEC);
    let mut f = devices(&[FrameKind::DeviceEvent]);
    f.since_ns = Some(5 * SEC);
    f.until_ns = Some(15 * SEC);
    assert!(f.matches_device_event(&ev));
    f.since_ns = Some(11 * SEC);
    assert!(!f.matches_device_event(&ev));
    f.since_ns = None;
    f.until_ns = Some(9 * SEC);
    assert!(!f.matches_device_event(&ev));
    f.until_ns = None;
    f.pid = Some(1);
    assert!(!f.matches_device_event(&ev));
    f.pid = None;
    f.domain = Some("example.com".into());
    assert!(!f.matches_device_event(&ev));
}
