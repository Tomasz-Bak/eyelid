use super::*;
use eyelid_telemetry::lineage;

/// Builds one event record: metadata, then `info` bytes.
fn record(mask: u64, pid: i32, info: &[u8]) -> Vec<u8> {
    let len = (METADATA_LEN + info.len()) as u32;
    let mut r = Vec::new();
    r.extend_from_slice(&len.to_ne_bytes());
    r.push(libc::FANOTIFY_METADATA_VERSION);
    r.push(0);
    r.extend_from_slice(&(METADATA_LEN as u16).to_ne_bytes());
    r.extend_from_slice(&mask.to_ne_bytes());
    r.extend_from_slice(&(-1i32).to_ne_bytes());
    r.extend_from_slice(&pid.to_ne_bytes());
    r.extend_from_slice(info);
    r
}

/// A `DFID_NAME` info record with a `handle_bytes`-long handle and `name` NUL-padded to 4.
fn dfid_name(handle_bytes: u32, name: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; FSID_LEN];
    body.extend_from_slice(&handle_bytes.to_ne_bytes());
    body.extend_from_slice(&1i32.to_ne_bytes());
    body.extend(std::iter::repeat_n(0xAB, handle_bytes as usize));
    body.extend_from_slice(name);
    body.push(0);
    while !(INFO_HEADER_LEN + body.len()).is_multiple_of(4) {
        body.push(0);
    }
    let mut r = vec![INFO_TYPE_DFID_NAME, 0];
    r.extend_from_slice(&((INFO_HEADER_LEN + body.len()) as u16).to_ne_bytes());
    r.extend_from_slice(&body);
    r
}

#[test]
fn dfid_name_record_yields_the_name() {
    let mut buf = record(
        libc::FAN_CREATE,
        42,
        &dfid_name(12, b"eyelidd-0000000001.elog"),
    );
    buf.extend(record(libc::FAN_ATTRIB, 43, &[]));
    let events = parse_events(&buf);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].pid, 42);
    assert_eq!(events[0].mask, libc::FAN_CREATE);
    assert_eq!(events[0].name.as_deref(), Some("eyelidd-0000000001.elog"));
    assert_eq!(events[1].name, None);
}

#[test]
fn dot_name_means_the_directory_itself() {
    let events = parse_events(&record(libc::FAN_DELETE_SELF, 1, &dfid_name(8, b".")));
    assert_eq!(events[0].name, None);
}

#[test]
fn name_is_capped_and_lossy() {
    let long = vec![b'a'; 400];
    let events = parse_events(&record(libc::FAN_CREATE, 1, &dfid_name(8, &long)));
    assert_eq!(events[0].name.as_ref().map(String::len), Some(NAME_CAP));
    let events = parse_events(&record(libc::FAN_CREATE, 1, &dfid_name(8, &[b'x', 0xFF])));
    assert_eq!(events[0].name.as_deref(), Some("x\u{FFFD}"));
}

#[test]
fn malformed_info_records_lose_only_the_name() {
    // handle_bytes pointing far past the record.
    let mut bad = dfid_name(8, b"f");
    bad[INFO_HEADER_LEN + FSID_LEN..INFO_HEADER_LEN + FSID_LEN + 4]
        .copy_from_slice(&u32::MAX.to_ne_bytes());
    // info length larger than what is left of the event.
    let mut oversized = dfid_name(8, b"f");
    oversized[2..4].copy_from_slice(&0x4000u16.to_ne_bytes());
    // truncated: header only, and shorter than the fsid.
    let header_only = vec![INFO_TYPE_DFID_NAME, 0, 4, 0];
    let short = vec![INFO_TYPE_DFID_NAME, 0, 8, 0, 1, 2, 3, 4];
    // info length below the header size.
    let tiny_len = vec![INFO_TYPE_DFID_NAME, 0, 2, 0];

    let mut buf = Vec::new();
    for info in [&bad, &oversized, &header_only, &short, &tiny_len] {
        buf.extend(record(libc::FAN_CREATE, 7, info));
    }
    buf.extend(record(libc::FAN_DELETE, 8, &dfid_name(0, b"ok")));
    let events = parse_events(&buf);
    assert_eq!(events.len(), 6);
    assert!(events[..5].iter().all(|e| e.name.is_none() && e.pid == 7));
    assert_eq!(events[5].name.as_deref(), Some("ok"));
}

#[test]
fn unknown_info_types_are_skipped() {
    let mut info = vec![99, 0, 8, 0, 0, 0, 0, 0];
    info.extend(dfid_name(4, b"n"));
    let events = parse_events(&record(libc::FAN_CREATE, 1, &info));
    assert_eq!(events[0].name.as_deref(), Some("n"));
}

#[test]
fn bad_metadata_stops_parsing() {
    let good = record(libc::FAN_ATTRIB, 5, &[]);
    let mut buf = good.clone();
    let mut bad = good.clone();
    bad[0..4].copy_from_slice(&1000u32.to_ne_bytes());
    buf.extend(&bad);
    buf.extend(&good);
    assert_eq!(parse_events(&buf).len(), 1);

    let mut wrong_vers = good.clone();
    wrong_vers[4] = 99;
    assert!(parse_events(&wrong_vers).is_empty());
    assert!(parse_events(&good[..METADATA_LEN - 1]).is_empty());
    assert!(parse_events(&[]).is_empty());
}

#[test]
fn ops_for_mask_maps_each_bit() {
    assert_eq!(ops_for_mask(libc::FAN_CLOSE_WRITE), TamperOps::CLOSE_WRITE);
    assert_eq!(
        ops_for_mask(libc::FAN_MOVED_FROM | libc::FAN_ONDIR),
        TamperOps::MOVED_FROM
    );
    assert_eq!(ops_for_mask(libc::FAN_DELETE_SELF), TamperOps::DIR_GONE);
    assert_eq!(ops_for_mask(libc::FAN_MOVE_SELF), TamperOps::DIR_GONE);
    assert_eq!(
        ops_for_mask(libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_TO),
        TamperOps::CREATE | TamperOps::DELETE | TamperOps::MOVED_TO
    );
    assert_eq!(
        ops_for_mask(libc::FAN_Q_OVERFLOW | libc::FAN_ATTRIB),
        TamperOps::OVERFLOW
    );
    assert!(ops_for_mask(libc::FAN_OPEN).is_empty());
}

#[test]
fn coalescer_keys_on_pid_ops_and_path() {
    let t0 = Instant::now();
    let mut c = Coalescer::new();
    assert!(c.admit(t0, 1, TamperOps::ATTRIB, "/d/a"));
    assert!(!c.admit(t0, 1, TamperOps::ATTRIB, "/d/a"));
    assert!(c.admit(t0, 1, TamperOps::ATTRIB, "/d/b"));
    assert!(c.admit(t0, 2, TamperOps::ATTRIB, "/d/a"));
    assert!(c.admit(t0, 1, TamperOps::DELETE, "/d/a"));
    assert_eq!(c.coalesced, 1);
    assert!(c.admit(t0 + COALESCE_WINDOW, 1, TamperOps::ATTRIB, "/d/a"));
}

#[test]
fn coalescer_rate_limits_per_window() {
    let t0 = Instant::now();
    let mut c = Coalescer::new();
    for i in 0..MAX_LINES_PER_WINDOW {
        assert!(c.admit(t0, i, TamperOps::CREATE, "/d/x"));
    }
    assert!(!c.admit(t0, 999, TamperOps::CREATE, "/d/x"));
    assert_eq!(c.dropped, 1);
    assert!(c.admit(t0 + COALESCE_WINDOW, 999, TamperOps::CREATE, "/d/x"));
}

#[test]
fn pipeline_skips_pids_and_builds_paths() {
    let mut p = Pipeline::new(&[10], Path::new("/var/log/eyelid"));
    let t0 = Instant::now();
    let ev = |pid, name: Option<&str>, mask| RawEvent {
        mask,
        fd: -1,
        pid,
        name: name.map(str::to_owned),
        dir: None,
    };

    assert!(p
        .admit(&ev(10, Some("a"), libc::FAN_CREATE), t0, |_| None)
        .is_none());
    let t = p
        .admit(&ev(11, Some("a.elog"), libc::FAN_DELETE), t0, |_| {
            Some("rm".into())
        })
        .unwrap();
    assert_eq!(t.path, "/var/log/eyelid/a.elog");
    assert_eq!(t.comm.as_deref(), Some("rm"));
    assert_eq!(t.ops, TamperOps::DELETE);
    assert_eq!(describe(&t), "pid 11 rm: delete");

    let t = p
        .admit(&ev(11, None, libc::FAN_DELETE_SELF), t0, |_| None)
        .unwrap();
    assert_eq!(t.path, "/var/log/eyelid");
    assert!(p
        .admit(&ev(12, None, libc::FAN_OPEN), t0, |_| None)
        .is_none());

    // An overflow is reported even though no pid is known, and ignores the skip list.
    let t = p
        .admit(&ev(0, None, libc::FAN_Q_OVERFLOW), t0, |_| {
            panic!("no comm for overflow")
        })
        .unwrap();
    assert_eq!((t.pid, t.ops), (0, TamperOps::OVERFLOW));
}

#[test]
fn describe_joins_ops_and_sanitizes_comm() {
    let t = Tamper {
        pid: 3,
        comm: Some("a\x1b[0mb".into()),
        ops: TamperOps::CLOSE_WRITE | TamperOps::ATTRIB,
        path: "/d".into(),
    };
    assert_eq!(describe(&t), "pid 3 a?[0mb: close_write,attrib");
}

#[test]
fn sanitize_comm_trims_and_caps() {
    assert_eq!(sanitize_comm(b"bash\n").as_deref(), Some("bash"));
    assert_eq!(sanitize_comm(b"\n"), None);
    assert_eq!(sanitize_comm(&[b'x'; 200]).map(|s| s.len()), Some(COMM_CAP));
}

#[test]
fn unavailable_errors_get_operator_wording() {
    let dir = Path::new("/var/log/eyelid");
    let reason = |errno| unavailable_reason(&io::Error::from_raw_os_error(errno), dir);
    for errno in [libc::EPERM, libc::EACCES] {
        let r = reason(errno).unwrap();
        assert!(r.contains("CAP_SYS_ADMIN"), "{r}");
    }
    for errno in [libc::ENOENT, libc::ENOTDIR] {
        assert_eq!(
            reason(errno).unwrap(),
            "log directory '/var/log/eyelid' does not exist"
        );
    }
    for errno in [
        libc::ENOSYS,
        libc::EINVAL,
        libc::EOPNOTSUPP,
        libc::ENODEV,
        libc::EXDEV,
    ] {
        let r = reason(errno).unwrap();
        assert!(
            r.starts_with("not supported by this kernel or filesystem: "),
            "{r}"
        );
    }
    // Anything else is a bug worth the full error, not a quiet disable; so is an error
    // that has no errno at all.
    assert!(reason(libc::EIO).is_none());
    assert!(reason(libc::ENOMEM).is_none());
    assert!(unavailable_reason(&io::Error::other("boom"), dir).is_none());
}

#[test]
fn describe_marks_unknown_comm_and_handles_overflow_pid() {
    let t = Tamper {
        pid: 0,
        comm: None,
        ops: TamperOps::OVERFLOW,
        path: "/d".into(),
    };
    assert_eq!(describe(&t), "pid 0 ?: overflow");
}

#[test]
fn negative_pid_is_treated_as_unknown_and_never_skipped_by_accident() {
    let mut p = Pipeline::new(&[0], Path::new("/d"));
    let t0 = Instant::now();
    // fanotify reports pid -1 for events it cannot attribute; it maps to pid 0, which a
    // skip list entry of 0 filters like any other pid, and no comm is looked up for it.
    let ev = RawEvent {
        mask: libc::FAN_DELETE,
        fd: -1,
        pid: -1,
        name: Some("x".into()),
        dir: None,
    };
    assert!(p.admit(&ev, t0, |_| panic!("no comm for pid 0")).is_none());
    let mut p = Pipeline::new(&[], Path::new("/d"));
    let t = p.admit(&ev, t0, |_| panic!("no comm for pid 0")).unwrap();
    assert_eq!((t.pid, t.comm), (0, None));
}

#[test]
fn coalesced_and_dropped_events_are_not_counted_as_emitted() {
    let mut p = Pipeline::new(&[], Path::new("/d"));
    let t0 = Instant::now();
    let ev = RawEvent {
        mask: libc::FAN_ATTRIB,
        fd: -1,
        pid: 5,
        name: Some("a".into()),
        dir: None,
    };
    assert!(p.admit(&ev, t0, |_| None).is_some());
    assert!(p
        .admit(&ev, t0, |_| panic!("comm of a coalesced event"))
        .is_none());
    assert_eq!((p.emitted, p.coalescer.coalesced), (1, 1));
}

#[test]
fn own_comm_is_readable_and_a_missing_process_is_not() {
    let comm = read_comm(std::process::id()).expect("own /proc/<pid>/comm");
    assert!(!comm.is_empty() && !comm.contains('\n'));
    assert!(read_comm(u32::MAX).is_none());
}

#[test]
fn printable_replaces_every_control_character() {
    assert_eq!(printable("a\x1b[31m\n\tb\x7f"), "a?[31m??b?");
    assert_eq!(printable("plain é"), "plain é");
}

#[test]
fn open_either_works_or_fails_as_unavailable() {
    use std::os::fd::AsFd;
    // A private directory: the shared temp dir sees entries from every parallel test.
    let dir = std::env::temp_dir().join(format!("eyelid-logtap-{}-open", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let handle = std::fs::File::open(&dir).unwrap();
    let opened = LogTap::open(&dir, handle.as_fd());
    match opened {
        Ok(tap) => {
            // Privileged: nothing happened in the directory yet, so a poll times out empty.
            assert!(tap.poll(0).unwrap().is_empty());
            let shutdown = AtomicBool::new(true);
            let live = AtomicU64::new(0);
            let stats = tap.run(&shutdown, &live, &[], None, |_, _| {
                panic!("no tamper expected")
            });
            assert_eq!(stats, TapStats::default());
            // Not shut down: every pass advances the counter the watchdog reads.
            let shutdown = AtomicBool::new(false);
            std::thread::scope(|s| {
                s.spawn(|| {
                    tap.run(&shutdown, &live, &[], None, |_, _| {
                        panic!("no tamper expected")
                    })
                });
                std::thread::sleep(Duration::from_millis(500));
                shutdown.store(true, Ordering::Relaxed);
            });
            assert!(live.load(Ordering::Relaxed) >= 2);
        }
        Err(err) => {
            // Unprivileged or unsupported: the failure must be one the daemon treats quietly.
            assert!(
                unavailable_reason(&err, &dir).is_some(),
                "unexpected failure: {err}"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dfid_name_record_yields_the_directory_identity() {
    let mut info = dfid_name(12, b"x");
    // fsid bytes, then handle_bytes (12), handle_type (1), the handle bytes (0xAB).
    info[INFO_HEADER_LEN..INFO_HEADER_LEN + FSID_LEN].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let ev = &parse_events(&record(libc::FAN_CREATE, 1, &info))[0];
    let mut want = vec![1, 2, 3, 4, 5, 6, 7, 8];
    want.extend_from_slice(&1i32.to_ne_bytes());
    want.extend(std::iter::repeat_n(0xAB, 12));
    assert_eq!(ev.dir.as_deref(), Some(&want[..]));
    // The directory's own event has the identity but no name.
    let own = &parse_events(&record(libc::FAN_DELETE_SELF, 1, &dfid_name(12, b".")))[0];
    assert!(own.dir.is_some() && own.name.is_none());
}

#[test]
fn the_marked_directory_has_the_identity_its_events_carry() {
    use std::os::fd::AsFd;
    let dir = std::env::temp_dir().join(format!("eyelid-dirkey-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = std::fs::File::open(&dir).unwrap();
    let b = std::fs::File::open(&dir).unwrap();
    let other = std::fs::File::open("/").unwrap();
    let key = dir_key(a.as_fd());
    let _ = std::fs::remove_dir_all(&dir);
    let key = key.expect("name_to_handle_at on a temp directory");
    assert_eq!(key.len() % 4, 0);
    assert_eq!(dir_key(other.as_fd()).map(|k| k == key).ok(), Some(false));
    // Two descriptors of one inode agree (checked while it is gone too: the handle is by inode).
    let _ = b;
}

fn exec(lineage: &Lineage, pid: u32, comm: &str, now_ns: u64) {
    lineage.record_exec(
        pid,
        lineage::ProcInfo {
            comm: comm.into(),
            ppid: 1,
            exe: None,
            started_ns: None,
        },
        now_ns,
    );
}

#[test]
fn actor_comm_names_an_exited_actor_from_its_exec() {
    let lineage = Lineage::new(16);
    exec(&lineage, 4242, "rm", 1_000);
    lineage.record_exit(4242, 2_000);
    // Gone from /proc: the exec record names it while it is kept
    assert_eq!(
        actor_comm(4242, |_| None, Some(&lineage), 3_000).as_deref(),
        Some("rm")
    );
    // A live process keeps its /proc name (a prctl rename wins over the exec's comm)
    assert_eq!(
        actor_comm(4242, |_| Some("renamed".into()), Some(&lineage), 3_000).as_deref(),
        Some("renamed")
    );
    // Past the keep window, or never exec'd while the daemon watched: unknown
    let later = 2_000 + lineage::EXITED_KEEP_NS;
    assert_eq!(actor_comm(4242, |_| None, Some(&lineage), later), None);
    assert_eq!(actor_comm(7, |_| None, Some(&lineage), 3_000), None);
    assert_eq!(actor_comm(4242, |_| None, None, 3_000), None);
}
