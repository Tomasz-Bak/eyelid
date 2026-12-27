use super::*;
use eyelid_telemetry::lineage::ProcInfo;
use std::os::unix::fs::symlink;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let d = std::env::temp_dir().join(format!("eyelid-rtap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoProc;
impl ProcLookup for NoProc {
    fn lookup(&self, _: u32) -> Option<ProcInfo> {
        None
    }
}

fn ev(mask: u64, pid: i32, dir: &[u8], name: Option<&str>) -> RawEvent {
    RawEvent {
        mask,
        fd: -1,
        pid,
        name: name.map(Into::into),
        dir: Some(dir.to_vec()),
    }
}

fn watched(key: &[u8], dir: &str) -> Watched {
    Watched {
        key: key.to_vec(),
        dir: PathBuf::from(dir),
        name: "resolv.conf".to_string(),
    }
}

#[test]
fn the_symlink_chain_adds_every_target_directory() {
    let d = Dir::new("chain");
    std::fs::create_dir_all(d.0.join("etc")).unwrap();
    std::fs::create_dir_all(d.0.join("run/resolve")).unwrap();
    let stub = d.0.join("run/resolve/stub-resolv.conf");
    // A relative link, then an absolute one.
    symlink("../run/mid.conf", d.0.join("etc/resolv.conf")).unwrap();
    symlink(&stub, d.0.join("run/mid.conf")).unwrap();
    std::fs::write(&stub, "").unwrap();

    let got = chain_entries(&[d.0.join("etc/resolv.conf"), d.0.join("etc/absent.conf")]);
    let want = [
        (d.0.join("etc"), "resolv.conf"),
        (d.0.join("etc/../run"), "mid.conf"),
        (d.0.join("run/resolve"), "stub-resolv.conf"),
        (d.0.join("etc"), "absent.conf"),
    ]
    .map(|(p, n)| (p, n.to_string()));
    assert_eq!(got, want);
}

#[test]
fn a_loop_of_links_ends() {
    let d = Dir::new("loop");
    symlink(d.0.join("b"), d.0.join("a")).unwrap();
    symlink(d.0.join("a"), d.0.join("b")).unwrap();
    assert_eq!(chain_entries(&[d.0.join("a")]).len(), 2);
}

#[test]
fn only_write_like_events_on_watched_entries_count() {
    let entries = vec![watched(b"A", "/srv/etc")];
    let hit = watched_entry(
        &entries,
        &ev(libc::FAN_CLOSE_WRITE, 5, b"A", Some("resolv.conf")),
    );
    assert_eq!(hit, Some(PathBuf::from("/srv/etc/resolv.conf")));
    let one = |mask, pid, dir: &[u8], name| watched_entry(&entries, &ev(mask, pid, dir, name));
    assert!(one(libc::FAN_MOVED_TO, 5, b"A", Some("resolv.conf")).is_some());
    assert!(one(libc::FAN_CLOSE_WRITE, 5, b"A", Some("other")).is_none());
    assert!(one(libc::FAN_CLOSE_WRITE, 5, b"A", None).is_none());
    assert!(one(libc::FAN_CLOSE_WRITE, 0, b"A", Some("resolv.conf")).is_none());
    assert!(one(libc::FAN_OPEN, 5, b"A", Some("resolv.conf")).is_none());
    assert!(one(libc::FAN_Q_OVERFLOW, -1, b"A", None).is_none());
    // The same name in a directory that is not watched is someone else's file.
    assert!(one(libc::FAN_CLOSE_WRITE, 5, b"B", Some("resolv.conf")).is_none());
    let mut no_dir = ev(libc::FAN_CLOSE_WRITE, 5, b"A", Some("resolv.conf"));
    no_dir.dir = None;
    assert!(watched_entry(&entries, &no_dir).is_none());
}

#[test]
fn the_same_name_in_two_watched_directories_is_told_apart() {
    let entries = vec![watched(b"A", "/srv/etc"), watched(b"B", "/srv/run")];
    let path = |dir: &[u8]| {
        watched_entry(
            &entries,
            &ev(libc::FAN_MOVED_TO, 5, dir, Some("resolv.conf")),
        )
    };
    assert_eq!(path(b"A"), Some(PathBuf::from("/srv/etc/resolv.conf")));
    assert_eq!(path(b"B"), Some(PathBuf::from("/srv/run/resolv.conf")));
}

fn sink<'a>(queue: &'a WriterQueue, lineage: &'a Lineage, notice: &'a dyn Fn(&str)) -> Sink<'a> {
    Sink {
        queue,
        lineage,
        procs: &NoProc,
        notice,
    }
}

#[test]
fn a_write_becomes_a_record_with_the_lineage_of_an_exited_writer() {
    let entries = vec![watched(b"A", "/srv/etc")];
    let lineage = Lineage::new(16);
    let now_ns = 1_000_000_000;
    let info = |comm: &str, ppid, exe: &str| ProcInfo {
        comm: comm.into(),
        ppid,
        exe: Some(exe.into()),
        started_ns: None,
    };
    lineage.record_exec(20, info("sh", 10, "/bin/sh"), now_ns);
    lineage.record_exec(10, info("perl", 1, "/usr/bin/perl"), now_ns);
    lineage.record_exit(20, now_ns);
    let queue = WriterQueue::new(true, true, None);
    let notice = |_: &str| panic!("no notice expected");
    let sink = sink(&queue, &lineage, &notice);
    let mut state = State::default();
    let now = Instant::now();
    let moved = [ev(libc::FAN_MOVED_TO, 20, b"A", Some("resolv.conf"))];
    ResolverTap::handle(&entries, &moved, &sink, now, now_ns + 1, &mut state);
    // The burst of one rewrite is a single record.
    ResolverTap::handle(&entries, &moved, &sink, now, now_ns + 2, &mut state);
    let got = queue.take();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].pid, got[0].comm.as_deref()), (20, Some("sh")));
    assert_eq!(got[0].path, "/srv/etc/resolv.conf");
    let exes: Vec<_> = got[0].lineage.iter().map(|s| s.exe.as_deref()).collect();
    assert_eq!(exes, [Some("/bin/sh"), Some("/usr/bin/perl")]);
    // Another process, or the same one after the window, is recorded again.
    let close = [ev(libc::FAN_CLOSE_WRITE, 21, b"A", Some("resolv.conf"))];
    ResolverTap::handle(&entries, &close, &sink, now, now_ns + 3, &mut state);
    ResolverTap::handle(
        &entries,
        &moved,
        &sink,
        now + REPEAT_WINDOW,
        now_ns + 4,
        &mut state,
    );
    assert_eq!(queue.take().len(), 2);
}

#[test]
fn a_queue_overflow_distrusts_the_queue_and_is_noticed_once_a_minute() {
    let entries = vec![watched(b"A", "/srv/etc")];
    let lineage = Lineage::new(4);
    let queue = WriterQueue::new(true, true, None);
    let notices = std::cell::RefCell::new(Vec::<String>::new());
    let notice = |m: &str| notices.borrow_mut().push(m.to_owned());
    let sink = sink(&queue, &lineage, &notice);
    let mut state = State::default();
    let now = Instant::now();
    let overflow = [RawEvent {
        mask: libc::FAN_Q_OVERFLOW,
        fd: -1,
        pid: -1,
        name: None,
        dir: None,
    }];
    let t = 5_000_000_000;
    assert!(queue.active_at(t));
    ResolverTap::handle(&entries, &overflow, &sink, now, t, &mut state);
    assert!(!queue.active_at(t + 1) && !queue.active_at(t + OVERFLOW_DISTRUST_NS - 1));
    assert!(queue.active_at(t + OVERFLOW_DISTRUST_NS));
    ResolverTap::handle(&entries, &overflow, &sink, now, t + 2, &mut state);
    assert_eq!(notices.borrow().len(), 1, "rate-limited");
    ResolverTap::handle(
        &entries,
        &overflow,
        &sink,
        now + OVERFLOW_NOTICE_EVERY,
        t + 3,
        &mut state,
    );
    assert_eq!(notices.borrow().len(), 2);
    assert!(notices.borrow()[0].contains("overflow"));
    assert!(queue.take().is_empty());
}

#[test]
fn open_works_or_fails_as_unavailable_and_sees_a_real_write() {
    let d = Dir::new("open");
    let file = d.0.join("resolv.conf");
    let tap = match ResolverTap::open(std::slice::from_ref(&file)) {
        Ok(tap) => tap,
        Err(err) => {
            assert!(
                log_tap::unavailable_reason(&err, &d.0).is_some(),
                "unexpected failure: {err}"
            );
            assert!(!disabled_reason(&err).is_empty());
            return;
        }
    };
    std::fs::write(&file, "nameserver 192.0.2.53\n").unwrap();
    let real = std::fs::canonicalize(&d.0).unwrap().join("resolv.conf");
    let mut seen = Vec::new();
    for _ in 0..10 {
        seen = tap.group.poll(200).unwrap();
        if !seen.is_empty() {
            break;
        }
    }
    let me = std::process::id() as i32;
    assert!(
        seen.iter()
            .any(|e| e.pid == me && watched_entry(&tap.entries, e) == Some(real.clone())),
        "{seen:?}"
    );
}
