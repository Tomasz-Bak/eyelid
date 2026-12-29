use super::*;
use crate::helper::socketpair;
use crate::helper::wire::{self, Message, MAX_MESSAGE_LEN};
use std::os::fd::AsRawFd;
use std::thread::JoinHandle;

type Seen = Vec<Option<Message>>;

/// A fake helper channel that answers each request with the next canned datagram.
fn fake_channel(replies: Vec<Vec<u8>>) -> (OwnedFd, JoinHandle<Seen>) {
    let (daemon, helper) = socketpair().unwrap();
    let t = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut buf = [0u8; MAX_MESSAGE_LEN + 1];
        for reply in replies {
            let n = recv_retry(helper.as_raw_fd(), &mut buf).unwrap();
            seen.push(Message::decode(&buf[..n]));
            send_retry(helper.as_raw_fd(), &reply).unwrap();
        }
        seen
    });
    (daemon, t)
}

/// A channel whose helper end never answers (kept open so the daemon side times out).
fn silent_channel() -> (OwnedFd, OwnedFd) {
    socketpair().unwrap()
}

fn client(resolve: OwnedFd, attr: OwnedFd, attr_timeout_ms: u64) -> HelperClient {
    HelperClient::with_timeouts(
        resolve,
        attr,
        Duration::from_secs(5),
        Duration::from_millis(attr_timeout_ms),
    )
    .unwrap()
}

fn ok(data: &[u8]) -> Vec<u8> {
    AttrResponse {
        status: AttrStatus::Ok,
        data: data.to_vec(),
    }
    .encode()
}

fn resolve_ok() -> Vec<u8> {
    Response {
        status: Status::Ok,
        hash: [3; 32],
        path: "/bin/x".into(),
        origin: Origin::default(),
    }
    .encode()
}

#[test]
fn read_sys_attr_returns_data_and_sends_a_tagged_request_on_the_attr_channel() {
    let (attr, t) = fake_channel(vec![ok(b"SN1\n")]);
    let (resolve, _keep) = silent_channel();
    let c = client(resolve, attr, 2000);
    let p = Path::new("/sys/class/dmi/id/product_serial");
    assert_eq!(c.read_sys_attr(p), Some(b"SN1\n".to_vec()));
    assert_eq!(
        t.join().unwrap(),
        vec![Some(Message::ReadSysAttr(
            p.as_os_str().as_bytes().to_vec()
        ))]
    );
}

#[test]
fn denied_and_error_replies_yield_none_but_keep_both_channels_alive() {
    let (attr, ta) = fake_channel(vec![
        AttrResponse::failed(AttrStatus::Denied).encode(),
        AttrResponse::failed(AttrStatus::Error).encode(),
        ok(b"v"),
    ]);
    let (resolve, tr) = fake_channel(vec![resolve_ok()]);
    let c = client(resolve, attr, 2000);
    let p = Path::new("/sys/x");
    assert_eq!(c.read_sys_attr(p), None);
    assert_eq!(c.read_sys_attr(p), None);
    assert!(matches!(c.resolve(1, "x"), Resolution::Resolved(_)));
    assert_eq!(PrivReader::read(&c, p), Some(b"v".to_vec()));
    ta.join().unwrap();
    tr.join().unwrap();
}

#[test]
fn unrepresentable_paths_are_not_sent_and_do_not_disconnect() {
    let (attr, ta) = fake_channel(vec![ok(b"v")]);
    let (resolve, _keep) = silent_channel();
    let c = client(resolve, attr, 2000);
    assert_eq!(c.read_sys_attr(Path::new("")), None);
    assert_eq!(c.read_sys_attr(Path::new(&"a".repeat(4097))), None);
    assert_eq!(c.read_sys_attr(Path::new("/sys/x")), Some(b"v".to_vec()));
    assert_eq!(ta.join().unwrap().len(), 1, "only the valid read was sent");
}

/// Like `fake_channel`, but the helper end stays open until the daemon side closes, so a
/// client that is merely cut off by a vanished peer is distinguishable from one that stops
/// sending on purpose. Returns every request it saw.
fn open_channel(replies: Vec<Vec<u8>>) -> (OwnedFd, JoinHandle<Seen>) {
    let (daemon, helper) = socketpair().unwrap();
    let t = std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut replies = replies.into_iter();
        let mut buf = [0u8; MAX_MESSAGE_LEN + 1];
        loop {
            let n = recv_retry(helper.as_raw_fd(), &mut buf).unwrap();
            if n == 0 {
                return seen;
            }
            seen.push(Message::decode(&buf[..n]));
            if let Some(reply) = replies.next() {
                send_retry(helper.as_raw_fd(), &reply).unwrap();
            }
        }
    });
    (daemon, t)
}

#[test]
fn malformed_attr_reply_disables_attr_reads_for_every_clone_but_not_resolve() {
    // A resolve reply is not an attr reply; the second canned reply must never be consumed.
    let (attr, ta) = open_channel(vec![resolve_ok(), ok(b"v")]);
    let (resolve, tr) = fake_channel(vec![resolve_ok()]);
    let c = client(resolve, attr, 2000);
    let other = c.clone();
    assert_eq!(c.read_sys_attr(Path::new("/sys/x")), None);
    // The helper end is still open here, so None can only come from the shared flag.
    assert_eq!(other.read_sys_attr(Path::new("/sys/x")), None);
    assert!(matches!(other.resolve(1, "x"), Resolution::Resolved(_)));
    drop((c, other));
    assert_eq!(
        ta.join().unwrap().len(),
        1,
        "the disabled channel is never used again"
    );
    tr.join().unwrap();
}

#[test]
fn attr_timeout_leaves_resolve_working() {
    let (attr, helper_attr) = silent_channel();
    let (resolve, tr) = fake_channel(vec![resolve_ok(), resolve_ok()]);
    let c = client(resolve, attr, 100);
    assert!(matches!(c.resolve(1, "x"), Resolution::Resolved(_)));
    assert_eq!(c.read_sys_attr(Path::new("/sys/x")), None);
    // The attribute channel is now dead for good: a late reply must not be picked up by a
    // client that were still connected.
    send_retry(helper_attr.as_raw_fd(), &ok(b"late")).unwrap();
    assert_eq!(c.read_sys_attr(Path::new("/sys/x")), None);
    assert!(matches!(c.resolve(2, "x"), Resolution::Resolved(_)));
    tr.join().unwrap();
}

#[test]
fn slow_attr_reply_does_not_block_resolve() {
    let (attr, helper_attr) = silent_channel();
    let (resolve, tr) = fake_channel(vec![resolve_ok()]);
    // Long attr timeout: a resolve stuck behind the attr lock would hang, not race.
    let c = client(resolve, attr, 30_000);
    let reader = {
        let c = c.clone();
        std::thread::spawn(move || c.read_sys_attr(Path::new("/sys/x")))
    };
    // Once the attr request arrives, the reader is waiting for its reply.
    let mut buf = [0u8; MAX_MESSAGE_LEN + 1];
    let n = recv_retry(helper_attr.as_raw_fd(), &mut buf).unwrap();
    assert!(matches!(
        Message::decode(&buf[..n]),
        Some(Message::ReadSysAttr(_))
    ));
    assert!(matches!(c.resolve(1, "x"), Resolution::Resolved(_)));
    send_retry(helper_attr.as_raw_fd(), &ok(b"v")).unwrap();
    assert_eq!(reader.join().unwrap(), Some(b"v".to_vec()));
    tr.join().unwrap();
}

#[test]
fn closed_helper_disconnects_each_channel() {
    let (r_daemon, r_helper) = socketpair().unwrap();
    let (a_daemon, a_helper) = socketpair().unwrap();
    let c = client(r_daemon, a_daemon, 2000);
    drop((r_helper, a_helper));
    assert_eq!(c.read_sys_attr(Path::new("/sys/x")), None);
    assert_eq!(c.resolve(1, "x"), Resolution::Disconnected);
}

#[test]
fn resolve_and_attr_reads_interleave_from_two_threads() {
    fn echo_server(helper: OwnedFd) -> JoinHandle<()> {
        std::thread::spawn(move || {
            let mut buf = [0u8; MAX_MESSAGE_LEN + 1];
            loop {
                let n = recv_retry(helper.as_raw_fd(), &mut buf).unwrap();
                if n == 0 {
                    return;
                }
                let reply = match Message::decode(&buf[..n]) {
                    Some(Message::ReadSysAttr(p)) => ok(&p),
                    _ => resolve_ok(),
                };
                send_retry(helper.as_raw_fd(), &reply).unwrap();
            }
        })
    }
    let (r_daemon, r_helper) = socketpair().unwrap();
    let (a_daemon, a_helper) = socketpair().unwrap();
    let servers = [echo_server(r_helper), echo_server(a_helper)];
    let c = client(r_daemon, a_daemon, 2000);
    let workers: Vec<_> = (0..4)
        .map(|i| {
            let c = c.clone();
            std::thread::spawn(move || {
                for j in 0..100 {
                    if i % 2 == 0 {
                        let name = format!("/sys/t{i}/{j}");
                        assert_eq!(c.read_sys_attr(Path::new(&name)), Some(name.into_bytes()));
                    } else {
                        assert!(matches!(c.resolve(j, "x"), Resolution::Resolved(_)));
                    }
                }
            })
        })
        .collect();
    for w in workers {
        w.join().unwrap();
    }
    drop(c);
    for s in servers {
        s.join().unwrap();
    }
}

#[test]
fn exe_path_rides_the_attr_channel_and_never_touches_hashing() {
    let (attr, t) = fake_channel(vec![ok(b"/usr/bin/perl"), ok(b"\xff\xfe")]);
    let (resolve, _keep) = silent_channel();
    let c = client(resolve, attr, 2000);
    assert_eq!(c.exe_path(7, "perl").as_deref(), Some("/usr/bin/perl"));
    // Not UTF-8: no path.
    assert_eq!(c.exe_path(7, "perl"), None);
    let seen = t.join().unwrap();
    assert_eq!(
        seen[0],
        Some(Message::ExePath(wire::Request::new(7, "perl")))
    );
    assert!(c.is_connected());
}

#[test]
fn a_failed_exe_path_lookup_does_not_disconnect_hashing() {
    let (attr, t) = fake_channel(vec![AttrResponse::failed(AttrStatus::Error).encode()]);
    let (resolve, _keep) = silent_channel();
    let c = client(resolve, attr, 2000);
    assert_eq!(c.exe_path(7, "gone"), None);
    t.join().unwrap();
    assert!(c.is_connected());
    // A timeout of the path lookup disables only the attribute channel.
    let (attr, _keep_a) = silent_channel();
    let (resolve, _keep_r) = silent_channel();
    let c = client(resolve, attr, 50);
    assert_eq!(c.exe_path(7, "slow"), None);
    assert!(c.is_connected());
}

#[test]
fn is_connected_does_not_wait_for_a_resolve_in_progress_and_sees_a_lost_helper() {
    let (r_daemon, r_helper) = socketpair().unwrap();
    let (a_daemon, _a_helper) = socketpair().unwrap();
    let c = client(r_daemon, a_daemon, 2000);
    // A resolve the helper never answers holds the lock for the whole reply timeout.
    let busy = c.clone();
    let t = std::thread::spawn(move || busy.resolve(1, "x"));
    std::thread::sleep(Duration::from_millis(100));
    let start = std::time::Instant::now();
    assert!(c.is_connected());
    assert!(start.elapsed() < Duration::from_millis(500));
    drop(r_helper);
    assert_eq!(t.join().unwrap(), Resolution::Disconnected);
    assert!(!c.is_connected());
}
