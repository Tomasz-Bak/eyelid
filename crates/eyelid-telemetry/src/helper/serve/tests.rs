use super::*;
use std::os::fd::AsRawFd;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use crate::helper::socketpair;

/// Test allowlist: stands in for `is_privileged_attr` on a temp tree.
fn test_allowed(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == "allowed_attr")
}

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("eyelid-helper-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(fs::canonicalize(&dir).unwrap())
    }
    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn attr(path: &Path, allowed: fn(&Path) -> bool) -> AttrResponse {
    read_attr(path.as_os_str().as_bytes(), allowed)
}

#[test]
fn allowlisted_regular_file_is_read() {
    let t = Tmp::new("ok");
    fs::write(t.path("allowed_attr"), b"SN123\n").unwrap();
    let r = attr(&t.path("allowed_attr"), test_allowed);
    assert_eq!(r.status, AttrStatus::Ok);
    assert_eq!(r.data, b"SN123\n");
}

#[test]
fn read_is_capped_at_4096_bytes() {
    let t = Tmp::new("cap");
    fs::write(t.path("allowed_attr"), vec![b'z'; 10_000]).unwrap();
    let r = attr(&t.path("allowed_attr"), test_allowed);
    assert_eq!(r.status, AttrStatus::Ok);
    assert_eq!(r.data.len(), MAX_ATTR_DATA_LEN);
}

#[test]
fn non_allowlisted_name_is_denied() {
    let t = Tmp::new("name");
    fs::write(t.path("other"), b"secret").unwrap();
    assert_eq!(
        attr(&t.path("other"), test_allowed),
        AttrResponse::failed(AttrStatus::Denied)
    );
}

#[test]
fn parent_dir_segments_and_relative_paths_are_denied() {
    let t = Tmp::new("dotdot");
    fs::create_dir(t.path("sub")).unwrap();
    fs::write(t.path("allowed_attr"), b"x").unwrap();
    let dotdot = t.path("sub/../allowed_attr");
    assert_eq!(
        attr(&dotdot, test_allowed),
        AttrResponse::failed(AttrStatus::Denied)
    );
    assert_eq!(
        read_attr(b"allowed_attr", test_allowed),
        AttrResponse::failed(AttrStatus::Denied)
    );
    assert_eq!(
        read_attr(b"/", test_allowed),
        AttrResponse::failed(AttrStatus::Denied)
    );
}

#[test]
fn symlink_final_component_is_denied() {
    let t = Tmp::new("symlink");
    fs::write(t.path("real"), b"secret").unwrap();
    symlink(t.path("real"), t.path("allowed_attr")).unwrap();
    assert_eq!(
        attr(&t.path("allowed_attr"), test_allowed),
        AttrResponse::failed(AttrStatus::Denied)
    );
}

#[test]
fn symlinked_parent_is_judged_by_its_canonical_target() {
    let t = Tmp::new("parent");
    fs::create_dir(t.path("real")).unwrap();
    fs::write(t.path("real/allowed_attr"), b"v").unwrap();
    symlink(t.path("real"), t.path("link")).unwrap();
    let r = attr(&t.path("link/allowed_attr"), test_allowed);
    assert_eq!((r.status, r.data.as_slice()), (AttrStatus::Ok, &b"v"[..]));

    // A canonical-path check that only accepts `real/` must see through the link.
    fn only_real(p: &Path) -> bool {
        p.parent()
            .and_then(|d| d.file_name())
            .is_some_and(|n| n == "real")
    }
    assert_eq!(
        attr(&t.path("link/allowed_attr"), only_real).status,
        AttrStatus::Ok
    );
    fs::create_dir(t.path("other")).unwrap();
    fs::write(t.path("other/allowed_attr"), b"v").unwrap();
    symlink(t.path("other"), t.path("link2")).unwrap();
    assert_eq!(
        attr(&t.path("link2/allowed_attr"), only_real).status,
        AttrStatus::Denied
    );
}

#[test]
fn missing_and_non_regular_targets_report_error() {
    let t = Tmp::new("err");
    assert_eq!(
        attr(&t.path("allowed_attr"), test_allowed),
        AttrResponse::failed(AttrStatus::Error)
    );
    fs::create_dir(t.path("allowed_attr")).unwrap();
    assert_eq!(
        attr(&t.path("allowed_attr"), test_allowed),
        AttrResponse::failed(AttrStatus::Error)
    );
    assert_eq!(
        attr(&t.path("nodir/allowed_attr"), test_allowed),
        AttrResponse::failed(AttrStatus::Error)
    );
}

#[test]
fn production_allowlist_denies_paths_outside_sys() {
    use eyelid_hw::sysfs::is_privileged_attr;
    let t = Tmp::new("prod");
    symlink("/etc", t.path("etc")).unwrap();
    for (path, want) in [
        ("/etc/passwd", AttrStatus::Denied),
        ("/proc/self/environ", AttrStatus::Denied),
        ("/sys/kernel/notes", AttrStatus::Denied),
        ("/sys/class/dmi/id/../id/product_serial", AttrStatus::Denied),
        // Its parent does not exist, so canonicalization fails before the allowlist runs.
        ("/sysfoo/class/dmi/id/product_serial", AttrStatus::Error),
    ] {
        assert_eq!(
            read_attr(path.as_bytes(), is_privileged_attr),
            AttrResponse::failed(want),
            "{path}"
        );
    }
    let via_link = t.path("etc/passwd");
    assert_eq!(
        attr(&via_link, is_privileged_attr),
        AttrResponse::failed(AttrStatus::Denied)
    );
}

#[test]
fn resolve_returns_hash_and_path_of_a_live_matching_process() {
    let pid = std::process::id();
    let comm = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
    let comm = comm.trim_end_matches('\n');
    let exe = fs::read_link("/proc/self/exe").unwrap();
    let want_hash = *blake3::hash(&fs::read(&exe).unwrap()).as_bytes();

    let r = Resolver::new(4).resolve(&Request::new(pid, comm));
    assert_eq!(r.status, Status::Ok);
    assert_eq!(r.path, exe.to_str().unwrap());
    assert_eq!(r.hash, want_hash);
}

#[test]
fn canonical_path_follows_scsi_device_symlink_before_the_allowlist_sees_it() {
    let t = Tmp::new("scsi");
    let host = t.path("devices/pci0000:00/0000:00:1f.2/host0/target0:0:0");
    let sda = host.join("0:0:0:0/block/sda");
    fs::create_dir_all(&sda).unwrap();
    fs::write(host.join("0:0:0:0/vpd_pg80"), b"\x00\x80\x00\x04SER1").unwrap();
    // As in sysfs: /devices/.../block/sda/device -> ../../../0:0:0:0
    symlink("../../../0:0:0:0", sda.join("device")).unwrap();
    // And /sys/class/block/sda -> ../../devices/.../block/sda
    fs::create_dir_all(t.path("class/block")).unwrap();
    symlink(&sda, t.path("class/block/sda")).unwrap();

    let want = host.join("0:0:0:0/vpd_pg80");
    for requested in [
        sda.join("device/vpd_pg80"),
        t.path("class/block/sda/device/vpd_pg80"),
    ] {
        let got = canonical_attr_path(requested.as_os_str().as_bytes()).unwrap();
        assert_eq!(got, want, "{requested:?}");
    }

    fn only_canonical(p: &Path) -> bool {
        p.parent()
            .and_then(|d| d.file_name())
            .is_some_and(|n| n == "0:0:0:0")
            && p.file_name().is_some_and(|n| n == "vpd_pg80")
    }
    let r = attr(&sda.join("device/vpd_pg80"), only_canonical);
    assert_eq!(
        (r.status, r.data.as_slice()),
        (AttrStatus::Ok, &b"\x00\x80\x00\x04SER1"[..])
    );
}

#[test]
fn canonical_path_rejects_relative_dotdot_and_missing_parents() {
    assert_eq!(canonical_attr_path(b"sys/x"), Err(AttrStatus::Denied));
    assert_eq!(
        canonical_attr_path(b"/sys/../etc/passwd"),
        Err(AttrStatus::Denied)
    );
    assert_eq!(canonical_attr_path(b"/"), Err(AttrStatus::Denied));
    assert_eq!(
        canonical_attr_path(b"/nonexistent-eyelid-dir/x"),
        Err(AttrStatus::Error)
    );
}

#[test]
fn serve_answers_each_channel_and_ignores_requests_on_the_wrong_one() {
    let (resolve, helper_r) = socketpair().unwrap();
    let (attr_c, helper_a) = socketpair().unwrap();
    let thread = std::thread::spawn(move || serve_with(helper_r, helper_a, 4, test_allowed));
    let t = Tmp::new("serve");
    fs::write(t.path("allowed_attr"), b"hi").unwrap();
    let mut buf = [0u8; 8192];

    let req = Message::ReadSysAttr(t.path("allowed_attr").as_os_str().as_bytes().to_vec());
    send_retry(attr_c.as_raw_fd(), &req.encode().unwrap()).unwrap();
    let n = recv_retry(attr_c.as_raw_fd(), &mut buf).unwrap();
    let r = AttrResponse::decode(&buf[..n]).unwrap();
    assert_eq!((r.status, r.data.as_slice()), (AttrStatus::Ok, &b"hi"[..]));

    let me = Message::Resolve(Request::new(std::process::id(), "nope"));
    send_retry(resolve.as_raw_fd(), &me.encode().unwrap()).unwrap();
    let n = recv_retry(resolve.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(
        Response::decode(&buf[..n]).unwrap().status,
        Status::Mismatch
    );

    // An attribute read on the resolve channel (and vice versa) is refused, not served.
    send_retry(resolve.as_raw_fd(), &req.encode().unwrap()).unwrap();
    let n = recv_retry(resolve.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(
        Response::decode(&buf[..n]),
        Some(Response::failed(Status::Unreadable))
    );
    send_retry(attr_c.as_raw_fd(), &me.encode().unwrap()).unwrap();
    let n = recv_retry(attr_c.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(AttrResponse::decode(&buf[..n]), None);

    send_retry(resolve.as_raw_fd(), &[99, 1, 2]).unwrap();
    let n = recv_retry(resolve.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(
        Response::decode(&buf[..n]),
        Some(Response::failed(Status::Unreadable))
    );

    // Closing only the attribute channel keeps resolves served.
    drop(attr_c);
    send_retry(resolve.as_raw_fd(), &me.encode().unwrap()).unwrap();
    let n = recv_retry(resolve.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(
        Response::decode(&buf[..n]).unwrap().status,
        Status::Mismatch
    );

    drop(resolve);
    thread.join().unwrap().unwrap();
}

#[test]
fn exe_path_names_the_executable_without_hashing_and_checks_the_comm() {
    let pid = std::process::id();
    let comm = String::from_utf8(fs::read("/proc/self/comm").unwrap()).unwrap();
    let comm = comm.trim_end();
    let want = fs::read_link("/proc/self/exe").unwrap();

    let ok = Resolver::exe_path(&Request::new(pid, comm));
    assert_eq!(ok.status, AttrStatus::Ok);
    assert_eq!(ok.data, want.as_os_str().as_bytes());
    // A reused pid (another comm) and a process that is gone are refused.
    assert_eq!(
        Resolver::exe_path(&Request::new(pid, "not-this")).status,
        AttrStatus::Error
    );
    assert_eq!(
        Resolver::exe_path(&Request::new(u32::MAX, comm)).status,
        AttrStatus::Error
    );

    // Over the sockets: served on the attribute channel only.
    let (resolve, helper_r) = socketpair().unwrap();
    let (attr_c, helper_a) = socketpair().unwrap();
    let thread = std::thread::spawn(move || serve_with(helper_r, helper_a, 4, test_allowed));
    let msg = Message::ExePath(Request::new(pid, comm)).encode().unwrap();
    let mut buf = [0u8; 8192];
    send_retry(attr_c.as_raw_fd(), &msg).unwrap();
    let n = recv_retry(attr_c.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(AttrResponse::decode(&buf[..n]), Some(ok));
    send_retry(resolve.as_raw_fd(), &msg).unwrap();
    let n = recv_retry(resolve.as_raw_fd(), &mut buf).unwrap();
    assert_eq!(
        Response::decode(&buf[..n]),
        Some(Response::failed(Status::Unreadable))
    );
    drop(resolve);
    thread.join().unwrap().unwrap();
}
