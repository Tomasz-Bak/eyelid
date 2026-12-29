use super::*;
use crate::image_manifest::LayerManifest;
use crate::manifest::Manifest;
use crate::rules::Ruleset;
use eyelid_common::{EncryptedDnsBasis, EncryptedDnsKind, Severity};
use std::path::PathBuf;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-proc-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn processor(manifest_text: &str, enabled: bool) -> TapProcessor {
    let mut ruleset = Ruleset::default();
    ruleset.hash_mismatch.enabled = enabled;
    ruleset.hash_mismatch.severity = Severity::High;
    ruleset.hash_mismatch.manifest = Manifest::parse(manifest_text);
    TapProcessor::new(
        Arc::new(SocketTable::new()),
        Arc::new(DomainCache::new(16)),
        Arc::new(Whitelist::new()),
        16,
    )
    .with_rules(Arc::new(Rules::new(ruleset)))
}

fn exec(filename: &str, ts: u64, snapshot: bool) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(ProcessEvent {
        pid: 42,
        ppid: 7,
        uid: 1000,
        gid: 1000,
        comm: "prog".into(),
        filename: filename.into(),
        exe_hash: None,
        exe_path: None,
        snapshot,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: ts,
    })
}

fn binary(dir: &std::path::Path, content: &[u8]) -> (String, [u8; 32]) {
    let path = dir.join("prog");
    std::fs::write(&path, content).unwrap();
    let path = path.to_str().unwrap().to_string();
    let digest = Blake3Hasher::new(4).hash_file(&path).unwrap();
    (path, digest)
}

#[test]
fn mismatch_alerts_with_the_contract_details() {
    let dir = scratch("mismatch");
    let (path, actual) = binary(&dir, b"tampered");
    let manifest = format!("{}  {path}\n", util::hex_encode_32(&[0xab; 32]));
    let mut p = processor(&manifest, true);
    assert!(p.process(&mut exec(&path, 5, false)));
    let alerts = taken(&mut p);
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("hash_mismatch", Severity::High, Some(42), 5)
    );
    assert_eq!(a.comm.as_deref(), Some("prog"));
    assert_eq!(
        a.summary,
        format!("binary {path} does not match the manifest")
    );
    let keys: Vec<&str> = a.details.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["path", "expected", "actual", "uid", "ppid"]);
    assert_eq!(a.detail("path"), Some(path.as_str()));
    assert_eq!(
        a.detail("expected"),
        Some(util::hex_encode_32(&[0xab; 32]).as_str())
    );
    assert_eq!(
        a.detail("actual"),
        Some(util::hex_encode_32(&actual).as_str())
    );
    assert_eq!(
        (a.detail("uid"), a.detail("ppid")),
        (Some("1000"), Some("7"))
    );
    assert!(taken(&mut p).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_alert_is_flagged_and_symlinked_exec_reports_the_filename() {
    let dir = scratch("snapshot");
    let (path, _) = binary(&dir, b"tampered");
    let link = dir.join("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let manifest = format!("{}  {path}\n", util::hex_encode_32(&[1; 32]));
    let mut p = processor(&manifest, true);
    let link = link.to_str().unwrap().to_string();
    p.process(&mut exec(&link, 5, true));
    let alerts = taken(&mut p);
    assert_eq!(alerts.len(), 1);
    let canonical = std::fs::canonicalize(&path).unwrap();
    // The canonical alias of the listed path matched; the literal argument is reported too.
    assert_eq!(alerts[0].detail("path"), Some(canonical.to_str().unwrap()));
    assert_eq!(alerts[0].detail("filename"), Some(link.as_str()));
    assert_eq!(alerts[0].detail("snapshot"), Some("true"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn matching_unlisted_unhashed_and_disabled_do_not_alert() {
    let dir = scratch("quiet");
    let (path, actual) = binary(&dir, b"genuine");
    let good = format!("{}  {path}\n", util::hex_encode_32(&actual));
    let mut p = processor(&good, true);
    p.process(&mut exec(&path, 1, false));
    assert!(taken(&mut p).is_empty(), "matching digest");

    let other = format!(
        "{}  /usr/bin/something-else\n",
        util::hex_encode_32(&[9; 32])
    );
    let mut p = processor(&other, true);
    p.process(&mut exec(&path, 1, false));
    assert!(taken(&mut p).is_empty(), "unlisted path");

    let bad = format!(
        "{}  /nonexistent/eyelid-test-bin\n",
        util::hex_encode_32(&[9; 32])
    );
    let mut p = processor(&bad, true);
    p.process(&mut exec("/nonexistent/eyelid-test-bin", 1, false));
    assert!(taken(&mut p).is_empty(), "unhashable exec");

    let bad = format!("{}  {path}\n", util::hex_encode_32(&[9; 32]));
    let mut p = processor(&bad, false);
    p.process(&mut exec(&path, 1, false));
    assert!(taken(&mut p).is_empty(), "rule disabled");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repeat_is_deduplicated_per_digest_and_expires() {
    let dir = scratch("dedup");
    let (path, _) = binary(&dir, b"first");
    let manifest = format!("{}  {path}\n", util::hex_encode_32(&[3; 32]));
    let mut p = processor(&manifest, true);
    p.process(&mut exec(&path, 1_000, false));
    assert_eq!(taken(&mut p).len(), 1);
    p.process(&mut exec(&path, 1_000 + HASH_MISMATCH_DEDUP_NS - 1, false));
    assert!(taken(&mut p).is_empty(), "repeat inside the window");
    // The binary changes again: a different digest is a new finding.
    // The inode cache keys on (dev, ino, mtime); a rename gives a new inode, so it rehashes
    // regardless of timestamp granularity.
    let staged = dir.join("prog.new");
    std::fs::write(&staged, b"second, different").unwrap();
    std::fs::rename(&staged, &path).unwrap();
    p.process(&mut exec(&path, 2_000, false));
    assert_eq!(taken(&mut p).len(), 1, "different digest");
    p.process(&mut exec(&path, 2_000 + HASH_MISMATCH_DEDUP_NS, false));
    assert_eq!(taken(&mut p).len(), 1, "after the window");
    let _ = std::fs::remove_dir_all(&dir);
}

fn tap(configure: impl FnOnce(&mut Ruleset)) -> TapProcessor {
    let mut ruleset = Ruleset::default();
    configure(&mut ruleset);
    TapProcessor::new(
        Arc::new(SocketTable::new()),
        Arc::new(DomainCache::new(16)),
        Arc::new(Whitelist::new()),
        16,
    )
    .with_rules(Arc::new(Rules::new(ruleset)))
}

fn run(
    pid: u32,
    ppid: u32,
    uid: u32,
    comm: &str,
    filename: &str,
    ts: u64,
    snapshot: bool,
) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid,
        uid,
        gid: uid,
        comm: comm.into(),
        filename: filename.into(),
        exe_hash: None,
        exe_path: None,
        snapshot,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: ts,
    })
}

fn go(p: &mut TapProcessor, mut r: TelemetryRecord) -> Vec<Alert> {
    p.process(&mut r);
    taken(p)
}

/// The processor's pending alerts; fails the test when a rule emitted a repeated detail key.
/// Every test takes alerts through here so none can bypass the check.
fn taken(p: &mut TapProcessor) -> Vec<Alert> {
    let alerts = p.take_alerts();
    for a in &alerts {
        assert_eq!(
            a.duplicate_detail_key(),
            None,
            "rule '{}' emits a duplicate detail key",
            a.rule
        );
    }
    alerts
}

fn details(a: &Alert) -> Vec<(&str, &str)> {
    a.details
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

#[test]
fn fileless_exec_alerts_on_memfd_and_deleted_paths_only() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    let alerts = go(
        &mut p,
        run(10, 1, 33, "evil", "/memfd:x (deleted)", 5, false),
    );
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("fileless_exec", Severity::Critical, Some(10), 5)
    );
    assert_eq!(a.comm.as_deref(), Some("evil"));
    assert_eq!(
        a.summary,
        "process evil runs from a fileless or deleted binary /memfd:x (deleted)"
    );
    assert_eq!(
        details(a),
        [("path", "/memfd:x (deleted)"), ("uid", "33"), ("ppid", "1")]
    );

    assert_eq!(go(&mut p, run(11, 1, 0, "a", "memfd:y", 6, false)).len(), 1);
    assert_eq!(
        go(
            &mut p,
            run(12, 1, 0, "b", "/usr/bin/gone (deleted)", 6, false)
        )
        .len(),
        1
    );
    assert!(go(&mut p, run(13, 1, 0, "c", "/usr/bin/memfd:ok", 6, false)).is_empty());
    assert!(go(&mut p, run(14, 1, 0, "d", "/usr/bin/ls", 6, false)).is_empty());
}

#[test]
fn fileless_exec_uses_the_resolved_path_and_flags_snapshots() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    let mut rec = run(10, 1, 0, "evil", "/proc/self/fd/3", 5, true);
    if let TelemetryRecord::ProcessExec(e) = &mut rec {
        e.exe_path = Some("/memfd:payload (deleted)".into());
    }
    let before = util::now_epoch_ns();
    let alerts = go(&mut p, rec);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].detail("path"), Some("/memfd:payload (deleted)"));
    assert_eq!(alerts[0].detail("snapshot"), Some("true"));
    assert!(
        alerts[0].timestamp_ns >= before,
        "snapshot alerts are stamped now, not with the event's 5"
    );
}

#[test]
fn rules_are_silent_when_disabled() {
    let mut p = tap(|_| {});
    assert!(go(&mut p, run(10, 1, 0, "evil", "/memfd:x", 5, false)).is_empty());
    assert!(go(&mut p, run(11, 1, 0, "x", "/tmp/x", 5, false)).is_empty());
}

#[test]
fn dedup_is_per_key_with_a_600s_window() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    assert_eq!(
        go(&mut p, run(10, 1, 0, "evil", "/memfd:x", 1_000, false)).len(),
        1
    );
    assert!(go(
        &mut p,
        run(
            11,
            1,
            0,
            "evil",
            "/memfd:x",
            1_000 + ALERT_DEDUP_NS - 1,
            false
        )
    )
    .is_empty());
    assert_eq!(
        go(&mut p, run(12, 1, 0, "other", "/memfd:x", 2_000, false)).len(),
        1,
        "comm is part of the key"
    );
    assert_eq!(
        go(
            &mut p,
            run(13, 1, 0, "evil", "/memfd:x", 1_000 + ALERT_DEDUP_NS, false)
        )
        .len(),
        1
    );
}

#[test]
fn writable_dir_exec_triggers_on_dir_boundaries_and_honors_allowlists() {
    let mut p = tap(|r| {
        r.writable_dir_exec.enabled = true;
        r.writable_dir_exec.allow_paths = vec!["/tmp/build".into()];
        r.writable_dir_exec.allow_parents = ["make".to_string()].into();
    });
    assert!(go(&mut p, run(5, 1, 0, "make", "/usr/bin/make", 1, false)).is_empty());
    let alerts = go(
        &mut p,
        run(10, 7, 1000, "payload", "/dev/shm/payload", 5, false),
    );
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid),
        ("writable_dir_exec", Severity::High, Some(10))
    );
    assert_eq!(a.comm.as_deref(), Some("payload"));
    assert_eq!(
        a.summary,
        "binary executed from writable directory: /dev/shm/payload"
    );
    assert_eq!(
        details(a),
        [
            ("path", "/dev/shm/payload"),
            ("uid", "1000"),
            ("ppid", "7"),
            ("parent_comm", "?")
        ]
    );
    assert_eq!(
        go(&mut p, run(11, 1, 0, "x", "/tmp", 5, false)).len(),
        1,
        "the dir itself"
    );
    assert!(
        go(&mut p, run(12, 1, 0, "x", "/tmpfoo/x", 5, false)).is_empty(),
        "prefix is not a boundary"
    );
    assert!(
        go(&mut p, run(13, 1, 0, "x", "/tmp/build/cc", 5, false)).is_empty(),
        "allow_paths"
    );
    assert!(
        go(&mut p, run(14, 5, 0, "x", "/tmp/y", 5, false)).is_empty(),
        "allow_parents"
    );
    assert!(go(&mut p, run(15, 1, 0, "x", "/usr/bin/x", 5, false)).is_empty());
    // Same path again is deduplicated; parent comm is reported when known.
    assert!(go(&mut p, run(16, 1, 0, "x", "/dev/shm/payload", 6, false)).is_empty());
    let alerts = go(&mut p, run(17, 10, 0, "x", "/var/tmp/z", 6, false));
    assert_eq!(alerts[0].detail("parent_comm"), Some("payload"));
}

#[test]
fn service_shell_needs_a_known_service_parent() {
    let mut p = tap(|r| r.service_shell.enabled = true);
    assert!(
        go(&mut p, run(20, 99, 33, "sh", "/bin/sh", 1, false)).is_empty(),
        "unknown parent"
    );
    assert!(go(&mut p, run(2, 1, 33, "nginx", "/usr/sbin/nginx", 1, false)).is_empty());
    let alerts = go(&mut p, run(21, 2, 33, "sh", "/bin/dash", 5, false));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("service_shell", Severity::High, Some(21), 5)
    );
    assert_eq!(a.comm.as_deref(), Some("sh"));
    assert_eq!(a.summary, "nginx (pid 2) started sh");
    assert_eq!(
        details(a),
        [
            ("parent_comm", "nginx"),
            ("ppid", "2"),
            ("path", "/bin/dash"),
            ("uid", "33")
        ]
    );
    assert!(
        go(&mut p, run(22, 2, 33, "sh", "/bin/sh", 6, false)).is_empty(),
        "dedup"
    );
    assert!(
        go(&mut p, run(23, 2, 33, "ls", "/bin/ls", 6, false)).is_empty(),
        "not a shell"
    );
    assert!(
        go(&mut p, run(24, 21, 33, "bash", "/bin/bash", 6, false)).is_empty(),
        "parent sh is no service"
    );
}

#[test]
fn an_exec_is_never_its_own_parent() {
    let mut p = tap(|r| r.service_shell.enabled = true);
    go(&mut p, run(2, 1, 33, "nginx", "/usr/sbin/nginx", 1, false));
    // pid 2 re-execs as sh with itself as ppid: its own earlier entry must not count.
    assert!(go(&mut p, run(2, 2, 33, "sh", "/bin/sh", 2, false)).is_empty());
}

#[test]
fn trusted_binaries_are_still_evaluated() {
    let dir = scratch("trusted");
    let (path, digest) = binary(&dir, b"trusted-binary");
    let mut p = tap(|r| {
        r.writable_dir_exec.enabled = true;
        r.writable_dir_exec.dirs = vec![dir.to_str().unwrap().to_string()];
    });
    p.whitelist
        .load_from_str(&format!("{}  {path}\n", util::hex_encode_32(&digest)));
    let mut rec = run(10, 1, 0, "prog", &path, 5, false);
    assert!(!p.process(&mut rec), "suppressed from output");
    assert_eq!(taken(&mut p).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn privilege_change_needs_a_known_non_root_non_allowed_parent() {
    let mut p = tap(|r| r.privilege_change.enabled = true);
    assert!(
        go(&mut p, run(40, 99, 0, "root-sh", "/bin/sh", 1, false)).is_empty(),
        "unknown parent"
    );
    go(
        &mut p,
        run(3, 1, 1000, "exploit", "/home/u/exploit", 1, false),
    );
    go(&mut p, run(4, 1, 1000, "sudo", "/usr/bin/sudo", 1, false));
    go(&mut p, run(5, 1, 0, "daemon", "/usr/bin/daemon", 1, false));
    assert!(
        go(&mut p, run(41, 4, 0, "id", "/usr/bin/id", 2, false)).is_empty(),
        "allowed parent"
    );
    assert!(
        go(&mut p, run(42, 5, 0, "id", "/usr/bin/id", 2, false)).is_empty(),
        "root parent"
    );
    assert!(
        go(&mut p, run(43, 3, 1000, "id", "/usr/bin/id", 2, false)).is_empty(),
        "child not root"
    );
    let alerts = go(&mut p, run(44, 3, 0, "rootsh", "/bin/sh", 7, false));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("privilege_change", Severity::High, Some(44), 7)
    );
    assert_eq!(a.comm.as_deref(), Some("rootsh"));
    assert_eq!(
        a.summary,
        "rootsh runs as root, started by exploit running as uid 1000"
    );
    assert_eq!(
        details(a),
        [
            ("parent_comm", "exploit"),
            ("parent_uid", "1000"),
            ("ppid", "3"),
            ("path", "/bin/sh")
        ]
    );
    assert!(
        go(&mut p, run(45, 3, 0, "rootsh", "/bin/sh", 8, false)).is_empty(),
        "dedup"
    );
}

fn sock(pid: u32, old: u8, new: u8, daddr: &str, dport: u16, ts: u64) -> TelemetryRecord {
    TelemetryRecord::SocketState(SocketEvent {
        pid,
        protocol: proto::IPPROTO_TCP,
        family: 2,
        saddr: "10.0.0.5".parse().unwrap(),
        daddr: daddr.parse().unwrap(),
        sport: 41000,
        dport,
        old_state: old,
        new_state: new,
        timestamp_ns: ts,
        remote_domain: None,
    })
}

fn connect(pid: u32, daddr: &str, dport: u16, ts: u64) -> TelemetryRecord {
    sock(
        pid,
        proto::TCP_SYN_SENT,
        proto::TCP_ESTABLISHED,
        daddr,
        dport,
        ts,
    )
}

#[test]
fn shell_connect_triggers_on_active_connect_by_listed_comm() {
    let mut p = tap(|r| r.shell_connect.enabled = true);
    go(&mut p, run(50, 1, 0, "bash", "/bin/bash", 1, false));
    go(&mut p, run(51, 1, 0, "curl", "/usr/bin/curl", 1, false));
    let alerts = go(&mut p, connect(50, "203.0.113.9", 4444, 9));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("shell_connect", Severity::High, Some(50), 9)
    );
    assert_eq!(a.comm.as_deref(), Some("bash"));
    assert_eq!(a.summary, "bash connected to 203.0.113.9:4444");
    assert_eq!(
        details(a),
        [("remote", "203.0.113.9:4444"), ("local_port", "41000")]
    );

    assert!(
        go(&mut p, connect(50, "203.0.113.9", 4444, 10)).is_empty(),
        "dedup"
    );
    assert_eq!(
        go(&mut p, connect(50, "203.0.113.9", 4445, 10)).len(),
        1,
        "other port"
    );
    assert!(
        go(&mut p, connect(51, "203.0.113.9", 4444, 10)).is_empty(),
        "comm not listed"
    );
    assert!(
        go(&mut p, connect(50, "127.0.0.1", 4444, 10)).is_empty(),
        "loopback"
    );
    // Passive accept and other transitions are not connects.
    assert!(go(
        &mut p,
        sock(
            50,
            proto::TCP_SYN_RECV,
            proto::TCP_ESTABLISHED,
            "203.0.113.10",
            1,
            10
        )
    )
    .is_empty());
    assert!(go(
        &mut p,
        sock(
            50,
            proto::TCP_SYN_SENT,
            proto::TCP_CLOSE,
            "203.0.113.10",
            1,
            10
        )
    )
    .is_empty());
    assert_eq!(
        go(&mut p, connect(50, "203.0.113.9", 4444, 9 + ALERT_DEDUP_NS)).len(),
        1,
        "window expired"
    );
}

#[test]
fn shell_connect_port_filter_loopback_option_and_domain() {
    let mut p = tap(|r| {
        r.shell_connect.enabled = true;
        r.shell_connect.ports = [4444].into();
        r.shell_connect.ignore_loopback = false;
    });
    go(&mut p, run(50, 1, 0, "nc", "/bin/nc", 1, false));
    assert!(
        go(&mut p, connect(50, "203.0.113.9", 80, 2)).is_empty(),
        "port not listed"
    );
    p.domain_cache
        .record("c2.example", &["127.0.0.1".parse().unwrap()], 1);
    let alerts = go(&mut p, connect(50, "127.0.0.1", 4444, 3));
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].summary,
        "nc connected to 127.0.0.1:4444 (c2.example)"
    );
    assert_eq!(alerts[0].detail("remote_domain"), Some("c2.example"));
}

#[test]
fn shell_connect_is_silent_when_disabled_or_comm_unknown() {
    let mut p = tap(|_| {});
    go(&mut p, run(50, 1, 0, "bash", "/bin/bash", 1, false));
    assert!(go(&mut p, connect(50, "203.0.113.9", 4444, 2)).is_empty());
    let mut p = tap(|r| r.shell_connect.enabled = true);
    assert!(go(&mut p, connect(u32::MAX - 1, "203.0.113.9", 4444, 2)).is_empty());
}

fn listen(pid: u32, addr: &str, port: u16, ts: u64) -> TelemetryRecord {
    let mut rec = sock(pid, proto::TCP_CLOSE, proto::TCP_LISTEN, "0.0.0.0", 0, ts);
    if let TelemetryRecord::SocketState(s) = &mut rec {
        s.saddr = addr.parse().unwrap();
        s.sport = port;
    }
    rec
}

#[test]
fn new_listener_alerts_outside_the_allowlists() {
    let mut p = tap(|r| r.new_listener.enabled = true);
    go(&mut p, run(60, 1, 1000, "backdoor", "/tmp/b", 1, false));
    go(&mut p, run(61, 1, 0, "sshd", "/usr/sbin/sshd", 1, false));
    let alerts = go(&mut p, listen(60, "0.0.0.0", 31337, 9));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid, a.timestamp_ns),
        ("new_listener", Severity::Medium, Some(60), 9)
    );
    assert_eq!(a.comm.as_deref(), Some("backdoor"));
    assert_eq!(a.summary, "backdoor listens on 0.0.0.0:31337");
    assert_eq!(details(a), [("address", "0.0.0.0"), ("port", "31337")]);

    assert!(
        go(&mut p, listen(60, "0.0.0.0", 31337, 10)).is_empty(),
        "dedup"
    );
    assert!(
        go(&mut p, listen(60, "0.0.0.0", 443, 10)).is_empty(),
        "allowed port"
    );
    assert!(
        go(&mut p, listen(61, "0.0.0.0", 2222, 10)).is_empty(),
        "allowed comm"
    );
    assert!(
        go(&mut p, listen(60, "127.0.0.1", 9000, 10)).is_empty(),
        "loopback"
    );
    assert!(
        go(&mut p, listen(60, "::1", 9000, 10)).is_empty(),
        "loopback v6"
    );
    assert_eq!(
        go(&mut p, listen(60, "0.0.0.0", 31337, 9 + ALERT_DEDUP_NS)).len(),
        1,
        "window expired"
    );
}

#[test]
fn new_listener_with_unknown_comm_still_alerts_and_loopback_can_be_included() {
    let mut p = tap(|r| {
        r.new_listener.enabled = true;
        r.new_listener.ignore_loopback = false;
    });
    let alerts = go(&mut p, listen(0, "127.0.0.1", 9000, 4));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].comm, None);
    assert_eq!(alerts[0].pid, None);
    assert_eq!(alerts[0].summary, "? listens on 127.0.0.1:9000");
    let mut p = tap(|_| {});
    assert!(
        go(&mut p, listen(0, "0.0.0.0", 9000, 4)).is_empty(),
        "disabled"
    );
}

#[test]
fn dedup_table_resets_when_full() {
    let mut table = HashMap::new();
    for i in 0..MAX_RECENT_ALERTS {
        assert!(dedup_allows(&mut table, "r", i.to_string(), 1));
    }
    assert_eq!(table.len(), MAX_RECENT_ALERTS);
    assert!(dedup_allows(&mut table, "r", "new".into(), 1));
    assert_eq!(table.len(), 1);
    assert!(
        dedup_allows(&mut table, "r", "0".into(), 2),
        "forgotten after the reset"
    );
}

fn encrypted(p: &mut TapProcessor, r: TelemetryRecord) -> Vec<EncryptedDnsEvent> {
    let mut r = r;
    p.process(&mut r);
    p.take_derived()
        .into_iter()
        .map(|d| match d {
            TelemetryRecord::EncryptedDns(e) => e,
            other => panic!("unexpected derived record {other:?}"),
        })
        .collect()
}

#[test]
fn encrypted_dns_is_derived_for_dot_and_known_doh_with_literal_fields() {
    let mut p = tap(|_| {});
    go(&mut p, run(70, 1, 0, "stubby", "/usr/bin/stubby", 1, false));
    let got = encrypted(&mut p, connect(70, "203.0.113.7", 853, 100));
    assert_eq!(
        got,
        [EncryptedDnsEvent {
            pid: 70,
            comm: Some("stubby".into()),
            kind: EncryptedDnsKind::Dot,
            protocol: proto::IPPROTO_TCP,
            daddr: "203.0.113.7".parse().unwrap(),
            dport: 853,
            basis: EncryptedDnsBasis::Port,
            remote_domain: None,
            timestamp_ns: 100,
        }]
    );

    let got = encrypted(&mut p, connect(70, "1.1.1.1", 443, 101));
    assert_eq!(
        (got[0].kind, got[0].basis, got[0].dport),
        (EncryptedDnsKind::Doh, EncryptedDnsBasis::KnownAddress, 443)
    );
    assert_eq!(got.len(), 1);

    // Unlisted address on 443 resolved from a known DoH name: hostname evidence from the cache.
    p.domain_cache
        .record("dns.google", &["203.0.113.80".parse().unwrap()], 1);
    let got = encrypted(&mut p, connect(70, "203.0.113.80", 443, 102));
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].basis, EncryptedDnsBasis::KnownHostname);
    assert_eq!(got[0].remote_domain.as_deref(), Some("dns.google"));

    // Plain HTTPS to an unknown host is not encrypted DNS.
    assert!(encrypted(&mut p, connect(70, "203.0.113.81", 443, 103)).is_empty());
}

#[test]
fn encrypted_dns_ignores_non_established_tcp_and_dedups_per_endpoint() {
    let mut p = tap(|_| {});
    go(&mut p, run(70, 1, 0, "stubby", "/usr/bin/stubby", 1, false));
    let close = sock(
        70,
        proto::TCP_ESTABLISHED,
        proto::TCP_CLOSE,
        "203.0.113.7",
        853,
        100,
    );
    assert!(encrypted(&mut p, close).is_empty(), "not a connect");
    assert_eq!(
        encrypted(&mut p, connect(70, "203.0.113.7", 853, 200)).len(),
        1
    );
    assert!(
        encrypted(
            &mut p,
            connect(70, "203.0.113.7", 853, 200 + ENCRYPTED_DNS_DEDUP_NS - 1)
        )
        .is_empty(),
        "inside the window"
    );
    assert_eq!(
        encrypted(
            &mut p,
            connect(70, "203.0.113.7", 853, 200 + ENCRYPTED_DNS_DEDUP_NS)
        )
        .len(),
        1,
        "window expired"
    );
    assert_eq!(
        encrypted(&mut p, connect(71, "203.0.113.7", 853, 201)).len(),
        1,
        "other process"
    );
}

#[test]
fn exited_dns_client_still_resolves_for_the_observer() {
    use eyelid_dns::PidResolver;
    let table = Arc::new(SocketTable::new());
    let mut p = TapProcessor::new(
        Arc::clone(&table),
        Arc::new(DomainCache::new(16)),
        Arc::new(Whitelist::new()),
        16,
    );
    let mut fib = sock(
        77,
        proto::TCP_CLOSE,
        proto::TCP_ESTABLISHED,
        "9.9.9.9",
        53,
        1,
    );
    if let TelemetryRecord::SocketState(s) = &mut fib {
        s.protocol = proto::IPPROTO_UDP;
    }
    p.process(&mut fib);
    p.process(&mut TelemetryRecord::ProcessExit(ProcessExitEvent::new(
        77, 0, 2,
    )));
    let server = "9.9.9.9".parse().unwrap();
    assert_eq!(
        table.resolve_udp_client(41000, server).map(|r| r.0),
        Some(77)
    );
    assert!(table.get(proto::IPPROTO_UDP, 2, 41000).is_none());
}

const HOST_BIN: &str = "/srv/bin/prog";

fn resolved(hash: [u8; 32], kind: FileKind, cgroup: &str) -> ResolvedExe {
    ResolvedExe {
        hash,
        path: HOST_BIN.into(),
        origin: Origin {
            kind,
            mntns: if kind.is_foreign() { 4026532001 } else { 0 },
            cgroup: cgroup.into(),
            upperdir: if kind == FileKind::ForeignDropped {
                "/srv/overlay/c1/diff".into()
            } else {
                String::new()
            },
            layer: String::new(),
        },
    }
}

/// Runs an exec the helper resolved as `r` and returns the alerts it raised.
fn go_resolved(p: &mut TapProcessor, pid: u32, ts: u64, r: ResolvedExe) -> Vec<Alert> {
    let TelemetryRecord::ProcessExec(mut e) = run(pid, 1, 0, "prog", HOST_BIN, ts, false) else {
        unreachable!()
    };
    p.on_exec_resolved(&mut e, Some(r));
    taken(p)
}

fn container_tap(configure: impl FnOnce(&mut Ruleset)) -> TapProcessor {
    tap(|r| {
        r.hash_mismatch.enabled = true;
        r.hash_mismatch.manifest =
            Manifest::parse(&format!("{}  {HOST_BIN}\n", util::hex_encode_32(&[1; 32])));
        r.foreign_exec.enabled = true;
        r.foreign_exec_dropped.enabled = true;
        configure(r);
    })
}

const CONTAINER: &str = "docker-0123abcd.scope";

const DELETED_BIN: &str = "/srv/bin/prog (deleted)";

fn stale_tap(configure: impl FnOnce(&mut Ruleset)) -> TapProcessor {
    tap(|r| {
        r.fileless_exec.enabled = true;
        r.stale_binary.enabled = true;
        r.hash_mismatch.manifest =
            Manifest::parse(&format!("{}  {HOST_BIN}\n", util::hex_encode_32(&[1; 32])));
        r.stale_binary.previous =
            Manifest::parse(&format!("{}  {HOST_BIN}\n", util::hex_encode_32(&[2; 32])));
        configure(r);
    })
}

/// Runs a snapshot exec of `path` whose helper digest is `hash`.
fn go_deleted(p: &mut TapProcessor, pid: u32, path: &str, hash: Option<[u8; 32]>) -> Vec<Alert> {
    let TelemetryRecord::ProcessExec(mut e) = run(pid, 1, 33, "prog", path, 5, true) else {
        unreachable!()
    };
    let r = hash.map(|h| ResolvedExe {
        path: path.into(),
        ..resolved(h, FileKind::Host, "")
    });
    p.on_exec_resolved(&mut e, r);
    taken(p)
}

#[test]
fn deleted_binary_matching_the_manifest_is_stale_binary_not_fileless() {
    let mut p = stale_tap(|_| {});
    let alerts = go_deleted(&mut p, 10, DELETED_BIN, Some([1; 32]));
    assert_eq!(alerts.len(), 1, "no fileless_exec next to stale_binary");
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid),
        ("stale_binary", Severity::Low, Some(10))
    );
    assert_eq!(
        a.summary,
        "process prog runs a replaced binary /srv/bin/prog; restart it"
    );
    assert_eq!(
        details(a),
        [
            ("path", HOST_BIN),
            ("hash", util::hex_encode_32(&[1; 32]).as_str()),
            ("matched", "current"),
            ("uid", "33"),
            ("ppid", "1"),
            ("snapshot", "true"),
        ]
    );
    assert!(
        go_deleted(&mut p, 11, DELETED_BIN, Some([1; 32])).is_empty(),
        "deduplicated like fileless_exec"
    );
}

#[test]
fn deleted_binary_matching_only_the_previous_manifest_is_stale_binary() {
    let mut p = stale_tap(|_| {});
    let alerts = go_deleted(&mut p, 10, DELETED_BIN, Some([2; 32]));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "stale_binary");
    assert_eq!(alerts[0].detail("matched"), Some("previous"));
}

#[test]
fn deleted_binary_without_a_digest_match_stays_fileless_exec() {
    for (pid, path, hash) in [
        (10, DELETED_BIN, Some([3; 32])),
        (11, DELETED_BIN, None),
        (12, "/srv/bin/other (deleted)", Some([1; 32])),
        (13, "/memfd:prog (deleted)", Some([1; 32])),
    ] {
        let mut p = stale_tap(|_| {});
        let alerts = go_deleted(&mut p, pid, path, hash);
        assert_eq!(alerts.len(), 1, "{path} {hash:?}");
        assert_eq!(
            (alerts[0].rule.as_str(), alerts[0].severity),
            ("fileless_exec", Severity::Critical),
            "{path} {hash:?}"
        );
    }
}

#[test]
fn deleted_binary_is_fileless_exec_when_stale_binary_is_disabled() {
    let mut p = stale_tap(|r| r.stale_binary.enabled = false);
    let alerts = go_deleted(&mut p, 10, DELETED_BIN, Some([1; 32]));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "fileless_exec");
}

#[test]
fn foreign_deleted_binary_is_never_matched_against_the_host_manifest() {
    let mut p = stale_tap(|_| {});
    let TelemetryRecord::ProcessExec(mut e) = run(10, 1, 0, "prog", HOST_BIN, 5, true) else {
        unreachable!()
    };
    let r = ResolvedExe {
        path: DELETED_BIN.into(),
        ..resolved([1; 32], FileKind::Foreign, CONTAINER)
    };
    p.on_exec_resolved(&mut e, Some(r));
    let rules: Vec<_> = taken(&mut p).into_iter().map(|a| a.rule).collect();
    assert!(!rules.contains(&"stale_binary".to_string()), "{rules:?}");
    assert!(rules.contains(&"fileless_exec".to_string()), "{rules:?}");
}

#[test]
fn host_file_with_another_digest_is_a_hash_mismatch() {
    let mut p = container_tap(|_| {});
    let alerts = go_resolved(&mut p, 10, 5, resolved([2; 32], FileKind::Host, ""));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "hash_mismatch");
    assert!(p.take_container_notices().is_empty());
}

#[test]
fn foreign_image_file_is_medium_and_never_compared_with_the_manifest() {
    let mut p = container_tap(|_| {});
    let alerts = go_resolved(
        &mut p,
        10,
        5,
        resolved([2; 32], FileKind::Foreign, CONTAINER),
    );
    assert_eq!(alerts.len(), 1, "no hash_mismatch next to foreign_exec");
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity, a.pid),
        ("foreign_exec", Severity::Medium, Some(10))
    );
    assert_eq!(a.comm.as_deref(), Some("prog"));
    assert_eq!(
        details(a),
        [
            ("path", HOST_BIN),
            ("hash", util::hex_encode_32(&[2; 32]).as_str()),
            ("cgroup", CONTAINER),
            ("mntns", "4026532001"),
        ]
    );
}

#[test]
fn foreign_file_with_the_manifest_digest_still_is_not_a_host_file() {
    let mut p = container_tap(|_| {});
    let alerts = go_resolved(
        &mut p,
        10,
        5,
        resolved([1; 32], FileKind::Foreign, CONTAINER),
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "foreign_exec");
}

#[test]
fn dropped_file_is_high_and_has_no_allow_list() {
    let mut p = container_tap(|r| r.foreign_exec.allow = vec!["docker-*.scope".into()]);
    let alerts = go_resolved(
        &mut p,
        10,
        5,
        resolved([2; 32], FileKind::ForeignDropped, CONTAINER),
    );
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity),
        ("foreign_exec_dropped", Severity::High)
    );
    assert_eq!(a.detail("upperdir"), Some("/srv/overlay/c1/diff"));
    assert_eq!(a.detail("cgroup"), Some(CONTAINER));
}

#[test]
fn allow_globs_silence_only_foreign_exec_of_matching_containers() {
    let mut p = container_tap(|r| {
        r.foreign_exec.allow = vec!["libpod-*.scope".into(), "docker-0123abc?.scope".into()];
    });
    let image = |h| resolved(h, FileKind::Foreign, CONTAINER);
    assert!(go_resolved(&mut p, 10, 5, image([2; 32])).is_empty());
    let other = resolved([2; 32], FileKind::Foreign, "docker-ffff.scope");
    assert_eq!(go_resolved(&mut p, 11, 6, other).len(), 1);
}

#[test]
fn foreign_alerts_are_deduplicated_per_container_and_digest() {
    let mut p = container_tap(|_| {});
    let image = |h: u8, c: &str| resolved([h; 32], FileKind::Foreign, c);
    assert_eq!(go_resolved(&mut p, 10, 1_000, image(2, CONTAINER)).len(), 1);
    assert!(go_resolved(&mut p, 11, 1_000 + ALERT_DEDUP_NS - 1, image(2, CONTAINER)).is_empty());
    assert_eq!(
        go_resolved(&mut p, 12, 2_000, image(3, CONTAINER)).len(),
        1,
        "other digest"
    );
    assert_eq!(
        go_resolved(&mut p, 13, 2_000, image(2, "docker-other.scope")).len(),
        1,
        "other container"
    );
    assert_eq!(
        go_resolved(&mut p, 14, 1_000 + ALERT_DEDUP_NS, image(2, CONTAINER)).len(),
        1,
        "after the window"
    );
    // The dropped rule keeps its own window for the same container and digest.
    let dropped = resolved([2; 32], FileKind::ForeignDropped, CONTAINER);
    assert_eq!(
        go_resolved(&mut p, 15, 1_000 + ALERT_DEDUP_NS, dropped).len(),
        1
    );
}

#[test]
fn a_container_is_announced_once_and_only_when_a_foreign_rule_is_on() {
    let mut p = container_tap(|_| {});
    go_resolved(
        &mut p,
        10,
        1,
        resolved([2; 32], FileKind::Foreign, CONTAINER),
    );
    go_resolved(
        &mut p,
        11,
        2,
        resolved([3; 32], FileKind::ForeignDropped, CONTAINER),
    );
    go_resolved(
        &mut p,
        12,
        3,
        resolved([2; 32], FileKind::Foreign, "docker-ffff.scope"),
    );
    assert_eq!(
        p.take_container_notices(),
        [
            format!("container {CONTAINER}: executables not covered by a manifest"),
            "container docker-ffff.scope: executables not covered by a manifest".to_string(),
        ]
    );
    go_resolved(
        &mut p,
        13,
        4,
        resolved([9; 32], FileKind::Foreign, CONTAINER),
    );
    assert!(p.take_container_notices().is_empty());

    let mut off = container_tap(|r| {
        r.foreign_exec.enabled = false;
        r.foreign_exec_dropped.enabled = false;
    });
    assert!(go_resolved(
        &mut off,
        10,
        1,
        resolved([2; 32], FileKind::Foreign, CONTAINER)
    )
    .is_empty());
    assert!(off.take_container_notices().is_empty());
}

#[test]
fn allow_listed_containers_are_still_announced() {
    let mut p = container_tap(|r| r.foreign_exec.allow = vec!["docker-*".into()]);
    assert!(go_resolved(
        &mut p,
        10,
        1,
        resolved([2; 32], FileKind::Foreign, CONTAINER)
    )
    .is_empty());
    assert_eq!(p.take_container_notices().len(), 1);
}

#[test]
fn announced_container_ids_are_bounded_oldest_first() {
    let mut seen = SeenContainers::default();
    for i in 0..MAX_SEEN_CONTAINERS {
        assert!(seen.insert(&format!("c{i}")));
    }
    assert!(!seen.insert("c0"));
    assert!(seen.insert("fresh"), "evicts c0");
    assert_eq!(seen.ids.len(), MAX_SEEN_CONTAINERS);
    assert!(seen.insert("c0"), "the oldest was dropped");
    assert!(!seen.insert("fresh"));
}

const LAYER: &str = "/srv/overlay/l/abc/diff";

/// A container exec of `path` from `layer`, with the helper's digest `hash`.
fn layered(hash: u8, layer: &str, path: &str) -> ResolvedExe {
    let mut r = resolved([hash; 32], FileKind::Foreign, CONTAINER);
    r.path = path.into();
    r.origin.layer = layer.into();
    r
}

/// A processor with `image_mismatch` and the foreign rules on, `LAYER` audited with
/// `/usr/bin/true` (digest `[1; 32]`).
fn image_tap(image_enabled: bool) -> TapProcessor {
    container_tap(|r| {
        let text = LayerManifest::render(
            LAYER,
            Some("example.com/app:1"),
            "2026-01-02T03:04:05Z",
            &[("/usr/bin/true".to_string(), [1; 32])],
        );
        r.image_mismatch.enabled = image_enabled;
        r.image_mismatch
            .layers
            .insert(LAYER.to_string(), LayerManifest::parse(&text).unwrap());
    })
}

/// Runs a snapshot-free exec of `r.path`, returning the alerts.
fn go_layered(p: &mut TapProcessor, pid: u32, ts: u64, r: ResolvedExe) -> Vec<Alert> {
    let TelemetryRecord::ProcessExec(mut e) = run(pid, 1, 0, "prog", &r.path, ts, false) else {
        unreachable!()
    };
    p.on_exec_resolved(&mut e, Some(r));
    taken(p)
}

#[test]
fn an_exec_matching_its_audited_layer_raises_nothing_and_announces_no_container() {
    let mut p = image_tap(true);
    assert!(go_layered(&mut p, 10, 5, layered(1, LAYER, "/usr/bin/true")).is_empty());
    assert!(p.take_container_notices().is_empty());
}

#[test]
fn a_changed_digest_in_an_audited_layer_is_critical_image_mismatch_not_foreign_exec() {
    let mut p = image_tap(true);
    let alerts = go_layered(&mut p, 10, 5, layered(9, LAYER, "/usr/bin/true"));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(
        (a.rule.as_str(), a.severity),
        ("image_mismatch", Severity::Critical)
    );
    assert_eq!(
        a.summary,
        format!("container binary /usr/bin/true does not match the audited layer {LAYER}")
    );
    assert_eq!(a.detail("path"), Some("/usr/bin/true"));
    assert_eq!(
        a.detail("hash"),
        Some(util::hex_encode_32(&[9; 32]).as_str())
    );
    assert_eq!(
        a.detail("expected"),
        Some(util::hex_encode_32(&[1; 32]).as_str())
    );
    assert_eq!(a.detail("layer"), Some(LAYER));
    assert_eq!(a.detail("image"), Some("example.com/app:1"));
    assert_eq!(a.detail("cgroup"), Some(CONTAINER));
    assert_eq!(a.detail("mntns"), Some("4026532001"));
    assert!(p.take_container_notices().is_empty());
}

#[test]
fn an_unlisted_file_of_an_audited_layer_is_image_mismatch_without_expected() {
    let mut p = image_tap(true);
    let alerts = go_layered(&mut p, 10, 5, layered(1, LAYER, "/usr/bin/extra"));
    assert_eq!(alerts.len(), 1);
    let a = &alerts[0];
    assert_eq!(a.rule, "image_mismatch");
    assert_eq!(
        a.summary,
        format!("container binary /usr/bin/extra is not in the audited layer {LAYER}")
    );
    assert_eq!(a.detail("expected"), None);
}

#[test]
fn image_mismatch_is_deduplicated_per_container_digest_and_path() {
    let mut p = image_tap(true);
    let go = |p: &mut TapProcessor, pid, ts, path: &str| {
        go_layered(p, pid, ts, layered(9, LAYER, path)).len()
    };
    assert_eq!(go(&mut p, 10, 1_000, "/usr/bin/true"), 1);
    assert_eq!(
        go(&mut p, 11, 1_000 + ALERT_DEDUP_NS - 1, "/usr/bin/true"),
        0
    );
    assert_eq!(go(&mut p, 12, 2_000, "/usr/bin/other"), 1, "other path");
    assert_eq!(go(&mut p, 13, 1_000 + ALERT_DEDUP_NS, "/usr/bin/true"), 1);
}

#[test]
fn layers_without_a_manifest_or_an_unknown_layer_stay_foreign_exec() {
    let mut p = image_tap(true);
    let alerts = go_layered(
        &mut p,
        10,
        5,
        layered(1, "/srv/overlay/l/other/diff", "/usr/bin/true"),
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "foreign_exec");
    let alerts = go_layered(&mut p, 11, 6, layered(2, "", "/usr/bin/true"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(
        alerts[0].rule, "foreign_exec",
        "layer unknown to the helper"
    );
    assert_eq!(p.take_container_notices().len(), 1);
}

#[test]
fn dropped_files_are_never_matched_against_layer_manifests() {
    let mut p = image_tap(true);
    let mut r = layered(1, LAYER, "/usr/bin/true");
    r.origin.kind = FileKind::ForeignDropped;
    r.origin.upperdir = "/srv/overlay/c1/diff".into();
    let alerts = go_layered(&mut p, 10, 5, r);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "foreign_exec_dropped");
}

#[test]
fn a_disabled_image_rule_leaves_foreign_exec_as_it_was() {
    let mut p = image_tap(false);
    let alerts = go_layered(&mut p, 10, 5, layered(1, LAYER, "/usr/bin/true"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "foreign_exec");
    assert_eq!(p.take_container_notices().len(), 1);
}

/// An exec the probe flagged unlinked, with the dentry name it read.
fn unlinked_run(pid: u32, filename: &str, exe_name: &str) -> TelemetryRecord {
    let mut rec = run(pid, 1, 0, "evil", filename, 5, false);
    if let TelemetryRecord::ProcessExec(e) = &mut rec {
        e.unlinked = true;
        e.exe_name = exe_name.into();
    }
    rec
}

fn logged_exe_path(rec: &TelemetryRecord) -> Option<&str> {
    match rec {
        TelemetryRecord::ProcessExec(e) => e.exe_path.as_deref(),
        _ => unreachable!(),
    }
}

#[test]
fn unlinked_exec_is_fileless_without_the_helper_and_names_the_memfd() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    let mut rec = unlinked_run(10, "/dev/fd/3", "memfd:evil");
    p.process(&mut rec);
    assert_eq!(logged_exe_path(&rec), Some("/memfd:evil (deleted)"));
    let alerts = taken(&mut p);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "fileless_exec");
    assert_eq!(alerts[0].detail("path"), Some("/memfd:evil (deleted)"));
    assert_eq!(
        alerts[0].summary,
        "process evil runs from a fileless or deleted binary /memfd:evil (deleted)"
    );
}

#[test]
fn unlinked_exec_path_form_depends_on_how_it_was_executed() {
    for (filename, name, want) in [
        ("/tmp/payload", "payload", "/tmp/payload (deleted)"),
        ("/dev/fd/3", "payload", "/dev/fd/3 (deleted, payload)"),
        (
            "/proc/self/fd/7",
            "payload",
            "/proc/self/fd/7 (deleted, payload)",
        ),
        ("/proc/123/fd/7", "", "/proc/123/fd/7 (deleted)"),
        ("/dev/fd/3", "memfd:a b", "/memfd:a b (deleted)"),
    ] {
        let mut p = tap(|r| r.fileless_exec.enabled = true);
        let mut rec = unlinked_run(10, filename, name);
        p.process(&mut rec);
        assert_eq!(logged_exe_path(&rec), Some(want), "{filename} {name}");
        let alerts = taken(&mut p);
        assert_eq!(alerts.len(), 1, "{filename} {name}");
        assert_eq!(alerts[0].detail("path"), Some(want));
    }
}

#[test]
fn unlinked_exec_keeps_the_helpers_path_when_it_resolved() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    let TelemetryRecord::ProcessExec(mut e) = unlinked_run(10, "/dev/fd/3", "memfd:evil") else {
        unreachable!()
    };
    let r = ResolvedExe {
        path: "/memfd:resolved (deleted)".into(),
        ..resolved([9; 32], FileKind::Host, "")
    };
    p.on_exec_resolved(&mut e, Some(r));
    assert_eq!(e.exe_path.as_deref(), Some("/memfd:resolved (deleted)"));
    let alerts = taken(&mut p);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].detail("path"), Some("/memfd:resolved (deleted)"));
}

#[test]
fn descriptor_exec_without_the_unlinked_flag_is_not_fileless() {
    let mut p = tap(|r| r.fileless_exec.enabled = true);
    let mut rec = run(10, 1, 0, "prog", "/dev/fd/3", 5, false);
    p.process(&mut rec);
    assert_eq!(logged_exe_path(&rec), None);
    assert!(taken(&mut p).is_empty(), "no guess from the filename");
}
