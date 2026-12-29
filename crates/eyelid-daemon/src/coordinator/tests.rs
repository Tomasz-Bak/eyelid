use std::fs::File;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;

use eyelid_common::events::{ProcessEvent, ProcessExitEvent, SocketEvent};
use eyelid_common::{proto, Severity};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{Frame, StreamDecoder};
use eyelid_logfmt::reader::{FrameReader, Item};
use eyelid_logfmt::segment::segment_name;

use super::stream::SegmentSource;
use super::*;
use crate::config::DevicesConfig;
use crate::devices::NoPrivReader;
use crate::log_keeper::Opened;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique scratch directory (canonical, so manifest paths equal their canonical form), removed
/// on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "eyelid-coord-{name}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir.canonicalize().unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `body` to `name` and returns its path.
    fn file(&self, name: &str, body: &str) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, body).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A source that never delivers a segment; the tests never rotate.
struct NoSource;

impl SegmentSource for NoSource {
    fn open(&mut self, _reason: OpenReason) -> Result<Opened, KeeperError> {
        Err(KeeperError::Lost)
    }

    fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
        None
    }
}

/// Unsealed binary stream writing segment 1 into `<scratch>/log`; returns the stream and the
/// segment's path.
fn binary_stream(scratch: &Scratch) -> (Stream, PathBuf) {
    let logs = scratch.path("log");
    std::fs::create_dir_all(&logs).unwrap();
    let segment = logs.join(segment_name(1));
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create_new(true)
        .open(&segment)
        .unwrap();
    let opened = Opened {
        file,
        segment: 1,
        prev: None,
        prev_unreadable: false,
        retired: Vec::new(),
        notices: Vec::new(),
    };
    let started = Stream::binary_segments(
        None,
        0,
        opened,
        Box::new(NoSource),
        logs,
        u64::MAX,
        Duration::from_secs(3600),
        eyelid_logfmt::notice::NoticePolicy::default(),
    );
    (started.stream, segment)
}

/// Every frame of one unsealed segment, without the leading `SegmentStart`.
fn frames_of(segment: &Path) -> Vec<Frame> {
    let mut frames: Vec<Frame> =
        FrameReader::from_decoder(File::open(segment).unwrap(), StreamDecoder::new())
            .map(|item| match item.unwrap() {
                Item::Frame(f) => f,
                Item::Anomaly(a) => panic!("anomaly {a:?}"),
            })
            .collect();
    assert!(matches!(frames.remove(0).body, Body::SegmentStart(_)));
    frames
}

fn alerts(frames: &[Frame]) -> Vec<&eyelid_common::Alert> {
    let found: Vec<&eyelid_common::Alert> = frames
        .iter()
        .filter_map(|f| match &f.body {
            Body::Alert(a) => Some(a),
            _ => None,
        })
        .collect();
    for a in &found {
        assert_eq!(
            a.duplicate_detail_key(),
            None,
            "rule '{}' emits a duplicate detail key",
            a.rule
        );
    }
    found
}

fn notices(frames: &[Frame]) -> Vec<&str> {
    frames
        .iter()
        .filter_map(|f| match &f.body {
            Body::Notice(n) => Some(n.message.as_str()),
            _ => None,
        })
        .collect()
}

fn reloads(frames: &[Frame]) -> Vec<(&str, u32, &str)> {
    frames
        .iter()
        .filter_map(|f| match &f.body {
            Body::Reload(r) => Some((r.target.as_str(), r.rules, r.path.as_str())),
            _ => None,
        })
        .collect()
}

fn records(frames: &[Frame]) -> Vec<&TelemetryRecord> {
    frames
        .iter()
        .filter_map(|f| match &f.body {
            Body::Record(r) => Some(r),
            _ => None,
        })
        .collect()
}

/// Config that needs no root and no kernel: no capture, no taps, no log directory.
fn quiet_config(rules: Option<&Path>, whitelist: Option<&Path>) -> DaemonConfig {
    let mut config = DaemonConfig {
        format: OutputFormat::Ansi,
        observe: false,
        bpf: false,
        rules_path: rules.map(Path::to_path_buf),
        devices: DevicesConfig {
            monitor: false,
            ..DevicesConfig::default()
        },
        ..DaemonConfig::default()
    };
    config.whitelist_path = whitelist.map(Path::to_path_buf);
    config
}

/// A package database root that does not exist: annotated manifest changes cannot be
/// re-verified there, whatever the host runs.
fn no_pkgdb_root() -> PathBuf {
    std::env::temp_dir().join("eyelid-coord-no-such-pkgdb-root")
}

fn coordinator(rules: Option<&Path>, whitelist: Option<&Path>) -> Coordinator {
    let mut c = Coordinator::new(quiet_config(rules, whitelist))
        .expect("coordinator starts without privileges");
    c.pkg_root = no_pkgdb_root();
    c
}

fn processor(c: &Coordinator) -> TapProcessor {
    TapProcessor::new(
        Arc::clone(&c.socket_table),
        Arc::clone(&c.domain_cache),
        Arc::clone(&c.whitelist),
        16,
    )
    .with_rules(Arc::clone(&c.rules))
}

fn exec(pid: u32, filename: &Path, timestamp_ns: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: "tool".to_owned(),
        filename: filename.to_string_lossy().into_owned(),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns,
    })
}

fn exit(pid: u32, timestamp_ns: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExit(ProcessExitEvent::new(pid, 0, timestamp_ns))
}

const SEC: u64 = 1_000_000_000;
/// The mismatch dedup window.
const DEDUP: u64 = 600 * SEC;

fn hex(byte: &str) -> String {
    byte.repeat(32)
}

// BLAKE3 digests of the fixture file contents, computed once with `rhash --blake3` over the
// exact bytes (no trailing newline) of "payload-A", "listed-bin" and "payload-B".
const PAYLOAD_A_B3: &str = "abc8d2be4d159a7281dac150d94abfe0d57899e783d664a0657167280784fd09";
const LISTED_BIN_B3: &str = "3e35ff662f528beb7648282cfb67e93b4b40d13d052c9f962f0d1b0ac11b6cee";
const PAYLOAD_B_B3: &str = "756d22868f31005e8b9b1c7e04c290715fbc485d3fd4fb287f50ede3b52d99e0";

/// `rules.toml` pointing at `manifest`.
fn rules_toml(scratch: &Scratch, manifest: &Path) -> PathBuf {
    scratch.file(
        "rules.toml",
        &format!("[hash_mismatch]\nmanifest = \"{}\"\n", manifest.display()),
    )
}

#[test]
fn build_ruleset_needs_a_usable_manifest_only_when_enabled() {
    let dir = Scratch::new("rules");
    let manifest = dir.path("manifest.b3");
    let cfg = RulesConfig::parse(&format!(
        "[hash_mismatch]\nseverity = \"high\"\nmanifest = \"{}\"\n",
        manifest.display()
    ))
    .unwrap();
    assert!(build_ruleset(&cfg)
        .unwrap_err()
        .contains("cannot read manifest"));
    std::fs::write(&manifest, "# nothing\n").unwrap();
    assert!(build_ruleset(&cfg)
        .unwrap_err()
        .contains("no '<blake3-hash>"));
    std::fs::write(&manifest, format!("{}  /bin/sh\n", "ab".repeat(32))).unwrap();
    let built = build_ruleset(&cfg).unwrap();
    assert_eq!(built.ruleset.enabled_count(), 1);
    assert_eq!(
        built.ruleset.hash_mismatch.severity,
        eyelid_common::Severity::High
    );
    let loaded = built.manifest.expect("manifest loaded");
    assert_eq!((loaded.path, loaded.entries), (manifest.clone(), 1));
    let off = RulesConfig::parse("[hash_mismatch]\nenabled = false\nmanifest = \"/nonexistent\"\n")
        .unwrap();
    assert_eq!(build_ruleset(&off).unwrap().ruleset.enabled_count(), 0);
}

#[test]
fn seal_key_held_by_another_daemon_disables_sealing_with_a_fixed_notice() {
    let dir = Scratch::new("lock");
    let path = dir.path("seal.key");
    let seed = eyelid_logfmt::seal::Seed::from_hex(&"cd".repeat(32)).unwrap();
    let _held = SealStore::create_for_test(&path, &seed, 900, 0);
    let err = SealStore::open(&path).err().expect("the key is locked");
    let want = "log sealing disabled: seal key in use by another eyelidd";
    assert_eq!(seal_open_notice(&path, &err, true), want);
    assert_eq!(seal_open_notice(&path, &err, false), want);
}

#[test]
fn unprivileged_seal_open_failure_keeps_the_plan_wording() {
    let err = io::Error::from_raw_os_error(libc::EACCES);
    let path = Path::new("/var/lib/eyelid/seal.key");
    assert_eq!(
        seal_open_notice(path, &err, false),
        format!(
            "log sealing disabled: cannot open seal key at /var/lib/eyelid/seal.key: {err} (run eyelid-log setup-keys)"
        )
    );
    assert_eq!(
        seal_open_notice(path, &err, true),
        format!("log sealing disabled: {err}")
    );
}

#[test]
fn manifest_mismatch_alert_follows_the_exec_record() {
    let s = Scratch::new("alert");
    let bin = s.file("tool", "payload-A");
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  {}\n", hex("ab"), bin.display()),
    );
    let c = coordinator(Some(&rules_toml(&s, &manifest)), None);
    let actual = PAYLOAD_A_B3;
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);

    handle_tap_record(&mut p, &stream, exec(42, &bin, 5 * SEC));

    let frames = frames_of(&segment);
    assert!(
        matches!(&frames[0].body, Body::Record(TelemetryRecord::ProcessExec(e)) if e.pid == 42)
    );
    let found = alerts(&frames);
    assert_eq!(frames.len(), 2, "record then alert: {frames:?}");
    assert_eq!(found.len(), 1);
    let a = found[0];
    assert_eq!(a.rule, "hash_mismatch");
    assert_eq!(a.severity, Severity::Critical);
    assert_eq!(
        (a.pid, a.comm.as_deref(), a.timestamp_ns),
        (Some(42), Some("tool"), 5 * SEC)
    );
    assert_eq!(
        a.summary,
        format!("binary {} does not match the manifest", bin.display())
    );
    let details: Vec<(&str, &str)> = a
        .details
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let path = bin.to_string_lossy();
    assert_eq!(
        details,
        [
            ("path", &*path),
            ("expected", &*hex("ab")),
            ("actual", actual),
            ("uid", "1000"),
            ("ppid", "1"),
        ]
    );
}

#[test]
fn matching_and_unlisted_binaries_raise_no_alert() {
    let s = Scratch::new("quiet");
    let listed = s.file("listed", "listed-bin");
    let unlisted = s.file("unlisted", "other-bin");
    let manifest_path = s.path("manifest.b3");
    std::fs::write(
        &manifest_path,
        format!("{LISTED_BIN_B3}  {}\n", listed.display()),
    )
    .unwrap();
    let c = coordinator(Some(&rules_toml(&s, &manifest_path)), None);
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);

    handle_tap_record(&mut p, &stream, exec(1, &listed, SEC));
    handle_tap_record(&mut p, &stream, exec(2, &unlisted, 2 * SEC));
    // A binary that cannot be hashed at all (gone, or a pseudo-path) cannot mismatch either.
    handle_tap_record(&mut p, &stream, exec(3, &s.path("gone"), 3 * SEC));
    handle_tap_record(
        &mut p,
        &stream,
        exec(4, Path::new("/proc/self/fd/3"), 4 * SEC),
    );

    let frames = frames_of(&segment);
    assert!(alerts(&frames).is_empty(), "{frames:?}");
    assert_eq!(records(&frames).len(), 4, "every exec is still recorded");
}

#[test]
fn the_same_mismatch_is_alerted_once_per_window() {
    let s = Scratch::new("dedup");
    let bin = s.file("tool", "payload-A");
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  {}\n", hex("cd"), bin.display()),
    );
    let c = coordinator(Some(&rules_toml(&s, &manifest)), None);
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);
    let t0 = 10 * SEC;

    handle_tap_record(&mut p, &stream, exec(1, &bin, t0));
    handle_tap_record(&mut p, &stream, exec(2, &bin, t0 + DEDUP - 1));
    handle_tap_record(&mut p, &stream, exec(3, &bin, t0 + DEDUP));

    let frames = frames_of(&segment);
    let found = alerts(&frames);
    assert_eq!(
        found.len(),
        2,
        "suppressed one nanosecond before the window ends, reported at its end"
    );
    assert_eq!(found[0].pid, Some(1));
    assert_eq!(found[1].pid, Some(3));
    assert_eq!(
        records(&frames).len(),
        3,
        "dedup only affects alerts, never the records"
    );
}

#[test]
fn whitelisted_binary_is_hidden_but_a_mismatch_still_alerts() {
    let s = Scratch::new("whitelisted");
    let bin = s.file("tool", "payload-A");
    let whitelist = s.file("whitelist", &format!("{PAYLOAD_A_B3}  {}\n", bin.display()));
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  {}\n", hex("ee"), bin.display()),
    );
    let c = coordinator(Some(&rules_toml(&s, &manifest)), Some(&whitelist));
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);

    handle_tap_record(&mut p, &stream, exec(7, &bin, SEC));
    handle_tap_record(&mut p, &stream, exit(7, 2 * SEC));

    let frames = frames_of(&segment);
    assert!(
        records(&frames).is_empty(),
        "trusted exec and its exit are suppressed: {frames:?}"
    );
    assert_eq!(alerts(&frames).len(), 1);
}

#[test]
fn processor_notices_and_derived_records_are_forwarded() {
    let s = Scratch::new("derived");
    let c = coordinator(None, None);
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);
    let dot = TelemetryRecord::SocketState(SocketEvent {
        pid: 0,
        protocol: proto::IPPROTO_TCP,
        family: 2,
        saddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        daddr: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
        sport: 40_000,
        dport: 853,
        old_state: proto::TCP_SYN_SENT,
        new_state: proto::TCP_ESTABLISHED,
        timestamp_ns: SEC,
        remote_domain: None,
    });

    handle_tap_record(&mut p, &stream, dot);

    let frames = frames_of(&segment);
    let kinds: Vec<&str> = records(&frames)
        .iter()
        .map(|r| match r {
            TelemetryRecord::SocketState(_) => "socket",
            TelemetryRecord::EncryptedDns(_) => "encrypted_dns",
            _ => "other",
        })
        .collect();
    assert_eq!(
        kinds,
        ["socket", "encrypted_dns"],
        "the record, then what was derived from it"
    );
}

#[test]
fn reload_swaps_the_rules_a_running_processor_uses() {
    let s = Scratch::new("reload");
    let bin = s.file("tool", "payload-A");
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  {}\n", hex("ab"), bin.display()),
    );
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let actual = PAYLOAD_A_B3;
    let (stream, segment) = binary_stream(&s);
    let mut p = processor(&c);

    handle_tap_record(&mut p, &stream, exec(1, &bin, SEC));
    std::fs::write(
        &manifest,
        format!(
            "{actual}  {}\n# second entry\n{}  /usr/bin/other\n",
            bin.display(),
            hex("12")
        ),
    )
    .unwrap();
    c.reload(&stream);
    handle_tap_record(&mut p, &stream, exec(2, &bin, SEC + 2 * DEDUP));

    let frames = frames_of(&segment);
    // The hand-edited manifest raises its own change alert; the binary itself matches now.
    let found = alerts(&frames);
    assert_eq!(found.len(), 3, "{found:?}");
    assert_eq!(
        found.iter().filter(|a| a.rule == "hash_mismatch").count(),
        1,
        "only the first exec mismatched"
    );
    assert_eq!(
        found.iter().filter(|a| a.rule == "manifest_change").count(),
        2,
        "the digest edit and the added entry"
    );
    assert_eq!(
        reloads(&frames),
        [
            ("rules", 1, rules.to_str().unwrap()),
            ("manifest", 2, manifest.to_str().unwrap()),
        ]
    );
    assert_eq!(c.rules.read().hash_mismatch.manifest.len(), 2);
}

#[test]
fn reload_that_cannot_build_the_rules_keeps_the_previous_ones() {
    let s = Scratch::new("reload-broken");
    let bin = s.file("tool", "payload-A");
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  {}\n", hex("ab"), bin.display()),
    );
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);
    let retained = |c: &Coordinator| {
        let r = c.rules.read();
        r.hash_mismatch.enabled && r.hash_mismatch.manifest.len() == 1
    };
    assert!(retained(&c));

    // Typo in the rules file.
    std::fs::write(&rules, "[hash_mismach]\n").unwrap();
    c.reload(&stream);
    assert!(retained(&c));
    // Manifest without a single valid line.
    rules_toml(&s, &manifest);
    std::fs::write(&manifest, "# emptied\n").unwrap();
    c.reload(&stream);
    assert!(retained(&c));
    // Manifest gone.
    std::fs::remove_file(&manifest).unwrap();
    c.reload(&stream);
    assert!(retained(&c));
    // Rules file gone.
    std::fs::remove_file(&rules).unwrap();
    c.reload(&stream);
    assert!(retained(&c));

    let frames = frames_of(&segment);
    assert!(
        reloads(&frames).is_empty(),
        "a failed reload reports no success: {frames:?}"
    );
    let messages = notices(&frames);
    assert_eq!(messages.len(), 4);
    for (message, want) in messages.iter().zip([
        "invalid rules file",
        "has no '<blake3-hash>",
        "cannot read manifest",
        "cannot read rules file",
    ]) {
        assert!(message.starts_with("rules reload failed: "), "{message}");
        assert!(message.contains(want), "{message}");
        assert!(message.ends_with("; previous rules retained"), "{message}");
    }
    // The retained rules still detect.
    let bin_alert = {
        let mut p = processor(&c);
        handle_tap_record(&mut p, &stream, exec(1, &bin, SEC));
        alerts(&frames_of(&segment)).len()
    };
    assert_eq!(bin_alert, 1);
}

#[test]
fn reload_without_a_rules_path_reports_nothing_for_rules() {
    let s = Scratch::new("reload-norules");
    let c = coordinator(None, None);
    let (stream, segment) = binary_stream(&s);
    c.reload(&stream);
    assert!(frames_of(&segment).is_empty());
}

#[test]
fn reload_rereads_the_whitelist_and_keeps_it_when_unreadable() {
    let s = Scratch::new("reload-wl");
    let bin = s.file("tool", "payload-A");
    let other = s.file("other", "payload-B");
    let (h_bin, h_other) = (PAYLOAD_A_B3, PAYLOAD_B_B3);
    let whitelist = s.file("whitelist", &format!("{h_bin}  {}\n", bin.display()));
    let c = coordinator(None, Some(&whitelist));
    let (stream, segment) = binary_stream(&s);
    let trusted = |c: &Coordinator, path: &Path, hash: &str| {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap();
        }
        c.whitelist.is_trusted(&path.to_string_lossy(), &bytes)
    };
    assert!(trusted(&c, &bin, h_bin));
    assert!(!trusted(&c, &other, h_other));

    std::fs::write(
        &whitelist,
        format!(
            "{h_bin}  {}\n{h_other}  {}\n",
            bin.display(),
            other.display()
        ),
    )
    .unwrap();
    c.reload(&stream);
    assert!(trusted(&c, &other, h_other));

    std::fs::remove_file(&whitelist).unwrap();
    c.reload(&stream);
    assert!(
        trusted(&c, &bin, h_bin),
        "an unreadable file keeps the loaded whitelist"
    );

    let frames = frames_of(&segment);
    assert_eq!(
        reloads(&frames),
        [("whitelist", 2, whitelist.to_str().unwrap())]
    );
}

#[test]
fn startup_without_rules_path_has_every_rule_disabled() {
    let c = coordinator(None, None);
    assert_eq!(c.rules.read().enabled_count(), 0);
    assert!(c.startup_notices.is_empty());
    assert!(
        c.taps.is_none() && c.exe_helper.is_none() && c.keeper.is_none() && c.capture.is_none()
    );
}

#[test]
fn startup_refuses_a_missing_or_malformed_rules_file() {
    let s = Scratch::new("startup-rules");
    let err = Coordinator::new(quiet_config(Some(&s.path("missing.toml")), None))
        .err()
        .expect("missing file");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("cannot read rules file"), "{err}");
    let bad = s.file("bad.toml", "[hash_mismatch]\nseverity = \"urgent\"\n");
    let err = Coordinator::new(quiet_config(Some(&bad), None))
        .err()
        .expect("bad severity");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("invalid rules file"), "{err}");
}

#[test]
fn startup_with_an_unusable_manifest_disables_only_that_rule_and_says_so() {
    let s = Scratch::new("startup-manifest");
    let rules = s.file(
        "rules.toml",
        &format!(
            "[hash_mismatch]\nseverity = \"low\"\nmanifest = \"{}\"\n",
            s.path("none.b3").display()
        ),
    );
    let c = coordinator(Some(&rules), None);
    assert_eq!(c.startup_notices.len(), 1);
    assert!(
        c.startup_notices[0]
            .1
            .starts_with("hash_mismatch rule disabled: cannot read manifest"),
        "{:?}",
        c.startup_notices
    );
    let r = c.rules.read();
    assert!(!r.hash_mismatch.enabled);
    assert_eq!(
        r.hash_mismatch.severity,
        Severity::Low,
        "the configured severity survives for a later reload"
    );
    drop(r);

    // An empty manifest gets the same treatment.
    let manifest = s.file("empty.b3", "\n");
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    assert!(
        c.startup_notices[0].1.contains("has no '<blake3-hash>"),
        "{:?}",
        c.startup_notices
    );
    // ...and a reload that now finds a good manifest enables the rule.
    std::fs::write(&manifest, format!("{}  /bin/sh\n", hex("ab"))).unwrap();
    let (stream, _segment) = binary_stream(&s);
    c.reload(&stream);
    assert!(c.rules.read().hash_mismatch.enabled);
}

#[test]
fn load_whitelist_tolerates_a_missing_or_useless_file() {
    let s = Scratch::new("load-wl");
    let mut config = quiet_config(None, None);
    assert!(load_whitelist(&config).is_empty());
    config.whitelist_path = Some(s.path("absent"));
    assert!(load_whitelist(&config).is_empty());
    config.whitelist_path = Some(s.file("junk", "not a checksum line\n# comment\n"));
    assert!(load_whitelist(&config).is_empty());
    config.whitelist_path = Some(s.file(
        "ok",
        &format!(
            "{}  /nonexistent/a\n{}  /nonexistent/b\n",
            hex("01"),
            hex("02")
        ),
    ));
    let wl = load_whitelist(&config);
    assert!(wl.is_trusted("/nonexistent/a", &[0x01; 32]));
    assert!(wl.is_trusted("/nonexistent/b", &[0x02; 32]));
    assert!(!wl.is_trusted("/nonexistent/a", &[0x02; 32]));
    assert!(!wl.is_trusted("/nonexistent/b", &[0x01; 32]));
}

#[test]
fn stale_sockets_are_evicted_by_age_only() {
    let socket = |sport, updated_ns| SocketEvent {
        pid: 9,
        protocol: proto::IPPROTO_TCP,
        family: 2,
        saddr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        daddr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        sport,
        dport: 80,
        old_state: proto::TCP_SYN_SENT,
        new_state: proto::TCP_ESTABLISHED,
        timestamp_ns: updated_ns,
        remote_domain: None,
    };
    let c = coordinator(None, None);
    let now = eyelid_common::util::now_epoch_ns();
    c.socket_table.insert(&socket(1000, 1), None);
    c.socket_table.insert(&socket(1001, now), None);
    c.evict_stale_sockets();
    assert!(c
        .socket_table
        .get(proto::IPPROTO_TCP, proto::AF_INET, 1000)
        .is_none());
    assert!(c
        .socket_table
        .get(proto::IPPROTO_TCP, proto::AF_INET, 1001)
        .is_some());

    // A timeout longer than the clock has run evicts nothing instead of underflowing.
    let mut config = quiet_config(None, None);
    config.stale_socket_timeout_secs = u64::MAX;
    let c = Coordinator::new(config).ok().unwrap();
    c.socket_table.insert(&socket(1002, 1), None);
    c.evict_stale_sockets();
    assert!(c
        .socket_table
        .get(proto::IPPROTO_TCP, proto::AF_INET, 1002)
        .is_some());
}

#[test]
fn keeper_errors_name_the_directory_and_the_cause() {
    let dir = Path::new("/var/log/eyelid");
    let msg = |e| keeper_error(dir, e).to_string();
    assert_eq!(
        msg(KeeperError::Refused("policy".into())),
        "cannot open a log segment in '/var/log/eyelid': refused: policy"
    );
    assert_eq!(
        msg(KeeperError::Timeout),
        "cannot open a log segment in '/var/log/eyelid': timed out"
    );
    assert_eq!(
        msg(KeeperError::Lost),
        "cannot open a log segment in '/var/log/eyelid': log keeper lost"
    );
    assert_eq!(
        msg(KeeperError::Failed(io::Error::from_raw_os_error(
            libc::ENOSPC
        ))),
        format!(
            "cannot open a log segment in '/var/log/eyelid': {}",
            io::Error::from_raw_os_error(libc::ENOSPC)
        )
    );
}

#[test]
fn log_services_depend_on_format_and_directory() {
    let s = Scratch::new("services");
    let mut notices = Vec::new();
    let mut config = quiet_config(None, None);

    // ANSI output has no log files and says nothing.
    let (keeper, tap, store) = open_log_services(&config, &mut notices).ok().unwrap();
    assert!(keeper.is_none() && tap.is_none() && store.is_none());
    assert!(notices.is_empty());

    // Binary to stdout is never sealed.
    config.format = OutputFormat::Binary;
    config.log.dir = None;
    let (keeper, tap, store) = open_log_services(&config, &mut notices).ok().unwrap();
    assert!(keeper.is_none() && tap.is_none() && store.is_none());
    assert_eq!(
        notices,
        [(
            NoticeCategory::Seal,
            "log sealing disabled: stdout mode".to_owned()
        )]
    );

    // A log directory that cannot be opened stops startup, before anything is forked.
    config.log.dir = Some(s.path("missing"));
    let err = open_log_services(&config, &mut notices)
        .err()
        .expect("missing directory");
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    assert!(
        err.to_string().starts_with("cannot open the log directory"),
        "{err}"
    );
    let plain_file = s.file("file", "x");
    config.log.dir = Some(plain_file);
    let err = open_log_services(&config, &mut notices)
        .err()
        .expect("not a directory");
    assert!(
        err.to_string().starts_with("cannot open the log directory"),
        "{err}"
    );
    std::fs::create_dir(s.path("real")).unwrap();
    std::os::unix::fs::symlink(s.path("real"), s.path("link")).unwrap();
    config.log.dir = Some(s.path("link"));
    let err = open_log_services(&config, &mut notices)
        .err()
        .expect("symlinked directory");
    assert!(
        err.to_string().starts_with("cannot open the log directory"),
        "{err}"
    );
}

#[test]
fn seal_store_states_become_notices_or_startup_errors() {
    let s = Scratch::new("seal");
    let mut notices = Vec::new();
    let mut config = quiet_config(None, None);

    config.seal_key = s.path("absent.key");
    assert!(open_seal_store(&config, &mut notices).unwrap().is_none());
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0]
            .1
            .starts_with("log sealing disabled: no seal key at "),
        "{notices:?}"
    );
    assert!(
        notices[0].1.ends_with("(run eyelid-log setup-keys)"),
        "{notices:?}"
    );

    // A file that is not a seal state only turns sealing off.
    notices.clear();
    let junk = s.path("junk.key");
    std::fs::write(&junk, vec![7u8; 64]).unwrap();
    std::fs::set_permissions(&junk, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    config.seal_key = junk;
    assert!(open_seal_store(&config, &mut notices).unwrap().is_none());
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0].1.starts_with("log sealing disabled: "),
        "{notices:?}"
    );

    // A usable key is returned, unless the heartbeat cannot keep up with its epoch.
    notices.clear();
    let key = s.path("good.key");
    let seed = eyelid_logfmt::seal::Seed::from_hex(&"cd".repeat(32)).unwrap();
    drop(SealStore::create_for_test(&key, &seed, 900, 0));
    config.seal_key = key;
    config.heartbeat_secs = 60;
    let store = open_seal_store(&config, &mut notices)
        .unwrap()
        .expect("key opens");
    assert_eq!(store.epoch_len_s(), 900);
    drop(store);
    assert!(notices.is_empty());
    for heartbeat in [0, 901] {
        config.heartbeat_secs = heartbeat;
        let err = open_seal_store(&config, &mut notices)
            .err()
            .expect("sealing needs a working heartbeat");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("daemon.heartbeat_secs"), "{err}");
    }
}

#[test]
fn taps_are_refused_without_root() {
    let mut notices = Vec::new();
    let err = load_taps_as(&quiet_config(None, None), &mut notices, false)
        .err()
        .expect("not root");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("--no-bpf"), "{err}");
}

#[test]
#[ignore = "requires running as non-root"]
fn bpf_config_is_refused_by_new_without_root() {
    let mut config = quiet_config(None, None);
    config.bpf = true;
    let err = Coordinator::new(config).err().expect("bpf needs root");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn build_ruleset_fills_every_rule_from_the_config() {
    let s = Scratch::new("build-all");
    let blocklist = s.file("blocklist.txt", "evil.example\n");
    let cfg = RulesConfig::parse(&format!(
        "[fileless_exec]\nseverity = \"high\"\n\
         [stale_binary]\nseverity = \"medium\"\n\
         [writable_dir_exec]\ndirs = \"/srv/up\"\nallow_paths = \"/srv/up/ok\"\nallow_parents = \"make\"\n\
         [service_shell]\nshells = \"sh\"\nservices = \"nginx\"\n\
         [privilege_change]\nallow_parents = \"sudo\"\n\
         [shell_connect]\ncomms = \"bash\"\nports = \"4444\"\nignore_loopback = false\n\
         [new_listener]\nenabled = false\nallow_ports = \"22\"\nallow_comms = \"sshd\"\nseverity = \"low\"\n\
         [dns_blocklist]\nblocklist = \"{}\"\nseverity = \"critical\"\n\
         [dns_conflicting_response]\nseverity = \"high\"\n\
         [dns_unlisted_resolver]\nallow = \"100.64.0.0/10\"\nresolv_conf = \"/srv/resolv.conf\"\nignore_loopback = false\n\
         [foreign_exec]\nseverity = \"low\"\nallow = \"docker-*.scope\"\n\
         [foreign_exec_dropped]\nseverity = \"critical\"\n\
         [image_mismatch]\nseverity = \"high\"\nimage_manifests = \"{}\"\n\
         [dns_resolver_change]\nenabled = false\nseverity = \"low\"\n\
         allowed_severity = \"medium\"\nwriters = \"/usr/bin/perl\"\nwriter_severity = \"critical\"\n",
        blocklist.display(),
        s.path("images").display()
    ))
    .unwrap();
    let rs = build_ruleset(&cfg).unwrap().ruleset;
    assert_eq!(
        rs.enabled_count(),
        12,
        "hash_mismatch absent, new_listener and dns_resolver_change disabled"
    );
    assert!(rs.stale_binary.enabled);
    assert_eq!(rs.stale_binary.severity, eyelid_common::Severity::Medium);
    assert!(rs.foreign_exec.enabled && rs.foreign_exec_dropped.enabled);
    assert_eq!(rs.foreign_exec.severity, eyelid_common::Severity::Low);
    assert_eq!(rs.foreign_exec.allow, ["docker-*.scope"]);
    assert_eq!(
        rs.foreign_exec_dropped.severity,
        eyelid_common::Severity::Critical
    );
    assert!(rs.image_mismatch.enabled && rs.image_mismatch.layers.is_empty());
    assert_eq!(rs.image_mismatch.severity, eyelid_common::Severity::High);
    assert!(rs.dns_conflicting_response.enabled);
    assert_eq!(
        rs.dns_conflicting_response.severity,
        eyelid_common::Severity::High
    );
    assert!(rs.dns_unlisted_resolver.enabled && !rs.dns_unlisted_resolver.ignore_loopback);
    assert_eq!(
        rs.dns_resolvers.resolv_conf,
        [PathBuf::from("/srv/resolv.conf")]
    );
    assert!(rs.dns_resolvers.allowed("100.100.0.1".parse().unwrap()));
    assert!(!rs.dns_resolvers.allowed("8.8.8.8".parse().unwrap()));
    assert!(!rs.dns_resolver_change.enabled);
    assert_eq!(
        rs.dns_resolver_change.severity,
        eyelid_common::Severity::Low
    );
    assert_eq!(
        rs.dns_resolver_change.allowed_severity,
        eyelid_common::Severity::Medium
    );
    assert_eq!(rs.dns_resolver_change.writers, ["/usr/bin/perl"]);
    assert_eq!(
        rs.dns_resolver_change.writer_severity,
        eyelid_common::Severity::Critical
    );
    assert!(!rs.hash_mismatch.enabled && !rs.new_listener.enabled);
    assert!(rs.fileless_exec.enabled);
    assert_eq!(rs.fileless_exec.severity, eyelid_common::Severity::High);
    assert_eq!(rs.writable_dir_exec.dirs, ["/srv/up"]);
    assert_eq!(rs.writable_dir_exec.allow_paths, ["/srv/up/ok"]);
    assert!(rs.writable_dir_exec.allow_parents.contains("make"));
    assert!(rs.service_shell.shells.contains("sh") && rs.service_shell.shells.len() == 1);
    assert!(rs.service_shell.services.contains("nginx") && rs.service_shell.services.len() == 1);
    assert!(
        rs.privilege_change.allow_parents.contains("sudo")
            && rs.privilege_change.allow_parents.len() == 1
    );
    assert!(rs.shell_connect.comms.contains("bash") && rs.shell_connect.ports.contains(&4444));
    assert!(!rs.shell_connect.ignore_loopback);
    assert_eq!(rs.new_listener.severity, eyelid_common::Severity::Low);
    assert!(rs.new_listener.allow_ports.contains(&22) && rs.new_listener.allow_ports.len() == 1);
    assert!(rs.new_listener.allow_comms.contains("sshd") && rs.new_listener.allow_comms.len() == 1);
    assert_eq!(rs.dns_blocklist.severity, eyelid_common::Severity::Critical);
    assert_eq!(
        rs.dns_blocklist.blocklist.matches("a.evil.example"),
        Some("evil.example")
    );
}

#[test]
fn stale_binary_reads_the_previous_manifest_only_when_trusted() {
    let s = Scratch::new("stale-prev");
    let digest = blake3_of(b"old build");
    let manifest = s.file(
        "manifest.b3",
        &format!("{}  /srv/bin/a\n", hex32(&blake3_of(b"x"))),
    );
    assert!(
        load_previous_manifest(&manifest, me()).is_empty(),
        "absent .prev: no entries"
    );
    let prev = s.file(
        "manifest.b3.prev",
        &format!("{}  /srv/bin/prog\n", hex32(&digest)),
    );
    let loaded = load_previous_manifest(&manifest, me());
    assert_eq!(loaded.get("/srv/bin/prog").map(|(_, d)| *d), Some(digest));
    assert!(
        load_previous_manifest(&manifest, me() + 1).is_empty(),
        "foreign owner"
    );
    std::fs::set_permissions(&prev, std::os::unix::fs::PermissionsExt::from_mode(0o666)).unwrap();
    assert!(
        load_previous_manifest(&manifest, me()).is_empty(),
        "group/other-writable"
    );
}

#[test]
fn blocklist_file_missing_disables_the_rule_at_startup_but_empty_is_valid() {
    let s = Scratch::new("blocklist-startup");
    let missing = s.path("absent.txt");
    let rules = s.file(
        "rules.toml",
        &format!(
            "[fileless_exec]\n[dns_blocklist]\nblocklist = \"{}\"\n",
            missing.display()
        ),
    );
    let config = quiet_config(Some(&rules), None);
    let mut notices = Vec::new();
    let (loaded, _, _) = load_rules(&config, &mut notices).unwrap();
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0]
            .1
            .starts_with("dns_blocklist rule disabled: cannot read blocklist '"),
        "{}",
        notices[0].1
    );
    assert!(
        notices[0].1.contains(missing.to_str().unwrap()),
        "{}",
        notices[0].1
    );
    let rs = loaded.read();
    assert!(!rs.dns_blocklist.enabled);
    assert!(rs.fileless_exec.enabled, "other rules stay active");

    std::fs::write(&missing, "# only comments\n\n").unwrap();
    let mut notices = Vec::new();
    let (loaded, _, _) = load_rules(&config, &mut notices).unwrap();
    assert!(notices.is_empty(), "{notices:?}");
    let rs = loaded.read();
    assert!(rs.dns_blocklist.enabled && rs.dns_blocklist.blocklist.is_empty());
    assert_eq!(rs.enabled_count(), 2);
}

#[test]
fn reload_reports_the_enabled_rule_count_and_keeps_rules_on_a_broken_new_section() {
    let s = Scratch::new("reload-sections");
    let blocklist = s.file("blocklist.txt", "evil.example\n");
    let rules = s.file("rules.toml", "[fileless_exec]\n[shell_connect]\n");
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);
    assert_eq!(c.rules.read().enabled_count(), 2);

    std::fs::write(
        &rules,
        format!("[fileless_exec]\n[shell_connect]\n[service_shell]\n[dns_blocklist]\nblocklist = \"{}\"\n", blocklist.display()),
    )
    .unwrap();
    c.reload(&stream);
    assert_eq!(c.rules.read().enabled_count(), 4);
    assert!(c.rules.read().dns_blocklist.enabled);

    // A bad port in a new section, then a vanished blocklist: the four-rule set survives both.
    std::fs::write(
        &rules,
        "[fileless_exec]\n[new_listener]\nallow_ports = \"99999\"\n",
    )
    .unwrap();
    c.reload(&stream);
    std::fs::write(
        &rules,
        format!("[dns_blocklist]\nblocklist = \"{}\"\n", blocklist.display()),
    )
    .unwrap();
    std::fs::remove_file(&blocklist).unwrap();
    c.reload(&stream);
    assert_eq!(c.rules.read().enabled_count(), 4);

    let frames = frames_of(&segment);
    assert_eq!(reloads(&frames), [("rules", 4, rules.to_str().unwrap())]);
    let messages = notices(&frames);
    assert_eq!(messages.len(), 2);
    assert!(
        messages[0].contains("new_listener.allow_ports"),
        "{}",
        messages[0]
    );
    assert!(
        messages[1].contains("cannot read blocklist"),
        "{}",
        messages[1]
    );
    for m in messages {
        assert!(
            m.starts_with("rules reload failed: ") && m.ends_with("; previous rules retained"),
            "{m}"
        );
    }
}

const ANN_DPKG: &str =
    "#@ changed=2026-12-24T15:04:05Z by=alice basis=dpkg:openssh-client reason=apt upgrade openssh\n";
const ANN_FORCED: &str = "#@ changed=2026-12-24T15:04:05Z by=bob basis=forced reason=local build\n";

/// Starts a coordinator on manifest text `before`, replaces the file with `after` and reloads;
/// returns the segment's frames.
fn reload_manifest(name: &str, before: &str, after: &str) -> (Vec<Frame>, Scratch) {
    let s = Scratch::new(name);
    let manifest = s.file("manifest.b3", before);
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);
    std::fs::write(&manifest, after).unwrap();
    c.reload(&stream);
    (frames_of(&segment), s)
}

fn change_alerts(frames: &[Frame]) -> Vec<&eyelid_common::Alert> {
    alerts(frames)
        .into_iter()
        .filter(|a| a.rule == "manifest_change")
        .collect()
}

#[test]
fn reload_of_a_verified_refresh_alerts_medium_with_the_annotation() {
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let new = format!("{ANN_DPKG}{}  /usr/bin/ssh\n", hex("22"));
    let (frames, _s) = reload_manifest("mc-verified", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1, "{frames:?}");
    let a = found[0];
    assert_eq!(a.severity, Severity::Medium);
    assert_eq!((a.pid, a.comm.as_deref()), (None, None));
    assert_eq!(a.summary, "manifest entry changed: /usr/bin/ssh");
    assert_eq!(
        a.details,
        [
            ("path", "/usr/bin/ssh"),
            ("old", hex("11").as_str()),
            ("new", hex("22").as_str()),
            ("basis", "dpkg:openssh-client"),
            ("by", "alice"),
            ("reason", "apt upgrade openssh"),
            ("changed", "2026-12-24T15:04:05Z"),
            ("reverified", "unavailable: no package database found"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
    );
}

#[test]
fn reload_of_a_hand_edit_alerts_critical_without_provenance() {
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let new = format!("{}  /usr/bin/ssh\n", hex("22"));
    let (frames, _s) = reload_manifest("mc-hand", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Critical);
    for key in ["basis", "by", "reason", "changed"] {
        assert_eq!(found[0].detail(key), Some("-"), "{key}");
    }
    assert_eq!(
        found[0].detail("note"),
        Some("digest changed without a new annotation")
    );
}

#[test]
fn reload_of_a_forced_refresh_alerts_critical_with_the_annotation() {
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let new = format!("{ANN_FORCED}{}  /usr/bin/ssh\n", hex("22"));
    let (frames, _s) = reload_manifest("mc-forced", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(found[0].detail("basis"), Some("forced"));
    assert_eq!(found[0].detail("by"), Some("bob"));
    assert_eq!(found[0].detail("reason"), Some("local build"));
}

#[test]
fn reload_of_an_added_entry_alerts_by_its_annotation() {
    let keep = format!("{}  /usr/bin/ssh\n", hex("11"));
    let (frames, _s) = reload_manifest(
        "mc-added-plain",
        &keep,
        &format!("{keep}{}  /usr/bin/new\n", hex("33")),
    );
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].summary, "manifest entry added: /usr/bin/new");
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(found[0].detail("old"), Some("-"));
    assert_eq!(found[0].detail("new"), Some(hex("33").as_str()));

    let (frames, _s) = reload_manifest(
        "mc-added-verified",
        &keep,
        &format!("{keep}{ANN_DPKG}{}  /usr/bin/new\n", hex("33")),
    );
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Medium);
}

#[test]
fn reload_of_a_removal_alerts_by_its_tombstone() {
    let both = format!("{}  /usr/bin/ssh\n{}  /usr/bin/scp\n", hex("11"), hex("22"));
    let only_scp = format!("{}  /usr/bin/scp\n", hex("22"));

    // Silently deleted line: no tombstone.
    let (frames, _s) = reload_manifest("mc-rm-plain", &both, &only_scp);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].summary, "manifest entry removed: /usr/bin/ssh");
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(found[0].detail("new"), Some("-"));

    // Tombstone with an operator-supplied basis.
    let tomb = "#@ removed path=/usr/bin/ssh changed=2026-12-24T15:04:05Z by=alice basis=forced reason=uninstalled\n";
    let (frames, _s) = reload_manifest("mc-rm-tomb", &both, &format!("{only_scp}{tomb}"));
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::High);
    assert_eq!(found[0].detail("old"), Some(hex("11").as_str()));
    assert_eq!(found[0].detail("reason"), Some("uninstalled"));
    assert_eq!(found[0].detail("by"), Some("alice"));
    assert_eq!(found[0].detail("changed"), Some("2026-12-24T15:04:05Z"));

    // Tombstone verified against the package database.
    let tomb = "#@ removed path=/usr/bin/ssh changed=2026-12-24T15:04:05Z by=alice basis=dpkg:openssh-client reason=package purged\n";
    let (frames, _s) = reload_manifest("mc-rm-verified", &both, &format!("{only_scp}{tomb}"));
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].severity,
        Severity::High,
        "a removal is never Medium"
    );
    assert_eq!(found[0].detail("basis"), Some("dpkg:openssh-client"));
}

#[test]
fn reload_alerts_once_per_change_and_not_without_one() {
    let old = format!("{}  /usr/bin/a\n{}  /usr/bin/b\n", hex("11"), hex("22"));
    let (frames, _s) = reload_manifest("mc-same", &old, &old);
    assert!(change_alerts(&frames).is_empty(), "{frames:?}");

    // Comment-only edits are not entry changes.
    let (frames, _s) = reload_manifest("mc-comment", &old, &format!("# note\n{old}"));
    assert!(change_alerts(&frames).is_empty());

    let new = format!("{}  /usr/bin/a\n{}  /usr/bin/b\n", hex("33"), hex("44"));
    let (frames, _s) = reload_manifest("mc-two", &old, &new);
    let summaries: Vec<_> = change_alerts(&frames)
        .iter()
        .map(|a| a.summary.as_str())
        .collect();
    assert_eq!(
        summaries,
        [
            "manifest entry changed: /usr/bin/a",
            "manifest entry changed: /usr/bin/b"
        ]
    );
}

#[test]
fn failed_reload_raises_no_manifest_alert_and_keeps_the_old_manifest() {
    let s = Scratch::new("mc-failed");
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let manifest = s.file("manifest.b3", &old);
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);

    std::fs::write(&manifest, "# emptied by mistake\n").unwrap();
    c.reload(&stream);
    // The next good reload diffs against the manifest still in force, not the failed one.
    std::fs::write(&manifest, &old).unwrap();
    c.reload(&stream);

    let frames = frames_of(&segment);
    assert!(change_alerts(&frames).is_empty(), "{frames:?}");
    assert_eq!(c.rules.read().hash_mismatch.manifest.len(), 1);
}

#[test]
fn reload_after_the_manifest_was_unusable_raises_no_change_alert() {
    let s = Scratch::new("mc-was-unusable");
    let manifest = s.file("manifest.b3", "\n");
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);
    std::fs::write(&manifest, format!("{}  /usr/bin/ssh\n", hex("11"))).unwrap();
    c.reload(&stream);
    let frames = frames_of(&segment);
    assert!(change_alerts(&frames).is_empty(), "{frames:?}");
    assert!(c.rules.read().hash_mismatch.enabled);
}

#[test]
fn manifest_fingerprint_notice_at_startup_and_on_reload() {
    let s = Scratch::new("mc-fingerprint");
    let first = format!(
        "{}  /usr/bin/a\n# c\n{}  /usr/bin/b\n",
        hex("11"),
        hex("22")
    );
    let manifest = s.file("manifest.b3", &first);
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let want_first = format!(
        "manifest {}: 2 entries, fingerprint {}",
        manifest.display(),
        Manifest::fingerprint_hex(&first)
    );
    assert_eq!(
        c.startup_notices,
        [(NoticeCategory::Manifest, want_first.clone())]
    );

    let second = format!("{first}{}  /usr/bin/c\n", hex("33"));
    std::fs::write(&manifest, &second).unwrap();
    let (stream, segment) = binary_stream(&s);
    c.reload(&stream);
    let want_second = format!(
        "manifest {}: 3 entries, fingerprint {}",
        manifest.display(),
        Manifest::fingerprint_hex(&second)
    );
    assert_eq!(notices(&frames_of(&segment)), [want_second.as_str()]);
}

fn ann(changed: &str, basis: &str) -> String {
    format!("#@ changed={changed} by=alice basis={basis} reason=upgrade\n")
}

#[test]
fn a_reused_or_stale_annotation_does_not_cover_a_new_digest() {
    let dpkg = |changed: &str| ann(changed, "dpkg:openssh-client");
    let old = format!(
        "{}{}  /usr/bin/ssh\n",
        dpkg("2026-12-24T15:04:05Z"),
        hex("11")
    );

    // Only the digest was swapped under the existing annotation.
    let new = format!(
        "{}{}  /usr/bin/ssh\n",
        dpkg("2026-12-24T15:04:05Z"),
        hex("22")
    );
    let (frames, _s) = reload_manifest("mc-reuse", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(found[0].detail("basis"), Some("-"));
    assert_eq!(
        found[0].detail("note"),
        Some("digest changed without a new annotation")
    );
    assert_eq!(found[0].detail("reverified"), None);

    // An annotation that is not later than the old one is no better.
    let new = format!(
        "{}{}  /usr/bin/ssh\n",
        dpkg("2026-12-01T00:00:00Z"),
        hex("22")
    );
    let (frames, _s) = reload_manifest("mc-stale-ann", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Critical);

    // A later one is a refresh.
    let new = format!(
        "{}{}  /usr/bin/ssh\n",
        dpkg("2026-12-25T00:00:00Z"),
        hex("22")
    );
    let (frames, _s) = reload_manifest("mc-new-ann", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Medium);
    assert_eq!(found[0].detail("note"), None);
}

/// A dpkg database root where `openssh-client` recorded `genuine` for `/usr/bin/ssh` while the
/// file on disk holds `live`. Returns the root and the BLAKE3 hex of the live file.
fn dpkg_fixture(s: &Scratch, genuine: &[u8], live: &[u8]) -> (PathBuf, String) {
    use sha2::Digest as _;
    let root = s.path("pkgroot");
    std::fs::create_dir_all(root.join("var/lib/dpkg/info")).unwrap();
    std::fs::create_dir_all(root.join("usr/bin")).unwrap();
    let md5: String = md5::Md5::digest(genuine)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::write(
        root.join("var/lib/dpkg/info/openssh-client.md5sums"),
        format!("{md5}  usr/bin/ssh\n"),
    )
    .unwrap();
    std::fs::write(root.join("usr/bin/ssh"), live).unwrap();
    let digest = eyelid_telemetry::Blake3Hasher::new(0)
        .hash_file(root.join("usr/bin/ssh"))
        .unwrap();
    (root, eyelid_common::util::hex_encode_32(&digest))
}

/// Reloads `after` over `before` with the package database rooted at `root`.
fn reload_with_pkg_root(s: &Scratch, root: &Path, before: &str, after: &str) -> Vec<Frame> {
    let manifest = s.file("manifest.b3", before);
    let rules = rules_toml(s, &manifest);
    let mut c = coordinator(Some(&rules), None);
    c.pkg_root = root.to_path_buf();
    let (stream, segment) = binary_stream(s);
    std::fs::write(&manifest, after).unwrap();
    c.reload(&stream);
    frames_of(&segment)
}

#[test]
fn a_fresh_verified_annotation_is_rechecked_against_the_package_database() {
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let dpkg = ann("2026-12-24T15:04:05Z", "dpkg:openssh-client");
    let check = |name: &str, genuine: &[u8], live: &[u8], basis: &str, wrong_digest: bool| {
        let s = Scratch::new(name);
        let (root, blake3) = dpkg_fixture(&s, genuine, live);
        let digest = if wrong_digest { hex("22") } else { blake3 };
        let annotation = if basis.is_empty() {
            dpkg.clone()
        } else {
            ann("2026-12-24T15:04:05Z", basis)
        };
        let new = format!("{annotation}{digest}  /usr/bin/ssh\n");
        let frames = reload_with_pkg_root(&s, &root, &old, &new);
        let found = change_alerts(&frames);
        assert_eq!(found.len(), 1);
        (
            found[0].severity,
            found[0].detail("reverified").unwrap_or("").to_owned(),
        )
    };

    // The package recorded other bytes: a forged annotation over a trojan digest.
    let (sev, why) = check("rv-forged", b"genuine", b"trojan", "", false);
    assert_eq!(sev, Severity::Critical);
    assert!(why.starts_with("failed: the file does not match"), "{why}");

    // The package agrees with the file and the manifest lists it.
    let (sev, why) = check("rv-ok", b"genuine", b"genuine", "", false);
    assert_eq!((sev, why.as_str()), (Severity::Medium, "ok"));

    // The manifest lists something other than the file on disk.
    let (sev, why) = check("rv-listed", b"genuine", b"genuine", "", true);
    assert_eq!(sev, Severity::Critical);
    assert!(why.starts_with("failed: the file's BLAKE3"), "{why}");

    // The annotation names a package that does not own the file.
    let (sev, why) = check("rv-owner", b"genuine", b"genuine", "dpkg:openssl", false);
    assert_eq!(sev, Severity::Critical);
    assert!(why.contains("openssh-client"), "{why}");

    // Not checkable: an rpm basis on a dpkg system.
    let (sev, why) = check("rv-rpm", b"genuine", b"genuine", "rpm:ssh-9-1", false);
    assert_eq!(sev, Severity::Medium);
    assert!(why.starts_with("unavailable:"), "{why}");
}

#[test]
fn disabling_hash_mismatch_alerts_and_the_next_enable_diffs_against_the_last_manifest() {
    let s = Scratch::new("mc-disable");
    let old = format!("{}  /usr/bin/ssh\n", hex("11"));
    let manifest = s.file("manifest.b3", &old);
    let rules = rules_toml(&s, &manifest);
    let c = coordinator(Some(&rules), None);
    let (stream, segment) = binary_stream(&s);
    let rules_with = |enabled: bool| {
        std::fs::write(
            &rules,
            format!(
                "[hash_mismatch]\nenabled = {enabled}\nmanifest = \"{}\"\n",
                manifest.display()
            ),
        )
        .unwrap();
    };

    rules_with(false);
    c.reload(&stream);
    // Edited while the rule is off, reloaded again while still off: nothing more to say.
    std::fs::write(&manifest, format!("{}  /usr/bin/ssh\n", hex("22"))).unwrap();
    c.reload(&stream);
    rules_with(true);
    c.reload(&stream);

    let frames = frames_of(&segment);
    let found = change_alerts(&frames);
    let summaries: Vec<_> = found.iter().map(|a| a.summary.as_str()).collect();
    assert_eq!(
        summaries,
        [
            "hash_mismatch disabled",
            "manifest entry changed: /usr/bin/ssh"
        ]
    );
    assert_eq!(found[0].severity, Severity::High);
    assert_eq!(found[0].detail("path"), manifest.to_str());
    assert_eq!(found[1].severity, Severity::Critical);
    assert_eq!(found[1].detail("old"), Some(hex("11").as_str()));
    assert_eq!(found[1].detail("new"), Some(hex("22").as_str()));
}

#[test]
fn startup_compares_the_manifest_with_the_newest_segments_last_notice() {
    let s = Scratch::new("mc-baseline");
    let manifest = s.file("manifest.b3", &format!("{}  /usr/bin/ssh\n", hex("11")));
    let rules = rules_toml(&s, &manifest);
    let mut notices = Vec::new();
    let (_, loaded, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    let loaded = loaded.expect("manifest loaded");
    let logs = s.path("log");

    // No log directory contents, no baseline.
    std::fs::create_dir_all(&logs).unwrap();
    assert!(
        baseline_alerts(&logs, &loaded, Path::new("/"), &test_identity(), me(), None).is_empty()
    );

    let (stream, _) = binary_stream(&s);
    // A segment with no notice for this manifest, or one for another file: no baseline.
    stream.notice(NoticeCategory::General, "something else");
    stream.notice(
        NoticeCategory::Manifest,
        "manifest /other/manifest.b3: 1 entries, fingerprint 0123456789abcdef",
    );
    assert!(
        baseline_alerts(&logs, &loaded, Path::new("/"), &test_identity(), me(), None).is_empty()
    );

    // The last notice for this path wins; an unchanged file raises nothing.
    stream.notice(
        NoticeCategory::Manifest,
        &format!(
            "manifest {}: 1 entries, fingerprint 0123456789abcdef",
            manifest.display()
        ),
    );
    stream.notice(NoticeCategory::Manifest, &loaded.notice());
    assert!(
        baseline_alerts(&logs, &loaded, Path::new("/"), &test_identity(), me(), None).is_empty()
    );

    // A different fingerprint means the file changed while the daemon was down.
    s.file("manifest.b3", &format!("{}  /usr/bin/ssh\n", hex("22")));
    let mut notices = Vec::new();
    let (_, now, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    let now = now.unwrap();
    let alerts = baseline_alerts(&logs, &now, Path::new("/"), &test_identity(), me(), None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "manifest_change");
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(
        alerts[0].summary,
        "manifest changed while eyelidd was not running"
    );
    assert_eq!(alerts[0].detail("path"), manifest.to_str());
    assert_eq!(alerts[0].detail("old"), Some(loaded.fingerprint.as_str()));
    assert_eq!(alerts[0].detail("new"), Some(now.fingerprint.as_str()));
}

#[test]
fn startup_walks_back_to_the_newest_segment_that_has_the_notice() {
    let s = Scratch::new("mc-walk-back");
    let manifest = s.file("manifest.b3", &format!("{}  /usr/bin/ssh\n", hex("11")));
    let rules = rules_toml(&s, &manifest);
    let mut notices = Vec::new();
    let (_, loaded, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    let loaded = loaded.unwrap();
    let (stream, _) = binary_stream(&s);
    stream.notice(
        NoticeCategory::Manifest,
        &format!(
            "manifest {}: 1 entries, fingerprint 0123456789abcdef",
            manifest.display()
        ),
    );
    // Newer segments without a notice for this manifest do not hide the older one's.
    let logs = s.path("log");
    std::fs::File::create(logs.join(segment_name(2))).unwrap();
    std::fs::write(logs.join(segment_name(3)), b"not frames").unwrap();
    let alerts = baseline_alerts(&logs, &loaded, Path::new("/"), &test_identity(), me(), None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].detail("old"), Some("0123456789abcdef"));
    assert_eq!(alerts[0].detail("new"), Some(loaded.fingerprint.as_str()));
}

fn sealed_fp(path: &Path, fingerprint: &str) -> Option<BaselineFp> {
    BaselineFp::from_notice(&path.to_string_lossy(), fingerprint)
}

#[test]
fn seal_state_fingerprint_is_the_baseline_when_the_log_has_none() {
    let s = Scratch::new("mc-sealed");
    let manifest = s.file("manifest.b3", &format!("{}  /usr/bin/ssh\n", hex("11")));
    let rules = rules_toml(&s, &manifest);
    let mut notices = Vec::new();
    let (_, loaded, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    let loaded = loaded.unwrap();
    let logs = s.path("log");
    std::fs::create_dir_all(&logs).unwrap();
    let run = |sealed| {
        baseline_alerts(
            &logs,
            &loaded,
            Path::new("/"),
            &test_identity(),
            me(),
            sealed,
        )
    };

    assert!(run(sealed_fp(&manifest, &loaded.fingerprint)).is_empty());
    // The configured path changed: the old file's fingerprint is not this one's baseline.
    assert!(run(sealed_fp(&s.path("other.b3"), "0123456789abcdef")).is_empty());
    let alerts = run(sealed_fp(&manifest, "0123456789abcdef"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "manifest_change");
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(
        alerts[0].summary,
        "manifest changed while eyelidd was not running"
    );
    assert_eq!(alerts[0].detail("old"), Some("0123456789abcdef"));

    // A notice in the log is the baseline; the seal state is only the fallback.
    let (stream, _) = binary_stream(&s);
    stream.notice(NoticeCategory::Manifest, &loaded.notice());
    assert!(run(sealed_fp(&manifest, "0123456789abcdef")).is_empty());
}

#[test]
fn seal_state_fingerprint_is_the_hardware_baseline_when_the_log_has_none() {
    let s = Scratch::new("hw-sealed");
    let baseline = s.path("hardware.toml");
    let rules = hardware_rules_toml(&s, &baseline);
    write_baseline(&baseline, &[pci_item("0000:00:1f.3")], "alice");
    let mut notices = Vec::new();
    let (_, _, hw) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    let source = hw.source.unwrap();
    let logs = s.path("log");
    std::fs::create_dir_all(&logs).unwrap();

    assert!(
        hardware_baseline_alerts(&logs, &source, sealed_fp(&baseline, &source.fingerprint))
            .is_empty()
    );
    let alerts = hardware_baseline_alerts(&logs, &source, sealed_fp(&baseline, "0123456789abcdef"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "hardware_baseline_change");
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(alerts[0].detail("old"), Some("0123456789abcdef"));
}

/// A seal state that has started segments up to `last_segment`.
fn store_at(s: &Scratch, last_segment: u64) -> SealStore {
    let seed = eyelid_logfmt::seal::Seed::from_hex(&"cd".repeat(32)).unwrap();
    let mut store = SealStore::create_for_test(&s.path("seal.key"), &seed, 900, 0);
    store.begin_run(0, last_segment).unwrap();
    store
}

#[test]
fn startup_alerts_when_the_log_lost_segments_the_seal_state_has_seen() {
    let s = Scratch::new("history");
    let logs = s.path("log");
    std::fs::create_dir_all(&logs).unwrap();
    let mut config = quiet_config(None, None);
    config.format = OutputFormat::Binary;
    config.log.dir = Some(logs.clone());
    let store = store_at(&s, 5);
    let identity = test_identity();
    let alerts = |config: &DaemonConfig, store: Option<&SealStore>| {
        startup_alerts(config, None, None, store, &identity)
    };

    // The directory was emptied.
    let found = alerts(&config, Some(&store));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule, "log_history_missing");
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(
        found[0].summary,
        "log history missing while eyelidd was not running"
    );
    assert_eq!(found[0].detail("last_segment"), Some("5"));
    assert_eq!(found[0].detail("newest_present"), Some("0"));

    // Only older segments are left.
    std::fs::write(logs.join(segment_name(3)), b"").unwrap();
    let found = alerts(&config, Some(&store));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].detail("newest_present"), Some("3"));

    // The newest segment is there; a newer one than the state knows is no loss either.
    std::fs::write(logs.join(segment_name(5)), b"").unwrap();
    assert!(alerts(&config, Some(&store)).is_empty());
    std::fs::write(logs.join(segment_name(6)), b"").unwrap();
    assert!(alerts(&config, Some(&store)).is_empty());

    // Without a seal key (or in stdout mode) nothing is known to be missing.
    std::fs::remove_file(logs.join(segment_name(6))).unwrap();
    std::fs::remove_file(logs.join(segment_name(5))).unwrap();
    assert!(alerts(&config, None).is_empty());
    config.log.dir = None;
    assert!(alerts(&config, Some(&store)).is_empty());
}

#[test]
fn a_fresh_seal_state_over_an_empty_log_is_not_a_loss() {
    let s = Scratch::new("history-fresh");
    let logs = s.path("log");
    std::fs::create_dir_all(&logs).unwrap();
    let mut config = quiet_config(None, None);
    config.format = OutputFormat::Binary;
    config.log.dir = Some(logs);
    let seed = eyelid_logfmt::seal::Seed::from_hex(&"cd".repeat(32)).unwrap();
    let store = SealStore::create_for_test(&s.path("seal.key"), &seed, 900, 0);
    assert!(startup_alerts(&config, None, None, Some(&store), &test_identity()).is_empty());
}

#[test]
fn a_stale_tombstone_does_not_cover_a_removal() {
    let tomb = "#@ removed path=/usr/bin/ssh changed=2026-12-24T15:04:05Z by=alice basis=dpkg:openssh-client reason=package purged\n";
    // The entry was removed, re-added, and has now been deleted by hand: the old tombstone
    // is still in the file.
    let old = format!(
        "{}  /usr/bin/ssh\n{}  /usr/bin/scp\n{tomb}",
        hex("11"),
        hex("22")
    );
    let new = format!("{}  /usr/bin/scp\n{tomb}", hex("22"));
    let (frames, _s) = reload_manifest("mc-stale-tomb", &old, &new);
    let found = change_alerts(&frames);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(found[0].detail("basis"), Some("-"));
    assert_eq!(
        found[0].detail("note"),
        Some("removed without a new tombstone")
    );
}

// ---- install: basis ------------------------------------------------------------------------

/// A daemon that is version `9.9.9` and runs the binary with digest `exe`.
fn identity(version: &str, exe: [u8; 32]) -> SelfIdentity {
    SelfIdentity {
        version: version.to_owned(),
        exe_digest: Box::new(move || Ok(exe)),
    }
}

fn test_identity() -> SelfIdentity {
    identity("9.9.9", [0; 32])
}

fn me() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn blake3_of(bytes: &[u8]) -> [u8; 32] {
    eyelid_telemetry::Blake3Hasher::new(0).hash_bytes(bytes)
}

/// A host root holding `files` (absolute path, content); returns the root.
fn host_with(s: &Scratch, files: &[(&str, &[u8])]) -> PathBuf {
    let root = s.path("hostroot");
    for (path, bytes) in files {
        let p = root.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    root
}

fn hex32(d: &[u8; 32]) -> String {
    eyelid_common::util::hex_encode_32(d)
}

const TOP: &str = "/usr/local/bin/eyelid-top";
const LOG: &str = "/usr/local/bin/eyelid-log";
const DAEMON: &str = "/usr/local/bin/eyelidd";

#[test]
fn an_install_basis_is_reverified_against_the_running_daemon() {
    let new_bin = b"new binary";
    let digest = blake3_of(new_bin);
    // (path, basis, digest listed, identity version, running exe digest) -> (severity, reverified)
    let run =
        |name: &str, path: &str, basis: &str, listed: [u8; 32], version: &str, exe: [u8; 32]| {
            let s = Scratch::new(name);
            let root = host_with(&s, &[(path, new_bin)]);
            let before = format!("{}  {path}\n", hex("11"));
            let after = format!(
                "{}{}  {path}\n",
                ann("2026-12-24T15:04:05Z", basis),
                hex32(&listed)
            );
            let manifest = s.file("manifest.b3", &before);
            let rules = rules_toml(&s, &manifest);
            let mut c = coordinator(Some(&rules), None);
            c.pkg_root = root;
            c.identity = identity(version, exe);
            let (stream, segment) = binary_stream(&s);
            std::fs::write(&manifest, after).unwrap();
            c.reload(&stream);
            let frames = frames_of(&segment);
            let found = change_alerts(&frames);
            assert_eq!(found.len(), 1);
            (
                found[0].severity,
                found[0].detail("reverified").unwrap_or("").to_owned(),
            )
        };
    let basis = "install:eyelid-9.9.9";

    let (sev, why) = run("ib-ok", TOP, basis, digest, "9.9.9", [0; 32]);
    assert_eq!((sev, why.as_str()), (Severity::Medium, "ok"));

    // The daemon binary must also be the running executable.
    let (sev, why) = run("ib-daemon", DAEMON, basis, digest, "9.9.9", digest);
    assert_eq!((sev, why.as_str()), (Severity::Medium, "ok"));
    let (sev, why) = run("ib-daemon-other", DAEMON, basis, digest, "9.9.9", [7; 32]);
    assert_eq!(sev, Severity::Critical);
    assert!(why.contains("running eyelidd binary differs"), "{why}");

    let (sev, why) = run(
        "ib-version",
        TOP,
        "install:eyelid-9.9.8",
        digest,
        "9.9.9",
        [0; 32],
    );
    assert_eq!(sev, Severity::Critical);
    assert!(why.contains("9.9.8") && why.contains("9.9.9"), "{why}");

    let (sev, why) = run("ib-digest", TOP, basis, [5; 32], "9.9.9", [0; 32]);
    assert_eq!(sev, Severity::Critical);
    assert!(why.starts_with("failed: the file's BLAKE3"), "{why}");

    let (sev, why) = run("ib-path", "/usr/bin/ssh", basis, digest, "9.9.9", [0; 32]);
    assert_eq!(sev, Severity::Critical);
    assert!(why.contains("only covers eyelid's own binaries"), "{why}");

    let (sev, _) = run(
        "ib-malformed",
        TOP,
        "install:other",
        digest,
        "9.9.9",
        [0; 32],
    );
    assert_eq!(sev, Severity::Critical);
}

/// Logs the fingerprint of `before` as the previous run's manifest, then loads `after`.
fn restart_over(s: &Scratch, before: &str, after: &str) -> (LoadedManifest, PathBuf) {
    let manifest = s.file("manifest.b3", before);
    let rules = rules_toml(s, &manifest);
    let mut notices = Vec::new();
    let (_, loaded, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    let (stream, _) = binary_stream(s);
    stream.notice(NoticeCategory::Manifest, &loaded.unwrap().notice());
    std::fs::write(&manifest, after).unwrap();
    let (_, now, _) = load_rules(&quiet_config(Some(&rules), None), &mut notices).unwrap();
    (now.unwrap(), manifest)
}

#[test]
fn startup_reports_a_refresh_made_while_stopped_per_entry_when_prev_is_the_logged_version() {
    let a = b"binary a";
    let b = b"binary b";
    let before = format!("{}  {TOP}\n{}  {LOG}\n", hex("11"), hex("22"));
    let basis = "install:eyelid-9.9.9";
    let after = format!(
        "{0}{1}  {TOP}\n{0}{2}  {LOG}\n",
        ann("2026-12-24T15:04:05Z", basis),
        hex32(&blake3_of(a)),
        hex32(&blake3_of(b))
    );
    let check = |name: &str, prev: Option<(&str, u32)>| {
        let s = Scratch::new(name);
        let root = host_with(&s, &[(TOP, a), (LOG, b)]);
        let (loaded, manifest) = restart_over(&s, &before, &after);
        if let Some((content, mode)) = prev {
            let p = s.path("manifest.b3.prev");
            std::fs::write(&p, content).unwrap();
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .unwrap();
        }
        let logs = s.path("log");
        let alerts = baseline_alerts(&logs, &loaded, &root, &test_identity(), me(), None);
        assert_eq!(loaded.path, manifest);
        let mut found: Vec<_> = alerts
            .into_iter()
            .map(|a| (a.severity, a.summary))
            .collect();
        found.sort_by(|x, y| x.1.cmp(&y.1));
        found
    };
    let single = vec![(
        Severity::Critical,
        "manifest changed while eyelidd was not running".to_owned(),
    )];

    let per_entry = check("sp-ok", Some((&before, 0o644)));
    assert_eq!(
        per_entry,
        [
            (Severity::Medium, format!("manifest entry changed: {LOG}")),
            (Severity::Medium, format!("manifest entry changed: {TOP}")),
        ]
    );
    // No .prev, a .prev that is not the logged version, or one anyone else could have written.
    assert_eq!(check("sp-none", None), single);
    assert_eq!(check("sp-other", Some((&after, 0o644))), single);
    assert_eq!(check("sp-writable", Some((&before, 0o664))), single);
    // Owned by someone else than the expected owner.
    let s = Scratch::new("sp-owner");
    let root = host_with(&s, &[(TOP, a), (LOG, b)]);
    let (loaded, _) = restart_over(&s, &before, &after);
    std::fs::write(s.path("manifest.b3.prev"), &before).unwrap();
    let alerts = baseline_alerts(
        &s.path("log"),
        &loaded,
        &root,
        &test_identity(),
        me() + 1,
        None,
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].severity, Severity::Critical);
}

// ---- hardware baseline and device startup -----------------------------------------------

use eyelid_common::{DeviceClass, DeviceItem};
use eyelid_hw::baseline::{Annotation, Baseline};

fn hw_annotation(by: &str) -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: by.into(),
        basis: "operator".into(),
        reason: "test".into(),
    }
}

fn pci_item(key: &str) -> DeviceItem {
    DeviceItem::new(
        DeviceClass::Pci,
        key,
        vec![
            ("vendor".into(), "8086".into()),
            ("device".into(), "a0c8".into()),
        ],
    )
}

/// A rules file enabling `hardware_change` on the PCI class and the USB unknown-device rule,
/// with the baseline at `baseline`.
fn hardware_rules_toml(scratch: &Scratch, baseline: &Path) -> PathBuf {
    scratch.file(
        "rules.toml",
        &format!(
            "[hardware_change]\nclasses = \"pci\"\nbaseline = \"{}\"\n[usb_unknown_device]\n",
            baseline.display()
        ),
    )
}

fn write_baseline(path: &Path, items: &[DeviceItem], by: &str) -> String {
    let text =
        Baseline::from_inventory(&[(DeviceClass::Pci, items.to_vec())], hw_annotation(by)).render();
    std::fs::write(path, &text).unwrap();
    text
}

fn hw_config(rules: &Path) -> DaemonConfig {
    let mut config = quiet_config(Some(rules), None);
    config.devices.monitor = true;
    config
}

#[test]
fn startup_loads_the_baseline_with_a_notice_or_disables_the_device_rules() {
    let s = Scratch::new("hw-startup");
    let baseline = s.path("hardware.toml");
    let rules = hardware_rules_toml(&s, &baseline);

    // Missing baseline: the rules are off and a notice says why; startup goes on.
    let mut notices = Vec::new();
    let (_, _, hw) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    assert!(hw.source.is_none());
    assert!(!hw.rules.hardware_change.enabled && !hw.rules.usb_unknown_device.enabled);
    assert_eq!(notices.len(), 1);
    assert!(
        notices[0]
            .1
            .starts_with("device rules disabled: cannot read hardware baseline"),
        "{notices:?}"
    );

    // Invalid baseline: same.
    std::fs::write(&baseline, "[[broken\n").unwrap();
    let mut notices = Vec::new();
    let (_, _, hw) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    assert!(hw.source.is_none());
    assert!(notices[0]
        .1
        .starts_with("device rules disabled: invalid hardware baseline"));

    // Usable: the notice carries entry count and fingerprint.
    let text = write_baseline(&baseline, &[pci_item("0000:00:1f.3")], "alice");
    let mut notices = Vec::new();
    let (_, _, hw) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    assert!(hw.rules.hardware_change.enabled && hw.rules.usb_unknown_device.enabled);
    assert_eq!(
        notices,
        [(
            NoticeCategory::HardwareBaseline,
            format!(
                "hardware baseline {}: 1 entries, fingerprint {}",
                baseline.display(),
                Baseline::fingerprint_hex(&text)
            )
        )]
    );

    // Monitoring off: the baseline is not even read.
    let mut notices = Vec::new();
    let mut config = hw_config(&rules);
    config.devices.monitor = false;
    std::fs::remove_file(&baseline).unwrap();
    let (_, _, hw) = load_rules(&config, &mut notices).unwrap();
    assert!(hw.source.is_none());
    assert!(notices.is_empty());
}

#[test]
fn startup_compares_the_hardware_baseline_with_the_newest_segments_last_notice() {
    let s = Scratch::new("hw-baseline-alert");
    let baseline = s.path("hardware.toml");
    let rules = hardware_rules_toml(&s, &baseline);
    write_baseline(&baseline, &[pci_item("0000:00:1f.3")], "alice");
    let mut notices = Vec::new();
    let (_, _, before) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    let before = before.source.unwrap();
    let logs = s.path("log");
    std::fs::create_dir_all(&logs).unwrap();
    assert!(hardware_baseline_alerts(&logs, &before, None).is_empty());

    let (stream, _) = binary_stream(&s);
    stream.notice(
        NoticeCategory::HardwareBaseline,
        "hardware baseline /other/hardware.toml: 1 entries, fingerprint 0123456789abcdef",
    );
    assert!(hardware_baseline_alerts(&logs, &before, None).is_empty());
    stream.notice(NoticeCategory::HardwareBaseline, &before.notice());
    assert!(hardware_baseline_alerts(&logs, &before, None).is_empty());

    // Edited while the daemon was stopped.
    write_baseline(
        &baseline,
        &[pci_item("0000:00:1f.3"), pci_item("0000:03:00.0")],
        "mallory",
    );
    let mut notices = Vec::new();
    let (_, _, after) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    let after = after.source.unwrap();
    let alerts = hardware_baseline_alerts(&logs, &after, None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "hardware_baseline_change");
    assert_eq!(alerts[0].severity, Severity::Critical);
    assert_eq!(
        alerts[0].summary,
        "hardware baseline changed while eyelidd was not running"
    );
    assert_eq!(alerts[0].detail("old"), Some(before.fingerprint.as_str()));
    assert_eq!(alerts[0].detail("new"), Some(after.fingerprint.as_str()));

    // A newer manifest notice for the same path and in the same shape is not mistaken for the
    // hardware baseline's last notice.
    stream.notice(NoticeCategory::HardwareBaseline, &after.notice());
    stream.notice(
        NoticeCategory::Manifest,
        &format!(
            "manifest {}: 1 entries, fingerprint 0123456789abcdef",
            baseline.display()
        ),
    );
    assert!(hardware_baseline_alerts(&logs, &after, None).is_empty());
}

#[test]
fn startup_writes_the_inventory_of_every_class_then_the_alerts() {
    let s = Scratch::new("hw-announce");
    let baseline = s.path("hardware.toml");
    let rules = hardware_rules_toml(&s, &baseline);
    write_baseline(&baseline, &[pci_item("0000:00:1f.3")], "alice");
    let mut c = coordinator(Some(&rules), None);
    c.config.devices.monitor = true;
    let mut notices = Vec::new();
    let (_, _, hw) = load_rules(&hw_config(&rules), &mut notices).unwrap();
    c.hardware.replace(hw);

    let mut initial = vec![Vec::new(); DeviceClass::ALL.len()];
    initial[DeviceClass::Pci as usize] = vec![
        (
            "/devices/pci0000:00/0000:00:1f.3".into(),
            pci_item("0000:00:1f.3"),
        ),
        (
            "/devices/pci0000:00/0000:03:00.0".into(),
            pci_item("0000:03:00.0"),
        ),
    ];
    initial[DeviceClass::Usb as usize] = vec![(
        "/devices/pci0000:00/usb1/1-2".into(),
        DeviceItem::new(
            DeviceClass::Usb,
            "046d:c52b:XYZ",
            vec![
                ("vendor_id".into(), "046d".into()),
                ("product_id".into(), "c52b".into()),
                ("interfaces".into(), "03/01/01".into()),
            ],
        ),
    )];
    c.device_boot = Some(DeviceBoot {
        socket: None,
        initial,
    });
    let (stream, segment) = binary_stream(&s);
    stream.notice(NoticeCategory::General, "boot");
    let setup = c.announce_devices(Arc::new(NoPrivReader), &stream);
    assert!(setup.is_some());
    assert!(c.device_boot.is_none());

    let frames = frames_of(&segment);
    let order: Vec<String> = frames
        .iter()
        .map(|f| match &f.body {
            Body::Notice(_) => "notice".to_owned(),
            Body::HwInventory(i) => format!("inv:{}:{}", i.class, i.items.len()),
            Body::Alert(a) => format!("alert:{}:{}", a.rule, a.detail("key").unwrap_or("-")),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        order,
        [
            "notice",
            "inv:usb:1",
            "inv:pci:2",
            "inv:dmi:0",
            "inv:block:0",
            "inv:net:0",
            "inv:cpu:0",
            "alert:usb_unknown_device:046d:c52b:XYZ",
            "alert:hardware_change:0000:03:00.0",
        ]
    );
    // The recorded digest is the class digest of the items.
    let digest = frames.iter().find_map(|f| match &f.body {
        Body::HwInventory(i) if i.class == DeviceClass::Pci => Some(i.digest),
        _ => None,
    });
    assert_eq!(
        digest,
        Some(eyelid_hw::digest::class_digest(&[
            pci_item("0000:00:1f.3"),
            pci_item("0000:03:00.0")
        ]))
    );

    // A second call announces nothing again.
    let announced = frames_of(&segment).len();
    assert!(c
        .announce_devices(Arc::new(NoPrivReader), &stream)
        .is_none());
    assert_eq!(frames_of(&segment).len(), announced);

    // Monitoring off: there is no boot state, so nothing is announced.
    let mut off = coordinator(Some(&rules), None);
    assert!(!off.config.devices.monitor);
    assert!(off.device_boot.is_none());
    assert!(off
        .announce_devices(Arc::new(NoPrivReader), &stream)
        .is_none());
    assert_eq!(frames_of(&segment).len(), announced);
}

#[test]
fn reload_swaps_the_baseline_alerts_on_its_diff_and_keeps_the_old_one_on_failure() {
    let s = Scratch::new("hw-reload");
    let baseline = s.path("hardware.toml");
    let rules = hardware_rules_toml(&s, &baseline);
    write_baseline(&baseline, &[pci_item("0000:00:1f.3")], "alice");
    let mut c = coordinator(Some(&rules), None);
    c.config.devices.monitor = true;
    let mut startup = Vec::new();
    let (_, _, hw) = load_rules(&c.config, &mut startup).unwrap();
    c.hardware.replace(hw);
    let (stream, segment) = binary_stream(&s);

    // A hand edit adds an item without a fresh annotation: critical alert, new notice.
    let text = std::fs::read_to_string(&baseline).unwrap();
    let edited = format!("{text}\n[pci.\"0000:03:00.0\"]\nvendor = \"8086\"\ndevice = \"beef\"\n");
    std::fs::write(&baseline, &edited).unwrap();
    c.reload(&stream);
    let hw = c.hardware.get();
    assert_eq!(hw.source.as_ref().unwrap().entries, 2);
    let frames = frames_of(&segment);
    assert_eq!(
        reloads(&frames),
        [
            ("rules", 0, rules.to_str().unwrap()),
            ("hardware", 2, baseline.to_str().unwrap()),
        ]
    );
    let found = alerts(&frames);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].rule, "hardware_baseline_change");
    assert_eq!(found[0].severity, Severity::Critical);
    assert_eq!(
        notices(&frames),
        [format!(
            "hardware baseline {}: 2 entries, fingerprint {}",
            baseline.display(),
            Baseline::fingerprint_hex(&edited)
        )]
    );

    // A broken baseline: the reload fails as a whole and the previous baseline stays.
    std::fs::write(&baseline, "[[broken\n").unwrap();
    c.reload(&stream);
    assert_eq!(c.hardware.get().source.as_ref().unwrap().entries, 2);
    let frames = frames_of(&segment);
    let failure = notices(&frames)
        .into_iter()
        .find(|n| n.starts_with("rules reload failed: invalid hardware baseline"))
        .expect("failure notice");
    assert!(failure.ends_with("previous rules retained"));
    assert_eq!(alerts(&frames).len(), 1);
}

fn layer_file(layer: &str) -> (String, String) {
    (
        eyelid_telemetry::image_manifest::layer_file_name(layer),
        LayerManifest::render(
            layer,
            Some("example.com/app:1"),
            "2026-01-02T03:04:05Z",
            &[("/usr/bin/true".to_string(), [1; 32])],
        ),
    )
}

#[test]
fn image_layers_load_only_trusted_manifests_that_name_their_own_layer() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Scratch::new("images");
    let uid = std::fs::metadata(dir.path("")).unwrap().uid();
    let (good_name, good) = layer_file("/srv/l/a");
    dir.file(&good_name, &good);
    // Writable by others: untrusted.
    let (loose_name, loose) = layer_file("/srv/l/b");
    let loose_path = dir.file(&loose_name, &loose);
    std::fs::set_permissions(&loose_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    // Another layer's manifest under this layer's name.
    let (_, other) = layer_file("/srv/l/c");
    let (swapped_name, _) = layer_file("/srv/l/d");
    dir.file(&swapped_name, &other);
    // Unparsable, a symlink, and files that are not manifests.
    let broken = dir.file("broken.b3", "no annotations\n");
    let link = dir.path("link.b3");
    std::os::unix::fs::symlink(dir.path(&good_name), &link).unwrap();
    dir.file("notes.txt", "ignored");
    let (layers, notices) = load_image_layers(&dir.path(""), uid);
    assert_eq!(
        layers.keys().map(String::as_str).collect::<Vec<_>>(),
        ["/srv/l/a"]
    );
    assert_eq!(layers["/srv/l/a"].get("/usr/bin/true"), Some(&[1; 32]));
    assert_eq!(notices.len(), 4, "{notices:?}");
    for skipped in [&loose_path, &broken, &link, &dir.path(&swapped_name)] {
        let name = skipped.display().to_string();
        assert_eq!(
            notices.iter().filter(|n| n.contains(&name)).count(),
            1,
            "one notice for {name}: {notices:?}"
        );
    }
    let (layers, notices) = load_image_layers(&dir.path("absent"), uid);
    assert!(
        layers.is_empty() && notices.is_empty(),
        "a missing directory holds no layers"
    );
}

#[test]
fn image_layers_owned_by_another_user_are_not_trusted() {
    let dir = Scratch::new("images-owner");
    let (name, text) = layer_file("/srv/l/a");
    dir.file(&name, &text);
    let uid = std::fs::metadata(dir.path("")).unwrap().uid();
    let (layers, notices) = load_image_layers(&dir.path(""), uid.wrapping_add(1));
    assert!(layers.is_empty());
    assert_eq!(notices.len(), 1);
}
