use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::atomic::AtomicU32;
use std::sync::Mutex;

use eyelid_common::Severity;
use eyelid_hw::baseline::Annotation;
use eyelid_hw::rules::{UsbMatch, UsbRule};

use super::*;

/// Everything the monitor wrote, in order.
#[derive(Debug, Clone, PartialEq)]
enum Out {
    Event(DeviceAction, DeviceClass, String, Option<String>),
    Inventory(DeviceClass, usize, [u8; 32]),
    Alert(String, Severity, String),
    Notice(String),
}

#[derive(Default)]
struct Recorder(Mutex<Vec<Out>>);

impl Recorder {
    fn take(&self) -> Vec<Out> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl DeviceSink for Recorder {
    fn device_event(&self, e: &DeviceEvent) {
        self.0.lock().unwrap().push(Out::Event(
            e.action,
            e.class,
            e.devpath.clone(),
            e.item.as_ref().map(|i| i.key.clone()),
        ));
    }
    fn inventory(&self, p: &HwInventory) {
        self.0
            .lock()
            .unwrap()
            .push(Out::Inventory(p.class, p.items.len(), p.digest));
    }
    fn alert(&self, a: &Alert) {
        assert_eq!(
            a.duplicate_detail_key(),
            None,
            "rule '{}' emits a duplicate detail key",
            a.rule
        );
        self.0.lock().unwrap().push(Out::Alert(
            a.rule.clone(),
            a.severity,
            a.detail("key").unwrap_or("").to_owned(),
        ));
    }
    fn notice(&self, m: &str) {
        self.0.lock().unwrap().push(Out::Notice(m.to_owned()));
    }
}

fn alert_rules(out: &[Out]) -> Vec<&str> {
    out.iter()
        .filter_map(|o| match o {
            Out::Alert(rule, ..) => Some(rule.as_str()),
            _ => None,
        })
        .collect()
}

/// A fixture sysfs tree under the temp dir, removed on drop.
struct Fx {
    root: PathBuf,
}

impl Fx {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "eyelid-devices-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sys")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        Self { root }
    }

    fn host(&self) -> HostRoot {
        HostRoot::new(self.root.join("sys"), self.root.join("proc"))
    }

    fn put(&self, rel: &str, content: &str) {
        let p = self.root.join("sys").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn link(&self, link: &str, target: &str) {
        let p = self.root.join("sys").join(link);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        let _ = fs::remove_file(&p);
        symlink(target, p).unwrap();
    }

    /// A USB device with a serial at `devpath`, listed in `bus/usb/devices`.
    fn usb(&self, devpath: &str, vid: &str, pid: &str, serial: &str) {
        let rel = &devpath[1..];
        self.put(&format!("{rel}/idVendor"), &format!("{vid}\n"));
        self.put(&format!("{rel}/idProduct"), &format!("{pid}\n"));
        self.put(&format!("{rel}/serial"), &format!("{serial}\n"));
        let name = devpath.rsplit('/').next().unwrap();
        self.link(
            &format!("bus/usb/devices/{name}"),
            &format!("../../..{devpath}"),
        );
    }

    fn usb_if(&self, devpath: &str, n: &str, class: &str) {
        let port = devpath.rsplit('/').next().unwrap();
        let d = format!("{}/{port}:{n}", &devpath[1..]);
        self.put(&format!("{d}/bInterfaceClass"), &format!("{class}\n"));
        self.put(&format!("{d}/bInterfaceSubClass"), "01\n");
        self.put(&format!("{d}/bInterfaceProtocol"), "01\n");
    }

    fn pci(&self, name: &str, device: &str) {
        let slot = format!("devices/pci0000:00/{name}");
        self.put(&format!("{slot}/vendor"), "0x8086\n");
        self.put(&format!("{slot}/device"), &format!("{device}\n"));
        self.link(
            &format!("bus/pci/devices/{name}"),
            &format!("../../../devices/pci0000:00/{name}"),
        );
    }

    fn unplug(&self, devpath: &str) {
        let name = devpath.rsplit('/').next().unwrap();
        fs::remove_file(self.root.join("sys/bus/usb/devices").join(name)).unwrap();
        fs::remove_dir_all(self.root.join("sys").join(&devpath[1..])).unwrap();
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

const HUB: &str = "/devices/pci0000:00/0000:00:14.0/usb1";
const KEY: &str = "0951:1666:ABC123";

fn stick() -> String {
    format!("{HUB}/1-2")
}

fn ann() -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: "alice".into(),
        basis: "install".into(),
        reason: "test".into(),
    }
}

fn usb_rule(severity: Severity) -> UsbRule {
    UsbRule {
        enabled: true,
        severity,
        allow: Vec::new(),
    }
}

fn rules() -> DeviceRules {
    let mut r = DeviceRules::default();
    r.hardware_change.enabled = true;
    r.usb_unknown_device = usb_rule(Severity::Medium);
    r.usb_new_hid = usb_rule(Severity::High);
    r.usb_identity_mismatch = usb_rule(Severity::Critical);
    r.usb_suspicious_composite = usb_rule(Severity::High);
    r
}

static CLOCK: AtomicU64 = AtomicU64::new(1_000_000_000_000);

fn clock() -> u64 {
    CLOCK.load(Ordering::Relaxed)
}

/// Serializes the tests that move the shared clock.
static CLOCK_LOCK: Mutex<()> = Mutex::new(());

fn monitor(fx: &Fx, baseline: Baseline) -> DeviceMonitor {
    let hardware = Arc::new(SharedHardware::new(Hardware {
        rules: rules(),
        baseline,
        source: None,
    }));
    let host = fx.host();
    let initial = scan_all(&host, &NoPrivReader);
    let mut m = DeviceMonitor::new(host, Arc::new(NoPrivReader), hardware, initial);
    m.now = clock;
    m
}

fn base_fixture() -> Fx {
    let fx = Fx::new();
    fx.usb(HUB, "1d6b", "0002", "0000:00:14.0");
    fx.pci("0000:00:1f.3", "0xa0c8");
    fx
}

fn plug_stick(fx: &Fx, ifaces: &[&str]) {
    fx.usb(&stick(), "0951", "1666", "ABC123");
    for (n, class) in ifaces.iter().enumerate() {
        fx.usb_if(&stick(), &format!("1.{n}"), class);
    }
}

fn uevent(action: DeviceAction, devpath: &str, subsystem: &str, devtype: Option<&str>) -> Uevent {
    Uevent {
        action,
        devpath: devpath.to_owned(),
        subsystem: subsystem.to_owned(),
        devtype: devtype.map(str::to_owned),
        seqnum: None,
    }
}

fn feed(m: &mut DeviceMonitor, ev: &Uevent, sink: &Recorder) {
    let target = classify(ev).expect("classified");
    m.handle(ev, target, sink);
}

fn usb_bind(devpath: &str) -> Uevent {
    uevent(DeviceAction::Bind, devpath, "usb", Some("usb_device"))
}

#[test]
fn announce_writes_one_inventory_per_class_then_the_alerts() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    m.announce(&sink);
    let out = sink.take();
    let classes: Vec<DeviceClass> = out
        .iter()
        .filter_map(|o| match o {
            Out::Inventory(c, ..) => Some(*c),
            _ => None,
        })
        .collect();
    assert_eq!(classes, DeviceClass::ALL);
    // Inventories come first, then the alerts: the PCI device and the root hub are not in
    // the (empty) baseline.
    let first_alert = out
        .iter()
        .position(|o| matches!(o, Out::Alert(..)))
        .unwrap();
    assert_eq!(first_alert, DeviceClass::ALL.len());
    assert_eq!(
        out[DeviceClass::ALL.len()..],
        [
            Out::Alert(
                "usb_unknown_device".to_owned(),
                Severity::Medium,
                "1d6b:0002:0000:00:14.0".to_owned()
            ),
            Out::Alert(
                "hardware_change".to_owned(),
                Severity::High,
                "0000:00:1f.3".to_owned()
            ),
        ]
    );
    let usb = out
        .iter()
        .find_map(|o| match o {
            Out::Inventory(DeviceClass::Usb, n, _) => Some(*n),
            _ => None,
        })
        .unwrap();
    assert_eq!(usb, 1);
}

#[test]
fn usb_bind_evaluates_the_usb_rules_and_remove_uses_the_cached_item() {
    let _g = CLOCK_LOCK.lock().unwrap();
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();

    plug_stick(&fx, &["03", "08"]);
    feed(&mut m, &usb_bind(&stick()), &sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Bind,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )
    );
    assert_eq!(
        alert_rules(&out),
        [
            "usb_unknown_device",
            "usb_new_hid",
            "usb_suspicious_composite"
        ]
    );

    // The node is gone by the time the remove event is read: the cached item is used.
    fx.unplug(&stick());
    feed(
        &mut m,
        &uevent(DeviceAction::Remove, &stick(), "usb", Some("usb_device")),
        &sink,
    );
    assert_eq!(
        sink.take(),
        [Out::Event(
            DeviceAction::Remove,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )]
    );
    // Plugging it in again is a fresh device for the state, not a leftover.
    plug_stick(&fx, &["03"]);
    feed(&mut m, &usb_bind(&stick()), &sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Bind,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )
    );
    assert!(
        alert_rules(&out).is_empty(),
        "deduplicated within the window: {out:?}"
    );
}

#[test]
fn remove_of_a_device_seen_only_at_startup_is_named_from_the_rescan_diff() {
    let fx = base_fixture();
    plug_stick(&fx, &["08"]);
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    fx.unplug(&stick());
    feed(
        &mut m,
        &uevent(DeviceAction::Remove, &stick(), "usb", Some("usb_device")),
        &sink,
    );
    assert_eq!(
        sink.take(),
        [Out::Event(
            DeviceAction::Remove,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )]
    );
}

#[test]
fn alerts_are_deduplicated_per_rule_and_key_for_ten_minutes() {
    let _g = CLOCK_LOCK.lock().unwrap();
    CLOCK.store(1_000_000_000_000, Ordering::Relaxed);
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    plug_stick(&fx, &["03"]);

    feed(&mut m, &usb_bind(&stick()), &sink);
    assert_eq!(
        alert_rules(&sink.take()),
        ["usb_unknown_device", "usb_new_hid"]
    );
    feed(&mut m, &usb_bind(&stick()), &sink);
    assert_eq!(
        sink.take(),
        [Out::Event(
            DeviceAction::Bind,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )],
        "the device is evaluated and recorded, but raises no alert"
    );

    CLOCK.fetch_add(599 * 1_000_000_000, Ordering::Relaxed);
    feed(&mut m, &usb_bind(&stick()), &sink);
    assert!(alert_rules(&sink.take()).is_empty());
    CLOCK.fetch_add(2 * 1_000_000_000, Ordering::Relaxed);
    feed(&mut m, &usb_bind(&stick()), &sink);
    assert_eq!(
        alert_rules(&sink.take()),
        ["usb_unknown_device", "usb_new_hid"]
    );
}

#[test]
fn dedup_table_is_bounded() {
    let mut dedup = AlertDedup::default();
    for i in 0..(MAX_RECENT_ALERTS + 10) {
        assert!(dedup.allows("r", i.to_string(), 5));
    }
    assert!(dedup.seen.len() <= MAX_RECENT_ALERTS);
}

#[test]
fn dedup_keys_on_the_raw_key_not_the_escaped_alert_detail() {
    let _g = CLOCK_LOCK.lock().unwrap();
    CLOCK.store(3_000_000_000_000, Ordering::Relaxed);
    let fx = base_fixture();
    // A serial with a right-to-left override: the alert detail shows it escaped.
    let devpath = stick();
    fx.usb(&devpath, "0951", "1666", "AB\u{202e}CD");
    fx.usb_if(&devpath, "1.0", "08");
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    feed(&mut m, &usb_bind(&devpath), &sink);
    let out = sink.take();
    let reported = out
        .iter()
        .find_map(|o| match o {
            Out::Alert(_, _, key) => Some(key.clone()),
            _ => None,
        })
        .expect("an alert");
    assert!(!reported.contains('\u{202e}'), "{reported}");
    let raw = "0951:1666:AB\u{202e}CD";
    assert!(m
        .dedup
        .seen
        .keys()
        .any(|(rule, key)| rule == "usb_unknown_device" && key == &format!("usb:{raw}")));
    feed(&mut m, &usb_bind(&devpath), &sink);
    assert!(alert_rules(&sink.take()).is_empty());
}

#[test]
fn interface_events_reread_the_device_but_never_judge_its_identity() {
    let _g = CLOCK_LOCK.lock().unwrap();
    CLOCK.store(2_000_000_000_000, Ordering::Relaxed);
    let fx = base_fixture();
    // Baseline knows the key with only a storage interface.
    plug_stick(&fx, &["08"]);
    let known = fx.host().scan(DeviceClass::Usb, &NoPrivReader);
    let baseline = Baseline::from_inventory(&[(DeviceClass::Usb, known)], ann());
    let mut m = monitor(&fx, baseline);
    let sink = Recorder::default();

    // A HID interface appears: the device now differs from the baseline, but the interface
    // list may still be growing, so only HID/composite style rules speak.
    fx.usb_if(&stick(), "1.1", "03");
    let iface = format!("{}/1-2:1.1", stick());
    feed(
        &mut m,
        &uevent(DeviceAction::Add, &iface, "usb", Some("usb_interface")),
        &sink,
    );
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Change,
            DeviceClass::Usb,
            stick(),
            Some(KEY.to_owned())
        )
    );
    let rules = alert_rules(&out);
    assert!(rules.contains(&"usb_suspicious_composite"), "{rules:?}");
    assert!(!rules.contains(&"usb_identity_mismatch"), "{rules:?}");

    // The same interface again changes nothing.
    feed(
        &mut m,
        &uevent(DeviceAction::Bind, &iface, "usb", Some("usb_interface")),
        &sink,
    );
    assert!(sink.take().is_empty());

    // The device's own bind judges the identity.
    feed(&mut m, &usb_bind(&stick()), &sink);
    assert!(alert_rules(&sink.take()).contains(&"usb_identity_mismatch"));
}

#[test]
fn allow_list_silences_a_usb_rule() {
    let fx = base_fixture();
    plug_stick(&fx, &["03"]);
    let mut r = rules();
    r.usb_unknown_device.allow = vec![UsbMatch::parse("0951:1666").unwrap()];
    r.usb_new_hid.allow = vec![UsbMatch::parse("0951:1666:ABC123").unwrap()];
    let hardware = Arc::new(SharedHardware::new(Hardware {
        rules: r,
        baseline: Baseline::default(),
        source: None,
    }));
    let host = fx.host();
    let initial = scan_all(&host, &NoPrivReader);
    let mut m = DeviceMonitor::new(host, Arc::new(NoPrivReader), hardware, initial);
    let sink = Recorder::default();
    feed(&mut m, &usb_bind(&stick()), &sink);
    assert!(alert_rules(&sink.take()).is_empty());
}

#[test]
fn pci_change_rescans_the_class_and_alerts_against_the_baseline() {
    let _g = CLOCK_LOCK.lock().unwrap();
    let fx = base_fixture();
    let known = fx.host().scan(DeviceClass::Pci, &NoPrivReader);
    let baseline = Baseline::from_inventory(&[(DeviceClass::Pci, known)], ann());
    let mut m = monitor(&fx, baseline);
    let sink = Recorder::default();

    // A new PCI device appears (a Thunderbolt DMA attack device, say).
    fx.pci("0000:03:00.0", "0xbeef");
    let dev = "/devices/pci0000:00/0000:03:00.0";
    feed(&mut m, &uevent(DeviceAction::Add, dev, "pci", None), &sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Add,
            DeviceClass::Pci,
            dev.to_owned(),
            Some("0000:03:00.0".to_owned())
        )
    );
    assert_eq!(alert_rules(&out), ["hardware_change"]);
    assert!(matches!(&out[1], Out::Alert(_, Severity::High, k) if k == "0000:03:00.0"));
}

#[test]
fn pci_driver_rebind_alerts_without_waiting_for_the_rescan() {
    let _g = CLOCK_LOCK.lock().unwrap();
    let fx = base_fixture();
    let slot = "devices/pci0000:00/0000:00:1f.3";
    fx.link(
        &format!("{slot}/driver"),
        "../../../bus/pci/drivers/snd_hda_intel",
    );
    let known = fx.host().scan(DeviceClass::Pci, &NoPrivReader);
    let baseline = Baseline::from_inventory(&[(DeviceClass::Pci, known)], ann());
    let mut m = monitor(&fx, baseline);
    let sink = Recorder::default();

    // Rebound to vfio-pci, which hands the device to user space (DMA).
    fs::remove_file(fx.root.join("sys").join(slot).join("driver")).unwrap();
    fx.link(
        &format!("{slot}/driver"),
        "../../../bus/pci/drivers/vfio-pci",
    );
    let dev = "/devices/pci0000:00/0000:00:1f.3";
    feed(&mut m, &uevent(DeviceAction::Bind, dev, "pci", None), &sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Bind,
            DeviceClass::Pci,
            dev.to_owned(),
            Some("0000:00:1f.3".to_owned())
        )
    );
    assert_eq!(alert_rules(&out), ["hardware_change"]);
    assert!(matches!(&out[1], Out::Alert(_, Severity::High, k) if k == "0000:00:1f.3"));
}

#[test]
fn periodic_rescan_reports_only_differences_and_rewrites_changed_inventories() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    m.announce(&sink);
    sink.take();

    // Nothing changed: silence.
    m.rescan(&sink);
    assert!(sink.take().is_empty());

    // A device appears without any uevent (events were lost, or the daemon raced).
    plug_stick(&fx, &["08"]);
    m.rescan(&sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Rescan,
            DeviceClass::Usb,
            String::new(),
            Some(KEY.to_owned())
        )
    );
    assert!(alert_rules(&out).contains(&"usb_unknown_device"));
    let inventories: Vec<_> = out
        .iter()
        .filter(|o| matches!(o, Out::Inventory(..)))
        .collect();
    assert_eq!(inventories.len(), 1);
    assert!(matches!(
        inventories[0],
        Out::Inventory(DeviceClass::Usb, 2, _)
    ));

    // Gone again: a Remove naming the item.
    fx.unplug(&stick());
    m.rescan(&sink);
    let out = sink.take();
    assert_eq!(
        out[0],
        Out::Event(
            DeviceAction::Remove,
            DeviceClass::Usb,
            String::new(),
            Some(KEY.to_owned())
        )
    );
    assert!(matches!(
        out.last(),
        Some(Out::Inventory(DeviceClass::Usb, 1, _))
    ));
}

#[test]
fn an_event_that_already_updated_the_state_is_not_rediscovered_by_the_rescan() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    m.announce(&sink);
    plug_stick(&fx, &["08"]);
    feed(&mut m, &usb_bind(&stick()), &sink);
    sink.take();
    m.rescan(&sink);
    let out = sink.take();
    // No Rescan frame (the event saw it), but the log's inventory is stale, so it is rewritten.
    assert!(!out.iter().any(|o| matches!(o, Out::Event(..))), "{out:?}");
    assert!(matches!(
        out.as_slice(),
        [Out::Inventory(DeviceClass::Usb, 2, _)]
    ));
}

#[test]
fn overflow_notices_then_rescans_through_the_loop() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    m.announce(&sink);
    sink.take();
    plug_stick(&fx, &["08"]);

    let shutdown = AtomicBool::new(false);
    let live = AtomicU64::new(0);
    let mut calls = 0;
    let mut recv = |_timeout: i32| -> io::Result<Recv> {
        calls += 1;
        match calls {
            1 => Ok(Recv::Overflow),
            // A device event that is not an inventoried class is ignored.
            2 => Ok(Recv::Event(uevent(
                DeviceAction::Add,
                "/devices/virtual/net/veth0",
                "net",
                None,
            ))),
            3 => Ok(Recv::Ignored),
            _ => {
                shutdown.store(true, Ordering::Relaxed);
                Ok(Recv::Timeout)
            }
        }
    };
    run(&mut m, Some(&mut recv), None, &shutdown, &live, &sink);
    let out = sink.take();
    assert!(
        matches!(&out[0], Out::Notice(n) if n.contains("overflow")),
        "{out:?}"
    );
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Event(DeviceAction::Rescan, DeviceClass::Usb, ..))));
    assert!(out
        .iter()
        .any(|o| matches!(o, Out::Inventory(DeviceClass::Usb, 2, _))));
    assert!(
        !out.iter()
            .any(|o| matches!(o, Out::Event(_, DeviceClass::Net, ..))),
        "{out:?}"
    );
    assert_eq!(live.load(Ordering::Relaxed), 4);
}

#[test]
fn socket_failure_is_noticed_once_and_the_loop_keeps_running() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    let shutdown = AtomicBool::new(false);
    let live = AtomicU64::new(0);
    let mut calls = 0;
    let mut recv = |_t: i32| -> io::Result<Recv> {
        calls += 1;
        Err(io::Error::other("boom"))
    };
    std::thread::scope(|s| {
        let h = s.spawn(|| run(&mut m, Some(&mut recv), None, &shutdown, &live, &sink));
        while live.load(Ordering::Relaxed) < 3 {
            std::thread::sleep(Duration::from_millis(10));
        }
        shutdown.store(true, Ordering::Relaxed);
        h.join().unwrap();
    });
    assert_eq!(calls, 1);
    let out = sink.take();
    assert_eq!(out.len(), 1);
    assert!(matches!(&out[0], Out::Notice(n) if n.contains("boom")));
}

#[test]
fn known_device_map_is_bounded() {
    let fx = base_fixture();
    let mut m = monitor(&fx, Baseline::default());
    let item = DeviceItem::new(DeviceClass::Usb, "k", vec![]);
    for i in 0..(MAX_KNOWN_DEVICES + 50) {
        m.remember(&format!("/devices/x/{i}"), &item);
    }
    assert_eq!(m.known.len(), MAX_KNOWN_DEVICES);
}

// ---- baseline loading --------------------------------------------------------------------

fn rules_config(baseline: &Path, extra: &str) -> RulesConfig {
    RulesConfig::parse(&format!(
        "[hardware_change]\nbaseline = \"{}\"\n{extra}",
        baseline.display()
    ))
    .unwrap()
}

#[test]
fn hardware_load_reads_fingerprint_and_entries_and_rejects_bad_files() {
    let fx = base_fixture();
    let dir = fx.root.clone();
    let path = dir.join("hardware.toml");
    let items = fx.host().scan(DeviceClass::Pci, &NoPrivReader);
    let text = Baseline::from_inventory(&[(DeviceClass::Pci, items)], ann()).render();
    fs::write(&path, &text).unwrap();

    let hw = Hardware::load(&rules_config(&path, "")).unwrap();
    let source = hw.source.unwrap();
    assert_eq!(source.entries, 1);
    assert_eq!(source.fingerprint, Baseline::fingerprint_hex(&text));
    assert_eq!(
        source.notice(),
        format!(
            "hardware baseline {}: 1 entries, fingerprint {}",
            path.display(),
            source.fingerprint
        )
    );
    assert!(hw.rules.hardware_change.enabled);

    fs::write(&path, "[[nonsense\n").unwrap();
    let err = Hardware::load(&rules_config(&path, "")).unwrap_err();
    assert!(err.starts_with("invalid hardware baseline"), "{err}");
    fs::remove_file(&path).unwrap();
    let err = Hardware::load(&rules_config(&path, "")).unwrap_err();
    assert!(err.starts_with("cannot read hardware baseline"), "{err}");

    // No enabled device rule: the baseline is not needed.
    let cfg = rules_config(&path, "enabled = false\n");
    let hw = Hardware::load(&cfg).unwrap();
    assert!(hw.source.is_none());
    assert!(!Hardware::any_enabled(&hw.rules));
    assert!(Hardware::load(&RulesConfig::default())
        .unwrap()
        .source
        .is_none());
}

#[test]
fn reload_alerts_follow_the_baseline_diff_and_the_disabling() {
    let fx = base_fixture();
    let items = fx.host().scan(DeviceClass::Pci, &NoPrivReader);
    let old = Baseline::from_inventory(&[(DeviceClass::Pci, items.clone())], ann());
    let mut new = old.clone();
    let extra = DeviceItem::new(
        DeviceClass::Pci,
        "0000:03:00.0",
        vec![("vendor".into(), "8086".into())],
    );
    new.accept(extra, ann());
    let src = |b: &Baseline| BaselineSource {
        path: PathBuf::from("/etc/eyelid/hardware.toml"),
        entries: b.len(),
        fingerprint: "0".repeat(16),
    };
    let hw = |b: Baseline| Hardware {
        rules: rules(),
        source: Some(src(&b)),
        baseline: b,
    };

    let alerts = reload_alerts(&hw(old.clone()), &hw(new.clone()));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule, "hardware_baseline_change");
    assert_eq!(alerts[0].severity, Severity::Medium);

    assert!(reload_alerts(&hw(old.clone()), &hw(old.clone())).is_empty());
    // Nothing to compare with when the previous ruleset had no baseline.
    assert!(reload_alerts(&Hardware::disabled(), &hw(new)).is_empty());
    let off = reload_alerts(&hw(old), &Hardware::disabled());
    assert_eq!(off.len(), 1);
    assert_eq!(off[0].rule, "hardware_baseline_change");
    assert_eq!(off[0].summary, "device rules disabled by reload");
    assert_eq!(off[0].severity, Severity::High);
}

// ---- unreadable privileged attributes, shared keys, stale cache ---------------------------

fn vpd80(serial: &[u8]) -> Vec<u8> {
    let mut v = vec![0, 0x80, 0, serial.len() as u8];
    v.extend_from_slice(serial);
    v
}

const SATA: &str = "devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0";

/// A DMI table with root-only serials and a SATA disk whose serial is only in a VPD page.
fn privileged_fixture() -> Fx {
    let fx = base_fixture();
    fx.put("class/dmi/id/sys_vendor", "ACME\n");
    fx.put("class/dmi/id/product_serial", "SN-1234\n");
    fx.put("class/dmi/id/product_uuid", "1234-5678\n");
    fx.put(&format!("{SATA}/model"), "WDC WD10EZEX-00\n");
    fx.put_bytes(&format!("{SATA}/vpd_pg80"), &vpd80(b"  WD-WCC6Y0XYZ123"));
    fx.put(&format!("{SATA}/block/sda/size"), "1953525168\n");
    fx.put(&format!("{SATA}/block/sda/removable"), "0\n");
    fx.link(&format!("{SATA}/block/sda/device"), "../..");
    fx.link("class/block/sda", &format!("../../{SATA}/block/sda"));
    fx
}

impl Fx {
    fn put_bytes(&self, rel: &str, bytes: &[u8]) {
        let p = self.root.join("sys").join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }
}

#[test]
fn unreadable_privileged_attributes_are_not_mistaken_for_removed_ones() {
    let fx = privileged_fixture();
    let host = fx.host();
    // Startup: root reads everything.
    let initial = scan_all(&host, &eyelid_hw::sysfs::DirectReader);
    let dmi = &initial[DeviceClass::Dmi as usize][0].1;
    assert_eq!(dmi.attr("product_serial"), Some("SN-1234"));
    let disk = initial[DeviceClass::Block as usize]
        .iter()
        .map(|(_, i)| i)
        .find(|i| i.attr("serial").is_some())
        .expect("disk with a VPD serial");
    let disk_key = disk.key.clone();
    assert!(disk_key.starts_with("serial:"), "{disk_key}");

    let all: Vec<(DeviceClass, Vec<DeviceItem>)> = DeviceClass::ALL
        .iter()
        .map(|c| {
            (
                *c,
                initial[*c as usize]
                    .iter()
                    .map(|(_, i)| i.clone())
                    .collect(),
            )
        })
        .collect();
    let baseline = Baseline::from_inventory(&all, ann());
    let hardware = Arc::new(SharedHardware::new(Hardware {
        rules: rules(),
        baseline,
        source: None,
    }));
    // After the drop there is no privileged reader (--no-bpf).
    let mut m = DeviceMonitor::new(host, Arc::new(NoPrivReader), hardware, initial);
    let sink = Recorder::default();
    m.announce(&sink);
    assert!(alert_rules(&sink.take()).is_empty());

    m.rescan(&sink);
    assert!(
        sink.take().is_empty(),
        "a rescan without a reader saw changes"
    );

    // A change event for the disk: same item, same key, no alert.
    let devpath = format!("/{SATA}/block/sda");
    feed(
        &mut m,
        &uevent(DeviceAction::Change, &devpath, "block", Some("disk")),
        &sink,
    );
    let out = sink.take();
    assert_eq!(
        out,
        [Out::Event(
            DeviceAction::Change,
            DeviceClass::Block,
            devpath.clone(),
            Some(disk_key.clone())
        )]
    );
    m.rescan(&sink);
    assert!(sink.take().is_empty());

    // The DMI class is not rescanned at all: its serials stay as read at startup.
    assert_eq!(
        m.scans[DeviceClass::Dmi as usize][0].attr("product_serial"),
        Some("SN-1234")
    );

    // Real changes are still seen: the disk is replaced by one of another size.
    fx.put(&format!("{SATA}/block/sda/size"), "1\n");
    m.rescan(&sink);
    assert!(alert_rules(&sink.take()).contains(&"hardware_change"));
}

#[test]
fn carry_forward_needs_the_same_disk() {
    let disk = |key: &str, serial: Option<&str>, size: &str| {
        let mut attrs = vec![
            ("model".to_owned(), "M".to_owned()),
            ("size_sectors".to_owned(), size.to_owned()),
            ("removable".to_owned(), "0".to_owned()),
            ("transport".to_owned(), "sata".to_owned()),
        ];
        if let Some(s) = serial {
            attrs.push(("serial".to_owned(), s.to_owned()));
        }
        DeviceItem::new(DeviceClass::Block, key, attrs)
    };
    let prev = disk("serial:M:S1", Some("S1"), "100");
    let same = carry_disk_serial(&prev, disk("path:/devices/x", None, "100"));
    assert_eq!(same.key, "serial:M:S1");
    assert_eq!(same.attr("serial"), Some("S1"));
    // A different size is another disk: nothing is carried.
    let other = carry_disk_serial(&prev, disk("path:/devices/x", None, "200"));
    assert_eq!(other.key, "path:/devices/x");
    assert_eq!(other.attr("serial"), None);
    // A readable serial always wins.
    let read = carry_disk_serial(&prev, disk("serial:M:S2", Some("S2"), "100"));
    assert_eq!(read.key, "serial:M:S2");
}

#[test]
fn devices_sharing_a_key_stay_apart_through_events_and_rescans() {
    let fx = base_fixture();
    let first = stick();
    let second = format!("{HUB}/1-3");
    plug_stick(&fx, &["08"]);
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    m.announce(&sink);
    sink.take();

    // A second device with the same vendor, product and serial.
    fx.usb(&second, "0951", "1666", "ABC123");
    fx.usb_if(&second, "1.0", "08");
    feed(&mut m, &usb_bind(&second), &sink);
    let out = sink.take();
    let key = match &out[0] {
        Out::Event(_, _, _, Some(key)) => key.clone(),
        other => panic!("{other:?}"),
    };
    assert_eq!(key, format!("{KEY}#1-3"));
    let keys: Vec<&str> = m.scans[DeviceClass::Usb as usize]
        .iter()
        .map(|i| i.key.as_str())
        .collect();
    assert!(
        keys.contains(&KEY) && keys.contains(&key.as_str()),
        "{keys:?}"
    );
    m.rescan(&sink);
    assert!(!sink.take().iter().any(|o| matches!(o, Out::Event(..))));

    // The first one goes away: its remove names the plain key, and the survivor is rekeyed
    // exactly as a scan would.
    fx.unplug(&first);
    feed(
        &mut m,
        &uevent(DeviceAction::Remove, &first, "usb", Some("usb_device")),
        &sink,
    );
    assert!(matches!(&sink.take()[0], Out::Event(DeviceAction::Remove, _, _, Some(k)) if k == KEY));
    m.rescan(&sink);
    let out = sink.take();
    assert!(!out.iter().any(|o| matches!(o, Out::Event(..))), "{out:?}");
}

#[test]
fn an_add_never_reuses_the_cache_of_a_previous_occupant() {
    let fx = base_fixture();
    plug_stick(&fx, &["08"]);
    let mut m = monitor(&fx, Baseline::default());
    let sink = Recorder::default();
    feed(&mut m, &usb_bind(&stick()), &sink);
    sink.take();
    // The device vanished without a remove event reaching us; a new add finds nothing readable.
    fx.unplug(&stick());
    feed(
        &mut m,
        &uevent(DeviceAction::Add, &stick(), "usb", Some("usb_device")),
        &sink,
    );
    assert_eq!(
        sink.take(),
        [Out::Event(
            DeviceAction::Add,
            DeviceClass::Usb,
            stick(),
            None
        )]
    );
}
