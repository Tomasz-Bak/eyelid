use super::*;
use crate::testutil::*;
use eyelid_common::{DeviceAction, DeviceEvent, DeviceItem, HwInventory, Severity};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::reader::Item;

fn fixture(tag: &str) -> Top {
    top(fixture_model(), &write_baseline(tag))
}

const NO_LOG: &str = "no log to scan: the log comes from a pipe";

fn status(t: &Top) -> Option<(&str, bool)> {
    t.status.as_ref().map(|s| (s.text.as_str(), s.error))
}

fn lines_with<'a>(screen: &'a str, needle: &str) -> Vec<&'a str> {
    screen.lines().filter(|l| l.contains(needle)).collect()
}

#[test]
fn alerts_tab_lists_newest_first_with_header_badges() {
    let mut t = fixture("alerts");
    let s = screen(&mut t, 100, 30);
    let rows: Vec<&str> = s
        .lines()
        .filter(|l| {
            ["ptrace_attach", "usb_unknown", "exec_tmp", "low_rule"]
                .iter()
                .any(|r| l.contains(r))
        })
        .collect();
    assert_eq!(rows.len(), 4, "{s}");
    for (row, rule) in rows
        .iter()
        .zip(["ptrace_attach", "usb_unknown", "exec_tmp", "low_rule"])
    {
        assert!(row.contains(rule), "{rule}: {s}");
    }
    assert!(rows[0].contains("critical"));
    let header = s.lines().next().unwrap();
    assert!(
        header.contains("eyelid-top") && header.contains("LIVE"),
        "{header}"
    );
    // Highest severity first.
    let badge = header.find("1C").unwrap();
    assert!(badge < header.find("1H").unwrap());
    assert!(header.find("1M").unwrap() < header.find("1L").unwrap());
    let tabs = s.lines().nth(2).unwrap();
    assert!(
        tabs.contains("1 Alerts (4)") && tabs.contains("6 Events"),
        "{tabs}"
    );
    assert!(s.contains("severity: all+   4 of 4 alerts"));
    assert!(s.lines().nth(1).unwrap().contains("alerts 4"));
}

#[test]
fn severity_floor_cycles_and_filters_the_list() {
    let mut t = fixture("floor");
    press(&mut t, &chars("s"));
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("severity: medium+   3 of 4"), "{s}");
    assert!(lines_with(&s, "low_rule").is_empty());
    press(&mut t, &chars("ss"));
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("severity: critical+   1 of 4"));
    assert_eq!(lines_with(&s, "usb_unknown").len(), 0);
    press(&mut t, &chars("s"));
    assert!(screen(&mut t, 100, 30).contains("severity: all+"));
}

#[test]
fn selection_follows_its_alert_while_newer_ones_arrive() {
    let mut t = fixture("follow");
    press(&mut t, &[Key::Down]); // the first row is current: Down goes to usb_unknown
    screen(&mut t, 100, 30);
    for i in 0..5 {
        t.model
            .ingest(alert(100 + i, "newer", Severity::Low, None, &[]));
    }
    screen(&mut t, 100, 30);
    press(&mut t, &[Key::Enter]);
    match &t.overlay {
        Some(Overlay::Doc(d)) => {
            assert!(d.title.contains("usb_unknown"), "{}", d.title);
            assert!(d
                .pager
                .lines()
                .iter()
                .any(|l| l.contains("key: 1234:5678:Y")));
        }
        _ => panic!("no detail popup"),
    }
}

#[test]
fn opening_an_alert_marks_it_seen_and_a_marks_all() {
    let mut t = fixture("seen");
    assert_eq!(t.model.unseen_counts(), [1, 1, 1, 1]);
    press(&mut t, &[Key::Enter]);
    assert_eq!(t.model.unseen_counts(), [1, 1, 1, 0]);
    press(&mut t, &[Key::Esc]);
    assert!(t.overlay.is_none());
    press(&mut t, &chars("a"));
    assert_eq!(t.model.unseen_counts(), [0; 4]);
    let s = screen(&mut t, 100, 30);
    assert!(!s.lines().next().unwrap().contains("unseen"));
    assert!(s.contains("all alerts marked seen"));
}

#[test]
fn detail_h_jumps_to_the_hardware_item() {
    let mut t = fixture("jump");
    press(&mut t, &[Key::Down, Key::Enter]);
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("h hardware"), "{s}");
    assert!(!s.contains("r report"), "no pid, no report");
    press(&mut t, &chars("h"));
    assert!(t.overlay.is_none());
    assert_eq!(t.active, TabId::Hardware);
    assert_eq!(
        t.tabs.hardware.selection(),
        (eyelid_common::DeviceClass::Usb, Some(USB_B))
    );
    let s = screen(&mut t, 120, 35);
    let row = item_rows(&s, USB_B);
    assert!(row.iter().any(|l| l.contains("CHANGED")), "{s}");
}

#[test]
fn detail_of_an_alert_with_a_pid_offers_report_and_timeline() {
    let mut t = fixture("pid");
    press(&mut t, &[Key::Enter]); // ptrace_attach, pid 9
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("r report  t timeline"), "{s}");
    assert!(!s.contains("h hardware"));
    // No log behind the fixture: the scan is refused with a message.
    press(&mut t, &chars("r"));
    assert_eq!(status(&t), Some((NO_LOG, true)));
    t.status = None;
    press(&mut t, &[Key::Enter]);
    press(&mut t, &chars("t"));
    assert_eq!(status(&t), Some((NO_LOG, true)));
}

#[test]
fn hardware_tab_shows_classes_statuses_and_the_baseline_line() {
    let mut t = fixture("hw");
    t.set_active(TabId::Hardware);
    let s = screen(&mut t, 120, 35);
    assert!(s.contains("loaded, fingerprint"), "{s}");
    let usb_row = class_row(&s, "usb");
    // 2 present, 0 new, 1 changed, 1 missing, none removed.
    let cells: Vec<&str> = usb_row.split_whitespace().collect();
    assert_eq!(
        &cells[..7],
        ["usb", "2", "-", "1", "1", "-", "verified"],
        "{usb_row}"
    );
    let pci_row = class_row(&s, "pci");
    assert_eq!(
        pci_row.split_whitespace().take(7).collect::<Vec<_>>(),
        ["pci", "1", "1", "-", "-", "-", "-"]
    );

    press(&mut t, &[Key::Right, Key::Down]);
    let s = screen(&mut t, 120, 35);
    assert!(
        item_rows(&s, USB_GONE)
            .iter()
            .any(|l| l.contains("MISSING") && l.contains("Ghost")),
        "{s}"
    );
    assert!(
        item_rows(&s, USB_B)
            .iter()
            .any(|l| l.contains("CHANGED") && l.contains("Acme Stick")),
        "{s}"
    );
    assert!(
        item_rows(&s, USB_A)
            .iter()
            .any(|l| l.contains("known") && l.contains("Acme Receiver")),
        "{s}"
    );
    // Recent device events pane.
    assert!(
        event_rows(&s)
            .iter()
            .any(|l| l.contains("add") && l.contains("pci") && l.contains("0000:00:02.0")),
        "{s}"
    );
}

#[test]
fn hardware_item_detail_and_accept_command() {
    let mut t = fixture("hwdetail");
    t.set_active(TabId::Hardware);
    // First item row after focusing the list: the attention items sort first (CHANGED/MISSING).
    press(&mut t, &[Key::Right]);
    press(&mut t, &[Key::Enter]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!()
    };
    let text = d.pager.lines().join("\n");
    assert!(
        text.contains(USB_B) && text.contains("CHANGED (model)"),
        "{text}"
    );
    assert!(text.contains("model: Stick   <- changed"));
    assert!(text.contains("baseline attributes:") && text.contains("model: Old stick"));
    assert!(text.contains("annotation:") && text.contains("related alerts: 1"));
    assert!(text.contains("usb_unknown"));
    press(&mut t, &[Key::Esc, Key::Char('a')]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!()
    };
    assert!(d
        .pager
        .lines()
        .iter()
        .any(|l| l.trim() == "sudo eyelidd hardware accept --reason 'TEXT' usb:1234:5678:Y"));
}

/// The Hardware tab's screen split into the rows above the device events pane (class list
/// and item list side by side) and the events pane's rows. The events pane repeats keys and
/// names devices afresh on every draw, so it must never satisfy a check on the lists.
fn hw_panes(screen: &str) -> (Vec<&str>, Vec<&str>) {
    let lines: Vec<&str> = screen.lines().collect();
    let header = lines
        .iter()
        .position(|l| l.contains("TIME UTC") && l.contains("ACTION"))
        .unwrap_or_else(|| panic!("no device events pane: {screen}"));
    (lines[..header].to_vec(), lines[header + 1..].to_vec())
}

/// Rows of the item list naming `key`.
fn item_rows<'a>(screen: &'a str, key: &str) -> Vec<&'a str> {
    let (lists, _) = hw_panes(screen);
    lists
        .into_iter()
        .filter(|l| {
            let w = usize::from(crate::tabs::hardware::CLASS_PANE_W);
            l.chars().skip(w).collect::<String>().contains(key)
        })
        .collect()
}

/// The class list's row of `class` (the list is the leftmost pane).
fn class_row<'a>(screen: &'a str, class: &str) -> &'a str {
    let (lists, _) = hw_panes(screen);
    lists
        .into_iter()
        .find(|l| l.split_whitespace().next() == Some(class))
        .unwrap_or_else(|| panic!("no class row {class}: {screen}"))
}

fn event_rows(screen: &str) -> Vec<&str> {
    hw_panes(screen).1
}

fn device_event(action: DeviceAction, devpath: &str, item: DeviceItem, t: u64) -> Item {
    frame(Body::DeviceEvent(DeviceEvent {
        timestamp_ns: (T0 + t) * SEC,
        action,
        class: item.class,
        devpath: devpath.into(),
        item: Some(item),
    }))
}

#[test]
fn removed_devices_stay_listed_after_a_new_inventory() {
    let mut t = fixture("hwremoved");
    let dongle = usb("9999:0001:Z", "Dongle");
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/u/1-9",
        dongle.clone(),
        100,
    ));
    t.model.ingest(device_event(
        DeviceAction::Remove,
        "/devices/u/1-9",
        dongle,
        110,
    ));
    // The daemon's next inventory no longer lists it.
    let items = vec![usb(USB_A, "Receiver"), usb(USB_B, "Stick")];
    t.model.ingest(frame(Body::HwInventory(HwInventory {
        timestamp_ns: (T0 + 120) * SEC,
        class: DeviceClass::Usb,
        part: 1,
        parts: 1,
        digest: eyelid_hw::digest::class_digest(&items),
        items,
    })));
    t.set_active(TabId::Hardware);
    press(&mut t, &[Key::Right]);
    let s = screen(&mut t, 140, 35);
    let row = item_rows(&s, "9999:0001:Z")
        .into_iter()
        .find(|l| l.contains("NEW"))
        .unwrap_or_else(|| panic!("{s}"));
    assert!(
        row.contains("Acme Dongle") && row.contains("REMOVED"),
        "{row}"
    );
    assert!(row.contains("hotplug"), "how it was registered: {row}");
    let usb_row = class_row(&s, "usb");
    assert_eq!(
        usb_row.split_whitespace().take(6).collect::<Vec<_>>(),
        ["usb", "2", "-", "1", "1", "1"],
        "one gone: {usb_row}"
    );
}

#[test]
fn usb_interfaces_are_named_after_their_own_adapter() {
    let mut t = fixture("hwusbtwins");
    let attrs = |v: &[(&str, &str)]| {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect::<Vec<_>>()
    };
    // Two adapters with the same ids (one rebranded) and their interfaces
    for (i, (serial, product)) in [("S1", "Alpha LAN"), ("S2", "Beta LAN")].iter().enumerate() {
        let port = format!("1-{}", i + 1);
        t.model.ingest(device_event(
            DeviceAction::Add,
            &format!("/devices/pci0000:00/0000:00:14.0/usb1/{port}"),
            DeviceItem::new(
                DeviceClass::Usb,
                format!("0bda:8153:{serial}"),
                attrs(&[
                    ("vendor_id", "0bda"),
                    ("product_id", "8153"),
                    ("serial", serial),
                    ("product", product),
                ]),
            ),
            10 + i as u64,
        ));
    }
    for (mac, serial) in [
        ("mac:00:e0:4c:68:00:01", "S1"),
        ("mac:00:e0:4c:68:00:02", "S2"),
    ] {
        t.model.ingest(device_event(
            DeviceAction::Add,
            "/devices/virtual/none",
            DeviceItem::new(
                DeviceClass::Net,
                mac,
                attrs(&[
                    ("bus", "usb"),
                    ("parent", &format!("usb:0bda:8153:{serial}")),
                ]),
            ),
            20,
        ));
    }
    t.set_active(TabId::Hardware);
    t.tabs
        .hardware
        .select(DeviceClass::Net, "mac:00:e0:4c:68:00:02");
    let s = screen(&mut t, 220, 35);
    assert!(
        item_rows(&s, "68:00:01")
            .iter()
            .any(|l| l.contains("Alpha LAN")),
        "{s}"
    );
    assert!(
        item_rows(&s, "68:00:02")
            .iter()
            .any(|l| l.contains("Beta LAN")),
        "{s}"
    );
}

#[test]
fn pci_and_net_items_are_named_with_driver_and_parent() {
    let mut t = fixture("hwnames");
    t.set_ids(crate::ids::Ids {
        pci: Some(crate::ids::IdsFile::parse(
            "8086  Intel Corporation\n\t15bc  Ethernet Connection (7) I219-V\n\t\t17aa 3e2b  ThinkPad\nC 02  Network controller\n\t00  Ethernet controller\n"
                .into(),
        )),
        usb: None,
    });
    let attrs = |v: &[(&str, &str)]| {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect::<Vec<_>>()
    };
    let nic = DeviceItem::new(
        DeviceClass::Pci,
        "0000:00:1f.6",
        attrs(&[
            ("vendor", "8086"),
            ("device", "15bc"),
            ("subsystem_vendor", "17aa"),
            ("subsystem_device", "3e2b"),
            ("class", "020000"),
            ("driver", "e1000e"),
        ]),
    );
    // Unknown to the database: named by class and ids.
    let other = DeviceItem::new(
        DeviceClass::Pci,
        "0000:00:1f.7",
        attrs(&[("vendor", "1af4"), ("device", "1000"), ("class", "020000")]),
    );
    let eth = DeviceItem::new(
        DeviceClass::Net,
        "mac:3c:52:82:ab:cd:01",
        attrs(&[
            ("bus", "pci"),
            ("driver", "e1000e"),
            ("parent", "pci:0000:00:1f.6"),
        ]),
    );
    // A USB adapter: named after the USB device it hangs off.
    let dongle = DeviceItem::new(
        DeviceClass::Usb,
        "0bda:8153:S1",
        attrs(&[
            ("vendor_id", "0bda"),
            ("product_id", "8153"),
            ("manufacturer", "Realtek"),
            ("product", "USB 10/100/1000 LAN"),
        ]),
    );
    let usb_eth = DeviceItem::new(
        DeviceClass::Net,
        "mac:00:e0:4c:68:00:01",
        attrs(&[
            ("bus", "usb"),
            ("driver", "r8152"),
            ("parent", "usb:0bda:8153"),
        ]),
    );
    // The interface arrives, and is drawn, before its PCI device is known.
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/pci0000:00/0000:00:1f.6/net/eno1",
        eth,
        99,
    ));
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/pci0000:00/0000:00:14.0/usb1/1-4",
        dongle,
        97,
    ));
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/pci0000:00/0000:00:14.0/usb1/1-4/1-4:1.0/net/enx1",
        usb_eth,
        98,
    ));
    t.set_active(TabId::Hardware);
    t.tabs
        .hardware
        .select(DeviceClass::Net, "mac:3c:52:82:ab:cd:01");
    let s = screen(&mut t, 220, 35);
    assert!(
        item_rows(&s, "mac:3c:52:82")
            .iter()
            .any(|l| l.contains("PCI device 0000:00:1f.6 (e1000e, pci:0000:00:1f.6)")),
        "{s}"
    );
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/pci0000:00/0000:00:1f.6",
        nic,
        100,
    ));
    t.model.ingest(device_event(
        DeviceAction::Add,
        "/devices/pci0000:00/0000:00:1f.7",
        other,
        101,
    ));
    t.tabs.hardware.select(DeviceClass::Pci, "0000:00:1f.6");
    let s = screen(&mut t, 220, 35);
    assert!(
        item_rows(&s, "0000:00:1f.6")
            .iter()
            .any(|l| l.contains("Intel Corporation Ethernet Connection (7) I219-V (e1000e)")),
        "{s}"
    );
    assert!(
        item_rows(&s, "0000:00:1f.7")
            .iter()
            .any(|l| l.contains("Ethernet controller [1af4:1000]")),
        "{s}"
    );
    let key = "0000:00:1f.6";
    t.tabs.hardware.select(DeviceClass::Pci, key);
    press(&mut t, &[Key::Enter]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!()
    };
    let text = d.pager.lines().join("\n");
    assert!(
        text.contains("kind:         Network controller / Ethernet controller"),
        "{text}"
    );
    assert!(text.contains("subsystem:    ThinkPad"), "{text}");
    assert!(text.contains("  driver:      e1000e"), "{text}");
    assert!(text.contains("(via hotplug add event)"), "{text}");

    press(&mut t, &[Key::Esc]);
    t.tabs
        .hardware
        .select(DeviceClass::Net, "mac:3c:52:82:ab:cd:01");
    let s = screen(&mut t, 220, 35);
    // The name follows the PCI device that arrived after the interface was first drawn
    // (only the PCI class changed since).
    assert!(
        item_rows(&s, "mac:3c:52:82").iter().any(|l| l.contains(
            "Intel Corporation Ethernet Connection (7) I219-V (e1000e, pci:0000:00:1f.6)"
        )),
        "{s}"
    );
    assert!(
        item_rows(&s, "mac:00:e0:4c")
            .iter()
            .any(|l| l.contains("Realtek USB 10/100/1000 LAN (r8152, usb:0bda:8153)")),
        "{s}"
    );
    press(&mut t, &[Key::Enter]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!()
    };
    let text = d.pager.lines().join("\n");
    assert!(
        text.contains(
            "  parent:      pci:0000:00:1f.6 (Intel Corporation Ethernet Connection (7) I219-V)"
        ),
        "{text}"
    );
}

#[test]
fn hardware_warns_when_the_daemon_loaded_another_baseline() {
    let mut t = fixture("daemonfp");
    t.set_active(TabId::Hardware);
    assert!(!screen(&mut t, 160, 35).contains("WARNING"));
    let path = t.baseline.path().display().to_string();
    t.model.ingest(frame(eyelid_logfmt::body::Body::Notice(
        eyelid_logfmt::body::Notice {
            timestamp_ns: 1,
            level: eyelid_logfmt::body::NoticeLevel::Warning,
            category: "hardware_baseline".into(),
            severity: eyelid_common::Severity::Low,
            message: format!("hardware baseline {path}: 3 entries, fingerprint 0123456789abcdef"),
        },
    )));
    let s = screen(&mut t, 200, 35);
    assert!(s.contains("WARNING: the daemon has not loaded"), "{s}");
    assert!(s.contains("0123456789abcdef"));
    assert!(t.model.notice.is_none(), "informational: no red header bar");
}

#[test]
fn a_daemon_baseline_at_another_path_is_not_a_mismatch() {
    let mut t = fixture("daemonpath");
    t.set_active(TabId::Hardware);
    t.model
        .ingest(frame(Body::Notice(eyelid_logfmt::body::Notice {
            timestamp_ns: 1,
            level: eyelid_logfmt::body::NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message:
                "hardware baseline /etc/eyelid/other.toml: 3 entries, fingerprint 0123456789abcdef"
                    .into(),
        })));
    let s = screen(&mut t, 200, 35);
    assert!(s.contains("daemon uses /etc/eyelid/other.toml"), "{s}");
    assert!(!s.contains("WARNING"));
}

#[test]
fn export_notes_name_why_the_list_is_incomplete() {
    let mut t = fixture("notes");
    assert!(t.export_notes().is_empty());
    t.history = HistoryState::Truncated;
    let truncated = ["history truncated; older alerts not included"];
    assert_eq!(t.export_notes(), truncated);
    t.history = HistoryState::TruncatedApproximate;
    assert_eq!(t.export_notes(), truncated);
    t.history = HistoryState::Done;
    for i in 0..MAX_ALERTS as u64 {
        t.model
            .ingest(alert(1000 + i, "bulk", Severity::Low, None, &[]));
    }
    assert_eq!(
        t.export_notes(),
        ["alert list capped; older alerts not included"]
    );
}

#[test]
fn hardware_without_a_baseline_file() {
    let missing = std::env::temp_dir().join("eyelid-top-no-such-baseline.toml");
    let mut t = top(fixture_model(), &missing);
    t.set_active(TabId::Hardware);
    let s = screen(&mut t, 120, 35);
    assert!(s.contains("missing"), "{s}");
    assert!(s.contains("no baseline"));
}

#[test]
fn process_connection_dns_and_event_tabs() {
    let mut t = fixture("others");
    t.set_active(TabId::Processes);
    let s = screen(&mut t, 100, 30);
    assert!(lines_with(&s, "curl").len() == 1 && lines_with(&s, "bash").len() == 1);

    t.set_active(TabId::Connections);
    let s = screen(&mut t, 120, 30);
    let row = lines_with(&s, "example.test:443").pop().unwrap();
    assert!(
        row.contains("200") && row.contains("curl") && row.contains("10.0.0.1:40000"),
        "{s}"
    );

    t.set_active(TabId::Dns);
    let s = screen(&mut t, 120, 30);
    assert!(
        lines_with(&s, "example.test").len() == 2,
        "queries and domains: {s}"
    );
    assert!(s.contains("QUERIES") && s.contains("NOERROR"));

    t.set_active(TabId::Events);
    let s = screen(&mut t, 120, 30);
    let rows: Vec<&str> = s.lines().skip(4).take(4).collect();
    for (row, needle) in rows.iter().zip([
        "[DNS-SEEN]  PID: 200",
        "[SOCK]      PID: 200",
        "[EXEC]      PID: 200",
        "[EXEC]      PID: 100",
    ]) {
        assert!(row.contains(needle), "{needle}: {s}");
    }
    assert!(rows[0].contains("example.test") && rows[2].contains("/bin/curl"));
    assert!(rows[3].contains("/bin/bash"));
}

#[test]
fn dns_tab_marks_a_late_answer() {
    let mut model = fixture_model();
    let mut late = crate::model::support::dns("example.test", 70 * 1_000_000_000);
    if let eyelid_common::TelemetryRecord::DnsQuery(d) = &mut late {
        d.late = true;
    }
    model.apply(late);
    let mut t = top(model, &write_baseline("late"));
    t.set_active(TabId::Dns);
    let s = screen(&mut t, 120, 30);
    assert_eq!(lines_with(&s, "LATE").len(), 1, "{s}");
    assert_eq!(lines_with(&s, "SEEN").len(), 1, "{s}");
}

#[test]
fn process_selection_follows_its_pid_and_enter_asks_for_a_report() {
    let mut t = fixture("procsel");
    t.set_active(TabId::Processes);
    screen(&mut t, 100, 30);
    t.model.ingest(frame(Body::Record(
        eyelid_common::TelemetryRecord::ProcessExec(eyelid_common::ProcessEvent {
            pid: 300,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "new".into(),
            filename: "/bin/new".into(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            unlinked: false,
            exe_name: String::new(),
            timestamp_ns: (T0 + 500) * SEC,
        }),
    )));
    screen(&mut t, 100, 30);
    // The scan is refused (no log behind the fixture); the direct key checks below prove the pid.
    press(&mut t, &[Key::Enter]);
    assert_eq!(status(&t), Some((NO_LOG, true)));
    let env = Env {
        model: &t.model,
        baseline: &t.baseline,
        ids: &t.ids,
        now_ns: t.now_ns,
    };
    use crate::tabs::Tab;
    assert_eq!(
        t.tabs.processes.on_key(Key::Enter, &env),
        Outcome::Request(Request::Drill(Drill::Report {
            pid: 200,
            at_ns: NOW
        }))
    );
    assert_eq!(
        t.tabs.processes.on_key(Key::Char('t'), &env),
        Outcome::Request(Request::Drill(Drill::Timeline { pid: 200 }))
    );
}

#[test]
fn filter_narrows_rows_and_esc_clears_it() {
    let mut t = fixture("filter");
    press(&mut t, &chars("/ptrace"));
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("filter: ptrace"), "editing: {s}");
    assert!(lines_with(&s, "exec_tmp").is_empty());
    press(&mut t, &[Key::Enter]);
    // Wide enough that the footer keeps its right-hand filter badge.
    let s = screen(&mut t, 160, 30);
    assert!(s.contains("[filter: ptrace]"), "{s}");
    assert!(s.contains("1 of 4 alerts"), "{s}");
    assert!(lines_with(&s, "ptrace_attach").len() == 1);
    press(&mut t, &[Key::Esc]);
    let s = screen(&mut t, 100, 30);
    assert!(!lines_with(&s, "exec_tmp").is_empty() && !s.contains("[filter"));
}

#[test]
fn keys_switch_tabs_pause_help_and_quit() {
    let mut t = fixture("keys");
    for (c, tab) in ['1', '2', '3', '4', '5', '6'].iter().zip(TabId::ALL) {
        press(&mut t, &[Key::Char(*c)]);
        assert_eq!(t.active, tab);
    }
    press(&mut t, &[Key::Tab]);
    assert_eq!(t.active, TabId::Alerts);
    press(&mut t, &[Key::BackTab]);
    assert_eq!(t.active, TabId::Events);

    press(&mut t, &chars("p"));
    assert!(screen(&mut t, 100, 30)
        .lines()
        .next()
        .unwrap()
        .contains("PAUSED"));
    press(&mut t, &chars("p"));

    press(&mut t, &chars("?"));
    let s = screen(&mut t, 100, 30);
    assert!(s.contains("Up/Down, j/k") && s.contains("Esc close"), "{s}");
    // `q` closes the popup, it does not quit.
    assert_eq!(t.on_key(Key::Char('q')), Control::Redraw);
    assert!(t.overlay.is_none());
    assert_eq!(t.on_key(Key::Char('q')), Control::Quit);
    assert_eq!(t.on_key(Key::CtrlC), Control::Quit);
    press(&mut t, &chars("?"));
    assert_eq!(
        t.on_key(Key::CtrlC),
        Control::Quit,
        "Ctrl-C quits from a popup too"
    );
}

#[test]
fn daemon_notice_turns_the_header_into_a_warning() {
    let mut t = fixture("notice");
    t.model
        .ingest(frame(Body::Notice(eyelid_logfmt::body::Notice {
            timestamp_ns: 1,
            level: eyelid_logfmt::body::NoticeLevel::Warning,
            category: "general".into(),
            severity: eyelid_common::Severity::Medium,
            message: "exe helper lost".into(),
        })));
    let s = screen(&mut t, 100, 30);
    assert!(s.lines().next().unwrap().contains("WARN: exe helper lost"));
}

#[test]
fn tiny_terminals_get_a_message() {
    let mut t = fixture("tiny");
    let s = screen(&mut t, 30, 6);
    assert!(s.starts_with("terminal too small (need 40x8)"));
}

#[test]
fn hostile_text_never_reaches_the_screen_raw() {
    let mut t = fixture("hostile");
    t.model.ingest(alert(
        200,
        "evil\u{1b}[31m",
        Severity::Low,
        Some(1),
        &[("k", "v\u{202e}x\u{9b}")],
    ));
    press(&mut t, &[Key::Enter]);
    let s = screen(&mut t, 100, 30);
    assert!(!s.contains('\u{1b}') && !s.contains('\u{202e}') && !s.contains('\u{9b}'));
    assert!(s.contains("evil?[31m"));
}

mod export_flow {
    use super::*;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("eyelid-top-export-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn enter_path(t: &mut Top, path: &str) {
        press(t, &[Key::Backspace; 200]);
        press(t, &chars(path));
        press(t, &[Key::Enter]);
    }

    #[test]
    fn prompt_is_prefilled_and_exports_the_listed_rows_oldest_first() {
        let d = dir("basic");
        let mut t = fixture("exp");
        press(&mut t, &chars("s")); // medium and above: 3 rows
        press(&mut t, &chars("e"));
        let s = screen(&mut t, 100, 30);
        assert!(s.contains("write 3 alerts to"), "{s}");
        assert!(s.contains("./eyelid-alerts-20231114T222320Z.jsonl"), "{s}");
        let file = d.join("a.jsonl");
        enter_path(&mut t, file.to_str().unwrap());
        assert!(t.overlay.is_none());
        let text = std::fs::read_to_string(&file).unwrap();
        let rules: Vec<&str> = text
            .lines()
            .map(|l| {
                let at = l.find("\"rule\":\"").unwrap() + 8;
                &l[at..at + l[at..].find('"').unwrap()]
            })
            .collect();
        assert_eq!(rules, ["exec_tmp", "usb_unknown", "ptrace_attach"]);
        let s = screen(&mut t, 100, 30);
        assert!(s.contains("exported 3 alerts to"), "{s}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn csv_by_extension_and_overwrite_needs_confirmation() {
        let d = dir("csv");
        let mut t = fixture("expcsv");
        let file = d.join("a.csv");
        press(&mut t, &chars("e"));
        enter_path(&mut t, file.to_str().unwrap());
        let first = std::fs::read_to_string(&file).unwrap();
        assert!(first.starts_with(
            "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link\n"
        ));
        assert_eq!(first.lines().count(), 5);

        // Existing file: asks, `n` keeps it.
        t.model
            .ingest(alert(300, "extra", Severity::Low, None, &[]));
        press(&mut t, &chars("e"));
        enter_path(&mut t, file.to_str().unwrap());
        assert!(screen(&mut t, 100, 30).contains("overwrite? y/N"));
        press(&mut t, &chars("n"));
        assert!(t.overlay.is_none());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), first);
        assert!(screen(&mut t, 100, 30).contains("export cancelled"));

        // `y` replaces it.
        press(&mut t, &chars("e"));
        enter_path(&mut t, file.to_str().unwrap());
        press(&mut t, &chars("y"));
        assert_eq!(std::fs::read_to_string(&file).unwrap().lines().count(), 6);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn errors_and_escape() {
        let d = dir("err");
        let mut t = fixture("experr");
        press(&mut t, &chars("e"));
        enter_path(&mut t, d.join("no/such/dir/a.jsonl").to_str().unwrap());
        assert!(t
            .status
            .as_ref()
            .is_some_and(|s| s.error && s.text.contains("failed")));
        press(&mut t, &chars("e"));
        press(&mut t, &[Key::Esc]);
        assert!(t.overlay.is_none());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_listed_nothing_to_export() {
        let mut t = fixture("expnone");
        press(&mut t, &chars("/zzzz"));
        press(&mut t, &[Key::Enter]);
        press(&mut t, &chars("e"));
        assert!(t.overlay.is_none());
        assert!(screen(&mut t, 100, 30).contains("no alerts to export"));
    }
}

#[test]
fn every_list_starts_with_its_first_row_current() {
    // Enter acts on the first row of a fresh list, `j` goes to the second.
    let mut t = fixture("first");
    press(&mut t, &[Key::Enter]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!("no detail")
    };
    assert!(
        d.title.contains("ptrace_attach"),
        "newest first: {}",
        d.title
    );
    press(&mut t, &[Key::Esc, Key::Char('j'), Key::Enter]);
    let Some(Overlay::Doc(d)) = &t.overlay else {
        panic!("no detail")
    };
    assert!(d.title.contains("usb_unknown"), "{}", d.title);

    // An emptied list gets a current row once it has one.
    let mut t = top(Model::new(), &write_baseline("firstempty"));
    screen(&mut t, 100, 30);
    assert_eq!(
        t.on_key(Key::Enter),
        Control::Continue,
        "nothing to open yet"
    );
    t.model.ingest(alert(1, "late", Severity::Low, None, &[]));
    screen(&mut t, 100, 30);
    press(&mut t, &[Key::Enter]);
    assert!(matches!(&t.overlay, Some(Overlay::Doc(d)) if d.title.contains("late")));
}
