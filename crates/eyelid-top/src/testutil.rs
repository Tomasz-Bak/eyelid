//! Fixtures shared by the unit tests.

use crate::app::{Init, Top};
pub(crate) use crate::model::support::frame;
use crate::model::{BaselineView, Model};
use eyelid_common::{
    Alert, DeviceAction, DeviceClass, DeviceEvent, DeviceItem, DnsAction, DnsEvent, HwInventory,
    ProcessEvent, Severity, SocketEvent, TelemetryRecord,
};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::reader::Item;
use eyelid_tui::app::render_once;
use eyelid_tui::keys::Key;
use std::path::PathBuf;

pub const SEC: u64 = 1_000_000_000;
/// Time of the fixture's first event (seconds).
pub const T0: u64 = 1_700_000_000;
/// The fixture's "now".
pub const NOW: u64 = (T0 + 600) * SEC;

pub fn alert(
    t: u64,
    rule: &str,
    sev: Severity,
    pid: Option<u32>,
    details: &[(&str, &str)],
) -> Item {
    frame(Body::Alert(Alert {
        timestamp_ns: (T0 + t) * SEC,
        rule: rule.into(),
        severity: sev,
        pid,
        comm: pid.map(|_| "sh".to_string()),
        summary: format!("{rule} happened"),
        details: details
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }))
}

pub fn usb(key: &str, model: &str) -> DeviceItem {
    DeviceItem::new(
        DeviceClass::Usb,
        key,
        vec![
            ("manufacturer".into(), "Acme".into()),
            ("model".into(), model.into()),
        ],
    )
}

pub const USB_A: &str = "046d:c52b:X";
pub const USB_B: &str = "1234:5678:Y";
pub const USB_GONE: &str = "dead:beef:Z";

fn exec(pid: u32, comm: &str, t: u64) -> Item {
    frame(Body::Record(TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: comm.into(),
        filename: format!("/bin/{comm}"),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: (T0 + t) * SEC,
    })))
}

/// Alerts of every severity, two processes, a connection, a DNS query, a verified USB
/// inventory (two devices) and a PCI device that appeared.
pub fn fixture_model() -> Model {
    let mut m = Model::new();
    m.ingest(alert(10, "low_rule", Severity::Low, None, &[]));
    m.ingest(alert(20, "exec_tmp", Severity::Medium, Some(7), &[]));
    m.ingest(alert(
        30,
        "usb_unknown",
        Severity::High,
        None,
        &[("key", USB_B)],
    ));
    m.ingest(alert(40, "ptrace_attach", Severity::Critical, Some(9), &[]));
    m.ingest(exec(100, "bash", 50));
    m.ingest(exec(200, "curl", 60));
    m.ingest(frame(Body::Record(TelemetryRecord::SocketState(
        SocketEvent {
            pid: 200,
            protocol: 6,
            family: 2,
            saddr: "10.0.0.1".parse().unwrap(),
            daddr: "93.184.216.34".parse().unwrap(),
            sport: 40000,
            dport: 443,
            old_state: 2,
            new_state: eyelid_common::proto::TCP_ESTABLISHED,
            timestamp_ns: (T0 + 61) * SEC,
            remote_domain: Some("example.test".into()),
        },
    ))));
    m.ingest(frame(Body::Record(TelemetryRecord::DnsQuery(DnsEvent {
        client_addr: "10.0.0.1:5353".parse().unwrap(),
        server_addr: "10.0.0.53:53".parse().unwrap(),
        client_pid: Some(200),
        client_comm: Some("curl".into()),
        domain: "example.test".into(),
        qtype: 1,
        action: DnsAction::Observed,
        rcode: Some(0),
        latency_us: 250,
        timestamp_ns: (T0 + 60) * SEC,
        answers: Vec::new(),
        truncated: false,
        unsolicited: false,
        late: false,
    }))));
    let items = vec![usb(USB_A, "Receiver"), usb(USB_B, "Stick")];
    m.ingest(frame(Body::HwInventory(HwInventory {
        timestamp_ns: (T0 + 5) * SEC,
        class: DeviceClass::Usb,
        part: 1,
        parts: 1,
        digest: eyelid_hw::digest::class_digest(&items),
        items,
    })));
    m.ingest(frame(Body::DeviceEvent(DeviceEvent {
        timestamp_ns: (T0 + 70) * SEC,
        action: DeviceAction::Add,
        class: DeviceClass::Pci,
        devpath: "/devices/pci0000:00/0000:00:02.0".into(),
        item: Some(DeviceItem::new(
            DeviceClass::Pci,
            "0000:00:02.0",
            vec![
                ("vendor".into(), "8086".into()),
                ("device".into(), "46a6".into()),
                ("class".into(), "030000".into()),
                ("driver".into(), "i915".into()),
            ],
        )),
    })));
    m
}

/// A baseline file knowing `USB_A` as is, `USB_B` with another model and a device that is
/// not present.
pub fn write_baseline(tag: &str) -> PathBuf {
    use eyelid_hw::baseline::{Annotation, Baseline};
    let ann = Annotation {
        changed: "2026-01-01T00:00:00Z".into(),
        by: "root".into(),
        basis: "install".into(),
        reason: "fixture".into(),
    };
    let b = Baseline::from_inventory(
        &[(
            DeviceClass::Usb,
            vec![
                usb(USB_A, "Receiver"),
                usb(USB_B, "Old stick"),
                usb(USB_GONE, "Ghost"),
            ],
        )],
        ann,
    );
    let path =
        std::env::temp_dir().join(format!("eyelid-top-test-{tag}-{}.toml", std::process::id()));
    std::fs::write(&path, b.render()).unwrap();
    path
}

pub fn top(model: Model, baseline: &std::path::Path) -> Top {
    let mut t = Top::new(Init {
        model,
        source: None,
        baseline: BaselineView::new(baseline),
        ids: crate::ids::Ids::default(),
        history_mb: 1,
        history: false,
    });
    t.set_now_ns(NOW);
    t
}

/// The screen of `top` as one string, rows joined by newlines.
pub fn screen(top: &mut Top, cols: u16, rows: u16) -> String {
    render_once(top, cols, rows).to_plain_lines().join("\n")
}

pub fn press(top: &mut Top, keys: &[Key]) {
    use eyelid_tui::app::App;
    for k in keys {
        top.on_key(*k);
    }
}

pub fn chars(s: &str) -> Vec<Key> {
    s.chars().map(Key::Char).collect()
}
