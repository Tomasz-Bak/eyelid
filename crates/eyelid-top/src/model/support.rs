//! Helpers shared by the model's unit tests.

use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::{Frame, SealCheck};
use eyelid_logfmt::reader::Item;

pub(crate) fn frame(body: Body) -> Item {
    Item::Frame(Frame {
        offset: 0,
        seq: 1,
        body,
        link: [0; 16],
        seal: SealCheck::NotApplicable,
    })
}

pub(super) fn item(
    class: eyelid_common::DeviceClass,
    key: &str,
    v: &str,
) -> eyelid_common::DeviceItem {
    eyelid_common::DeviceItem::new(class, key, vec![("model".to_string(), v.to_string())])
}

pub(super) fn usb(key: &str, v: &str) -> eyelid_common::DeviceItem {
    item(eyelid_common::DeviceClass::Usb, key, v)
}

// Telemetry records for the model's tests.

pub(crate) fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

pub(crate) fn exec_ev(pid: u32, ppid: u32, ts: u64, snapshot: bool) -> eyelid_common::ProcessEvent {
    eyelid_common::ProcessEvent {
        pid,
        ppid,
        uid: 1000,
        gid: 1000,
        comm: format!("c{pid}"),
        filename: format!("/bin/c{pid}"),
        exe_hash: None,
        exe_path: None,
        snapshot,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: ts,
    }
}

pub(crate) fn exec(pid: u32, ts: u64) -> eyelid_common::TelemetryRecord {
    eyelid_common::TelemetryRecord::ProcessExec(exec_ev(pid, 1, ts, false))
}

pub(crate) fn exit(pid: u32, ts: u64) -> eyelid_common::TelemetryRecord {
    eyelid_common::TelemetryRecord::ProcessExit(eyelid_common::ProcessExitEvent::new(pid, 0, ts))
}

pub(crate) fn sock_ev(
    pid: u32,
    sport: u16,
    old: u8,
    new: u8,
    ts: u64,
) -> eyelid_common::SocketEvent {
    eyelid_common::SocketEvent {
        pid,
        protocol: 6,
        family: 2,
        saddr: ip("10.0.0.1"),
        daddr: ip("93.184.216.34"),
        sport,
        dport: 443,
        old_state: old,
        new_state: new,
        timestamp_ns: ts,
        remote_domain: None,
    }
}

pub(crate) fn sock(
    pid: u32,
    sport: u16,
    old: u8,
    new: u8,
    ts: u64,
) -> eyelid_common::TelemetryRecord {
    eyelid_common::TelemetryRecord::SocketState(sock_ev(pid, sport, old, new, ts))
}

pub(crate) fn key_of(sport: u16) -> super::ConnKey {
    super::ConnKey {
        protocol: 6,
        saddr: ip("10.0.0.1"),
        sport,
        daddr: ip("93.184.216.34"),
        dport: 443,
    }
}

pub(crate) fn dns(domain: &str, ts: u64) -> eyelid_common::TelemetryRecord {
    eyelid_common::TelemetryRecord::DnsQuery(eyelid_common::DnsEvent {
        client_addr: "10.0.0.1:5353".parse().unwrap(),
        server_addr: "10.0.0.53:53".parse().unwrap(),
        client_pid: Some(1),
        client_comm: None,
        domain: domain.to_string(),
        qtype: 1,
        action: eyelid_common::DnsAction::Observed,
        rcode: Some(0),
        latency_us: 10,
        timestamp_ns: ts,
        answers: Vec::new(),
        truncated: false,
        unsolicited: false,
        late: false,
    })
}

pub(crate) fn enc_dns(ts: u64) -> eyelid_common::TelemetryRecord {
    eyelid_common::TelemetryRecord::EncryptedDns(eyelid_common::EncryptedDnsEvent {
        pid: 1,
        comm: None,
        kind: eyelid_common::EncryptedDnsKind::Dot,
        protocol: 6,
        daddr: ip("1.1.1.1"),
        dport: 853,
        basis: eyelid_common::EncryptedDnsBasis::Port,
        remote_domain: None,
        timestamp_ns: ts,
    })
}
