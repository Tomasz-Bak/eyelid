//! Record builders shared by the unit tests.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use eyelid_common::events::{
    DnsAction, DnsEvent, EncryptedDnsBasis, EncryptedDnsEvent, EncryptedDnsKind,
};
use eyelid_common::{proto, ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord};

pub(crate) const SEC: u64 = 1_000_000_000;

pub(crate) fn proc_event(pid: u32, ppid: u32, comm: &str, path: &str, ts: u64) -> ProcessEvent {
    ProcessEvent {
        pid,
        ppid,
        uid: 0,
        gid: 0,
        comm: comm.to_owned(),
        filename: path.to_owned(),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        unlinked: false,
        exe_name: String::new(),
        timestamp_ns: ts,
    }
}

pub(crate) fn exec(pid: u32, ppid: u32, comm: &str, path: &str, ts: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(proc_event(pid, ppid, comm, path, ts))
}

/// A `/proc`-scan exec (process predates the daemon); `ts` is the process start time.
pub(crate) fn snapshot(pid: u32, ppid: u32, comm: &str, path: &str, ts: u64) -> TelemetryRecord {
    let mut p = proc_event(pid, ppid, comm, path, ts);
    p.snapshot = true;
    TelemetryRecord::ProcessExec(p)
}

pub(crate) fn exec_hashed(
    pid: u32,
    comm: &str,
    path: &str,
    hash: [u8; 32],
    ts: u64,
) -> TelemetryRecord {
    let mut p = proc_event(pid, 1, comm, path, ts);
    p.exe_hash = Some(hash);
    TelemetryRecord::ProcessExec(p)
}

pub(crate) fn exit(pid: u32, code: i32, ts: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExit(ProcessExitEvent::new(pid, code, ts))
}

pub(crate) fn exit_after(pid: u32, code: i32, duration_ms: u64, ts: u64) -> TelemetryRecord {
    let mut e = ProcessExitEvent::new(pid, code, ts);
    e.duration_ms = Some(duration_ms);
    TelemetryRecord::ProcessExit(e)
}

/// A TCP transition on `10.0.0.1:sport -> 10.0.0.2:dport`.
pub(crate) fn sock(pid: u32, sport: u16, dport: u16, old: u8, new: u8, ts: u64) -> TelemetryRecord {
    TelemetryRecord::SocketState(SocketEvent {
        pid,
        protocol: proto::IPPROTO_TCP,
        family: proto::AF_INET,
        saddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        daddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        sport,
        dport,
        old_state: old,
        new_state: new,
        timestamp_ns: ts,
        remote_domain: None,
    })
}

pub(crate) fn sock_domain(pid: u32, domain: &str, ts: u64) -> TelemetryRecord {
    let TelemetryRecord::SocketState(mut s) = sock(pid, 1000, 443, 0, proto::TCP_ESTABLISHED, ts)
    else {
        unreachable!()
    };
    s.remote_domain = Some(domain.to_owned());
    TelemetryRecord::SocketState(s)
}

pub(crate) fn dns(pid: Option<u32>, comm: Option<&str>, domain: &str, ts: u64) -> TelemetryRecord {
    TelemetryRecord::DnsQuery(DnsEvent {
        client_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 40000),
        server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 53)), 53),
        client_pid: pid,
        client_comm: comm.map(str::to_owned),
        domain: domain.to_owned(),
        qtype: proto::QTYPE_A,
        action: DnsAction::Observed,
        rcode: Some(0),
        latency_us: 120,
        timestamp_ns: ts,
        answers: Vec::new(),
        truncated: false,
        unsolicited: false,
        late: false,
    })
}

pub(crate) fn enc_dns(
    pid: u32,
    comm: Option<&str>,
    domain: Option<&str>,
    ts: u64,
) -> TelemetryRecord {
    TelemetryRecord::EncryptedDns(EncryptedDnsEvent {
        pid,
        comm: comm.map(str::to_owned),
        kind: EncryptedDnsKind::Dot,
        protocol: proto::IPPROTO_TCP,
        daddr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        dport: 853,
        basis: EncryptedDnsBasis::Port,
        remote_domain: domain.map(str::to_owned),
        timestamp_ns: ts,
    })
}

// ---- hardware frames ---------------------------------------------------------------------

use eyelid_common::device::attr;
use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};
use eyelid_logfmt::body::Boot;

pub(crate) fn item(class: DeviceClass, key: &str, attrs: &[(&str, &str)]) -> DeviceItem {
    DeviceItem::new(
        class,
        key,
        attrs
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
    )
}

pub(crate) fn usb_item(key: &str, product: &str) -> DeviceItem {
    item(DeviceClass::Usb, key, &[(attr::PRODUCT, product)])
}

pub(crate) fn device_event(
    action: DeviceAction,
    class: DeviceClass,
    devpath: &str,
    item: Option<DeviceItem>,
    ts: u64,
) -> DeviceEvent {
    DeviceEvent {
        timestamp_ns: ts,
        action,
        class,
        devpath: devpath.to_owned(),
        item,
    }
}

/// A USB add (`add = true`) or remove event for `key`.
pub(crate) fn usb_event(add: bool, key: &str, product: &str, ts: u64) -> DeviceEvent {
    device_event(
        if add {
            DeviceAction::Add
        } else {
            DeviceAction::Remove
        },
        DeviceClass::Usb,
        &format!("/devices/pci0000:00/usb1/{key}"),
        Some(usb_item(key, product)),
        ts,
    )
}

/// The inventory of `class` as the daemon logs it: the real digest, one part per chunk.
pub(crate) fn inventory(
    ts: u64,
    class: DeviceClass,
    chunks: &[Vec<DeviceItem>],
) -> Vec<HwInventory> {
    let all: Vec<DeviceItem> = chunks.iter().flatten().cloned().collect();
    let digest = eyelid_hw::digest::class_digest(&all);
    inventory_with_digest(ts, class, digest, chunks)
}

pub(crate) fn inventory_with_digest(
    ts: u64,
    class: DeviceClass,
    digest: [u8; 32],
    chunks: &[Vec<DeviceItem>],
) -> Vec<HwInventory> {
    chunks
        .iter()
        .enumerate()
        .map(|(i, items)| HwInventory {
            timestamp_ns: ts,
            class,
            part: i as u16 + 1,
            parts: chunks.len() as u16,
            digest,
            items: items.clone(),
        })
        .collect()
}

pub(crate) fn boot(ts: u64) -> Boot {
    Boot {
        timestamp_ns: ts,
        daemon_pid: 1,
        version: "t".into(),
        bpf: false,
        observe: false,
        taps_loaded: false,
        boot_id: None,
        boot_time_ns: None,
        seal: None,
    }
}
