use super::*;

fn msg(header: &str, env: &[&str]) -> Vec<u8> {
    let mut v = header.as_bytes().to_vec();
    v.push(0);
    for e in env {
        v.extend_from_slice(e.as_bytes());
        v.push(0);
    }
    v
}

const USB: &str = "/devices/pci0000:00/0000:00:14.0/usb1/1-2";

fn usb_device(action: &str) -> Vec<u8> {
    msg(
        &format!("{action}@{USB}"),
        &[
            &format!("ACTION={action}"),
            &format!("DEVPATH={USB}"),
            "SUBSYSTEM=usb",
            "DEVTYPE=usb_device",
            "PRODUCT=46d/c52b/1201",
            "TYPE=0/0/0",
            "BUSNUM=001",
            "DEVNUM=005",
            "SEQNUM=4321",
        ],
    )
}

#[test]
fn usb_device_add_and_remove() {
    let ev = parse(&usb_device("add")).unwrap();
    assert_eq!(ev.action, DeviceAction::Add);
    assert_eq!(ev.devpath, USB);
    assert_eq!(ev.subsystem, "usb");
    assert_eq!(ev.devtype.as_deref(), Some("usb_device"));
    assert_eq!(ev.seqnum, Some(4321));
    assert_eq!(classify(&ev), Some(Target::Device(DeviceClass::Usb)));
    let ev = parse(&usb_device("remove")).unwrap();
    assert_eq!(ev.action, DeviceAction::Remove);
    assert_eq!(classify(&ev), Some(Target::Device(DeviceClass::Usb)));
}

#[test]
fn usb_interface_and_bind() {
    let path = format!("{USB}/1-2:1.0");
    let m = msg(
        &format!("bind@{path}"),
        &[
            "ACTION=bind",
            "SUBSYSTEM=usb",
            "DEVTYPE=usb_interface",
            "DRIVER=usbhid",
            "SEQNUM=77",
        ],
    );
    let ev = parse(&m).unwrap();
    assert_eq!(ev.action, DeviceAction::Bind);
    assert_eq!(classify(&ev), Some(Target::UsbInterface));
}

#[test]
fn block_disk_partition_net_pci() {
    let disk = parse(&msg(
        "add@/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda",
        &[
            "SUBSYSTEM=block",
            "DEVTYPE=disk",
            "MAJOR=8",
            "MINOR=0",
            "SEQNUM=9",
        ],
    ))
    .unwrap();
    assert_eq!(classify(&disk), Some(Target::Device(DeviceClass::Block)));
    let part = parse(&msg(
        "add@/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1",
        &["SUBSYSTEM=block", "DEVTYPE=partition", "PARTN=1"],
    ))
    .unwrap();
    assert_eq!(classify(&part), None);
    let net = parse(&msg(
        "add@/devices/pci0000:00/0000:00:1f.6/net/eno1",
        &["SUBSYSTEM=net", "INTERFACE=eno1", "IFINDEX=2"],
    ))
    .unwrap();
    assert_eq!(net.devtype, None);
    assert_eq!(classify(&net), Some(Target::Device(DeviceClass::Net)));
    let pci = parse(&msg(
        "add@/devices/pci0000:00/0000:00:1c.0/0000:03:00.0",
        &["SUBSYSTEM=pci", "PCI_ID=8086:2723"],
    ))
    .unwrap();
    assert_eq!(classify(&pci), Some(Target::Device(DeviceClass::Pci)));
}

#[test]
fn virtual_and_other_subsystems_are_not_classified() {
    for (h, sub, ty) in [
        ("add@/devices/virtual/net/veth12ab", "net", None),
        ("add@/devices/virtual/block/loop0", "block", Some("disk")),
        ("add@/devices/virtual/block/dm-0", "block", Some("disk")),
        (
            "add@/devices/pci0000:00/0000:00:1f.0/tty/ttyS0",
            "tty",
            None,
        ),
        ("change@/devices/system/cpu/cpu0", "cpu", None),
    ] {
        let mut env = vec![format!("SUBSYSTEM={sub}")];
        if let Some(t) = ty {
            env.push(format!("DEVTYPE={t}"));
        }
        let env: Vec<&str> = env.iter().map(String::as_str).collect();
        let ev = parse(&msg(h, &env)).unwrap();
        assert_eq!(classify(&ev), None, "{h}");
    }
}

#[test]
fn malformed_input_is_rejected() {
    assert_eq!(parse(b""), None);
    assert_eq!(parse(b"\0"), None);
    assert_eq!(parse(b"garbage"), None);
    assert_eq!(parse(b"libudev\0\xfe\xed\xca\xfe\x28\0\0\0"), None);
    assert_eq!(parse(&msg("add@", &["SUBSYSTEM=usb"])), None);
    assert_eq!(parse(&msg("add@/devices", &["SUBSYSTEM=usb"])), None);
    assert_eq!(parse(&msg("add@/etc/passwd", &["SUBSYSTEM=usb"])), None);
    assert_eq!(
        parse(&msg("add@/devices/../../etc", &["SUBSYSTEM=usb"])),
        None
    );
    assert_eq!(parse(&msg("add@/devices/a//b", &["SUBSYSTEM=usb"])), None);
    assert_eq!(parse(&msg("explode@/devices/a", &["SUBSYSTEM=usb"])), None);
    assert_eq!(parse(&msg("rescan@/devices/a", &["SUBSYSTEM=usb"])), None);
    assert_eq!(parse(&msg("add@/devices/a", &["DEVTYPE=usb_device"])), None);
    assert_eq!(parse(&msg("add@/devices/a", &["SUBSYSTEM="])), None);
    assert_eq!(parse(b"add@/devices/\xff\xfe\0SUBSYSTEM=usb\0"), None);
    let long = format!("add@/devices/{}", "a".repeat(DEVICE_MAX_DEVPATH));
    assert_eq!(parse(&msg(&long, &["SUBSYSTEM=usb"])), None);
}

#[test]
fn bad_env_entries_are_skipped() {
    let mut m = msg("add@/devices/a/b", &["noequals", "SEQNUM=notanumber"]);
    m.extend_from_slice(b"SUBSYSTEM=\xff\xfe\0SUBSYSTEM=usb\0SUBSYSTEM=pci\0");
    let ev = parse(&m).unwrap();
    assert_eq!(ev.subsystem, "usb");
    assert_eq!(ev.seqnum, None);
}

#[test]
fn datagram_filter_keeps_only_untruncated_kernel_messages() {
    let m = usb_device("add");
    assert!(matches!(decode_datagram(&m, 0, 0), Recv::Event(_)));
    assert_eq!(decode_datagram(&m, 0, 1234), Recv::Ignored);
    assert_eq!(decode_datagram(&m, libc::MSG_TRUNC, 0), Recv::Ignored);
    assert_eq!(decode_datagram(b"junk", 0, 0), Recv::Ignored);
}

#[test]
fn socket_times_out_when_quiet() {
    match UeventSocket::open() {
        Ok(s) => {
            // Real hosts may deliver events; only a clean outcome is required.
            let r = s.recv(0).unwrap();
            assert!(matches!(
                r,
                Recv::Timeout | Recv::Event(_) | Recv::Ignored | Recv::Overflow
            ));
        }
        // Sandboxes without netlink support.
        Err(e) => assert!(
            matches!(
                e.raw_os_error(),
                Some(libc::EPERM)
                    | Some(libc::EACCES)
                    | Some(libc::EPROTONOSUPPORT)
                    | Some(libc::EAFNOSUPPORT)
            ),
            "{e}"
        ),
    }
}
