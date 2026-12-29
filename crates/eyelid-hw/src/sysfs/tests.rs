use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

/// A fixture tree under the temp dir, removed on drop.
struct Fx {
    root: PathBuf,
}

impl Fx {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let root = std::env::temp_dir().join(format!(
            "eyelid-hw-fx-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("sys")).unwrap();
        fs::create_dir_all(root.join("proc")).unwrap();
        Self { root }
    }

    fn sys(&self) -> PathBuf {
        self.root.join("sys")
    }

    fn host(&self) -> HostRoot {
        HostRoot::new(self.sys(), self.root.join("proc"))
    }

    /// Writes `sys/<rel>`; `put_proc` writes under `proc/`.
    fn put(&self, rel: &str, content: impl AsRef<[u8]>) {
        let p = self.sys().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn put_proc(&self, rel: &str, content: &str) {
        fs::write(self.root.join("proc").join(rel), content).unwrap();
    }

    fn dir(&self, rel: &str) {
        fs::create_dir_all(self.sys().join(rel)).unwrap();
    }

    /// `sys/<link>` -> `target` (relative, as sysfs does).
    fn link(&self, link: &str, target: &str) {
        let p = self.sys().join(link);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        symlink(target, p).unwrap();
    }

    /// A USB device at `devpath` (also linked in `bus/usb/devices`).
    fn usb(&self, devpath: &str, vid: &str, pid: &str, serial: Option<&str>) -> String {
        let rel = &devpath[1..];
        self.put(&format!("{rel}/idVendor"), format!("{vid}\n"));
        self.put(&format!("{rel}/idProduct"), format!("{pid}\n"));
        if let Some(s) = serial {
            self.put(&format!("{rel}/serial"), format!("{s}\n"));
        }
        let name = devpath.rsplit('/').next().unwrap();
        self.link(
            &format!("bus/usb/devices/{name}"),
            &format!("../../..{devpath}"),
        );
        rel.to_string()
    }

    fn usb_if(&self, rel: &str, port: &str, n: &str, c: &str, s: &str, p: &str) {
        let d = format!("{rel}/{port}:{n}");
        self.put(&format!("{d}/bInterfaceClass"), format!("{c}\n"));
        self.put(&format!("{d}/bInterfaceSubClass"), format!("{s}\n"));
        self.put(&format!("{d}/bInterfaceProtocol"), format!("{p}\n"));
        self.link(
            &format!("bus/usb/devices/{port}:{n}"),
            &format!("../../../{d}"),
        );
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Serves the first entry whose key is a substring of the requested path and checks every requested path is allowed
/// by [`is_privileged_attr`] once rooted at `/sys`.
struct FakePriv {
    sys: PathBuf,
    files: Vec<(&'static str, Vec<u8>)>,
}

impl PrivReader for FakePriv {
    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        // As the exe helper does: canonicalize the parent, then check.
        let real = fs::canonicalize(path.parent()?)
            .ok()?
            .join(path.file_name()?);
        let sys_real = fs::canonicalize(&self.sys).unwrap();
        let rooted = Path::new("/sys").join(real.strip_prefix(sys_real).unwrap());
        assert!(is_privileged_attr(&rooted), "{rooted:?}");
        let p = path.to_str()?;
        self.files
            .iter()
            .find(|(k, _)| p.contains(k))
            .map(|(_, v)| v.clone())
    }
}

struct NoPriv;
impl PrivReader for NoPriv {
    fn read(&self, _: &Path) -> Option<Vec<u8>> {
        None
    }
}

const XHCI: &str = "/devices/pci0000:00/0000:00:14.0";

fn usb_fixture() -> Fx {
    let fx = Fx::new();
    // Root hub.
    fx.usb(
        &format!("{XHCI}/usb1"),
        "1d6b",
        "0002",
        Some("0000:00:14.0"),
    );
    // HID + mass storage composite with a serial.
    let rel = fx.usb(&format!("{XHCI}/usb1/1-2"), "0951", "1666", Some("ABC123"));
    fx.put(&format!("{rel}/manufacturer"), "Kingston\n");
    fx.put(&format!("{rel}/product"), "DataTraveler\n");
    fx.put(&format!("{rel}/bcdDevice"), "0100\n");
    fx.usb_if(&rel, "1-2", "1.0", "03", "01", "02");
    fx.usb_if(&rel, "1-2", "1.1", "08", "06", "50");
    fx.usb_if(&rel, "1-2", "1.2", "08", "06", "50");
    // No serial: keyed by port.
    let rel = fx.usb(&format!("{XHCI}/usb1/1-3"), "046D", "C52B", None);
    fx.usb_if(&rel, "1-3", "1.0", "03", "01", "01");
    fx
}

#[test]
fn usb_scan_composite_port_key_and_root_hub() {
    let fx = usb_fixture();
    let items = fx.host().scan(DeviceClass::Usb, &NoPriv);
    let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "046d:c52b@1-3",
            "0951:1666:ABC123",
            "1d6b:0002:0000:00:14.0"
        ]
    );
    let disk = &items[1];
    assert_eq!(disk.attr("vendor_id"), Some("0951"));
    assert_eq!(disk.attr("product_id"), Some("1666"));
    assert_eq!(disk.attr("serial"), Some("ABC123"));
    assert_eq!(disk.attr("manufacturer"), Some("Kingston"));
    assert_eq!(disk.attr("product"), Some("DataTraveler"));
    assert_eq!(disk.attr("bcd_device"), Some("0100"));
    assert_eq!(disk.attr("port"), Some("1-2"));
    assert_eq!(disk.attr("interfaces"), Some("03/01/02 08/06/50"));
    let noserial = &items[0];
    assert_eq!(noserial.attr("serial"), None);
    assert_eq!(noserial.attr("vendor_id"), Some("046d"));
    assert_eq!(noserial.attr("product_id"), Some("c52b"));
    assert_eq!(noserial.attr("interfaces"), Some("03/01/01"));
    let hub = &items[2];
    assert_eq!(hub.attr("interfaces"), None);
    assert_eq!(hub.attr("port"), Some("usb1"));
}

#[test]
fn usb_item_at_and_owner_of_interface() {
    let fx = usb_fixture();
    let host = fx.host();
    let dev = format!("{XHCI}/usb1/1-2");
    let item = host.item_at(DeviceClass::Usb, &dev, &NoPriv).unwrap();
    assert_eq!(item.key, "0951:1666:ABC123");
    assert_eq!(
        item,
        host.scan(DeviceClass::Usb, &NoPriv)
            .into_iter()
            .find(|i| i.key == item.key)
            .unwrap()
    );
    // An interface path is not a device.
    assert_eq!(
        host.item_at(DeviceClass::Usb, &format!("{dev}/1-2:1.0"), &NoPriv),
        None
    );
    assert_eq!(
        host.usb_device_of(&format!("{dev}/1-2:1.0")).as_deref(),
        Some(dev.as_str())
    );
    assert_eq!(host.usb_device_of(&dev), None);
    assert_eq!(
        host.usb_device_of("/devices/a/b:1.0"),
        Some("/devices/a".into())
    );
    assert_eq!(host.usb_device_of("/devices/a:1/b:1.0"), None);
    assert_eq!(host.usb_device_of("/devices/../x/b:1.0"), None);
    assert_eq!(host.usb_device_of("/b:1.0"), None);
    // Gone device.
    assert_eq!(
        host.item_at(DeviceClass::Usb, &format!("{XHCI}/usb1/1-9"), &NoPriv),
        None
    );
}

#[test]
fn usb_device_without_ids_is_skipped_and_hostile_values_are_bounded() {
    let fx = Fx::new();
    fx.dir(&format!("{}/usb1/1-1", &XHCI[1..]));
    fx.link("bus/usb/devices/1-1", &format!("../../..{XHCI}/usb1/1-1"));
    let rel = fx.usb(&format!("{XHCI}/usb1/1-4"), "zzzz", "0001", None);
    assert!(fx.host().scan(DeviceClass::Usb, &NoPriv).is_empty());
    fx.put(&format!("{rel}/idVendor"), "dead\n");
    // 600 bytes of two-byte characters, padded with NULs and spaces.
    let mut product = "é".repeat(300).into_bytes();
    product.extend_from_slice(b"  \0\0\n");
    fx.put(&format!("{rel}/product"), product);
    fx.put(
        &format!("{rel}/manufacturer"),
        b"bad\xffbytes \n".as_slice(),
    );
    fx.put(&format!("{rel}/serial"), "   \n");
    let item = fx
        .host()
        .item_at(DeviceClass::Usb, &format!("{XHCI}/usb1/1-4"), &NoPriv)
        .unwrap();
    let product = item.attr("product").unwrap();
    assert_eq!(product.len(), 512);
    assert!(product.chars().all(|c| c == 'é'));
    assert_eq!(item.attr("manufacturer"), Some("bad\u{fffd}bytes"));
    assert_eq!(item.attr("serial"), None);
    assert_eq!(item.key, "dead:0001@1-4");
}

#[test]
fn usb_key_is_bounded_and_duplicate_serials_stay_distinct() {
    let fx = Fx::new();
    let long = "S".repeat(400);
    fx.usb(&format!("{XHCI}/usb1/1-1"), "1111", "2222", Some(&long));
    fx.usb(&format!("{XHCI}/usb1/1-2"), "1111", "2222", Some("CLONE"));
    fx.usb(&format!("{XHCI}/usb1/1-3"), "1111", "2222", Some("CLONE"));
    let items = fx.host().scan(DeviceClass::Usb, &NoPriv);
    assert_eq!(items.len(), 3);
    let mut keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
    keys.dedup();
    assert_eq!(keys.len(), 3);
    assert!(keys.contains(&"1111:2222:CLONE"));
    assert!(keys.contains(&"1111:2222:CLONE#1-3"));
    assert!(items.windows(2).all(|w| w[0].key < w[1].key));
    let big = items
        .iter()
        .find(|i| i.key == format!("1111:2222:{}", "S".repeat(246)))
        .expect("key is clamped to DEVICE_MAX_KEY bytes");
    assert_eq!(big.key.len(), DEVICE_MAX_KEY);
    assert_eq!(big.attr("serial").unwrap().len(), 400);
}

#[test]
fn pci_scan_and_item_at() {
    let fx = Fx::new();
    let slot = "devices/pci0000:00/0000:00:1f.3";
    fx.put(&format!("{slot}/vendor"), "0x8086\n");
    fx.put(&format!("{slot}/device"), "0xA0C8\n");
    fx.put(&format!("{slot}/subsystem_vendor"), "0x17AA\n");
    fx.put(&format!("{slot}/subsystem_device"), "0x22C0\n");
    fx.put(&format!("{slot}/class"), "0x040300\n");
    fx.put(&format!("{slot}/revision"), "0x20\n");
    fx.link(
        &format!("{slot}/driver"),
        "../../../bus/pci/drivers/snd_hda_intel",
    );
    fx.link(
        "bus/pci/devices/0000:00:1f.3",
        "../../../devices/pci0000:00/0000:00:1f.3",
    );
    // A bridge without subsystem ids, and an unreadable one.
    let br = "devices/pci0000:00/0000:00:1c.0";
    fx.put(&format!("{br}/vendor"), "0x8086\n");
    fx.put(&format!("{br}/device"), "0x43b8\n");
    fx.link(
        "bus/pci/devices/0000:00:1c.0",
        "../../../devices/pci0000:00/0000:00:1c.0",
    );
    fx.dir("devices/pci0000:00/0000:00:00.0");
    fx.link(
        "bus/pci/devices/0000:00:00.0",
        "../../../devices/pci0000:00/0000:00:00.0",
    );
    let items = fx.host().scan(DeviceClass::Pci, &NoPriv);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].key, "0000:00:1c.0");
    assert_eq!(items[0].attr("subsystem_vendor"), None);
    // Unbound: no driver attribute.
    assert_eq!(items[0].attr("driver"), None);
    let a = &items[1];
    assert_eq!(a.key, "0000:00:1f.3");
    assert_eq!(a.attr("vendor"), Some("8086"));
    assert_eq!(a.attr("device"), Some("a0c8"));
    assert_eq!(a.attr("subsystem_vendor"), Some("17aa"));
    assert_eq!(a.attr("subsystem_device"), Some("22c0"));
    assert_eq!(a.attr("class"), Some("040300"));
    assert_eq!(a.attr("revision"), Some("20"));
    assert_eq!(a.attr("driver"), Some("snd_hda_intel"));
    let at = fx
        .host()
        .item_at(
            DeviceClass::Pci,
            "/devices/pci0000:00/0000:00:1f.3",
            &NoPriv,
        )
        .unwrap();
    assert_eq!(&at, a);
}

#[test]
fn dmi_privileged_attributes_come_from_the_reader() {
    let fx = Fx::new();
    for (f, v) in [
        ("sys_vendor", "LENOVO"),
        ("product_name", "20XW"),
        ("board_vendor", "LENOVO"),
        ("board_name", "20XW0055"),
        ("bios_vendor", "LENOVO"),
        ("bios_version", "N32ET"),
        ("bios_date", "01/01/2022"),
    ] {
        fx.put(&format!("devices/virtual/dmi/id/{f}"), format!("{v}\n"));
    }
    fx.link("class/dmi/id", "../../devices/virtual/dmi/id");
    // Root-only files exist on disk but are not readable by tests as such: the reader decides.
    fx.put("devices/virtual/dmi/id/product_serial", "FROM-DISK\n");
    let privr = FakePriv {
        sys: fx.sys(),
        files: vec![
            ("product_serial", b"PF3ABCDE\n".to_vec()),
            (
                "product_uuid",
                b"11111111-2222-3333-4444-555555555555\n".to_vec(),
            ),
            ("board_serial", b"L1HF\0\0".to_vec()),
        ],
    };
    let item = fx.host().scan(DeviceClass::Dmi, &privr).pop().unwrap();
    assert_eq!(item.key, "dmi");
    assert_eq!(item.attr("sys_vendor"), Some("LENOVO"));
    assert_eq!(item.attr("bios_date"), Some("01/01/2022"));
    assert_eq!(item.attr("product_serial"), Some("PF3ABCDE"));
    assert_eq!(
        item.attr("product_uuid"),
        Some("11111111-2222-3333-4444-555555555555")
    );
    assert_eq!(item.attr("board_serial"), Some("L1HF"));
    assert_eq!(item.attr("chassis_serial"), None);

    let bare = fx.host().scan(DeviceClass::Dmi, &NoPriv);
    assert_eq!(bare.len(), 1);
    for n in [
        "product_serial",
        "product_uuid",
        "board_serial",
        "chassis_serial",
    ] {
        assert_eq!(bare[0].attr(n), None, "{n}");
    }
    assert_eq!(bare[0].attr("product_name"), Some("20XW"));
    // item_at ignores the path for single-item classes.
    assert_eq!(
        fx.host().item_at(DeviceClass::Dmi, "", &NoPriv).unwrap(),
        bare[0]
    );
    // No DMI at all.
    assert!(Fx::new().host().scan(DeviceClass::Dmi, &NoPriv).is_empty());
}

fn vpd80(serial: &[u8]) -> Vec<u8> {
    let mut v = vec![0x00, 0x80, 0x00, serial.len() as u8];
    v.extend_from_slice(serial);
    v
}

fn block_fixture() -> Fx {
    let fx = Fx::new();
    // NVMe disk with a wwid and controller serial, and a partition.
    let nvme = "devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0";
    fx.put(&format!("{nvme}/serial"), "S4EVNX0N123456  \n");
    fx.put(&format!("{nvme}/model"), "Samsung SSD 970 EVO\n");
    fx.put(&format!("{nvme}/nvme0n1/wwid"), "eui.0025385b71b01234\n");
    fx.put(&format!("{nvme}/nvme0n1/size"), "976773168\n");
    fx.put(&format!("{nvme}/nvme0n1/removable"), "0\n");
    fx.link(&format!("{nvme}/nvme0n1/device"), "..");
    fx.put(&format!("{nvme}/nvme0n1/nvme0n1p1/partition"), "1\n");
    fx.link(&format!("{nvme}/nvme0n1/nvme0n1p1/device"), "../..");
    fx.link("class/block/nvme0n1", &format!("../../{nvme}/nvme0n1"));
    fx.link(
        "class/block/nvme0n1p1",
        &format!("../../{nvme}/nvme0n1/nvme0n1p1"),
    );
    // SATA disk: serial only from vpd_pg80, no wwid.
    let sata = "devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0";
    fx.put(&format!("{sata}/model"), "WDC WD10EZEX-00\n");
    fx.put(&format!("{sata}/vpd_pg80"), vpd80(b"  WD-WCC6Y0XYZ123"));
    fx.put(&format!("{sata}/block/sda/size"), "1953525168\n");
    fx.put(&format!("{sata}/block/sda/removable"), "0\n");
    fx.link(&format!("{sata}/block/sda/device"), "../..");
    fx.put(&format!("{sata}/block/sda/sda1/partition"), "1\n");
    fx.link("class/block/sda", &format!("../../{sata}/block/sda"));
    fx.link("class/block/sda1", &format!("../../{sata}/block/sda/sda1"));
    // USB stick as a disk, no serial anywhere: keyed by path.
    let usb = "devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.1/host6/target6:0:0/6:0:0:0";
    fx.put(&format!("{usb}/model"), "DataTraveler\n");
    fx.put(&format!("{usb}/block/sdb/removable"), "1\n");
    fx.put(&format!("{usb}/block/sdb/size"), "15728640\n");
    fx.link(&format!("{usb}/block/sdb/device"), "../..");
    fx.link("class/block/sdb", &format!("../../{usb}/block/sdb"));
    // Virtual devices, even one that has a `device` link, are excluded.
    fx.put("devices/virtual/block/loop0/size", "0\n");
    fx.put("devices/virtual/block/dm-0/size", "100\n");
    fx.link("devices/virtual/block/dm-0/device", "../loop0");
    fx.link("class/block/loop0", "../../devices/virtual/block/loop0");
    fx.link("class/block/dm-0", "../../devices/virtual/block/dm-0");
    fx
}

#[test]
fn block_scan_nvme_sata_usb_and_exclusions() {
    let fx = block_fixture();
    let privr = FakePriv {
        sys: fx.sys(),
        files: vec![("ata1/host0", vpd80(b"  WD-WCC6Y0XYZ123"))],
    };
    let items = fx.host().scan(DeviceClass::Block, &privr);
    let keys: Vec<&str> = items.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "path:/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.1/host6/target6:0:0/6:0:0:0/block/sdb",
            "serial:WDC WD10EZEX-00:WD-WCC6Y0XYZ123",
            "wwn:eui.0025385b71b01234",
        ]
    );
    let usb = &items[0];
    assert_eq!(usb.attr("transport"), Some("usb"));
    assert_eq!(usb.attr("removable"), Some("1"));
    assert_eq!(usb.attr("serial"), None);
    assert_eq!(usb.attr("wwn"), None);
    let sata = &items[1];
    assert_eq!(sata.attr("transport"), Some("sata"));
    assert_eq!(sata.attr("serial"), Some("WD-WCC6Y0XYZ123"));
    assert_eq!(sata.attr("model"), Some("WDC WD10EZEX-00"));
    assert_eq!(sata.attr("size_sectors"), Some("1953525168"));
    let nvme = &items[2];
    assert_eq!(nvme.attr("transport"), Some("nvme"));
    assert_eq!(nvme.attr("serial"), Some("S4EVNX0N123456"));
    assert_eq!(nvme.attr("wwn"), Some("eui.0025385b71b01234"));
    assert_eq!(nvme.attr("model"), Some("Samsung SSD 970 EVO"));
    assert_eq!(nvme.attr("removable"), Some("0"));

    // Without privileged reads the SATA disk falls back to its path.
    let bare = fx.host().scan(DeviceClass::Block, &NoPriv);
    let bare_keys: Vec<&str> = bare.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        bare_keys,
        [
            "path:/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.1/host6/target6:0:0/6:0:0:0/block/sdb",
            "path:/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda",
            "wwn:eui.0025385b71b01234",
        ]
    );
    assert_eq!(bare[1].attr("transport"), Some("sata"));
    assert_eq!(bare[1].attr("serial"), None);
}

#[test]
fn block_item_at_rejects_partitions_and_virtual() {
    let fx = block_fixture();
    let host = fx.host();
    let nvme = "/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1";
    assert_eq!(
        host.item_at(DeviceClass::Block, nvme, &NoPriv),
        host.scan(DeviceClass::Block, &NoPriv)
            .into_iter()
            .find(|i| i.key.starts_with("wwn:"))
    );
    assert_eq!(
        host.item_at(DeviceClass::Block, &format!("{nvme}/nvme0n1p1"), &NoPriv),
        None
    );
    assert_eq!(
        host.item_at(DeviceClass::Block, "/devices/virtual/block/dm-0", &NoPriv),
        None
    );
    assert_eq!(
        host.item_at(DeviceClass::Block, "/devices/nowhere/block/sdz", &NoPriv),
        None
    );
}

#[test]
fn vpd_serial_parsing_is_total() {
    assert_eq!(
        parse_vpd_serial(&vpd80(b"  ABC \0")).as_deref(),
        Some("ABC")
    );
    assert_eq!(parse_vpd_serial(&vpd80(b"   ")), None);
    assert_eq!(parse_vpd_serial(&[]), None);
    assert_eq!(parse_vpd_serial(&[0, 0x80, 0]), None);
    // Wrong page code (vpd_pg83 content).
    assert_eq!(parse_vpd_serial(&[0, 0x83, 0, 3, b'a', b'b', b'c']), None);
    // Declared length longer than the data, and shorter than the data.
    assert_eq!(
        parse_vpd_serial(&[0, 0x80, 0xff, 0xff, b'a', b'b']).as_deref(),
        Some("ab")
    );
    assert_eq!(
        parse_vpd_serial(&[0, 0x80, 0, 1, b'a', b'b']).as_deref(),
        Some("a")
    );
    let huge = vpd80(&[b'x'; 200]);
    assert_eq!(parse_vpd_serial(&huge).unwrap().len(), 200);
    let mut page = vec![0, 0x80, 0xff, 0xff];
    page.extend(std::iter::repeat_n(b'y', 2000));
    assert_eq!(
        parse_vpd_serial(&page).unwrap().len(),
        DEVICE_MAX_ATTR_VALUE
    );
}

#[test]
fn transport_from_devpath() {
    for (p, t) in [
        (
            "/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host3/target3:0:0/3:0:0:0/block/sdc",
            "usb",
        ),
        (
            "/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1",
            "nvme",
        ),
        (
            "/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda",
            "sata",
        ),
        (
            "/devices/pci0000:00/0000:00:07.0/virtio2/block/vda",
            "virtio",
        ),
        (
            "/devices/pci0000:00/0000:00:1a.0/mmc_host/mmc0/mmc0:0001/block/mmcblk0",
            "mmc",
        ),
        (
            "/devices/pci0000:00/0000:00:1f.2/host0/target0:0:0/0:0:0:0/block/sda",
            "scsi",
        ),
        ("/devices/platform/foo/block/xyz", "other"),
    ] {
        assert_eq!(block_transport(p), t, "{p}");
    }
}

fn net_fixture() -> Fx {
    let fx = Fx::new();
    let eth = "devices/pci0000:00/0000:00:1f.6";
    fx.put(&format!("{eth}/net/eno1/addr_assign_type"), "0\n");
    fx.link(&format!("{eth}/net/eno1/device"), "../..");
    fx.link(&format!("{eth}/driver"), "../../../bus/pci/drivers/e1000e");
    fx.link(&format!("{eth}/subsystem"), "../../../bus/pci");
    fx.link("class/net/eno1", &format!("../../{eth}/net/eno1"));
    fx.put(
        "devices/pci0000:00/0000:00:14.0/usb1/1-4/idVendor",
        "0BDA\n",
    );
    fx.put(
        "devices/pci0000:00/0000:00:14.0/usb1/1-4/idProduct",
        "8153\n",
    );
    fx.put("devices/pci0000:00/0000:00:14.0/usb1/1-4/serial", "S1\n");
    let usbn = "devices/pci0000:00/0000:00:14.0/usb1/1-4/1-4:1.0";
    fx.put(
        &format!("{usbn}/net/enx001122334455/addr_assign_type"),
        "3\n",
    );
    fx.link(&format!("{usbn}/net/enx001122334455/device"), "../..");
    fx.link(
        &format!("{usbn}/driver"),
        "../../../../../../bus/usb/drivers/cdc_ether",
    );
    fx.link(&format!("{usbn}/subsystem"), "../../../../../../bus/usb");
    fx.link(
        "class/net/enx001122334455",
        &format!("../../{usbn}/net/enx001122334455"),
    );
    fx.put("devices/virtual/net/lo/addr_assign_type", "0\n");
    fx.put("devices/virtual/net/veth1/addr_assign_type", "1\n");
    fx.link("class/net/lo", "../../devices/virtual/net/lo");
    fx.link("class/net/veth1", "../../devices/virtual/net/veth1");
    fx
}

#[test]
fn net_scan_with_and_without_permanent_address() {
    let fx = net_fixture();
    let host = fx.host().with_perm_addr(|n| match n {
        "eno1" => Some([0x3c, 0x52, 0x82, 0xAB, 0xcd, 0x01]),
        _ => None,
    });
    let items = host.scan(DeviceClass::Net, &NoPriv);
    assert_eq!(items.len(), 2);
    let usb = &items[1];
    assert_eq!(
        usb.key,
        "path:/devices/pci0000:00/0000:00:14.0/usb1/1-4/1-4:1.0/net/enx001122334455"
    );
    assert_eq!(usb.attr("bus"), Some("usb"));
    assert_eq!(usb.attr("driver"), Some("cdc_ether"));
    assert_eq!(usb.attr("perm_addr"), None);
    assert_eq!(usb.attr("addr_assign_type"), Some("set"));
    // The parent names the USB item by its key (vid:pid:serial)
    assert_eq!(usb.attr("parent"), Some("usb:0bda:8153:S1"));
    let pci = &items[0];
    assert_eq!(pci.key, "mac:3c:52:82:ab:cd:01");
    assert_eq!(pci.attr("perm_addr"), Some("3c:52:82:ab:cd:01"));
    assert_eq!(pci.attr("bus"), Some("pci"));
    assert_eq!(pci.attr("driver"), Some("e1000e"));
    assert_eq!(pci.attr("addr_assign_type"), Some("permanent"));
    assert_eq!(pci.attr("parent"), Some("pci:0000:00:1f.6"));
    // The default fixture root has no ioctl seam: keys fall back to paths.
    assert!(fx
        .host()
        .scan(DeviceClass::Net, &NoPriv)
        .iter()
        .all(|i| i.key.starts_with("path:")));
    // item_at agrees with the scan and drops virtual interfaces.
    let dp = "/devices/pci0000:00/0000:00:1f.6/net/eno1";
    assert_eq!(&host.item_at(DeviceClass::Net, dp, &NoPriv).unwrap(), pci);
    assert_eq!(
        host.item_at(DeviceClass::Net, "/devices/virtual/net/lo", &NoPriv),
        None
    );
}

#[test]
fn cpuinfo_first_block_and_processor_count() {
    let fx = Fx::new();
    let block = |n: u32, mhz: &str| {
        format!(
            "processor\t: {n}\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 140\n\
             model name\t: 11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz\nstepping\t: 1\n\
             microcode\t: 0xAC\ncpu MHz\t\t: {mhz}\nflags\t\t: fpu vme\n\n"
        )
    };
    fx.put_proc(
        "cpuinfo",
        &format!(
            "{}{}{}",
            block(0, "1000"),
            block(1, "2000"),
            block(2, "3000")
        ),
    );
    let item = fx.host().scan(DeviceClass::Cpu, &NoPriv).pop().unwrap();
    assert_eq!(item.key, "cpu");
    assert_eq!(item.attr("vendor_id_cpu"), Some("GenuineIntel"));
    assert_eq!(item.attr("family"), Some("6"));
    assert_eq!(item.attr("cpu_model"), Some("140"));
    assert_eq!(item.attr("stepping"), Some("1"));
    assert_eq!(item.attr("microcode"), Some("0xac"));
    assert_eq!(item.attr("logical_cpus"), Some("3"));
    assert_eq!(
        item.attr("model_name"),
        Some("11th Gen Intel(R) Core(TM) i7-1165G7 @ 2.80GHz")
    );
    // Fields that vary at runtime are not part of the identity.
    assert_eq!(item.attrs.len(), 7);
}

#[test]
fn cpuinfo_arm_missing_and_garbage() {
    let arm = "processor\t: 0\nBogoMIPS\t: 108.00\nCPU implementer\t: 0x41\nCPU architecture: 8\n\
               CPU variant\t: 0x0\nCPU part\t: 0xd08\nCPU revision\t: 3\n\nprocessor\t: 1\n";
    let item = parse_cpuinfo(arm).unwrap();
    assert_eq!(item.attr("vendor_id_cpu"), Some("0x41"));
    assert_eq!(item.attr("family"), Some("8"));
    assert_eq!(item.attr("cpu_model"), Some("0xd08"));
    assert_eq!(item.attr("stepping"), Some("3"));
    assert_eq!(item.attr("logical_cpus"), Some("2"));
    assert_eq!(item.attr("microcode"), None);
    assert_eq!(parse_cpuinfo(""), None);
    assert_eq!(parse_cpuinfo("no colons here\n\n\n"), None);
    let item = parse_cpuinfo("processor : 0\nmicrocode : zz\nmodel name : \n").unwrap();
    assert_eq!(item.attr("microcode"), None);
    assert_eq!(item.attr("model_name"), None);
    assert!(Fx::new().host().scan(DeviceClass::Cpu, &NoPriv).is_empty());
}

#[test]
fn privileged_attribute_allowlist() {
    let yes = [
        "/sys/devices/virtual/dmi/id/product_serial",
        "/sys/devices/virtual/dmi/id/product_uuid",
        "/sys/devices/virtual/dmi/id/board_serial",
        "/sys/devices/virtual/dmi/id/chassis_serial",
        "/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/vpd_pg80",
        "/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/vpd_pg83",
        "/sys/devices/a/4294967295:0:1:18446744073709551615/vpd_pg80",
    ];
    for p in yes {
        assert!(is_privileged_attr(Path::new(p)), "{p}");
    }
    let no = [
        "",
        "/",
        "/sys",
        "/sys/devices/",
        "devices/virtual/dmi/id/product_serial",
        "/proc/sys/devices/virtual/dmi/id/product_serial",
        // Lexical (non-canonical) forms never reach the check.
        "/sys/class/dmi/id/product_serial",
        "/sys/class/block/sda/device/vpd_pg80",
        "/sys/block/sda/device/vpd_pg80",
        "/sys/devices/virtual/dmi/id/product_name",
        "/sys/devices/virtual/dmi/id/product_serial/",
        "/sys/devices/virtual/dmi/id/../id/product_serial",
        "/sys/devices/virtual/dmi/id/./product_serial",
        "/sys/devices//virtual/dmi/id/product_serial",
        "/sys/devices/virtual/dmi/product_serial",
        "/sys/devices/x/virtual/dmi/id/product_serial",
        "/sys/devices/a/0:0:0:0/vpd_pg81",
        "/sys/devices/a/0:0:0:0/vpd_pg80/x",
        "/sys/devices/a/0:0:0:0/../vpd_pg80",
        "/sys/devices/a/0:0:0/vpd_pg80",
        "/sys/devices/a/0:0:0:0:0/vpd_pg80",
        "/sys/devices/a/x:0:0:0/vpd_pg80",
        "/sys/devices/a/0:0:0:-1/vpd_pg80",
        "/sys/devices/a/+0:0:0:0/vpd_pg80",
        "/sys/devices/a/4294967296:0:0:0/vpd_pg80",
        "/sys/devices/a/0:0:0:18446744073709551616/vpd_pg80",
        "/sys/devices/a/0:0:0:/vpd_pg80",
        "/sys/devices/vpd_pg80",
        "/sys/kernel/0:0:0:0/vpd_pg80",
        "/sys/0:0:0:0/vpd_pg80",
        "/etc/shadow",
        "/sys/devices/virtual/dmi/id/product_serial\0",
    ];
    for p in no {
        assert!(!is_privileged_attr(Path::new(p)), "{p:?}");
    }
}

#[test]
fn vpd_path_built_for_a_disk_canonicalizes_to_an_allowed_path() {
    let fx = block_fixture();
    let sata = "devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0";
    let built = fx.sys().join(sata).join("block/sda/device/vpd_pg80");
    assert!(built.exists());
    let real = fs::canonicalize(&built).unwrap();
    let sys_real = fs::canonicalize(fx.sys()).unwrap();
    let rooted = Path::new("/sys").join(real.strip_prefix(&sys_real).unwrap());
    assert!(is_privileged_attr(&rooted), "{rooted:?}");
    // Parent-only canonicalization, as the helper does it, gives the same answer.
    let parent = fs::canonicalize(built.parent().unwrap())
        .unwrap()
        .join("vpd_pg80");
    assert_eq!(parent, real);
    // Look-alikes in the same tree are denied.
    for bad in ["vpd_pg81", "model"] {
        let p = fx.sys().join(sata).join("block/sda/device").join(bad);
        let rooted = Path::new("/sys")
            .join(
                fs::canonicalize(p.parent().unwrap())
                    .unwrap()
                    .strip_prefix(&sys_real)
                    .unwrap(),
            )
            .join(bad);
        assert!(!is_privileged_attr(&rooted), "{rooted:?}");
    }
    // The NVMe controller directory is not a SCSI address.
    let nvme = "/sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/vpd_pg80";
    assert!(!is_privileged_attr(Path::new(nvme)));
}

#[test]
fn item_at_assigns_the_same_keys_as_scan_for_duplicate_serials() {
    let fx = Fx::new();
    let paths: Vec<String> = ["1-1", "1-2", "1-3", "1-4"]
        .iter()
        .map(|p| format!("{XHCI}/usb1/{p}"))
        .collect();
    fx.usb(&paths[0], "1111", "2222", Some("CLONE"));
    fx.usb(&paths[1], "1111", "2222", Some("CLONE"));
    fx.usb(&paths[2], "1111", "2222", Some("CLONE"));
    fx.usb(&paths[3], "1111", "2222", Some("OTHER"));
    let host = fx.host();
    let entries = host.scan_entries(DeviceClass::Usb, &NoPriv);
    assert_eq!(entries.len(), 4);
    let scanned = host.scan(DeviceClass::Usb, &NoPriv);
    assert_eq!(
        scanned,
        entries.iter().map(|(_, i)| i.clone()).collect::<Vec<_>>()
    );
    let mut keys = Vec::new();
    for p in &paths {
        let at = host.item_at(DeviceClass::Usb, p, &NoPriv).unwrap();
        let (_, listed) = entries.iter().find(|(d, _)| d == p).unwrap();
        assert_eq!(&at, listed, "{p}");
        keys.push(at.key);
    }
    assert_eq!(
        keys,
        [
            "1111:2222:CLONE",
            "1111:2222:CLONE#1-2",
            "1111:2222:CLONE#1-3",
            "1111:2222:OTHER"
        ]
    );
}

#[test]
fn item_at_rejects_hostile_paths() {
    let fx = usb_fixture();
    let host = fx.host();
    for p in [
        "",
        "/",
        "devices/pci0000:00",
        "/devices/",
        "/devices/../sys",
        "/devices/pci0000:00/../pci0000:00",
        "/devices//pci0000:00",
        "/etc/passwd",
        "/devices/virtual/net/lo",
        &format!("/devices/{}", "a/".repeat(600)),
    ] {
        for class in DeviceClass::ALL {
            if matches!(class, DeviceClass::Dmi | DeviceClass::Cpu) {
                continue;
            }
            assert_eq!(host.item_at(class, p, &NoPriv), None, "{p:?} {class}");
        }
    }
}

#[test]
fn missing_trees_scan_empty() {
    let host = HostRoot::new("/nonexistent-eyelid-sys", "/nonexistent-eyelid-proc");
    for class in DeviceClass::ALL {
        assert!(host.scan(class, &NoPriv).is_empty(), "{class}");
    }
}

#[test]
fn real_host_scan_is_sorted_and_bounded() {
    let host = HostRoot::system();
    for class in [DeviceClass::Pci, DeviceClass::Cpu] {
        let items = host.scan(class, &DirectReader);
        assert!(items.windows(2).all(|w| w[0].key < w[1].key));
        for i in &items {
            assert!(i.key.len() <= DEVICE_MAX_KEY);
            assert!(i.attrs.len() <= DEVICE_MAX_ATTRS);
        }
    }
}

#[test]
fn ethtool_perm_addr_rejects_unusable_names() {
    for n in ["", "0123456789abcdef0", "a\0b", "no-such-if"] {
        assert_eq!(ethtool_perm_addr(n), None, "{n:?}");
    }
}
