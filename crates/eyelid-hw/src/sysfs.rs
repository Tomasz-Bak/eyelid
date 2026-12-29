//! Reads the hardware inventory from sysfs and procfs.
//!
//! Every class has one item builder working from a sysfs device directory, shared by the
//! full [`HostRoot::scan`] and the per-event [`HostRoot::item_at`]. The roots are injectable
//! so tests run on fixture trees. All values are untrusted text: attributes are read with a
//! small size cap, decoded lossily, stripped of trailing whitespace and NULs, and truncated
//! at a character boundary to the `DEVICE_MAX_*` bounds. A missing or unreadable attribute is
//! left out of the item; it is never written as an empty value.
//!
//! Root-only attributes (DMI serials and UUID, SCSI `vpd_pg80`) go through a [`PrivReader`]:
//! [`DirectReader`] while the daemon is root, the exe helper afterwards, restricted to
//! [`is_privileged_attr`].

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use eyelid_common::device::{attr, DEVICE_MAX_ATTRS, DEVICE_MAX_ATTR_VALUE, DEVICE_MAX_KEY};
use eyelid_common::{DeviceClass, DeviceItem};

use crate::uevent::{valid_devpath, VIRTUAL_PREFIX};

/// Most bytes read from one sysfs attribute file.
const MAX_ATTR_READ: u64 = 4096;
/// Most bytes read from a privileged attribute (a SCSI VPD page is at most 64 KiB + header).
const MAX_PRIV_READ: u64 = 70 * 1024;
/// Most bytes read from `/proc/cpuinfo`.
const MAX_CPUINFO: u64 = 8 << 20;
/// Most entries looked at in one sysfs directory.
const MAX_ENTRIES: usize = 4096;

/// Reads files that only root may read. Implemented by the exe-helper client after the
/// privilege drop; the implementation decides what to allow (see [`is_privileged_attr`]).
pub trait PrivReader: Send + Sync {
    /// The bytes of `path`, or `None` when it cannot be read or is not allowed.
    fn read(&self, path: &Path) -> Option<Vec<u8>>;
}

/// Reads with the caller's own privileges: used while root, and in tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct DirectReader;

impl PrivReader for DirectReader {
    fn read(&self, path: &Path) -> Option<Vec<u8>> {
        read_capped(path, MAX_PRIV_READ)
    }
}

const DMI_PRIVILEGED: [&str; 4] = [
    "product_serial",
    "product_uuid",
    "board_serial",
    "chassis_serial",
];
const VPD_PAGES: [&str; 2] = ["vpd_pg80", "vpd_pg83"];

/// Whether `path` is one of the root-only attributes the privileged reader may serve. The
/// exe helper canonicalizes the parent directory before checking, so only canonical forms
/// are accepted:
/// - `/sys/devices/virtual/dmi/id/{product_serial,product_uuid,board_serial,chassis_serial}`
/// - `/sys/devices/.../<H>:<C>:<T>:<L>/{vpd_pg80,vpd_pg83}`, the SCSI device directory
///   (`<u32>:<u32>:<u32>:<u64>`) of a disk, which is where `block/<disk>/device` points.
///
/// The path must be absolute, normalized (no empty, `.` or `..` segment) and under
/// `/sys/devices/`. The reader at root opens whatever path [`HostRoot`] builds without this
/// check; the paths built (`class/dmi/id/<f>`, `.../block/<disk>/device/vpd_pg80`) resolve
/// to the forms above.
pub fn is_privileged_attr(path: &Path) -> bool {
    let Some(rest) = path.to_str().and_then(|s| s.strip_prefix("/sys/devices/")) else {
        return false;
    };
    let segs: Vec<&str> = rest.split('/').collect();
    if segs
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.contains('\0'))
    {
        return false;
    }
    match segs.as_slice() {
        ["virtual", "dmi", "id", f] => DMI_PRIVILEGED.contains(f),
        [.., hctl, f] => VPD_PAGES.contains(f) && is_hctl(hctl),
        _ => false,
    }
}

/// Whether `s` is a SCSI address `<host u32>:<channel u32>:<target u32>:<lun u64>`.
fn is_hctl(s: &str) -> bool {
    fn num<T: std::str::FromStr>(p: &str) -> bool {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<T>().is_ok()
    }
    let mut p = s.split(':');
    matches!(
        (p.next(), p.next(), p.next(), p.next(), p.next()),
        (Some(h), Some(c), Some(t), Some(l), None)
            if num::<u32>(h) && num::<u32>(c) && num::<u32>(t) && num::<u64>(l)
    )
}

/// Finds the permanent hardware address of a network interface by name.
pub type PermAddrFn = fn(&str) -> Option<[u8; 6]>;

/// The roots inventories are read from.
#[derive(Debug, Clone)]
pub struct HostRoot {
    sys: PathBuf,
    proc: PathBuf,
    perm_addr: PermAddrFn,
}

impl HostRoot {
    /// The running host: `/sys` and `/proc`, permanent addresses via `ETHTOOL_GPERMADDR`.
    pub fn system() -> Self {
        Self {
            sys: PathBuf::from("/sys"),
            proc: PathBuf::from("/proc"),
            perm_addr: ethtool_perm_addr,
        }
    }

    /// A fixture tree. Network interfaces have no permanent address unless
    /// [`with_perm_addr`](Self::with_perm_addr) says otherwise, since the ioctl asks the
    /// running kernel, not the tree.
    pub fn new(sys: impl Into<PathBuf>, proc: impl Into<PathBuf>) -> Self {
        Self {
            sys: sys.into(),
            proc: proc.into(),
            perm_addr: |_| None,
        }
    }

    /// Replaces the permanent-address lookup (a test seam).
    pub fn with_perm_addr(mut self, f: PermAddrFn) -> Self {
        self.perm_addr = f;
        self
    }

    /// Every item of `class`, sorted by key with unique keys. Items that would share a key
    /// (two devices reporting the same serial) are kept apart by appending `#<sysfs name>`
    /// to the later one.
    pub fn scan(&self, class: DeviceClass, privr: &dyn PrivReader) -> Vec<DeviceItem> {
        match class {
            DeviceClass::Dmi | DeviceClass::Cpu => {
                self.singleton(class, privr).into_iter().collect()
            }
            _ => self
                .scan_entries(class, privr)
                .into_iter()
                .map(|(_, item)| item)
                .collect(),
        }
    }

    /// Like [`scan`](Self::scan) for the device classes (`usb`, `pci`, `block`, `net`), with
    /// each item's kernel `DEVPATH`. Sorted by key. This is where keys are made unique, so
    /// it is the one authority on which key a device gets. Empty for `dmi` and `cpu`.
    pub fn scan_entries(
        &self,
        class: DeviceClass,
        privr: &dyn PrivReader,
    ) -> Vec<(String, DeviceItem)> {
        let listing = match class {
            DeviceClass::Dmi | DeviceClass::Cpu => return Vec::new(),
            DeviceClass::Usb => "bus/usb/devices",
            DeviceClass::Pci => "bus/pci/devices",
            DeviceClass::Block => "class/block",
            DeviceClass::Net => "class/net",
        };
        let Ok(sys_real) = fs::canonicalize(&self.sys) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut items: Vec<(String, DeviceItem)> = Vec::new();
        for name in list_names(&self.sys.join(listing)) {
            if class == DeviceClass::Usb && name.contains(':') {
                continue;
            }
            let Ok(real) = fs::canonicalize(self.sys.join(listing).join(&name)) else {
                continue;
            };
            let Some(devpath) = real
                .strip_prefix(&sys_real)
                .ok()
                .and_then(Path::to_str)
                .map(|rel| format!("/{rel}"))
            else {
                continue;
            };
            let Some(mut item) = self.build(class, &devpath, privr) else {
                continue;
            };
            if !seen.insert(item.key.clone()) {
                let suffix = format!("#{name}");
                let mut key = item.key.clone();
                truncate(&mut key, DEVICE_MAX_KEY.saturating_sub(suffix.len()));
                key.push_str(&suffix);
                if key.len() > DEVICE_MAX_KEY || !seen.insert(key.clone()) {
                    continue;
                }
                item.key = key;
            }
            items.push((devpath, item));
        }
        items.sort_by(|a, b| a.1.key.cmp(&b.1.key));
        items
    }

    /// The item of the device at kernel path `devpath` (`/devices/...`), read now. `None`
    /// when the path is malformed, virtual, gone, or not an inventoried device of `class`
    /// (a partition, a USB interface). `dmi` and `cpu` have one item and ignore `devpath`.
    ///
    /// The key is the one [`scan_entries`](Self::scan_entries) assigns the device (including
    /// the duplicate suffix), so this costs a class scan; a device the scan does not list
    /// gets its plain key.
    pub fn item_at(
        &self,
        class: DeviceClass,
        devpath: &str,
        privr: &dyn PrivReader,
    ) -> Option<DeviceItem> {
        match class {
            DeviceClass::Dmi | DeviceClass::Cpu => self.singleton(class, privr),
            _ => {
                let item = self.build(class, devpath, privr)?;
                let listed = self
                    .scan_entries(class, privr)
                    .into_iter()
                    .find(|(d, _)| d == devpath);
                Some(listed.map_or(item, |(_, i)| i))
            }
        }
    }

    /// The `DEVPATH` of the `usb_device` that owns the `usb_interface` at `devpath`
    /// (`.../1-2/1-2:1.0` gives `.../1-2`). `None` when `devpath` is not an interface path.
    pub fn usb_device_of(&self, devpath: &str) -> Option<String> {
        if !valid_devpath(devpath) {
            return None;
        }
        let (parent, leaf) = devpath.rsplit_once('/')?;
        let parent_leaf = parent.rsplit_once('/')?.1;
        (leaf.contains(':') && !parent_leaf.contains(':') && valid_devpath(parent))
            .then(|| parent.to_string())
    }

    fn singleton(&self, class: DeviceClass, privr: &dyn PrivReader) -> Option<DeviceItem> {
        match class {
            DeviceClass::Dmi => self.dmi_item(privr),
            DeviceClass::Cpu => self.cpu_item(),
            _ => None,
        }
    }

    /// Builds the item of `class` at `devpath` (a checked, non-virtual `/devices/...` path).
    fn build(
        &self,
        class: DeviceClass,
        devpath: &str,
        privr: &dyn PrivReader,
    ) -> Option<DeviceItem> {
        if !valid_devpath(devpath) || devpath.starts_with(VIRTUAL_PREFIX) {
            return None;
        }
        let dir = self.sys.join(&devpath[1..]);
        let name = devpath.rsplit_once('/')?.1;
        match class {
            DeviceClass::Usb if !name.contains(':') => usb_item(&dir, name),
            DeviceClass::Pci => pci_item(&dir, name),
            DeviceClass::Block => block_item(&dir, devpath, privr),
            DeviceClass::Net => self.net_item(&dir, devpath, name),
            _ => None,
        }
    }

    fn dmi_item(&self, privr: &dyn PrivReader) -> Option<DeviceItem> {
        let dir = self.sys.join("class/dmi/id");
        let mut a = Attrs::default();
        for name in [
            attr::SYS_VENDOR,
            attr::PRODUCT_NAME,
            attr::BOARD_VENDOR,
            attr::BOARD_NAME,
            attr::BIOS_VENDOR,
            attr::BIOS_VERSION,
            attr::BIOS_DATE,
        ] {
            a.put(name, read_text(&dir.join(name)));
        }
        for name in DMI_PRIVILEGED {
            a.put(name, privr.read(&dir.join(name)).and_then(|b| clean(&b)));
        }
        (!a.0.is_empty()).then(|| finish(DeviceClass::Dmi, "dmi".into(), a))
    }

    fn cpu_item(&self) -> Option<DeviceItem> {
        let bytes = read_capped(&self.proc.join("cpuinfo"), MAX_CPUINFO)?;
        parse_cpuinfo(&String::from_utf8_lossy(&bytes))
    }

    fn net_item(&self, dir: &Path, devpath: &str, name: &str) -> Option<DeviceItem> {
        if !dir.is_dir() {
            return None;
        }
        let mut a = Attrs::default();
        a.put(attr::DRIVER, link_leaf(&dir.join("device/driver")));
        let subsystem = link_leaf(&dir.join("device/subsystem"));
        let bus = match subsystem.as_deref() {
            Some("pci") => "pci",
            Some("usb") => "usb",
            Some(_) => "other",
            None if devpath.split('/').any(|s| numbered(s, "usb")) => "usb",
            None => "other",
        };
        a.put(attr::BUS, Some(bus.into()));
        a.put(
            attr::PARENT,
            subsystem.and_then(|s| net_parent(&dir.join("device"), &s)),
        );
        let perm = (self.perm_addr)(name);
        a.put(attr::PERM_ADDR, perm.map(format_mac));
        let assign = read_text(&dir.join("addr_assign_type")).map(|v| {
            match v.as_str() {
                "0" => "permanent",
                "1" => "random",
                "2" => "stolen",
                "3" => "set",
                _ => "other",
            }
            .to_string()
        });
        a.put(attr::ADDR_ASSIGN_TYPE, assign);
        let key = match perm {
            Some(mac) => format!("mac:{}", format_mac(mac)),
            None => format!("path:{devpath}"),
        };
        Some(finish(DeviceClass::Net, key, a))
    }
}

/// Attribute list under construction; absent values are skipped.
#[derive(Default)]
struct Attrs(Vec<(String, String)>);

impl Attrs {
    fn put(&mut self, name: &str, value: Option<String>) {
        if let Some(v) = value {
            if self.0.len() < DEVICE_MAX_ATTRS {
                self.0.push((name.to_string(), v));
            }
        }
    }
}

fn finish(class: DeviceClass, mut key: String, a: Attrs) -> DeviceItem {
    truncate(&mut key, DEVICE_MAX_KEY);
    DeviceItem::new(class, key, a.0)
}

/// Shortens `s` to at most `max` bytes at a character boundary.
fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

/// `s` bounded to the attribute value size; `None` when empty.
fn bounded(s: &str) -> Option<String> {
    let mut v = s.to_string();
    truncate(&mut v, DEVICE_MAX_ATTR_VALUE);
    // Truncation may expose whitespace that was inside the value.
    v.truncate(v.trim_end().len());
    (!v.is_empty()).then_some(v)
}

/// Attribute text from raw bytes: lossy UTF-8, trailing whitespace and NULs stripped, bounded.
fn clean(bytes: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(bytes);
    bounded(s.trim_end_matches(|c: char| c == '\0' || c.is_whitespace()))
}

fn read_capped(path: &Path, cap: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(cap)
        .read_to_end(&mut buf)
        .ok()?;
    Some(buf)
}

fn read_text(path: &Path) -> Option<String> {
    clean(&read_capped(path, MAX_ATTR_READ)?)
}

/// A hex attribute (`0x8086`, `046d`) as `width` lowercase digits, zero padded.
fn read_hex(path: &Path, width: usize) -> Option<String> {
    let text = read_text(path)?;
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(&text);
    (!digits.is_empty() && digits.len() <= width && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("{:0>width$}", digits.to_ascii_lowercase()))
}

/// The last path component of the symlink at `path`.
fn link_leaf(path: &Path) -> Option<String> {
    let target = fs::read_link(path).ok()?;
    bounded(target.file_name()?.to_str()?)
}

/// Sorted entry names of `dir`, at most [`MAX_ENTRIES`].
fn list_names(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(Result::ok)
        .take(MAX_ENTRIES)
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// Whether `s` is `prefix` followed by one or more digits.
fn numbered(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

fn format_mac(mac: [u8; 6]) -> String {
    let h: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
    h.join(":")
}

fn usb_item(dir: &Path, port: &str) -> Option<DeviceItem> {
    let vid = read_hex(&dir.join("idVendor"), 4)?;
    let pid = read_hex(&dir.join("idProduct"), 4)?;
    let serial = read_text(&dir.join("serial"));
    let key = match &serial {
        Some(s) => format!("{vid}:{pid}:{s}"),
        None => format!("{vid}:{pid}@{port}"),
    };
    let mut a = Attrs::default();
    a.put(attr::VENDOR_ID, Some(vid));
    a.put(attr::PRODUCT_ID, Some(pid));
    a.put(attr::SERIAL, serial);
    a.put(attr::MANUFACTURER, read_text(&dir.join("manufacturer")));
    a.put(attr::PRODUCT, read_text(&dir.join("product")));
    a.put(attr::BCD_DEVICE, read_text(&dir.join("bcdDevice")));
    a.put(attr::PORT, bounded(port));
    a.put(attr::INTERFACES, usb_interfaces(dir, port));
    Some(finish(DeviceClass::Usb, key, a))
}

/// `cc/ss/pp` triples of the interfaces `<port>:<cfg>.<if>` below `dir`, sorted, unique,
/// space separated; at most as many as fit an attribute value.
fn usb_interfaces(dir: &Path, port: &str) -> Option<String> {
    let prefix = format!("{port}:");
    let mut triples: Vec<String> = list_names(dir)
        .into_iter()
        .filter(|n| n.starts_with(&prefix))
        .filter_map(|n| {
            let i = dir.join(n);
            Some(format!(
                "{}/{}/{}",
                read_hex(&i.join("bInterfaceClass"), 2)?,
                read_hex(&i.join("bInterfaceSubClass"), 2)?,
                read_hex(&i.join("bInterfaceProtocol"), 2)?
            ))
        })
        .collect();
    triples.sort();
    triples.dedup();
    let mut out = String::new();
    for t in triples {
        if out.len() + t.len() + 1 > DEVICE_MAX_ATTR_VALUE {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&t);
    }
    (!out.is_empty()).then_some(out)
}

/// The `parent` of a network interface whose `device` link is `device` on bus `subsystem`:
/// `usb:<key>` of the USB device owning the interface (`<vid>:<pid>:<serial>`, the USB item's
/// key, or `<vid>:<pid>` without a serial), else `<subsystem>:<name>`.
fn net_parent(device: &Path, subsystem: &str) -> Option<String> {
    let dev = fs::canonicalize(device).ok()?;
    if subsystem == "usb" {
        let owner = dev.parent()?;
        let vid = read_hex(&owner.join("idVendor"), 4)?;
        let pid = read_hex(&owner.join("idProduct"), 4)?;
        return match read_text(&owner.join("serial")) {
            Some(serial) => bounded(&format!("usb:{vid}:{pid}:{serial}")),
            None => Some(format!("usb:{vid}:{pid}")),
        };
    }
    bounded(&format!("{subsystem}:{}", dev.file_name()?.to_str()?))
}

fn pci_item(dir: &Path, slot: &str) -> Option<DeviceItem> {
    let mut a = Attrs::default();
    a.put(attr::VENDOR, Some(read_hex(&dir.join("vendor"), 4)?));
    a.put(attr::DEVICE, Some(read_hex(&dir.join("device"), 4)?));
    a.put(
        attr::SUBSYSTEM_VENDOR,
        read_hex(&dir.join("subsystem_vendor"), 4),
    );
    a.put(
        attr::SUBSYSTEM_DEVICE,
        read_hex(&dir.join("subsystem_device"), 4),
    );
    a.put(attr::CLASS, read_hex(&dir.join("class"), 6));
    a.put(attr::REVISION, read_hex(&dir.join("revision"), 2));
    a.put(attr::DRIVER, link_leaf(&dir.join("driver")));
    Some(finish(DeviceClass::Pci, slot.to_string(), a))
}

fn block_item(dir: &Path, devpath: &str, privr: &dyn PrivReader) -> Option<DeviceItem> {
    if !dir.join("device").exists() || dir.join("partition").exists() {
        return None;
    }
    let model = read_text(&dir.join("device/model"));
    let wwn = read_text(&dir.join("wwid")).or_else(|| read_text(&dir.join("device/wwid")));
    let serial = read_text(&dir.join("device/serial")).or_else(|| {
        privr
            .read(&dir.join("device/vpd_pg80"))
            .and_then(|b| parse_vpd_serial(&b))
    });
    let key = if let Some(w) = &wwn {
        format!("wwn:{w}")
    } else if let Some(s) = &serial {
        format!("serial:{}:{s}", model.as_deref().unwrap_or(""))
    } else {
        format!("path:{devpath}")
    };
    let mut a = Attrs::default();
    a.put(attr::MODEL, model);
    a.put(attr::SERIAL, serial);
    a.put(attr::WWN, wwn);
    a.put(attr::SIZE_SECTORS, read_text(&dir.join("size")));
    a.put(attr::REMOVABLE, read_text(&dir.join("removable")));
    a.put(attr::TRANSPORT, Some(block_transport(devpath).into()));
    Some(finish(DeviceClass::Block, key, a))
}

/// The unit serial of a SCSI VPD page 0x80: header `type, 0x80, length u16 BE`, then the
/// ASCII serial, often space padded on the left.
fn parse_vpd_serial(page: &[u8]) -> Option<String> {
    if page.len() < 4 || page[1] != 0x80 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([page[2], page[3]]));
    let payload = &page[4..page.len().min(4 + len)];
    let s = String::from_utf8_lossy(payload);
    bounded(s.trim_matches(|c: char| c == '\0' || c.is_whitespace()))
}

/// The disk's transport from its device path.
fn block_transport(devpath: &str) -> &'static str {
    let segs = || devpath.split('/');
    if segs().any(|s| numbered(s, "usb")) {
        "usb"
    } else if segs().any(|s| s == "nvme") {
        "nvme"
    } else if segs().any(|s| numbered(s, "virtio")) {
        "virtio"
    } else if segs().any(|s| s == "mmc_host") {
        "mmc"
    } else if segs().any(|s| numbered(s, "ata")) {
        "sata"
    } else if segs().any(|s| numbered(s, "host")) {
        "scsi"
    } else {
        "other"
    }
}

/// The first processor block of `/proc/cpuinfo` and the number of `processor` lines.
fn parse_cpuinfo(text: &str) -> Option<DeviceItem> {
    let mut logical = 0usize;
    let mut first: Vec<(&str, &str)> = Vec::new();
    let mut in_first = true;
    for line in text.lines() {
        if line.trim().is_empty() {
            if !first.is_empty() {
                in_first = false;
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k == "processor" {
            logical += 1;
        }
        if in_first {
            first.push((k, v));
        }
    }
    let field = |names: &[&str]| {
        names.iter().find_map(|n| {
            first
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(n))
                .and_then(|(_, v)| bounded(v))
        })
    };
    let mut a = Attrs::default();
    a.put(attr::MODEL_NAME, field(&["model name", "Hardware"]));
    a.put(attr::CPU_VENDOR, field(&["vendor_id", "CPU implementer"]));
    a.put(attr::FAMILY, field(&["cpu family", "CPU architecture"]));
    a.put(attr::CPU_MODEL, field(&["model", "CPU part"]));
    a.put(attr::STEPPING, field(&["stepping", "CPU revision"]));
    a.put(
        attr::MICROCODE,
        field(&["microcode"]).and_then(|m| microcode(&m)),
    );
    a.put(
        attr::LOGICAL_CPUS,
        (logical > 0).then(|| logical.to_string()),
    );
    (!a.0.is_empty()).then(|| finish(DeviceClass::Cpu, "cpu".into(), a))
}

/// `0xF4` / `f4` as `0xf4`; `None` when not hexadecimal.
fn microcode(v: &str) -> Option<String> {
    let d = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    (!d.is_empty() && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| format!("0x{}", d.to_ascii_lowercase()))
}

/// `ETHTOOL_GPERMADDR` of `ifname` through `SIOCETHTOOL` on an `AF_UNIX` datagram socket
/// (needs no privilege). All-zero or non-Ethernet-length addresses give `None`.
fn ethtool_perm_addr(ifname: &str) -> Option<[u8; 6]> {
    const SIOCETHTOOL: u32 = 0x8946;
    const ETHTOOL_GPERMADDR: u32 = 0x20;
    const MAX_ADDR_LEN: usize = 32;
    #[repr(C)]
    struct PermAddr {
        cmd: u32,
        size: u32,
        data: [u8; MAX_ADDR_LEN],
    }
    #[repr(C)]
    struct Ifreq {
        name: [u8; libc::IFNAMSIZ],
        data: *mut libc::c_void,
        // The kernel's `ifreq` union is 24 bytes.
        pad: [u8; 16],
    }
    let b = ifname.as_bytes();
    if b.is_empty() || b.len() >= libc::IFNAMSIZ || b.contains(&0) {
        return None;
    }
    let mut req = PermAddr {
        cmd: ETHTOOL_GPERMADDR,
        size: MAX_ADDR_LEN as u32,
        data: [0; MAX_ADDR_LEN],
    };
    let mut ifr = Ifreq {
        name: [0; libc::IFNAMSIZ],
        data: (&mut req as *mut PermAddr).cast(),
        pad: [0; 16],
    };
    ifr.name[..b.len()].copy_from_slice(b);
    // SAFETY: the socket is owned immediately; `ifr` and `req` are live for the ioctl, which
    // reads `ifr` and writes at most `8 + MAX_ADDR_LEN` bytes through `ifr.data`.
    let rc = unsafe {
        let raw = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if raw < 0 {
            return None;
        }
        let fd = OwnedFd::from_raw_fd(raw);
        libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL as _, &mut ifr as *mut Ifreq)
    };
    if rc < 0 || req.size != 6 {
        return None;
    }
    let mac: [u8; 6] = req.data[..6].try_into().ok()?;
    (mac != [0; 6]).then_some(mac)
}

#[cfg(test)]
mod tests;
