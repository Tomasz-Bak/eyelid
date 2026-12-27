//! Hardware inventory and device monitoring: the logic behind the `devices` thread.
//!
//! A [`DeviceMonitor`] holds the last known inventory of every device class and turns kernel
//! uevents, overflow recoveries and periodic rescans into `DeviceEvent` and `HwInventory`
//! frames and `hardware_change`/`usb_*` alerts. It writes through a [`DeviceSink`] (the log
//! stream in the daemon, a recorder in the tests), so everything here runs without a kernel.
//!
//! - **Events**: a `usb_device` bind is evaluated against the USB rules; interface events
//!   re-read the owning device and evaluate again (the identity rule excluded: the interface
//!   list may still be incomplete). For the other classes an add, change, move, remove, bind
//!   or unbind rescans that class (a PCI item records its bound driver) and an add, change,
//!   remove, bind or unbind compares it with the baseline. A `remove` carries the last item seen for
//!   its devpath (the sysfs node is gone by then).
//! - **Rescans**: periodic, and after a uevent buffer overflow. Differences from the previous
//!   scan are logged as `Rescan` events (a vanished item as `Remove`), alerts follow, and a
//!   class's `HwInventory` is written again only when its digest changed.
//! - **Alerts** are deduplicated per `(rule, key)` for 600 s in a bounded table, keyed on the
//!   raw item key (alert details carry it escaped).
//! - **Root-only attributes** (DMI serials and UUID, disk serials from SCSI VPD pages) are read
//!   at startup while root. Afterwards only the exe helper can read them, and there is none
//!   with `--no-bpf` (or it may be lost or refuse): an unreadable attribute is not an absent one.
//!   A rescan therefore keeps the attributes of the previous item for the same disk (matched by
//!   devpath), and the DMI class, which cannot change while the machine runs, is not rescanned
//!   after startup.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use eyelid_common::device::attr;
use eyelid_common::util::escape_untrusted;
use eyelid_common::util::now_epoch_ns;
use eyelid_common::{Alert, DeviceAction, DeviceClass, DeviceEvent, DeviceItem, HwInventory};
use eyelid_hw::baseline::{diff_baselines, Baseline};
use eyelid_hw::digest::class_digest;
use eyelid_hw::rules::{
    baseline_change_alerts, inventory_alerts, usb_alerts, DeviceRules,
    RULE_HARDWARE_BASELINE_CHANGE, RULE_USB_IDENTITY_MISMATCH,
};
use eyelid_hw::sysfs::{HostRoot, PrivReader};
use eyelid_hw::uevent::{classify, Recv, Target, Uevent};
use eyelid_logfmt::split_inventory;

use crate::config::RulesConfig;

#[cfg(test)]
mod tests;

/// How long one wait for a uevent lasts; also the pace of the shutdown and liveness checks.
pub const POLL_TIMEOUT_MS: i32 = 100;
/// The same `(rule, key)` finding is alerted at most this often.
const ALERT_DEDUP_NS: u64 = 600 * eyelid_common::util::NANOS_PER_SEC;
/// Bound on the dedup table; it is cleared when full (worst case: a few repeat alerts).
const MAX_RECENT_ALERTS: usize = 4096;
/// Bound on the devpath to item map.
const MAX_KNOWN_DEVICES: usize = 4096;
/// Largest baseline file the daemon reads.
const MAX_BASELINE_BYTES: u64 = eyelid_hw::baseline::MAX_FILE_BYTES;

/// Where the daemon writes what the monitor finds.
pub trait DeviceSink {
    fn device_event(&self, event: &DeviceEvent);
    fn inventory(&self, part: &HwInventory);
    fn alert(&self, alert: &Alert);
    fn notice(&self, message: &str);
}

/// A [`PrivReader`] for a daemon without the exe helper: privileged attributes stay unread.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPrivReader;

impl PrivReader for NoPrivReader {
    fn read(&self, _path: &std::path::Path) -> Option<Vec<u8>> {
        None
    }
}

// ---- baseline and rules -----------------------------------------------------------------

/// The baseline file a ruleset loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSource {
    pub path: PathBuf,
    pub entries: usize,
    /// First 16 hex characters of the BLAKE3 digest of the file as read.
    pub fingerprint: String,
}

impl BaselineSource {
    /// Log notice that makes baseline changes made while the daemon was stopped visible.
    pub fn notice(&self) -> String {
        format!(
            "hardware baseline {}: {} entries, fingerprint {}",
            self.path.display(),
            self.entries,
            self.fingerprint
        )
    }
}

/// The device rules in force and the baseline they compare against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hardware {
    pub rules: DeviceRules,
    pub baseline: Baseline,
    /// `None` when no device rule is enabled (no baseline was read) or the rules are off
    /// because the baseline was unusable.
    pub source: Option<BaselineSource>,
}

impl Hardware {
    /// Every device rule off, no baseline.
    pub fn disabled() -> Self {
        Self {
            rules: DeviceRules::default(),
            baseline: Baseline::default(),
            source: None,
        }
    }

    /// Whether any device rule is enabled in `rules`.
    pub fn any_enabled(rules: &DeviceRules) -> bool {
        rules.hardware_change.enabled
            || [
                &rules.usb_unknown_device,
                &rules.usb_new_hid,
                &rules.usb_identity_mismatch,
                &rules.usb_suspicious_composite,
                &rules.usb_mass_storage,
            ]
            .iter()
            .any(|rule| rule.enabled)
    }

    /// Builds the device rules of `cfg` and loads their baseline (only when a rule is
    /// enabled). The error is an operator-readable message.
    pub fn load(cfg: &RulesConfig) -> Result<Self, String> {
        let rules = cfg.device_rules();
        if !Self::any_enabled(&rules) {
            return Ok(Self {
                rules,
                baseline: Baseline::default(),
                source: None,
            });
        }
        let path = cfg.hardware_baseline();
        let content = read_bounded(&path)
            .map_err(|err| format!("cannot read hardware baseline '{}': {err}", path.display()))?;
        let baseline = Baseline::parse(&content)
            .map_err(|err| format!("invalid hardware baseline '{}': {err}", path.display()))?;
        let source = BaselineSource {
            path,
            entries: baseline.len(),
            fingerprint: Baseline::fingerprint_hex(&content),
        };
        Ok(Self {
            rules,
            baseline,
            source: Some(source),
        })
    }
}

fn read_bounded(path: &std::path::Path) -> io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(MAX_BASELINE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BASELINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("larger than {MAX_BASELINE_BYTES} bytes"),
        ));
    }
    Ok(text)
}

/// The active [`Hardware`], swapped as a whole on reload.
#[derive(Debug)]
pub struct SharedHardware(RwLock<Arc<Hardware>>);

impl SharedHardware {
    pub fn new(hardware: Hardware) -> Self {
        Self(RwLock::new(Arc::new(hardware)))
    }

    /// The current ruleset and baseline.
    pub fn get(&self) -> Arc<Hardware> {
        Arc::clone(&self.0.read().unwrap_or_else(|e| e.into_inner()))
    }

    /// Replaces the ruleset and baseline together.
    pub fn replace(&self, hardware: Hardware) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(hardware);
    }
}

/// `hardware_baseline_change` alerts for a reload from `old` to `new`.
///
/// Nothing is compared when `old` read no baseline. A reload that turns the device rules off
/// (no baseline any more) is a High alert of its own.
pub fn reload_alerts(old: &Hardware, new: &Hardware) -> Vec<Alert> {
    match (&old.source, &new.source) {
        (Some(_), Some(_)) => baseline_change_alerts(&diff_baselines(&old.baseline, &new.baseline)),
        (Some(prev), None) => vec![Alert {
            timestamp_ns: now_epoch_ns(),
            rule: RULE_HARDWARE_BASELINE_CHANGE.to_owned(),
            severity: eyelid_common::Severity::High,
            pid: None,
            comm: None,
            summary: "device rules disabled by reload".to_owned(),
            details: vec![("path".to_owned(), prev.path.display().to_string())],
        }],
        _ => Vec::new(),
    }
}

// ---- dedup -------------------------------------------------------------------------------

/// Bounded `(rule, key)` table: one alert per pair per window.
#[derive(Debug, Default)]
struct AlertDedup {
    seen: HashMap<(String, String), u64>,
}

impl AlertDedup {
    /// True (and records `now_ns`) unless the `(rule, key)` pair was reported within the window.
    fn allows(&mut self, rule: &str, key: String, now_ns: u64) -> bool {
        let id = (rule.to_owned(), key);
        if self
            .seen
            .get(&id)
            .is_some_and(|last| now_ns.saturating_sub(*last) < ALERT_DEDUP_NS)
        {
            return false;
        }
        if self.seen.len() >= MAX_RECENT_ALERTS {
            self.seen.clear();
        }
        self.seen.insert(id, now_ns);
        true
    }
}

// ---- scan differences -------------------------------------------------------------------

/// Differences between two scans of one class.
#[derive(Debug, Default)]
struct ScanDiff {
    added: Vec<DeviceItem>,
    removed: Vec<DeviceItem>,
    /// The new version of items whose attributes changed.
    changed: Vec<DeviceItem>,
}

impl ScanDiff {
    fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

fn diff_scans(old: &[DeviceItem], new: &[DeviceItem]) -> ScanDiff {
    let old_by_key: HashMap<&str, &DeviceItem> = old.iter().map(|i| (i.key.as_str(), i)).collect();
    let new_keys: std::collections::HashSet<&str> = new.iter().map(|i| i.key.as_str()).collect();
    let mut diff = ScanDiff::default();
    for item in new {
        match old_by_key.get(item.key.as_str()) {
            None => diff.added.push(item.clone()),
            Some(prev) if **prev != *item => diff.changed.push(item.clone()),
            Some(_) => {}
        }
    }
    diff.removed = old
        .iter()
        .filter(|i| !new_keys.contains(i.key.as_str()))
        .cloned()
        .collect();
    diff
}

/// One scan of a class: each item with its kernel devpath (empty for the `dmi` and `cpu`
/// singletons).
pub type Scan = Vec<(String, DeviceItem)>;

/// Scans one class with devpaths.
fn scan_class(host: &HostRoot, class: DeviceClass, privr: &dyn PrivReader) -> Scan {
    match class {
        DeviceClass::Dmi | DeviceClass::Cpu => host
            .scan(class, privr)
            .into_iter()
            .map(|item| (String::new(), item))
            .collect(),
        _ => host.scan_entries(class, privr),
    }
}

/// Scans every class, indexed by `DeviceClass as usize`.
pub fn scan_all(host: &HostRoot, privr: &dyn PrivReader) -> Vec<Scan> {
    DeviceClass::ALL
        .iter()
        .map(|class| scan_class(host, *class, privr))
        .collect()
}

/// Whether `current` (a disk read without a privileged reader) is the disk `prev` described,
/// minus the attributes only a privileged read returns.
fn same_disk(prev: &DeviceItem, current: &DeviceItem) -> bool {
    [
        attr::MODEL,
        attr::SIZE_SECTORS,
        attr::REMOVABLE,
        attr::TRANSPORT,
    ]
    .iter()
    .all(|a| prev.attr(a) == current.attr(a))
}

/// `current` with the serial (and the serial-based key) of `prev` restored when `current`
/// lacks them only because the privileged read failed.
fn carry_disk_serial(prev: &DeviceItem, current: DeviceItem) -> DeviceItem {
    let Some(serial) = prev.attr(attr::SERIAL) else {
        return current;
    };
    if current.attr(attr::SERIAL).is_some() || !same_disk(prev, &current) {
        return current;
    }
    let key = if current.key.starts_with("path:") && prev.key.starts_with("serial:") {
        prev.key.clone()
    } else if current.key == prev.key {
        current.key.clone()
    } else {
        return current;
    };
    let mut attrs = current.attrs;
    attrs.push((attr::SERIAL.to_owned(), serial.to_owned()));
    DeviceItem::new(DeviceClass::Block, key, attrs)
}

// ---- the monitor ------------------------------------------------------------------------

/// State of the device thread: last scans, the devpath cache and the alert dedup.
pub struct DeviceMonitor {
    host: HostRoot,
    privr: Arc<dyn PrivReader>,
    hardware: Arc<SharedHardware>,
    dedup: AlertDedup,
    /// Last item seen per kernel devpath, for `remove` events.
    known: HashMap<String, DeviceItem>,
    /// Latest scan per class, indexed by `DeviceClass as usize`.
    scans: Vec<Vec<DeviceItem>>,
    /// Kernel devpath to item key per class, as of the latest scan or event.
    paths: Vec<HashMap<String, String>>,
    /// Digest of the inventory last written to the log, per class.
    written: [Option<[u8; 32]>; 6],
    /// Clock for alert dedup and frame timestamps (nanoseconds since the epoch).
    pub(crate) now: fn() -> u64,
}

impl DeviceMonitor {
    /// A monitor starting from `initial` (the startup scan, indexed by class).
    pub fn new(
        host: HostRoot,
        privr: Arc<dyn PrivReader>,
        hardware: Arc<SharedHardware>,
        initial: Vec<Scan>,
    ) -> Self {
        debug_assert_eq!(initial.len(), DeviceClass::ALL.len());
        let paths = initial
            .iter()
            .map(|scan| {
                scan.iter()
                    .filter(|(devpath, _)| !devpath.is_empty())
                    .map(|(devpath, item)| (devpath.clone(), item.key.clone()))
                    .collect()
            })
            .collect();
        let scans = initial
            .into_iter()
            .map(|scan| scan.into_iter().map(|(_, item)| item).collect())
            .collect();
        Self {
            host,
            privr,
            hardware,
            dedup: AlertDedup::default(),
            known: HashMap::new(),
            scans,
            paths,
            written: [None; 6],
            now: now_epoch_ns,
        }
    }

    /// Startup report: one `HwInventory` record set per class, then the alerts of the
    /// startup inventory (`hardware_change` for the classes it covers, the USB rules for the
    /// devices already plugged in).
    pub fn announce(&mut self, sink: &dyn DeviceSink) {
        for class in DeviceClass::ALL {
            self.write_inventory(class, sink);
        }
        let hw = self.hardware.get();
        for class in DeviceClass::ALL {
            let items = &self.scans[class as usize];
            let mut alerts = inventory_alerts(&hw.rules, &hw.baseline, class, items);
            if class == DeviceClass::Usb {
                for item in items {
                    alerts.extend(usb_alerts(&hw.rules, &hw.baseline, item));
                }
            }
            self.emit_alerts(class, alerts, sink);
        }
    }

    /// Handles one classified kernel event.
    pub fn handle(&mut self, event: &Uevent, target: Target, sink: &dyn DeviceSink) {
        match target {
            Target::Device(class) => self.device_event(event, class, sink),
            Target::UsbInterface => self.interface_event(event, sink),
        }
    }

    /// Full rescan: periodic, and after the kernel dropped uevents. Differences from the
    /// previous scan become events and alerts; an inventory is rewritten only for a class
    /// whose digest changed.
    ///
    /// The `dmi` class is not rescanned: its identity cannot change while the machine runs, and
    /// its serials are readable only at startup (or through the exe helper, which may be absent).
    pub fn rescan(&mut self, sink: &dyn DeviceSink) {
        for class in DeviceClass::ALL {
            if class == DeviceClass::Dmi {
                continue;
            }
            let diff = self.refresh(class);
            let ts = (self.now)();
            for item in diff.added.iter().chain(&diff.changed) {
                sink.device_event(&DeviceEvent {
                    timestamp_ns: ts,
                    action: DeviceAction::Rescan,
                    class,
                    devpath: String::new(),
                    item: Some(item.clone()),
                });
            }
            for item in &diff.removed {
                sink.device_event(&DeviceEvent {
                    timestamp_ns: ts,
                    action: DeviceAction::Remove,
                    class,
                    devpath: String::new(),
                    item: Some(item.clone()),
                });
            }
            if !diff.is_empty() {
                let hw = self.hardware.get();
                let mut alerts = Vec::new();
                if class == DeviceClass::Usb {
                    for item in diff.added.iter().chain(&diff.changed) {
                        alerts.extend(usb_alerts(&hw.rules, &hw.baseline, item));
                    }
                } else {
                    alerts = inventory_alerts(
                        &hw.rules,
                        &hw.baseline,
                        class,
                        &self.scans[class as usize],
                    );
                }
                self.emit_alerts(class, alerts, sink);
            }
            if self.written[class as usize] != Some(class_digest(&self.scans[class as usize])) {
                self.write_inventory(class, sink);
            }
        }
    }

    fn device_event(&mut self, event: &Uevent, class: DeviceClass, sink: &dyn DeviceSink) {
        let action = event.action;
        // The cache stands in only for a device that is going away: for an add or a bind it
        // could be a previous occupant of the devpath after a missed remove.
        let mut item = match action {
            DeviceAction::Remove => self.cached_item(class, &event.devpath),
            DeviceAction::Unbind => self
                .host
                .item_at(class, &event.devpath, &*self.privr)
                .or_else(|| self.cached_item(class, &event.devpath)),
            _ => self.host.item_at(class, &event.devpath, &*self.privr),
        };
        match (&item, action) {
            (_, DeviceAction::Remove) => {
                self.known.remove(&event.devpath);
            }
            (Some(item), _) => {
                self.remember(&event.devpath, item);
                if class == DeviceClass::Usb {
                    self.upsert(class, &event.devpath, item.clone());
                }
            }
            (None, _) => {}
        }
        // A PCI item records its bound driver, so a (re)bind changes it: rebinding a device
        // to another driver (vfio-pci) must not wait for the periodic rescan.
        let inventory_changed = matches!(
            action,
            DeviceAction::Add | DeviceAction::Remove | DeviceAction::Change | DeviceAction::Move
        ) || (class != DeviceClass::Usb
            && matches!(action, DeviceAction::Bind | DeviceAction::Unbind));
        if inventory_changed && (class != DeviceClass::Usb || action == DeviceAction::Remove) {
            // A full rescan keeps keys, including the suffix of devices sharing one, in step
            // with what the scan assigns.
            let diff = self.refresh(class);
            if action == DeviceAction::Remove && item.is_none() {
                item = diff.removed.into_iter().next_if_single();
            }
            if action != DeviceAction::Remove {
                // The scan's version carries what an unprivileged read lacks.
                if let Some(scanned) = self.scan_item(class, &event.devpath) {
                    self.remember(&event.devpath, &scanned);
                    item = Some(scanned);
                }
            }
        }
        sink.device_event(&DeviceEvent {
            timestamp_ns: (self.now)(),
            action,
            class,
            devpath: event.devpath.clone(),
            item: item.clone(),
        });

        let hw = self.hardware.get();
        let alerts = if class == DeviceClass::Usb {
            match (&item, action) {
                (Some(item), DeviceAction::Bind) => usb_alerts(&hw.rules, &hw.baseline, item),
                _ => Vec::new(),
            }
        } else if inventory_changed && action != DeviceAction::Move {
            inventory_alerts(&hw.rules, &hw.baseline, class, &self.scans[class as usize])
        } else {
            Vec::new()
        };
        self.emit_alerts(class, alerts, sink);
    }

    /// A USB interface appeared or was bound: re-read its device and evaluate the USB rules
    /// again, now that more of its interfaces are known.
    fn interface_event(&mut self, event: &Uevent, sink: &dyn DeviceSink) {
        if !matches!(event.action, DeviceAction::Add | DeviceAction::Bind) {
            return;
        }
        let Some(owner) = self.host.usb_device_of(&event.devpath) else {
            return;
        };
        let Some(item) = self.host.item_at(DeviceClass::Usb, &owner, &*self.privr) else {
            return;
        };
        if self.known.get(&owner) == Some(&item) {
            return;
        }
        self.remember(&owner, &item);
        self.upsert(DeviceClass::Usb, &owner, item.clone());
        sink.device_event(&DeviceEvent {
            timestamp_ns: (self.now)(),
            action: DeviceAction::Change,
            class: DeviceClass::Usb,
            devpath: owner,
            item: Some(item.clone()),
        });
        let hw = self.hardware.get();
        let mut alerts = usb_alerts(&hw.rules, &hw.baseline, &item);
        // The device's interface list may still be growing: only its bind judges the identity.
        alerts.retain(|a| a.rule != RULE_USB_IDENTITY_MISMATCH);
        self.emit_alerts(DeviceClass::Usb, alerts, sink);
    }

    /// The item of the latest scan or event at `devpath`.
    fn scan_item(&self, class: DeviceClass, devpath: &str) -> Option<DeviceItem> {
        let key = self.paths[class as usize].get(devpath)?;
        self.scans[class as usize]
            .iter()
            .find(|i| &i.key == key)
            .cloned()
    }

    /// The last item known for `devpath`: from an earlier event or from the latest scan.
    fn cached_item(&self, class: DeviceClass, devpath: &str) -> Option<DeviceItem> {
        self.known
            .get(devpath)
            .cloned()
            .or_else(|| self.scan_item(class, devpath))
    }

    /// Rescans `class` silently (no frames) and returns what changed since the last scan.
    ///
    /// A disk read without a privileged reader lacks its VPD serial: it keeps the serial (and
    /// the serial-based key) of the item previously seen at the same devpath instead of
    /// appearing to change.
    fn refresh(&mut self, class: DeviceClass) -> ScanDiff {
        let entries = scan_class(&self.host, class, &*self.privr);
        let previous = &self.scans[class as usize];
        let mut paths = HashMap::with_capacity(entries.len());
        let mut current: Vec<DeviceItem> = entries
            .into_iter()
            .map(|(devpath, item)| {
                let item = match (class, self.paths[class as usize].get(&devpath)) {
                    (DeviceClass::Block, Some(old_key)) => {
                        match previous.iter().find(|i| &i.key == old_key) {
                            Some(prev) => carry_disk_serial(prev, item),
                            None => item,
                        }
                    }
                    _ => item,
                };
                if !devpath.is_empty() {
                    paths.insert(devpath, item.key.clone());
                }
                item
            })
            .collect();
        current.sort_by(|a, b| a.key.cmp(&b.key));
        let diff = diff_scans(previous, &current);
        self.scans[class as usize] = current;
        self.paths[class as usize] = paths;
        diff
    }

    /// Records the device at `devpath` in the scan state, replacing what the devpath held.
    fn upsert(&mut self, class: DeviceClass, devpath: &str, item: DeviceItem) {
        let old = self.paths[class as usize].insert(devpath.to_owned(), item.key.clone());
        let scan = &mut self.scans[class as usize];
        if let Some(old) = old.filter(|old| *old != item.key) {
            if let Ok(at) = scan.binary_search_by(|i| i.key.cmp(&old)) {
                scan.remove(at);
            }
        }
        match scan.binary_search_by(|i| i.key.cmp(&item.key)) {
            Ok(at) => scan[at] = item,
            Err(at) => scan.insert(at, item),
        }
    }

    /// Caches `item` for `devpath`; an arbitrary entry makes room when the map is full.
    fn remember(&mut self, devpath: &str, item: &DeviceItem) {
        if !self.known.contains_key(devpath) && self.known.len() >= MAX_KNOWN_DEVICES {
            if let Some(victim) = self.known.keys().next().cloned() {
                self.known.remove(&victim);
            }
        }
        self.known.insert(devpath.to_owned(), item.clone());
    }

    /// Writes the `HwInventory` parts of `class` as scanned now.
    fn write_inventory(&mut self, class: DeviceClass, sink: &dyn DeviceSink) {
        let items = &self.scans[class as usize];
        let digest = class_digest(items);
        for part in split_inventory((self.now)(), class, digest, items) {
            sink.inventory(&part);
        }
        self.written[class as usize] = Some(digest);
    }

    /// Writes the alerts of `class` that are not repeats. The dedup key is the raw item key:
    /// the alert details carry it escaped.
    fn emit_alerts(&mut self, class: DeviceClass, alerts: Vec<Alert>, sink: &dyn DeviceSink) {
        if alerts.is_empty() {
            return;
        }
        let hw = self.hardware.get();
        let raw: HashMap<String, &str> = self.scans[class as usize]
            .iter()
            .map(|i| i.key.as_str())
            .chain(hw.baseline.items(class).map(|i| i.key.as_str()))
            .filter_map(|key| {
                let escaped = escape_untrusted(key);
                (escaped != key).then(|| (escaped.into_owned(), key))
            })
            .collect();
        let now = (self.now)();
        for alert in alerts {
            let id = match alert.detail("key") {
                Some(key) => format!("{class}:{}", raw.get(key).copied().unwrap_or(key)),
                None => alert.summary.clone(),
            };
            if self.dedup.allows(&alert.rule, id, now) {
                sink.alert(&alert);
            }
        }
    }
}

/// `Some(x)` for an iterator that yields exactly one item.
trait NextIfSingle: Iterator + Sized {
    fn next_if_single(mut self) -> Option<Self::Item> {
        let first = self.next()?;
        self.next().is_none().then_some(first)
    }
}

impl<I: Iterator> NextIfSingle for I {}

// ---- the thread -------------------------------------------------------------------------

/// Runs the device loop until `shutdown`: waits for events through `recv` (a uevent socket's
/// `recv`; `None` when the socket could not be opened, which leaves periodic rescans only),
/// rescans every `rescan_every`, and advances `liveness` on every pass for the watchdog.
pub fn run(
    monitor: &mut DeviceMonitor,
    mut recv: Option<&mut dyn FnMut(i32) -> io::Result<Recv>>,
    rescan_every: Option<Duration>,
    shutdown: &AtomicBool,
    liveness: &AtomicU64,
    sink: &dyn DeviceSink,
) {
    let mut last_rescan = Instant::now();
    while !shutdown.load(Ordering::Relaxed) {
        liveness.fetch_add(1, Ordering::Relaxed);
        let received = match recv.as_deref_mut() {
            Some(recv) => Some(recv(POLL_TIMEOUT_MS)),
            None => {
                thread::sleep(Duration::from_millis(POLL_TIMEOUT_MS as u64));
                None
            }
        };
        match received {
            Some(Ok(Recv::Event(event))) => {
                if let Some(target) = classify(&event) {
                    monitor.handle(&event, target, sink);
                }
            }
            Some(Ok(Recv::Overflow)) => {
                sink.notice("device event buffer overflowed (events lost); rescanning the hardware inventory");
                monitor.rescan(sink);
            }
            Some(Ok(Recv::Timeout | Recv::Ignored)) | None => {}
            Some(Err(err)) => {
                sink.notice(&format!(
                    "device event monitoring stopped: {err}; periodic rescans continue"
                ));
                recv = None;
            }
        }
        if rescan_every.is_some_and(|every| last_rescan.elapsed() >= every) {
            last_rescan = Instant::now();
            monitor.rescan(sink);
        }
    }
}
