//! Device detection rules: `hardware_change`, `hardware_baseline_change` and the `usb_*` rules.
//!
//! The rules are pure functions of the configuration, the [`Baseline`] and the scanned items;
//! they return [`Alert`]s and never block anything (hardware blocking is planned for a future
//! release). Deduplication (one alert per rule and key per window) is the daemon's job.
//!
//! Every text value comes from sysfs or from the USB device itself and is untrusted: summaries
//! escape it with `escape_untrusted` (bidi and zero-width characters included), and so is
//! every detail value, because the log and notify renderers do not escape details themselves.

use std::path::PathBuf;
use std::str::FromStr;

use eyelid_common::util::{escape_untrusted, is_deceptive_char, now_epoch_ns};
use eyelid_common::{Alert, DeviceClass, DeviceItem, Severity};

use crate::baseline::{changed_attrs, clamp, compare, Baseline, BaselineChange, ItemDiff};

pub const RULE_HARDWARE_CHANGE: &str = "hardware_change";
pub const RULE_HARDWARE_BASELINE_CHANGE: &str = "hardware_baseline_change";
pub const RULE_USB_UNKNOWN_DEVICE: &str = "usb_unknown_device";
pub const RULE_USB_NEW_HID: &str = "usb_new_hid";
pub const RULE_USB_IDENTITY_MISMATCH: &str = "usb_identity_mismatch";
pub const RULE_USB_SUSPICIOUS_COMPOSITE: &str = "usb_suspicious_composite";
pub const RULE_USB_MASS_STORAGE: &str = "usb_mass_storage";

/// Longest `old`/`new` detail value of a `hardware_change` alert, in bytes.
const MAX_CHANGE_TEXT: usize = 512;
/// Longest serial an allow-list entry may name, in bytes.
const MAX_ALLOW_SERIAL: usize = 256;

/// Allow-list entry `vid:pid[:serial]`: a device whose vendor and product ids match, and whose
/// serial matches when the entry names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbMatch {
    /// Four lowercase hex digits.
    pub vendor_id: String,
    /// Four lowercase hex digits.
    pub product_id: String,
    pub serial: Option<String>,
}

fn hex4(s: &str) -> Option<String> {
    (s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

impl UsbMatch {
    /// Parses `vid:pid` or `vid:pid:serial`. The ids are four hex digits (any case); the
    /// serial is everything after the second colon (it may contain colons), non-empty, no
    /// control characters, at most 256 bytes.
    pub fn parse(s: &str) -> Result<Self, String> {
        let bad = || {
            format!(
                "invalid USB match '{}' (expected vid:pid or vid:pid:serial, ids as 4 hex digits)",
                escape_untrusted(s)
            )
        };
        let mut parts = s.splitn(3, ':');
        let vendor_id = parts.next().and_then(hex4).ok_or_else(bad)?;
        let product_id = parts.next().and_then(hex4).ok_or_else(bad)?;
        let serial = match parts.next() {
            None => None,
            Some(serial)
                if !serial.is_empty()
                    && serial.len() <= MAX_ALLOW_SERIAL
                    && !serial.chars().any(is_deceptive_char) =>
            {
                Some(serial.to_string())
            }
            Some(_) => return Err(bad()),
        };
        Ok(Self {
            vendor_id,
            product_id,
            serial,
        })
    }

    /// True when `item` has this vendor and product id and, if the entry names a serial,
    /// that serial.
    pub fn matches(&self, item: &DeviceItem) -> bool {
        item.attr("vendor_id")
            .is_some_and(|v| v.eq_ignore_ascii_case(&self.vendor_id))
            && item
                .attr("product_id")
                .is_some_and(|p| p.eq_ignore_ascii_case(&self.product_id))
            && self
                .serial
                .as_deref()
                .is_none_or(|s| item.attr("serial") == Some(s))
    }
}

impl FromStr for UsbMatch {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Self::parse(s)
    }
}

/// Configuration of one `usb_*` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbRule {
    pub enabled: bool,
    pub severity: Severity,
    /// Devices the rule never fires for.
    pub allow: Vec<UsbMatch>,
}

impl UsbRule {
    fn new(severity: Severity) -> Self {
        Self {
            enabled: false,
            severity,
            allow: Vec::new(),
        }
    }

    fn allows(&self, item: &DeviceItem) -> bool {
        self.allow.iter().any(|m| m.matches(item))
    }
}

/// Configuration of the `hardware_change` rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareChangeRule {
    pub enabled: bool,
    pub severity: Severity,
    /// Classes compared against the baseline.
    pub classes: Vec<DeviceClass>,
    /// Baseline file path.
    pub baseline: PathBuf,
}

/// All device rules. The default has every rule disabled, with the documented severities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRules {
    pub hardware_change: HardwareChangeRule,
    pub usb_unknown_device: UsbRule,
    pub usb_new_hid: UsbRule,
    pub usb_identity_mismatch: UsbRule,
    pub usb_suspicious_composite: UsbRule,
    pub usb_mass_storage: UsbRule,
}

impl Default for DeviceRules {
    fn default() -> Self {
        Self {
            hardware_change: HardwareChangeRule {
                enabled: false,
                severity: Severity::High,
                classes: vec![
                    DeviceClass::Pci,
                    DeviceClass::Dmi,
                    DeviceClass::Block,
                    DeviceClass::Net,
                    DeviceClass::Cpu,
                ],
                baseline: PathBuf::from("/etc/eyelid/hardware.toml"),
            },
            usb_unknown_device: UsbRule::new(Severity::Medium),
            usb_new_hid: UsbRule::new(Severity::High),
            usb_identity_mismatch: UsbRule::new(Severity::Critical),
            usb_suspicious_composite: UsbRule::new(Severity::High),
            usb_mass_storage: UsbRule::new(Severity::Low),
        }
    }
}

fn alert(rule: &str, severity: Severity, summary: String, details: Vec<(String, String)>) -> Alert {
    debug_assert!(details.len() <= eyelid_common::alert::ALERT_MAX_DETAILS);
    Alert {
        timestamp_ns: now_epoch_ns(),
        rule: rule.to_string(),
        severity,
        pid: None,
        comm: None,
        summary,
        details: details
            .into_iter()
            .map(|(k, v)| (k, escape_untrusted(&v).into_owned()))
            .collect(),
    }
}

/// `name=value` pairs of the attributes in `names`, space separated, bounded.
fn attrs_text(item: &DeviceItem, names: Option<&[&str]>) -> String {
    let mut out = String::new();
    for (name, value) in &item.attrs {
        if names.is_some_and(|n| !n.contains(&name.as_str())) {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(name);
        out.push('=');
        out.push_str(value);
    }
    if out.is_empty() {
        out.push('-');
    }
    clamp(&out, MAX_CHANGE_TEXT).to_string()
}

/// `hardware_change` alerts for the differences of `current` (items of `class`) from the
/// baseline. Disabled rule or a class the rule does not cover: none. `dmi` differences are
/// always critical.
pub fn inventory_alerts(
    rules: &DeviceRules,
    baseline: &Baseline,
    class: DeviceClass,
    current: &[DeviceItem],
) -> Vec<Alert> {
    let rule = &rules.hardware_change;
    if !rule.enabled || !rule.classes.contains(&class) {
        return Vec::new();
    }
    let severity = if class == DeviceClass::Dmi {
        Severity::Critical
    } else {
        rule.severity
    };
    compare(baseline, class, current)
        .into_iter()
        .map(|diff| {
            let kind = diff.kind();
            let item = diff.item();
            let (attrs, old, new) = match &diff {
                ItemDiff::Added(i) => (String::new(), "-".to_string(), attrs_text(i, None)),
                ItemDiff::Removed(i) => (String::new(), attrs_text(i, None), "-".to_string()),
                ItemDiff::Changed { old, new } => {
                    let names = changed_attrs(old, new);
                    (
                        names.join(","),
                        attrs_text(old, Some(&names)),
                        attrs_text(new, Some(&names)),
                    )
                }
            };
            let attrs = if attrs.is_empty() {
                "-".to_string()
            } else {
                attrs
            };
            let summary = format!(
                "hardware {kind}: {class} {}{}",
                escape_untrusted(&item.key),
                if attrs == "-" {
                    String::new()
                } else {
                    format!(" ({})", escape_untrusted(&attrs))
                }
            );
            alert(
                RULE_HARDWARE_CHANGE,
                severity,
                summary,
                vec![
                    ("class".to_string(), class.to_string()),
                    ("key".to_string(), item.key.clone()),
                    ("change".to_string(), kind.to_string()),
                    ("changed_attrs".to_string(), attrs),
                    ("old".to_string(), old),
                    ("new".to_string(), new),
                ],
            )
        })
        .collect()
}

#[derive(Default, Clone, Copy)]
struct Interfaces {
    hid: bool,
    storage: bool,
    network: bool,
}

fn interfaces_of(item: &DeviceItem) -> Interfaces {
    let mut found = Interfaces::default();
    let Some(list) = item.attr("interfaces") else {
        return found;
    };
    for triple in list.split_whitespace() {
        let mut parts = triple.split('/');
        let (Some(class), Some(sub), Some(proto), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        match class {
            "03" => found.hid = true,
            "08" => found.storage = true,
            "02" | "0a" | "e0" => found.network = true,
            "ef" if sub == "04" && proto == "01" => found.network = true,
            _ => {}
        }
    }
    found
}

fn usb_details(item: &DeviceItem) -> Vec<(String, String)> {
    let attr = |name: &str| item.attr(name).unwrap_or("-").to_string();
    vec![
        ("key".to_string(), item.key.clone()),
        ("vendor_id".to_string(), attr("vendor_id")),
        ("product_id".to_string(), attr("product_id")),
        ("serial".to_string(), attr("serial")),
        ("manufacturer".to_string(), attr("manufacturer")),
        ("product".to_string(), attr("product")),
        ("port".to_string(), attr("port")),
        ("interfaces".to_string(), attr("interfaces")),
    ]
}

/// One-line description of a USB device for summaries.
fn usb_describe(item: &DeviceItem) -> String {
    let attr = |name: &str| escape_untrusted(item.attr(name).unwrap_or("-")).into_owned();
    let mut text = format!(
        "{}:{} \"{}\"",
        attr("vendor_id"),
        attr("product_id"),
        attr("product")
    );
    if item.attr("serial").is_some() {
        text.push_str(&format!(" serial {}", attr("serial")));
    }
    text.push_str(&format!(
        " port {} interfaces {}",
        attr("port"),
        attr("interfaces")
    ));
    text
}

/// `usb_*` alerts for one USB device, in rule order: unknown device, new HID, identity
/// mismatch, suspicious composite, mass storage. The rules look at `item` and the baseline
/// only; an allow-list entry silences its rule for the device. Non-USB items: none.
pub fn usb_alerts(rules: &DeviceRules, baseline: &Baseline, item: &DeviceItem) -> Vec<Alert> {
    if item.class != DeviceClass::Usb {
        return Vec::new();
    }
    let known = baseline.get(DeviceClass::Usb, &item.key);
    let ifs = interfaces_of(item);
    let desc = usb_describe(item);
    let mut alerts = Vec::new();
    let mut fire = |rule: &str, cfg: &UsbRule, hit: bool, summary: String| {
        if cfg.enabled && hit && !cfg.allows(item) {
            alerts.push(alert(rule, cfg.severity, summary, usb_details(item)));
        }
    };
    let unknown = known.is_none();
    fire(
        RULE_USB_UNKNOWN_DEVICE,
        &rules.usb_unknown_device,
        unknown,
        format!("unknown USB device {desc}"),
    );
    fire(
        RULE_USB_NEW_HID,
        &rules.usb_new_hid,
        unknown && ifs.hid,
        format!("new USB input device (HID) {desc}"),
    );
    let mismatch = known.filter(|k| k.attr("interfaces") != item.attr("interfaces"));
    fire(
        RULE_USB_IDENTITY_MISMATCH,
        &rules.usb_identity_mismatch,
        mismatch.is_some(),
        format!(
            "known USB device presents different interfaces than the baseline ({}): {desc}",
            escape_untrusted(mismatch.and_then(|k| k.attr("interfaces")).unwrap_or("-"))
        ),
    );
    fire(
        RULE_USB_SUSPICIOUS_COMPOSITE,
        &rules.usb_suspicious_composite,
        ifs.hid && (ifs.storage || ifs.network),
        format!(
            "USB device combines input with {} interfaces: {desc}",
            match (ifs.storage, ifs.network) {
                (true, true) => "storage and network",
                (true, false) => "storage",
                _ => "network",
            }
        ),
    );
    fire(
        RULE_USB_MASS_STORAGE,
        &rules.usb_mass_storage,
        ifs.storage,
        format!("USB mass storage device {desc}"),
    );
    alerts
}

/// One `hardware_baseline_change` alert per change between two loads of the baseline file.
///
/// Medium when the change carries a new `operator` or `install` annotation (or tombstone);
/// critical for `forced`, any other basis, and hand edits that carry no new audit record.
pub fn baseline_change_alerts(changes: &[BaselineChange]) -> Vec<Alert> {
    changes
        .iter()
        .map(|change| {
            let kind = match (&change.old, &change.new) {
                (None, _) => "added",
                (_, None) => "removed",
                _ => "changed",
            };
            let audit = change
                .annotation
                .as_ref()
                .cloned()
                .or_else(|| change.tombstone.as_ref().map(|t| t.annotation()));
            let severity = match &audit {
                Some(a) if matches!(a.basis.as_str(), "operator" | "install") => Severity::Medium,
                _ => Severity::Critical,
            };
            let field = |f: fn(&crate::baseline::Annotation) -> &str| {
                audit.as_ref().map_or("-", f).to_string()
            };
            let mut details = vec![
                ("class".to_string(), change.class.to_string()),
                ("key".to_string(), change.key.clone()),
                ("change".to_string(), kind.to_string()),
                ("basis".to_string(), field(|a| &a.basis)),
                ("by".to_string(), field(|a| &a.by)),
                ("reason".to_string(), field(|a| &a.reason)),
                ("changed".to_string(), field(|a| &a.changed)),
            ];
            if let Some(note) = change.note {
                details.push(("note".to_string(), note.to_string()));
            }
            let how = match (&audit, change.note) {
                (Some(a), _) => {
                    format!(
                        "{} by {}",
                        escape_untrusted(&a.basis),
                        escape_untrusted(&a.by)
                    )
                }
                (None, note) => note.unwrap_or("unaudited").to_string(),
            };
            alert(
                RULE_HARDWARE_BASELINE_CHANGE,
                severity,
                format!(
                    "hardware baseline: {} {} {kind} ({how})",
                    change.class,
                    escape_untrusted(&change.key)
                ),
                details,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
