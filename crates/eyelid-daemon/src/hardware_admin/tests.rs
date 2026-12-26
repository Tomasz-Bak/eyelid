use super::*;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};

const NOW: &str = "2026-12-24T15:04:05Z";
const KEY: &str = "046d:c52b:XYZ";
const KEY2: &str = "1234:5678:ABC";

struct Fx {
    dir: PathBuf,
}

struct Ran {
    code: i32,
    out: String,
    err: String,
    reloads: usize,
}

impl Fx {
    /// Fixture host with one USB keyboard receiver (`KEY`, HID interface) and a DMI item.
    fn new() -> Fx {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "eyelid-hardware-admin-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join("etc/eyelid")).unwrap();
        let fx = Fx { dir };
        fx.usb("1-2", "046d", "c52b", "XYZ", &["03/01/01"]);
        fx.write("sys/class/dmi/id/sys_vendor", "ACME\n");
        fx.write("sys/class/dmi/id/product_name", "Box\n");
        fx
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn usb(&self, port: &str, vid: &str, pid: &str, serial: &str, interfaces: &[&str]) {
        let base = format!("sys/devices/pci0000:00/0000:00:14.0/usb1/{port}");
        let _ = fs::remove_dir_all(self.dir.join(&base));
        self.link("sys/bus/usb/devices", port, &base);
        self.write(&format!("{base}/idVendor"), &format!("{vid}\n"));
        self.write(&format!("{base}/idProduct"), &format!("{pid}\n"));
        self.write(&format!("{base}/serial"), &format!("{serial}\n"));
        self.write(&format!("{base}/product"), "Receiver\n");
        for (n, triple) in interfaces.iter().enumerate() {
            let mut p = triple.split('/');
            let i = format!("{base}/{port}:1.{n}");
            self.write(&format!("{i}/bInterfaceClass"), p.next().unwrap());
            self.write(&format!("{i}/bInterfaceSubClass"), p.next().unwrap());
            self.write(&format!("{i}/bInterfaceProtocol"), p.next().unwrap());
        }
    }

    /// Makes `sys/<listing>/<name>` a symlink to the device directory `target`, as sysfs does.
    fn link(&self, listing: &str, name: &str, target: &str) {
        let dir = self.dir.join(listing);
        fs::create_dir_all(&dir).unwrap();
        let rel = format!(
            "{}{}",
            "../".repeat(listing.matches('/').count()),
            &target[4..]
        );
        let link = dir.join(name);
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink(rel, link).unwrap();
    }

    fn pci(&self) {
        let base = "sys/devices/pci0000:00/0000:00:02.0";
        self.write(&format!("{base}/vendor"), "0x8086\n");
        self.write(&format!("{base}/device"), "0x1234\n");
        self.link("sys/bus/pci/devices", "0000:00:02.0", base);
    }

    fn baseline_path(&self) -> PathBuf {
        self.dir.join("etc/eyelid/hardware.toml")
    }

    fn prev_path(&self) -> PathBuf {
        self.dir.join("etc/eyelid/hardware.toml.prev")
    }

    fn baseline(&self) -> String {
        fs::read_to_string(self.baseline_path()).unwrap()
    }

    fn files(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.dir.join("etc/eyelid"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Writes the baseline as the installer would: everything live now.
    fn install_baseline(&self) {
        let r = self.run(&["accept", "--all", "--reason", "install", "--no-reload"]);
        assert_eq!(r.code, 0, "{}", r.err);
        let content = self.baseline();
        fs::remove_file(self.baseline_path()).unwrap();
        self.write("etc/eyelid/hardware.toml", &content);
        fs::set_permissions(self.baseline_path(), fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn run_as(&self, is_root: bool, reload: ReloadOutcome, args: &[&str]) -> Ran {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut reloads = 0;
        let mut reloader = || {
            reloads += 1;
            reload.clone()
        };
        let mut env = Env {
            is_root,
            root: self.dir.clone(),
            host: HostRoot::new(self.dir.join("sys"), self.dir.join("proc")),
            owner_uid: fs::metadata(&self.dir).unwrap().uid(),
            by: "alice".to_string(),
            now: NOW.to_string(),
            reload: &mut reloader,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(&args, &mut env, &mut out, &mut err);
        Ran {
            code,
            out: String::from_utf8(out).unwrap(),
            err: String::from_utf8(err).unwrap(),
            reloads,
        }
    }

    fn run(&self, args: &[&str]) -> Ran {
        self.run_as(true, ReloadOutcome::Reloaded("systemctl"), args)
    }

    fn assert_untouched(&self, original: &str, ran: &Ran) {
        assert_eq!(self.baseline(), original);
        assert!(!self.prev_path().exists());
        assert_eq!(self.files(), ["hardware.toml"]);
        assert_eq!(ran.reloads, 0);
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn usage_errors() {
    let fx = Fx::new();
    let long = "x".repeat(201);
    let cases: [(&[&str], &str); 18] = [
        (&[], "missing command"),
        (&["bogus"], "unknown command 'bogus'"),
        (&["accept", "--all"], "--reason is required"),
        (
            &["accept", "--reason", "r"],
            "accept needs either --all or one or more IDs",
        ),
        (
            &["accept", "--reason", "r", "--all", "usb:x"],
            "accept needs either --all or one or more IDs",
        ),
        (
            &["accept", "--reason", "r", "--class", "usb", "usb:x"],
            "--class only applies to accept --all",
        ),
        (
            &["accept", "--reason", "r", "--class", "gpu", "--all"],
            "unknown class 'gpu' (usb pci dmi block net cpu)",
        ),
        (
            &["accept", "--reason", "r", "nocolon"],
            "'nocolon' is not an ID (expected CLASS:KEY)",
        ),
        (
            &["accept", "--reason", "r", "gpu:x"],
            "unknown class in ID 'gpu:x'",
        ),
        (
            &["accept", "--reason", "  ", "usb:x"],
            "--reason must not be empty",
        ),
        (
            &["accept", "--reason", "bad\u{202e}text", "usb:x"],
            "--reason must not contain control, bidirectional or zero-width characters",
        ),
        (
            &["accept", "--reason", &long, "usb:x"],
            "--reason is longer than 200 characters",
        ),
        (&["remove", "--reason", "r"], "remove needs one or more IDs"),
        (
            &["remove", "--reason", "r", "--all"],
            "--all does not apply to this command",
        ),
        (
            &["show", "--force"],
            "--force does not apply to this command",
        ),
        (
            &["diff", "--reason", "r"],
            "--reason does not apply to this command",
        ),
        (&["show", "--bogus"], "unknown option '--bogus'"),
        (&["show", "--all=1"], "--all takes no value"),
    ];
    for (args, msg) in cases {
        let ran = fx.run(args);
        assert_eq!(ran.code, 2, "{args:?}: {}", ran.err);
        assert!(
            ran.err.starts_with(&format!("eyelidd hardware: {msg}\n")),
            "{args:?}: {}",
            ran.err
        );
        assert!(ran.err.contains("Usage:"), "{args:?}");
    }
    let help = fx.run(&["accept", "--help"]);
    assert_eq!(help.code, 0);
    assert!(help.out.starts_with("Usage: eyelidd hardware"));
}

#[test]
fn show_prints_live_inventory_escaped() {
    let fx = Fx::new();
    fx.write("sys/class/dmi/id/product_name", "Box\x1b[2J\n");
    let ran = fx.run(&["show"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains(&format!("usb:{KEY}\n")), "{}", ran.out);
    assert!(ran.out.contains("  interfaces=03/01/01\n"));
    assert!(ran.out.contains("dmi:dmi\n"));
    assert!(ran.out.contains("  product_name=Box\\x1b[2J\n"));
    assert!(!ran.out.contains('\x1b'));
    let only = fx.run(&["show", "--class", "dmi"]);
    assert_eq!(only.code, 0, "{}", only.err);
    assert!(only.out.starts_with("dmi:dmi\n"), "{}", only.out);
    assert!(!only.out.contains("usb:"));
    let id = fx.run(&["show", &format!("usb:{KEY}")]);
    assert!(id.out.starts_with(&format!("usb:{KEY}\n")) && !id.out.contains("dmi:"));
}

#[test]
fn show_baseline_prints_annotation_and_needs_the_file() {
    let fx = Fx::new();
    let missing = fx.run(&["show", "--baseline"]);
    assert_eq!(missing.code, 1);
    assert!(missing.err.contains("no baseline"));
    fx.install_baseline();
    let ran = fx.run(&["show", "--baseline", "--class", "usb"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains(&format!("usb:{KEY}\n")));
    assert!(ran.out.contains(&format!(
        "  #@ changed={NOW} by=alice basis=install reason=install\n"
    )));
    assert!(!ran.out.contains("dmi:"));
}

#[test]
fn diff_reports_added_removed_changed_and_exit_status() {
    let fx = Fx::new();
    assert_eq!(fx.run(&["diff"]).code, 3, "no baseline is a failure");
    fx.install_baseline();
    let same = fx.run(&["diff"]);
    assert_eq!((same.code, same.out.as_str()), (0, "no differences\n"));

    fx.write("sys/class/dmi/id/product_name", "Other\n");
    fx.usb("1-3", "1234", "5678", "ABC", &["08/06/50"]);
    let ran = fx.run(&["diff"]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.out
            .contains("changed dmi:dmi\n  product_name: Box -> Other\n"),
        "{}",
        ran.out
    );
    assert!(
        ran.out.contains(&format!("added usb:{KEY2}\n")),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("  interfaces=08/06/50\n"));
    // Removal of a non-removable item is reported (a PCI card here).
    fx.pci();
    fx.install_baseline_again();
    fs::remove_file(fx.dir.join("sys/bus/pci/devices/0000:00:02.0")).unwrap();
    let gone = fx.run(&["diff", "--class", "pci"]);
    assert_eq!(gone.code, 1);
    assert!(
        gone.out.starts_with("removed pci:0000:00:02.0\n"),
        "{}",
        gone.out
    );
    let filtered = fx.run(&["diff", "--class", "usb", &format!("usb:{KEY}")]);
    assert_eq!(filtered.code, 0, "{}", filtered.out);
}

impl Fx {
    fn install_baseline_again(&self) {
        fs::remove_file(self.baseline_path()).unwrap();
        self.install_baseline();
    }
}

#[test]
fn accept_adds_item_with_annotation_and_keeps_previous() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    fx.usb("1-3", "1234", "5678", "ABC", &["08/06/50"]);
    let ran = fx.run(&[
        "accept",
        "--reason",
        "new disk dock",
        &format!("usb:{KEY2}"),
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.out,
        format!("accepted usb:{KEY2} (operator)\nreloaded eyelidd (systemctl)\n")
    );
    let updated = fx.baseline();
    assert!(updated.contains(&format!(
        "#@ changed={NOW} by=alice basis=operator reason=new disk dock\n"
    )));
    assert!(updated.contains(KEY2));
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);
    assert_eq!(ran.reloads, 1);
    for p in [fx.baseline_path(), fx.prev_path()] {
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o644);
    }
    assert_eq!(fx.files(), ["hardware.toml", "hardware.toml.prev"]);
    assert_eq!(fx.run(&["diff"]).code, 0);

    // Accepting what is already recorded changes nothing.
    let again = fx.run(&["accept", "--reason", "r", &format!("usb:{KEY2}")]);
    assert_eq!(again.code, 0);
    assert!(again.out.contains("nothing to change"));
    assert_eq!(again.reloads, 0);
}

#[test]
fn accept_refuses_absent_device_and_writes_nothing() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    let ran = fx.run(&[
        "accept",
        "--reason",
        "r",
        "usb:dead:beef:none",
        &format!("usb:{KEY}"),
    ]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("not present on this host now"),
        "{}",
        ran.err
    );
    fx.assert_untouched(&original, &ran);
}

#[test]
fn usb_identity_change_needs_force_and_records_forced_basis() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    // Same key, new interfaces: a keyboard that grew a storage function.
    fx.usb("1-2", "046d", "c52b", "XYZ", &["03/01/01", "08/06/50"]);
    let refused = fx.run(&["accept", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(refused.code, 1);
    assert!(
        refused.err.contains("--force") && refused.err.contains("interfaces"),
        "{}",
        refused.err
    );
    fx.assert_untouched(&original, &refused);
    let all = fx.run(&["accept", "--all", "--reason", "r", "--class", "usb"]);
    assert_eq!(all.code, 1);
    fx.assert_untouched(&original, &all);

    let forced = fx.run(&[
        "accept",
        "--reason",
        "swapped dock",
        "--force",
        &format!("usb:{KEY}"),
    ]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(forced.out.contains(&format!("updated usb:{KEY} (forced)")));
    assert!(forced.err.contains("critical"));
    let updated = fx.baseline();
    assert!(updated.contains("basis=forced reason=swapped dock"));
    assert!(updated.contains("03/01/01 08/06/50"));
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);
}

#[test]
fn dmi_change_needs_force_but_other_changes_do_not() {
    let fx = Fx::new();
    fx.install_baseline();
    fx.write("sys/class/dmi/id/product_name", "Other\n");
    let before = fx.baseline();
    let refused = fx.run(&["accept", "--reason", "r", "dmi:dmi"]);
    assert_eq!(refused.code, 1);
    assert_eq!(
        refused.err,
        "eyelidd hardware: refusing dmi:dmi: its identity changed (product_name); use --force to accept it anyway\neyelidd hardware: nothing written\n"
    );
    assert_eq!(fx.baseline(), before);
    let forced = fx.run(&[
        "accept",
        "--reason",
        "board swap",
        "--force",
        "--all",
        "--class",
        "dmi",
    ]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(fx.baseline().contains("basis=forced reason=board swap"));

    // A USB device whose descriptor text changed but interfaces did not is an ordinary update.
    fx.write(
        "sys/devices/pci0000:00/0000:00:14.0/usb1/1-2/product",
        "Receiver v2\n",
    );
    let ran = fx.run(&["accept", "--reason", "fw update", &format!("usb:{KEY}")]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains(&format!("updated usb:{KEY} (operator)")));
}

#[test]
fn accept_all_takes_every_difference() {
    let fx = Fx::new();
    fx.install_baseline();
    fx.usb("1-3", "1234", "5678", "ABC", &["08/06/50"]);
    fx.pci();
    let ran = fx.run(&["accept", "--all", "--reason", "batch", "--no-reload"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains(&format!("accepted usb:{KEY2} (operator)")));
    assert!(ran.out.contains("accepted pci:0000:00:02.0 (operator)"));
    assert_eq!(ran.reloads, 0);
    assert_eq!(fx.run(&["diff"]).code, 0);
    // A vanished fixed device is dropped from the baseline with a tombstone.
    fs::remove_file(fx.dir.join("sys/bus/pci/devices/0000:00:02.0")).unwrap();
    let gone = fx.run(&["accept", "--all", "--reason", "card pulled", "--no-reload"]);
    assert_eq!(gone.code, 0, "{}", gone.err);
    assert!(gone.out.contains("removed pci:0000:00:02.0 (operator)"));
}

#[test]
fn remove_leaves_a_tombstone() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    let ran = fx.run(&["remove", "--reason", "receiver lost", &format!("usb:{KEY}")]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.out,
        format!("removed usb:{KEY} (operator)\nreloaded eyelidd (systemctl)\n")
    );
    let updated = fx.baseline();
    assert!(
        updated.contains(&format!(
        "#@ removed class=usb key={KEY} changed={NOW} by=alice basis=operator reason=receiver lost"
    )),
        "{updated}"
    );
    let parsed = Baseline::parse(&updated).unwrap();
    assert!(parsed.get(DeviceClass::Usb, KEY).is_none());
    assert!(parsed.tombstone(DeviceClass::Usb, KEY).is_some());
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);

    let again = fx.run(&["remove", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(again.code, 1);
    assert!(again.err.contains("not in the baseline"));
}

#[test]
fn unparseable_baseline_is_never_modified() {
    let fx = Fx::new();
    let garbage = "this is [not a baseline\n";
    fx.write("etc/eyelid/hardware.toml", garbage);
    fs::set_permissions(fx.baseline_path(), fs::Permissions::from_mode(0o644)).unwrap();
    for args in [
        &["accept", "--all", "--reason", "r"][..],
        &["accept", "--reason", "r", &format!("usb:{KEY}")],
        &["remove", "--reason", "r", &format!("usb:{KEY}")],
    ] {
        let ran = fx.run(args);
        assert_eq!(ran.code, 1, "{args:?}");
        assert!(
            ran.err.contains("does not parse") && ran.err.contains("line 1"),
            "{}",
            ran.err
        );
        fx.assert_untouched(garbage, &ran);
    }
    assert_eq!(fx.run(&["diff"]).code, 3);
}

#[test]
fn writes_need_root_and_a_trustworthy_file() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    let ran = fx.run_as(
        false,
        ReloadOutcome::Reloaded("systemctl"),
        &["remove", "--reason", "r", &format!("usb:{KEY}")],
    );
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("root"));
    fx.assert_untouched(&original, &ran);
    // diff needs root: root-only attributes would read as absent and look like changes.
    let diff = fx.run_as(false, ReloadOutcome::NotRunning, &["diff"]);
    assert_eq!(diff.code, 3);
    assert!(
        diff.err.contains("diff must be run as root"),
        "{}",
        diff.err
    );
    assert!(diff.out.is_empty());
    // show works, with a warning on the live inventory only.
    let show = fx.run_as(false, ReloadOutcome::NotRunning, &["show"]);
    assert_eq!(show.code, 0);
    assert!(show.err.contains("not root") && show.out.contains("dmi:dmi"));
    let base = fx.run_as(false, ReloadOutcome::NotRunning, &["show", "--baseline"]);
    assert_eq!((base.code, base.err.as_str()), (0, ""));

    fs::set_permissions(fx.baseline_path(), fs::Permissions::from_mode(0o666)).unwrap();
    let ran = fx.run(&["remove", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("writable by group or others"),
        "{}",
        ran.err
    );
    assert!(!fx.prev_path().exists());
}

#[test]
fn absent_baseline_accept_all_creates_it_with_install_basis() {
    let fx = Fx::new();
    let ids = fx.run(&["accept", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(ids.code, 1);
    assert!(ids.err.contains("does not exist"));
    assert!(!fx.baseline_path().exists());
    let rm = fx.run(&["remove", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(rm.code, 1);

    let ran = fx.run(&["accept", "--all", "--reason", "installer"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(
        ran.out.contains("accepted usb: 1 items (install)"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("reloaded eyelidd"));
    let text = fx.baseline();
    assert!(text.contains(&format!(
        "#@ changed={NOW} by=alice basis=install reason=installer"
    )));
    let parsed = Baseline::parse(&text).unwrap();
    assert!(parsed.get(DeviceClass::Usb, KEY).is_some());
    assert!(parsed.get(DeviceClass::Dmi, "dmi").is_some());
    assert_eq!(
        fs::metadata(fx.baseline_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(fx.files(), ["hardware.toml"]);
    assert_eq!(fx.run(&["diff"]).code, 0);
}

#[test]
fn reload_outcomes_set_the_exit_status() {
    let fx = Fx::new();
    fx.install_baseline();
    let id = format!("usb:{KEY}");
    let args = ["remove", "--reason", "r", id.as_str()];
    let ran = fx.run_as(true, ReloadOutcome::Failed("boom".to_string()), &args);
    assert_eq!(ran.code, 1);
    assert!(ran
        .err
        .contains("baseline written but reloading eyelidd failed: boom"));
    // The change is on disk regardless.
    assert!(fx.baseline().contains("#@ removed"));
    let fx2 = Fx::new();
    fx2.install_baseline();
    let ran = fx2.run_as(true, ReloadOutcome::NotRunning, &args);
    assert_eq!(ran.code, 0);
    assert!(ran.out.contains("not running"));
}

#[test]
fn baseline_path_follows_the_rules_config() {
    let fx = Fx::new();
    fx.write(
        "etc/eyelid/eyelid.toml",
        "[telemetry]\nrules = \"/etc/eyelid/rules.toml\"\n",
    );
    fx.write(
        "etc/eyelid/rules.toml",
        "[hardware_change]\nenabled = true\nbaseline = \"/etc/eyelid/hw/custom.toml\"\n",
    );
    fs::create_dir_all(fx.dir.join("etc/eyelid/hw")).unwrap();
    let ran = fx.run(&["accept", "--all", "--reason", "install", "--no-reload"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(fx.dir.join("etc/eyelid/hw/custom.toml").exists());
    assert!(!fx.baseline_path().exists());
}

#[test]
fn removing_dmi_needs_force_and_is_recorded_forced() {
    let fx = Fx::new();
    fx.install_baseline();
    let original = fx.baseline();
    let ran = fx.run(&["remove", "--reason", "r", "dmi:dmi"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("needs --force"), "{}", ran.err);
    fx.assert_untouched(&original, &ran);
    let forced = fx.run(&["remove", "--reason", "board gone", "--force", "dmi:dmi"]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(forced.out.contains("removed dmi:dmi (forced)"));
    assert!(forced.err.contains("critical"));
    assert!(fx.baseline().contains(
        "#@ removed class=dmi key=dmi changed=2026-12-24T15:04:05Z by=alice basis=forced"
    ));
}

#[test]
fn remove_then_accept_cannot_launder_identity_changes() {
    let fx = Fx::new();
    fx.install_baseline();
    // USB: remove, change the interfaces, accept.
    assert_eq!(
        fx.run(&[
            "remove",
            "--reason",
            "r",
            "--no-reload",
            &format!("usb:{KEY}")
        ])
        .code,
        0
    );
    fx.usb("1-2", "046d", "c52b", "XYZ", &["03/01/01", "08/06/50"]);
    let after_remove = fx.baseline();
    let refused = fx.run(&["accept", "--reason", "r", &format!("usb:{KEY}")]);
    assert_eq!(refused.code, 1);
    assert!(
        refused.err.contains("removed from the baseline earlier"),
        "{}",
        refused.err
    );
    assert_eq!(fx.baseline(), after_remove);
    let all = fx.run(&["accept", "--all", "--reason", "r", "--class", "usb"]);
    assert_eq!(all.code, 1);
    assert_eq!(fx.baseline(), after_remove);
    let forced = fx.run(&[
        "accept",
        "--reason",
        "r",
        "--force",
        "--no-reload",
        &format!("usb:{KEY}"),
    ]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(forced.out.contains(&format!("accepted usb:{KEY} (forced)")));
    assert!(fx.baseline().contains("basis=forced reason=r"));

    // DMI: forced removal, then accepting it again needs --force as well.
    assert_eq!(
        fx.run(&[
            "remove",
            "--reason",
            "r",
            "--force",
            "--no-reload",
            "dmi:dmi"
        ])
        .code,
        0
    );
    let before = fx.baseline();
    let refused = fx.run(&["accept", "--reason", "r", "dmi:dmi"]);
    assert_eq!(refused.code, 1);
    assert_eq!(
        refused.err,
        "eyelidd hardware: refusing dmi:dmi: it was removed from the baseline earlier; use --force to accept it anyway\neyelidd hardware: nothing written\n"
    );
    assert_eq!(fx.baseline(), before);
    let forced = fx.run(&[
        "accept",
        "--all",
        "--reason",
        "r",
        "--force",
        "--class",
        "dmi",
        "--no-reload",
    ]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(forced.out.contains("accepted dmi:dmi (forced)"));
}

#[test]
fn accept_all_records_dmi_removal_as_forced_only_with_force() {
    let fx = Fx::new();
    fx.install_baseline();
    fs::remove_dir_all(fx.dir.join("sys/class/dmi")).unwrap();
    let original = fx.baseline();
    let refused = fx.run(&["accept", "--all", "--reason", "r", "--class", "dmi"]);
    assert_eq!(refused.code, 1);
    assert!(refused.err.contains("needs --force"));
    assert_eq!(fx.baseline(), original);
    let forced = fx.run(&[
        "accept",
        "--all",
        "--reason",
        "r",
        "--force",
        "--class",
        "dmi",
        "--no-reload",
    ]);
    assert_eq!(forced.code, 0, "{}", forced.err);
    assert!(forced.out.contains("removed dmi:dmi (forced)"));
    assert!(fx.baseline().contains("basis=forced"));
}
