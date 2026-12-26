use super::*;
use crate::model::support::{item, usb};
use eyelid_common::DeviceAction;
use eyelid_hw::baseline::Annotation;
use std::io::Write;
use std::sync::atomic::{AtomicU32, Ordering};

struct TempFile(PathBuf);

impl TempFile {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        Self(std::env::temp_dir().join(format!(
            "eyelid-top-baseline-{}-{}.toml",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn write(&self, text: &str) {
        // A fresh inode every time, like the tools that replace the file atomically.
        let tmp = self.0.with_extension("tmp");
        fs::File::create(&tmp)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        fs::rename(&tmp, &self.0).unwrap();
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn ann() -> Annotation {
    Annotation {
        changed: "2026-01-01T00:00:00Z".into(),
        by: "root".into(),
        basis: "inventory".into(),
        reason: "test".into(),
    }
}

fn baseline_text(items: &[DeviceItem], removed: &[(DeviceClass, &str)]) -> String {
    let mut b = Baseline::from_inventory(&[(DeviceClass::Usb, items.to_vec())], ann());
    for (c, k) in removed {
        b.accept(item(*c, k, "x"), ann());
        assert!(b.remove(*c, k, ann()));
    }
    b.render()
}

fn present(hw: &mut Hardware, i: DeviceItem) {
    hw.apply_event(&eyelid_common::DeviceEvent {
        timestamp_ns: 1,
        action: DeviceAction::Add,
        class: i.class,
        devpath: format!("/d/{}", i.key),
        item: Some(i),
    });
}

#[test]
fn missing_and_unreadable_and_invalid_files() {
    let f = TempFile::new();
    let mut v = BaselineView::new(&f.0);
    assert_eq!(*v.state(), BaselineState::Missing);
    assert_eq!(v.generation(), 0);
    assert!(!v.refresh(), "still missing");

    f.write("this is not a baseline\n");
    assert!(v.refresh());
    assert!(matches!(v.state(), BaselineState::Invalid(m) if m.starts_with("line 1")));
    assert_eq!(v.generation(), 1);
    assert_eq!(v.fingerprint(), None);

    // No baseline: everything is NoBaseline, nothing is missing.
    let hw = HwItem {
        item: usb("a", "A"),
        present: true,
        devpath: String::new(),
        first_seen_ns: 0,
        last_change_ns: 0,
        last_action: None,
        from_inventory: true,
    };
    assert_eq!(v.status(DeviceClass::Usb, &hw), ItemStatus::NoBaseline);
    assert!(v.missing(DeviceClass::Usb, &Hardware::default()).is_empty());
}

#[test]
fn reloads_only_when_the_file_changed() {
    let f = TempFile::new();
    f.write(&baseline_text(&[usb("a", "A")], &[]));
    let mut v = BaselineView::new(&f.0);
    let fp = v.fingerprint().unwrap().to_string();
    assert_eq!(fp.len(), 16);
    let generation = v.generation();

    // Unchanged on disk: no reload, no change.
    assert!(!v.refresh());
    assert!(!v.refresh());
    assert_eq!(v.generation(), generation);

    // The file is replaced by different content.
    f.write(&baseline_text(&[usb("a", "A"), usb("b", "B")], &[]));
    assert!(v.refresh());
    assert_ne!(v.fingerprint().unwrap(), fp);
    assert_eq!(v.generation(), generation + 1);

    // Rewritten with the same content: reloaded but nothing changed.
    f.write(&baseline_text(&[usb("a", "A"), usb("b", "B")], &[]));
    assert!(!v.refresh());
    assert_eq!(v.generation(), generation + 1);

    // Deleted, then back.
    fs::remove_file(&f.0).unwrap();
    assert!(v.refresh());
    assert_eq!(*v.state(), BaselineState::Missing);
    f.write(&baseline_text(&[usb("a", "A")], &[]));
    assert!(v.refresh());
    assert!(v.fingerprint().is_some());
}

#[test]
fn item_status_known_new_changed_tombstoned() {
    let f = TempFile::new();
    let known = usb("known", "A");
    f.write(&baseline_text(
        std::slice::from_ref(&known),
        &[(DeviceClass::Usb, "gone")],
    ));
    let v = BaselineView::new(&f.0);
    let mut hw = Hardware::default();
    for i in [
        known,
        usb("fresh", "N"),
        usb("gone", "G"),
        DeviceItem::new(
            DeviceClass::Usb,
            "known2",
            vec![("model".into(), "A".into()), ("serial".into(), "7".into())],
        ),
    ] {
        present(&mut hw, i);
    }
    let st = |k: &str| v.status(DeviceClass::Usb, hw.get(DeviceClass::Usb, k).unwrap());
    assert_eq!(st("known"), ItemStatus::Known);
    assert_eq!(st("fresh"), ItemStatus::New);
    assert_eq!(st("gone"), ItemStatus::Tombstoned);
    // The same class and key is looked up per class: a pci item with a usb key is new.
    present(&mut hw, item(DeviceClass::Pci, "known", "A"));
    assert_eq!(
        v.status(DeviceClass::Pci, hw.get(DeviceClass::Pci, "known").unwrap()),
        ItemStatus::New
    );
}

#[test]
fn changed_attributes_are_named() {
    let f = TempFile::new();
    let base = DeviceItem::new(
        DeviceClass::Usb,
        "k",
        vec![("model".into(), "A".into()), ("serial".into(), "1".into())],
    );
    f.write(&baseline_text(&[base], &[]));
    let v = BaselineView::new(&f.0);
    let mut hw = Hardware::default();
    present(
        &mut hw,
        DeviceItem::new(
            DeviceClass::Usb,
            "k",
            vec![("model".into(), "B".into()), ("vendor".into(), "V".into())],
        ),
    );
    assert_eq!(
        v.status(DeviceClass::Usb, hw.get(DeviceClass::Usb, "k").unwrap()),
        ItemStatus::Changed(vec!["model".into(), "serial".into(), "vendor".into()])
    );
}

#[test]
fn missing_items_and_annotations() {
    let f = TempFile::new();
    f.write(&baseline_text(
        &[usb("a", "A"), usb("b", "B"), usb("c", "C")],
        &[(DeviceClass::Usb, "t")],
    ));
    let v = BaselineView::new(&f.0);
    let mut hw = Hardware::default();
    present(&mut hw, usb("a", "A"));
    present(&mut hw, usb("b", "B"));
    hw.apply_event(&eyelid_common::DeviceEvent {
        timestamp_ns: 2,
        action: DeviceAction::Remove,
        class: DeviceClass::Usb,
        devpath: "/d/b".into(),
        item: Some(usb("b", "B")),
    });
    // `a` is present; `b` was unplugged (kept but absent); `c` was never seen.
    let keys: Vec<_> = v
        .missing(DeviceClass::Usb, &hw)
        .into_iter()
        .map(|i| i.key)
        .collect();
    assert_eq!(keys, ["b", "c"]);
    assert!(v.missing(DeviceClass::Pci, &hw).is_empty());

    assert_eq!(v.annotation(DeviceClass::Usb, "a"), Some(ann()));
    assert_eq!(
        v.annotation(DeviceClass::Usb, "t"),
        Some(ann()),
        "a tombstone's audit record"
    );
    assert_eq!(v.annotation(DeviceClass::Usb, "zzz"), None);
}

#[test]
fn unreadable_file_is_retried_and_non_regular_files_are_not_opened() {
    // Invalid UTF-8 makes the file unreadable (independent of the user's privileges).
    let f = TempFile::new();
    let good = baseline_text(&[usb("a", "A")], &[]);
    let mut bad = good.clone().into_bytes();
    bad[0] = 0xff;
    fs::write(&f.0, &bad).unwrap();
    let mut v = BaselineView::new(&f.0);
    assert!(matches!(v.state(), BaselineState::Unreadable(_)));
    // Fix the content in place: same inode, same size, same mtime, so `(dev, ino, size,
    // mtime)` is unchanged and only the retry-on-every-refresh rule can notice.
    let mtime = fs::metadata(&f.0).unwrap().modified().unwrap();
    let file = fs::OpenOptions::new().write(true).open(&f.0).unwrap();
    (&file).write_all(good.as_bytes()).unwrap();
    file.set_modified(mtime).unwrap();
    assert!(v.refresh(), "an unreadable file is retried");
    assert!(v.fingerprint().is_some());
    // A directory is neither opened nor cached.
    let d = BaselineView::new(std::env::temp_dir());
    assert!(matches!(d.state(), BaselineState::Unreadable(m) if m == "not a regular file"));
}
