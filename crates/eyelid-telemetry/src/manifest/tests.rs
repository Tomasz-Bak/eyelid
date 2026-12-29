use super::*;

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-manifest-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parses_lines_and_skips_junk() {
    let m = Manifest::parse(&format!(
        "# header\n{H1}  /usr/bin/a\n{H2} */usr/bin/b # c\nnot a line\n"
    ));
    assert_eq!(m.len(), 2);
    assert_eq!(m.get("/usr/bin/a").unwrap().1, &[0x11; 32]);
    assert_eq!(m.get("/usr/bin/b").unwrap().1, &[0x22; 32]);
    assert!(m.get("/usr/bin/c").is_none());
}

#[test]
fn registers_the_canonical_path_of_a_symlink() {
    let dir = scratch("canon");
    let real = dir.join("real");
    let link = dir.join("link");
    fs::write(&real, b"x").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let m = Manifest::parse(&format!("{H1}  {}\n", link.display()));
    assert_eq!(m.len(), 1);
    assert_eq!(m.get(link.to_str().unwrap()).unwrap().1, &[0x11; 32]);
    // The target was never named, but resolves to the listed link's canonical path.
    let canonical = fs::canonicalize(&real).unwrap();
    assert_eq!(m.get(canonical.to_str().unwrap()).unwrap().1, &[0x11; 32]);
    let (stored, digest) = m.get_canonical(link.to_str().unwrap()).unwrap();
    assert_eq!((stored, digest), (canonical.as_path(), &[0x11; 32]));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn load_from_file_reports_unreadable_files() {
    assert!(Manifest::load_from_file(Path::new("/nonexistent/eyelid-manifest")).is_err());
}

fn ann(basis: &str) -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: "alice".into(),
        basis: basis.into(),
        reason: "apt upgrade openssh".into(),
    }
}

fn tomb(path: &str) -> Tombstone {
    Tombstone {
        path: path.into(),
        changed: "2026-12-25T00:00:00Z".into(),
        by: "bob".into(),
        basis: "forced".into(),
        reason: "gone for good".into(),
    }
}

#[test]
fn annotation_round_trips_and_rejects_malformed_lines() {
    let a = ann("dpkg:openssh-client");
    let line = a.render();
    assert_eq!(
        line,
        "#@ changed=2026-12-24T15:04:05Z by=alice basis=dpkg:openssh-client reason=apt upgrade openssh"
    );
    assert_eq!(Annotation::parse(&line), Some(a));
    assert!(ann("dpkg:x").is_verified() && ann("rpm:x-1-2").is_verified());
    assert!(ann("portage:a/b-1").is_verified());
    assert!(!ann("forced").is_verified() && !ann("initial").is_verified());

    let good = "changed=2026-12-24T15:04:05Z by=alice basis=forced reason=r";
    assert!(Annotation::parse(&format!("#@ {good}")).is_some());
    for bad in [
        format!("# {good}"),
        format!("#@{good}"),
        "#@ changed=2026-12-24 by=a basis=forced reason=r".to_string(),
        "#@ changed=2026-13-24T15:04:05Z by=a basis=forced reason=r".to_string(),
        "#@ changed=2026-12-24T15:04:05Z basis=forced by=a reason=r".to_string(),
        "#@ changed=2026-12-24T15:04:05Z by= basis=forced reason=r".to_string(),
        "#@ changed=2026-12-24T15:04:05Z by=a basis=forced reason=".to_string(),
        "#@ changed=2026-12-24T15:04:05Z by=a basis=forced reason=a\tb".to_string(),
        format!(
            "#@ changed=2026-12-24T15:04:05Z by=a basis=forced reason={}",
            "x".repeat(201)
        ),
        format!("#@ removed path=/a {good}"),
    ] {
        assert!(Annotation::parse(&bad).is_none(), "{bad}");
    }
    let max = format!(
        "#@ changed=2026-12-24T15:04:05Z by=a basis=forced reason={}",
        "é".repeat(200)
    );
    assert!(Annotation::parse(&max).is_some());
}

#[test]
fn tombstone_round_trips_and_rejects_malformed_lines() {
    let t = tomb("/usr/bin/gone");
    let line = t.render();
    assert_eq!(
        line,
        "#@ removed path=/usr/bin/gone changed=2026-12-25T00:00:00Z by=bob basis=forced reason=gone for good"
    );
    assert_eq!(Tombstone::parse(&line), Some(t));
    assert!(Tombstone::parse(&ann("forced").render()).is_none());
    assert!(Tombstone::parse("#@ removed path=/a changed=nope by=b basis=x reason=r").is_none());
    assert!(Tombstone::parse(
        "#@ removed path= changed=2026-12-25T00:00:00Z by=b basis=x reason=r"
    )
    .is_none());
    assert!(
        Tombstone::parse("#@ removed changed=2026-12-25T00:00:00Z by=b basis=x reason=r").is_none()
    );
}

#[test]
fn annotation_attaches_only_to_the_immediately_following_entry() {
    let a = ann("forced").render();
    let text = format!(
        "{a}\n{H1}  /usr/bin/a\n{H2}  /usr/bin/b\n{a}\n# gap\n{H1}  /usr/bin/c\n#@ unknown stuff\n{H1}  /usr/bin/d\n{}\n",
        tomb("/usr/bin/old").render()
    );
    let m = Manifest::parse(&text);
    assert_eq!(m.len(), 4);
    assert_eq!(m.annotation(Path::new("/usr/bin/a")), Some(&ann("forced")));
    for p in ["/usr/bin/b", "/usr/bin/c", "/usr/bin/d", "/usr/bin/zzz"] {
        assert!(m.annotation(Path::new(p)).is_none(), "{p}");
    }
    assert_eq!(
        m.tombstone(Path::new("/usr/bin/old")),
        Some(&tomb("/usr/bin/old"))
    );
    assert!(m.tombstone(Path::new("/usr/bin/a")).is_none());
}

#[test]
fn latest_tombstone_wins() {
    let mut t2 = tomb("/x");
    t2.by = "carol".into();
    let m = Manifest::parse(&format!("{}\n{}\n", tomb("/x").render(), t2.render()));
    assert_eq!(m.tombstone(Path::new("/x")).unwrap().by, "carol");
}

#[test]
fn diff_reports_added_removed_changed_sorted_and_ignores_aliases() {
    let dir = scratch("diff");
    let real = dir.join("real");
    let link = dir.join("link");
    fs::write(&real, b"x").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let l = link.display();
    let old = Manifest::parse(&format!(
        "{H1}  /z/same\n{H1}  /b/changed\n{H1}  /c/removed\n{H1}  {l}\n"
    ));
    let new = Manifest::parse(&format!(
        "{H1}  /z/same\n{H2}  /b/changed\n{H2}  /a/added\n{H1}  {l}\n"
    ));
    assert_eq!(
        Manifest::diff(&old, &new),
        vec![
            ManifestChange {
                path: "/a/added".into(),
                old: None,
                new: Some([0x22; 32])
            },
            ManifestChange {
                path: "/b/changed".into(),
                old: Some([0x11; 32]),
                new: Some([0x22; 32])
            },
            ManifestChange {
                path: "/c/removed".into(),
                old: Some([0x11; 32]),
                new: None
            },
        ]
    );
    // The link's canonical alias changes digest too, but only literal paths are reported.
    let new2 = Manifest::parse(&format!("{H2}  {l}\n"));
    let changes = Manifest::diff(&Manifest::parse(&format!("{H1}  {l}\n")), &new2);
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].path, link);
    assert!(Manifest::diff(&old, &old).is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fingerprint_is_16_hex_chars_of_blake3() {
    let f = Manifest::fingerprint_hex("abc");
    assert_eq!(f.len(), 16);
    assert!(blake3::hash(b"abc").to_hex().starts_with(&f));
    assert_ne!(f, Manifest::fingerprint_hex("abd"));
}

#[test]
fn doc_set_replaces_in_place_keeping_other_lines_byte_identical() {
    let old_ann = ann("forced").render();
    let text = format!(
        "# header  \n\n#@ future thing\n{H1}  /usr/bin/a\n{old_ann}\n{H1}  /usr/bin/b\n  \n# trailing\n"
    );
    let mut doc = ManifestDoc::parse(&text);
    assert_eq!(doc.get("/usr/bin/b"), Some([0x11; 32]));
    doc.set("/usr/bin/b", [0x22; 32], ann("dpkg:p"));
    let want = format!(
        "# header  \n\n#@ future thing\n{H1}  /usr/bin/a\n{}\n{H2}  /usr/bin/b\n  \n# trailing\n",
        ann("dpkg:p").render()
    );
    assert_eq!(doc.render(), want);
    assert_eq!(doc.get("/usr/bin/b"), Some([0x22; 32]));
    // An entry without a preceding annotation gains one without disturbing the unknown `#@` line.
    doc.set("/usr/bin/a", [0x22; 32], ann("forced"));
    assert!(doc.render().starts_with(&format!(
        "# header  \n\n#@ future thing\n{}\n{H2}  /usr/bin/a\n",
        ann("forced").render()
    )));
}

#[test]
fn doc_set_appends_after_the_last_entry_when_absent() {
    let t = tomb("/old").render();
    let mut doc = ManifestDoc::parse(&format!("{H1}  /a\n# note\n{t}\n"));
    doc.set("/n", [0x22; 32], ann("forced"));
    assert_eq!(
        doc.render(),
        format!(
            "{H1}  /a\n{}\n{H2}  /n\n# note\n{t}\n",
            ann("forced").render()
        )
    );
    assert_eq!(doc.paths(), ["/a", "/n"]);

    let mut empty = ManifestDoc::parse("# only comments\n");
    empty.set("/n", [0x11; 32], ann("forced"));
    assert_eq!(
        empty.render(),
        format!("# only comments\n{}\n{H1}  /n\n", ann("forced").render())
    );
}

#[test]
fn doc_remove_drops_entry_and_annotation_and_appends_tombstone() {
    let a = ann("forced").render();
    let mut doc = ManifestDoc::parse(&format!("# h\n{a}\n{H1}  /a\n{H2}  /b\n"));
    assert!(!doc.remove("/missing", tomb("/missing")));
    assert_eq!(doc.render(), format!("# h\n{a}\n{H1}  /a\n{H2}  /b\n"));
    assert!(doc.remove("/a", tomb("/a")));
    assert_eq!(
        doc.render(),
        format!("# h\n{H2}  /b\n{}\n", tomb("/a").render())
    );
    assert_eq!(doc.get("/a"), None);
    let m = Manifest::parse(&doc.render());
    assert!(m.get("/a").is_none());
    assert_eq!(m.tombstone(Path::new("/a")), Some(&tomb("/a")));
}

#[test]
fn doc_render_ends_with_one_newline_and_is_stable() {
    let h1 = format!("{H1}  /a");
    let h1_nl = format!("{h1}\n");
    for (input, want) in [
        ("", ""),
        ("# c", "# c\n"),
        ("# c\n\n\n", "# c\n"),
        (h1.as_str(), h1_nl.as_str()),
    ] {
        let once = ManifestDoc::parse(input).render();
        assert_eq!(once, want, "{input:?}");
        assert_eq!(ManifestDoc::parse(&once).render(), once);
    }
    let mut doc = ManifestDoc::parse(&format!("{H1}  /a"));
    doc.set("/b", [0x22; 32], ann("forced"));
    let out = doc.render();
    assert_eq!(ManifestDoc::parse(&out).render(), out);
    assert_eq!(Manifest::parse(&out).len(), 2);
}

fn ann_with_reason(reason: &str) -> Annotation {
    Annotation {
        changed: "2026-12-24T15:04:05Z".into(),
        by: "alice".into(),
        basis: "dpkg:openssh-client".into(),
        reason: reason.into(),
    }
}

#[test]
fn deceptive_characters_in_fields_are_rejected() {
    assert!(ann_with_reason("apt upgrade").is_valid());
    for bad in [
        "a\u{202E}b",
        "a\u{200B}b",
        "a\u{2028}b",
        "a\u{2066}b",
        "a\u{FEFF}b",
    ] {
        let ann = ann_with_reason(bad);
        assert!(!ann.is_valid(), "{bad:?}");
        assert!(Annotation::parse(&ann.render()).is_none(), "{bad:?}");
        let tomb = Tombstone {
            path: "/usr/bin/x".into(),
            changed: ann.changed.clone(),
            by: ann.by.clone(),
            basis: ann.basis.clone(),
            reason: bad.into(),
        };
        assert!(!tomb.is_valid(), "{bad:?}");
        assert!(Tombstone::parse(&tomb.render()).is_none(), "{bad:?}");
    }
    let mut ann = ann_with_reason("ok");
    ann.by = "al\u{200B}ice".into();
    assert!(!ann.is_valid());
    assert!(Annotation::parse(&ann.render()).is_none());
    ann.by = "alice".into();
    ann.basis = "dpkg:x\u{202E}".into();
    assert!(Annotation::parse(&ann.render()).is_none());
    let tomb = Tombstone {
        path: "/usr/bin/x\u{202E}".into(),
        changed: ann.changed.clone(),
        by: "alice".into(),
        basis: "forced".into(),
        reason: "r".into(),
    };
    assert!(!tomb.is_valid());
    assert!(Tombstone::parse(&tomb.render()).is_none());
}

#[test]
#[should_panic(expected = "failed validation")]
fn doc_set_refuses_a_deceptive_annotation() {
    let mut doc = ManifestDoc::parse("");
    doc.set("/usr/bin/x", [1; 32], ann_with_reason("a\u{202E}b"));
}

#[test]
fn literal_entry_beats_canonical_alias_in_either_line_order() {
    let dir = scratch("alias-order");
    let real = dir.join("real");
    let link = dir.join("link");
    fs::write(&real, b"x").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let real = fs::canonicalize(&real).unwrap();
    let link = dir.join("link");
    let (r, l) = (real.display(), link.display());
    // Link line (aliasing `real` to H2) before and after the literal `real` line (H1).
    for content in [
        format!("{H2}  {l}\n{H1}  {r}\n"),
        format!("{H1}  {r}\n{H2}  {l}\n"),
    ] {
        let m = Manifest::parse(&content);
        assert_eq!(m.get(real.to_str().unwrap()).unwrap().1, &[0x11; 32]);
        assert_eq!(m.get(link.to_str().unwrap()).unwrap().1, &[0x22; 32]);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn install_basis_names_the_version_and_only_that() {
    let b = install_basis("1.2.3");
    assert_eq!(b, "install:eyelid-1.2.3");
    assert_eq!(install_basis_version(&b), Some("1.2.3"));
    for other in [
        "install:eyelid-",
        "install:other-1",
        "dpkg:eyelid-1",
        "forced",
    ] {
        assert_eq!(install_basis_version(other), None, "{other}");
    }
    assert!(EYELID_INSTALL_PATHS.contains(&EYELID_DAEMON_PATH));
}
