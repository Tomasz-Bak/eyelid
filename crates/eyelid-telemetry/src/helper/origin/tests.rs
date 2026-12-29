use super::*;
use std::path::PathBuf;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-origin-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

const ROOT_OVERLAY: &str = "\
701 650 0:50 / / rw,relatime - overlay overlay rw,lowerdir=/srv/l/a:/srv/l/b,upperdir=/srv/u/c1/diff,workdir=/srv/u/c1/work
702 701 0:51 / /proc rw,nosuid - proc proc rw
703 701 0:52 / /data rw,relatime - ext4 /dev/sdb1 rw
704 701 0:53 / /mnt/with\\040space rw,relatime - overlay overlay rw,lowerdir=/srv/l/c,upperdir=/srv/u/c2/di\\040ff,workdir=/srv/u/c2/work
";

#[test]
fn same_device_and_inode_is_a_host_file_even_through_a_hard_link() {
    let dir = scratch("host");
    let a = dir.join("a");
    let b = dir.join("b");
    fs::write(&a, b"one").unwrap();
    fs::write(&b, b"one").unwrap();
    let link = dir.join("link");
    fs::hard_link(&a, &link).unwrap();
    let open_a = File::open(&a).unwrap();
    assert!(is_host_file(&open_a, &a));
    assert!(is_host_file(&open_a, &link), "hard link is the same inode");
    assert!(
        !is_host_file(&open_a, &b),
        "equal content in another inode is foreign"
    );
    assert!(
        !is_host_file(&open_a, &dir.join("absent")),
        "a path the host does not have is foreign"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn classify_leaves_fileless_and_deleted_executables_undecided() {
    let dir = scratch("unknown");
    let f = dir.join("f");
    fs::write(&f, b"x").unwrap();
    let open = File::open(&f).unwrap();
    for p in ["/memfd:payload", "/tmp/x (deleted)", "relative"] {
        assert_eq!(classify(std::process::id(), &open, p), Origin::default());
    }
    let host = classify(std::process::id(), &open, f.to_str().unwrap());
    assert_eq!(host.kind, FileKind::Host);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn overlay_upper_comes_from_the_covering_overlay_mount() {
    assert_eq!(
        overlay_upper(ROOT_OVERLAY, "/usr/bin/tr"),
        Some(("/srv/u/c1/diff".into(), PathBuf::from("usr/bin/tr")))
    );
    // Mount points are matched on component boundaries and decoded.
    assert_eq!(
        overlay_upper(ROOT_OVERLAY, "/mnt/with space/bin/x"),
        Some(("/srv/u/c2/di ff".into(), PathBuf::from("bin/x")))
    );
    assert_eq!(
        overlay_upper(ROOT_OVERLAY, "/mnt/with spacebin/x"),
        Some((
            "/srv/u/c1/diff".into(),
            PathBuf::from("mnt/with spacebin/x")
        ))
    );
}

#[test]
fn only_an_overlay_covering_the_path_counts() {
    // The longest covering mount is a bind of another file system: image state unknown.
    assert_eq!(overlay_upper(ROOT_OVERLAY, "/data/app"), None);
    assert_eq!(overlay_upper(ROOT_OVERLAY, "/proc/self/exe"), None);
    let no_overlay = "36 35 98:0 / / rw - ext4 /dev/sda1 rw,errors=continue\n";
    assert_eq!(overlay_upper(no_overlay, "/usr/bin/tr"), None);
    let no_upper = "1 0 0:1 / / rw - overlay overlay rw,lowerdir=/a:/b\n";
    assert_eq!(overlay_upper(no_upper, "/usr/bin/tr"), None);
    assert_eq!(overlay_upper("garbage\n\n", "/usr/bin/tr"), None);
}

#[test]
fn dropped_means_the_file_exists_in_the_upper_layer() {
    let root = scratch("upper");
    let upper = root.join("diff");
    fs::create_dir_all(upper.join("usr/bin")).unwrap();
    fs::write(upper.join("usr/bin/dropped"), b"x").unwrap();
    let info = format!(
        "1 0 0:1 / / rw - overlay overlay rw,lowerdir=/l,upperdir={}\n",
        upper.display()
    );
    let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
    assert_eq!(
        dropped_upperdir(&info, "/usr/bin/dropped", exists),
        Some(upper.display().to_string())
    );
    assert_eq!(dropped_upperdir(&info, "/usr/bin/image", exists), None);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cgroup_leaf_is_the_last_v2_component_sanitized_and_bounded() {
    let id = "a".repeat(64);
    assert_eq!(
        cgroup_leaf(&format!("0::/system.slice/docker-{id}.scope\n")),
        Some(format!("docker-{id}.scope"))
    );
    // A v1 line before the unified one is skipped.
    assert_eq!(
        cgroup_leaf("12:cpu:/x\n0::/machine.slice/libpod-1f.scope\n"),
        Some("libpod-1f.scope".into())
    );
    assert_eq!(cgroup_leaf("0::/a/b c$d\n"), Some("b_c_d".into()));
    assert_eq!(
        cgroup_leaf(&format!("0::/{}\n", "x".repeat(500)))
            .unwrap()
            .len(),
        MAX_CGROUP_LEN
    );
    assert_eq!(cgroup_leaf("0::/\n"), None);
    assert_eq!(cgroup_leaf("12:cpu:/x\n"), None);
}
