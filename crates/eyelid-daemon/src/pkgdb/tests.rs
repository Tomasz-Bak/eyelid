use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

// md5 / sha256 of "hello\n".
const HELLO_MD5: &str = "b1946ac92492d2347c6235b4d2611184";
const HELLO_SHA256: &str = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
const OTHER_MD5: &str = "00000000000000000000000000000000";

struct Root(PathBuf);

impl Root {
    fn new() -> Root {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "eyelid-pkgdb-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Root(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verified(manager: Manager, package: &str) -> Verification {
    Verification::Verified {
        manager,
        package: package.to_string(),
    }
}

fn mismatch(manager: Manager, package: &str) -> Verification {
    Verification::Mismatch {
        manager,
        package: package.to_string(),
    }
}

#[test]
fn detect_per_root() {
    let empty = Root::new();
    assert!(PkgDb::detect(&empty.0).is_none());

    let dpkg = Root::new();
    fs::create_dir_all(dpkg.0.join("var/lib/dpkg/info")).unwrap();
    assert_eq!(PkgDb::detect(&dpkg.0).unwrap().manager(), Manager::Dpkg);

    let portage = Root::new();
    fs::create_dir_all(portage.0.join("var/db/pkg")).unwrap();
    assert_eq!(
        PkgDb::detect(&portage.0).unwrap().manager(),
        Manager::Portage
    );
    assert_eq!(Manager::Portage.as_str(), "portage");
}

#[test]
fn dpkg_verified_mismatch_not_owned() {
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/openssh-client.md5sums",
        &format!("{HELLO_MD5}  usr/bin/ssh\n{OTHER_MD5}  usr/bin/scp\n"),
    );
    r.write("usr/bin/ssh", "hello\n");
    r.write("usr/bin/scp", "hello\n");
    r.write("usr/bin/unowned", "hello\n");
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/bin/ssh")),
        verified(Manager::Dpkg, "openssh-client")
    );
    assert_eq!(
        db.verify(Path::new("/usr/bin/scp")),
        mismatch(Manager::Dpkg, "openssh-client")
    );
    assert_eq!(
        db.verify(Path::new("/usr/bin/unowned")),
        Verification::NotOwned
    );
}

#[test]
fn dpkg_usr_merge_aliases_both_directions() {
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/coreutils:amd64.md5sums",
        &format!("{HELLO_MD5}  bin/cat\n"),
    );
    r.write(
        "var/lib/dpkg/info/util.md5sums",
        &format!("{HELLO_MD5}  usr/sbin/tool\n"),
    );
    r.write("usr/bin/cat", "hello\n");
    r.write("sbin/tool", "hello\n");
    // Not a usr-merge directory: must not alias.
    r.write("etc/x", "hello\n");
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/bin/cat")),
        verified(Manager::Dpkg, "coreutils:amd64")
    );
    assert_eq!(
        db.verify(Path::new("/sbin/tool")),
        verified(Manager::Dpkg, "util")
    );
    assert_eq!(db.verify(Path::new("/usr/etc/x")), Verification::NotOwned);
}

#[test]
fn dpkg_path_with_spaces_and_missing_live_file() {
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/p.md5sums",
        &format!("{HELLO_MD5}  usr/share/a b/c\n{HELLO_MD5}  usr/bin/gone\n"),
    );
    r.write("usr/share/a b/c", "hello\n");
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/share/a b/c")),
        verified(Manager::Dpkg, "p")
    );
    assert!(matches!(
        db.verify(Path::new("/usr/bin/gone")),
        Verification::Unavailable(_)
    ));
}

#[test]
fn dpkg_relative_path_is_unavailable() {
    let r = Root::new();
    fs::create_dir_all(r.0.join("var/lib/dpkg/info")).unwrap();
    let db = PkgDb::detect(&r.0).unwrap();
    assert!(matches!(
        db.verify(Path::new("usr/bin/x")),
        Verification::Unavailable(_)
    ));
}

#[test]
fn dpkg_files_of_exact_and_multiarch() {
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/foo.md5sums",
        &format!("{HELLO_MD5}  usr/bin/foo\nnot a line\n{HELLO_MD5}  usr/bin/foo2\n"),
    );
    r.write(
        "var/lib/dpkg/info/libbar:amd64.md5sums",
        &format!("{HELLO_MD5}  usr/lib/libbar.so\n"),
    );
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.files_of("foo").unwrap(),
        vec![
            PathBuf::from("/usr/bin/foo"),
            PathBuf::from("/usr/bin/foo2")
        ]
    );
    assert_eq!(
        db.files_of("libbar").unwrap(),
        vec![PathBuf::from("/usr/lib/libbar.so")]
    );
    assert_eq!(
        db.files_of("nope").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        db.files_of("../foo").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

fn portage_fixture() -> Root {
    let r = Root::new();
    r.write(
        "var/db/pkg/app-misc/tool-1.0/CONTENTS",
        &format!(
            "dir /usr\n\
             dir /usr/bin\n\
             obj /usr/bin/tool {HELLO_MD5} 1700000000\n\
             sym /usr/bin/alias -> tool 1700000000\n\
             obj /usr/share/my tool/data file {HELLO_MD5} 1700000001\n\
             obj /usr/bin/stale {OTHER_MD5} 1700000002\n"
        ),
    );
    r.write("usr/bin/tool", "hello\n");
    r.write("usr/bin/alias", "hello\n");
    r.write("usr/share/my tool/data file", "hello\n");
    r.write("usr/bin/stale", "hello\n");
    r
}

#[test]
fn portage_verify() {
    let r = portage_fixture();
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/bin/tool")),
        verified(Manager::Portage, "app-misc/tool-1.0")
    );
    assert_eq!(
        db.verify(Path::new("/usr/share/my tool/data file")),
        verified(Manager::Portage, "app-misc/tool-1.0")
    );
    assert_eq!(
        db.verify(Path::new("/usr/bin/stale")),
        mismatch(Manager::Portage, "app-misc/tool-1.0")
    );
    // sym and dir lines never make a file owned.
    assert_eq!(
        db.verify(Path::new("/usr/bin/alias")),
        Verification::NotOwned
    );
    assert_eq!(db.verify(Path::new("/usr")), Verification::NotOwned);
}

#[test]
fn portage_files_of_only_obj_lines() {
    let r = portage_fixture();
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.files_of("app-misc/tool-1.0").unwrap(),
        vec![
            PathBuf::from("/usr/bin/tool"),
            PathBuf::from("/usr/share/my tool/data file"),
            PathBuf::from("/usr/bin/stale"),
        ]
    );
    assert_eq!(
        db.files_of("app-misc/absent-1").unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(
        db.files_of("app-misc/../x").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        db.files_of("tool-1.0").unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn unreadable_database_is_unavailable() {
    // A database path that exists but cannot be listed.
    let r = Root::new();
    r.write("var/lib/dpkg/info", "not a directory");
    let db = PkgDb::detect(&r.0).unwrap();
    assert!(matches!(
        db.verify(Path::new("/usr/bin/x")),
        Verification::Unavailable(_)
    ));

    let r = Root::new();
    r.write("var/db/pkg", "not a directory");
    let db = PkgDb::detect(&r.0).unwrap();
    assert!(matches!(
        db.verify(Path::new("/usr/bin/x")),
        Verification::Unavailable(_)
    ));
}

#[test]
fn rpm_digest_parsing() {
    let sha = HELLO_SHA256;
    let text = format!(
        "/usr/bin/a\t8\t{sha}\n\
         /usr/bin/b\t1\t{HELLO_MD5}\n\
         /usr/share/doc\t8\t\n\
         /usr/bin/sha1\t2\t{}\n\
         /usr/bin/short\t8\tdeadbeef\n\
         /usr/bin/badalgo\tx\t{HELLO_MD5}\n\
         relative\t1\t{HELLO_MD5}\n\
         /usr/bin/extra\t1\t{HELLO_MD5}\textra\n\
         garbage\n\
         \n",
        "a".repeat(40)
    );
    let recs = parse_rpm_digests(&text);
    assert_eq!(
        recs,
        vec![
            Record {
                path: "/usr/bin/a".into(),
                algo: Algo::Sha256,
                digest: sha.into()
            },
            Record {
                path: "/usr/bin/b".into(),
                algo: Algo::Md5,
                digest: HELLO_MD5.into()
            },
        ]
    );
}

#[test]
fn rpm_digest_case_is_normalised() {
    let recs = parse_rpm_digests(&format!("/x\t1\t{}\n", HELLO_MD5.to_uppercase()));
    assert_eq!(recs[0].digest, HELLO_MD5);
}

#[test]
fn rpm_owner_parsing() {
    assert_eq!(
        parse_rpm_owners("openssh-clients-9.3p1-1.fc39\n\nopenssh-clients-9.3p1-1.fc39\nfoo-1-2\n"),
        vec!["openssh-clients-9.3p1-1.fc39", "foo-1-2"]
    );
    assert!(parse_rpm_owners("\n  \n").is_empty());
}

#[test]
fn digest_bytes_matches_known_digests() {
    assert_eq!(digest_bytes(b"hello\n", Algo::Md5), HELLO_MD5);
    assert_eq!(digest_bytes(b"hello\n", Algo::Sha256), HELLO_SHA256);
}

#[test]
fn read_regular_refuses_symlinks_and_non_files() {
    let r = Root::new();
    r.write("f", "hello\n");
    std::os::unix::fs::symlink(r.0.join("f"), r.0.join("link")).unwrap();
    assert_eq!(read_regular(&r.0.join("f")).unwrap(), b"hello\n");
    assert!(read_regular(&r.0.join("link")).is_err());
    assert!(read_regular(&r.0).is_err());
}

#[test]
fn verify_bytes_judges_the_given_bytes_not_the_file_on_disk() {
    // The caller hashed "evil\n" for the manifest; the file on disk was swapped back to the
    // package's content afterwards. The package check must be made on what was hashed.
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/p.md5sums",
        &format!("{HELLO_MD5}  usr/bin/x\n"),
    );
    r.write("usr/bin/x", "hello\n");
    let db = PkgDb::detect(&r.0).unwrap();
    let path = Path::new("/usr/bin/x");
    assert_eq!(
        db.verify_bytes(path, b"evil\n"),
        mismatch(Manager::Dpkg, "p")
    );
    assert_eq!(
        db.verify_bytes(path, b"hello\n"),
        verified(Manager::Dpkg, "p")
    );
    // ... and the reverse: a good file on disk later replaced does not matter either.
    r.write("usr/bin/x", "evil\n");
    assert_eq!(
        db.verify_bytes(path, b"hello\n"),
        verified(Manager::Dpkg, "p")
    );
    assert_eq!(db.verify(path), mismatch(Manager::Dpkg, "p"));
}

#[test]
fn verify_refuses_a_symlinked_live_file() {
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/p.md5sums",
        &format!("{HELLO_MD5}  usr/bin/x\n"),
    );
    r.write("elsewhere", "hello\n");
    fs::create_dir_all(r.0.join("usr/bin")).unwrap();
    std::os::unix::fs::symlink(r.0.join("elsewhere"), r.0.join("usr/bin/x")).unwrap();
    let db = PkgDb::detect(&r.0).unwrap();
    assert!(matches!(
        db.verify(Path::new("/usr/bin/x")),
        Verification::Unavailable(_)
    ));
}

#[test]
fn alias_record_is_used_only_without_an_exact_record() {
    // `a` records the usr-merge alias with matching content; `b` owns the exact path with
    // different content. The exact record decides, whatever the owners' order.
    let r = Root::new();
    r.write(
        "var/lib/dpkg/info/a.md5sums",
        &format!("{HELLO_MD5}  bin/x\n"),
    );
    r.write(
        "var/lib/dpkg/info/b.md5sums",
        &format!("{OTHER_MD5}  usr/bin/x\n"),
    );
    r.write("usr/bin/x", "hello\n");
    let db = PkgDb::detect(&r.0).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/bin/x")),
        mismatch(Manager::Dpkg, "b")
    );
    // Without the exact record the alias still verifies.
    fs::remove_file(r.0.join("var/lib/dpkg/info/b.md5sums")).unwrap();
    assert_eq!(
        db.verify(Path::new("/usr/bin/x")),
        verified(Manager::Dpkg, "a")
    );
}

#[test]
fn child_commands_start_from_a_clean_environment() {
    let out = clean_command("/usr/bin/env").output().unwrap();
    let mut lines: Vec<&str> = std::str::from_utf8(&out.stdout).unwrap().lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        [
            "HOME=/root",
            "LC_ALL=C",
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin"
        ]
    );
}

#[test]
fn judge_uses_record_algorithm_for_rpm_style_records() {
    let r = Root::new();
    r.write("usr/bin/a", "hello\n");
    let db = PkgDb {
        root: r.0.clone(),
        manager: Manager::Rpm,
    };
    let rec = |digest: &str| Record {
        path: "/usr/bin/a".into(),
        algo: Algo::Sha256,
        digest: digest.into(),
    };
    assert_eq!(
        db.judge(
            Manager::Rpm,
            "/usr/bin/a",
            &Live::File(r.0.join("usr/bin/a")),
            vec![("p-1-1".into(), rec(HELLO_SHA256))]
        )
        .unwrap(),
        verified(Manager::Rpm, "p-1-1")
    );
    assert_eq!(
        db.judge(
            Manager::Rpm,
            "/usr/bin/a",
            &Live::File(r.0.join("usr/bin/a")),
            vec![("p-1-1".into(), rec(&"0".repeat(64)))]
        )
        .unwrap(),
        mismatch(Manager::Rpm, "p-1-1")
    );
}
