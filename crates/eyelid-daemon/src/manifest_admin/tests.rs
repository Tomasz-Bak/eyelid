use super::*;
use std::cell::Cell;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering};

// md5 of "hello\n" and a digest that matches nothing.
const HELLO_MD5: &str = "b1946ac92492d2347c6235b4d2611184";
const OTHER_MD5: &str = "00000000000000000000000000000000";
const NOW: &str = "2026-12-24T15:04:05Z";

fn blake(content: &str) -> String {
    hex_encode_32(&Blake3Hasher::new(0).hash_bytes(content.as_bytes()))
}

fn old() -> String {
    blake("old\n")
}

fn cur() -> String {
    blake("hello\n")
}

struct Fx {
    dir: PathBuf,
    /// Owner the manifest is required to have; the test user when unset.
    owner: Cell<Option<u32>>,
}

struct Ran {
    code: i32,
    out: String,
    err: String,
    reloads: usize,
}

impl Fx {
    /// Fixture root with a dpkg database: ssh and tool match their recorded digest, scp does
    /// not, unowned is in no package. Every live file holds "hello\n".
    fn new(manifest: &str) -> Fx {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "eyelid-manifest-admin-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fx = Fx {
            dir,
            owner: Cell::new(None),
        };
        fx.write(
            "var/lib/dpkg/info/openssh-client.md5sums",
            &format!("{HELLO_MD5}  usr/bin/ssh\n{OTHER_MD5}  usr/bin/scp\n"),
        );
        fx.write(
            "var/lib/dpkg/info/tool.md5sums",
            &format!("{HELLO_MD5}  usr/bin/tool\n"),
        );
        for f in ["ssh", "scp", "tool", "unowned", "fresh"] {
            fx.write(&format!("usr/bin/{f}"), "hello\n");
        }
        fx.write("etc/eyelid/manifest.b3", manifest);
        fx
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, content).unwrap();
    }

    fn manifest_path(&self) -> PathBuf {
        self.dir.join("etc/eyelid/manifest.b3")
    }

    fn manifest(&self) -> String {
        fs::read_to_string(self.manifest_path()).unwrap()
    }

    fn prev_path(&self) -> PathBuf {
        self.dir.join("etc/eyelid/manifest.b3.prev")
    }

    fn files_in_manifest_dir(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.manifest_path().parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn run_as(&self, is_root: bool, reload: ReloadOutcome, args: &[&str]) -> Ran {
        let mut args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        args.push("--manifest".to_string());
        args.push(self.manifest_path().to_str().unwrap().to_string());
        self.run_args(is_root, reload, &args)
    }

    fn run_args(&self, is_root: bool, reload: ReloadOutcome, args: &[String]) -> Ran {
        let mut reloads = 0;
        let mut reloader = || {
            reloads += 1;
            reload.clone()
        };
        let mut env = Env {
            is_root,
            root: self.dir.clone(),
            owner_uid: self
                .owner
                .get()
                .unwrap_or_else(|| fs::metadata(&self.dir).unwrap().uid()),
            by: "alice".to_string(),
            now: NOW.to_string(),
            reload: &mut reloader,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute(args, &mut env, &mut out, &mut err);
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

    /// Asserts that nothing was written and nothing reloaded.
    fn assert_untouched(&self, original: &str, ran: &Ran) {
        assert_eq!(self.manifest(), original);
        assert!(!self.prev_path().exists());
        assert_eq!(self.files_in_manifest_dir(), ["manifest.b3"]);
        assert_eq!(ran.reloads, 0);
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn two_entries() -> String {
    format!(
        "# trusted binaries\n{o}  /usr/bin/ssh\n{o}  /usr/bin/tool\n",
        o = old()
    )
}

#[test]
fn refresh_verified_annotates_and_keeps_previous() {
    let original = two_entries();
    let fx = Fx::new(&original);
    let ran = fx.run(&["refresh", "--reason", "apt upgrade openssh", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.out,
        format!(
            "refreshed /usr/bin/ssh {}…→{}… (dpkg:openssh-client)\nreloaded eyelidd (systemctl)\n",
            &old()[..16],
            &cur()[..16]
        )
    );
    assert_eq!(
        fx.manifest(),
        format!(
            "# trusted binaries\n\
             #@ changed={NOW} by=alice basis=dpkg:openssh-client reason=apt upgrade openssh\n\
             {}  /usr/bin/ssh\n\
             {}  /usr/bin/tool\n",
            cur(),
            old()
        )
    );
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);
    assert_eq!(ran.reloads, 1);
    for p in [fx.manifest_path(), fx.prev_path()] {
        assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o644);
    }
    // No temp files are left behind.
    assert_eq!(
        fx.files_in_manifest_dir(),
        ["manifest.b3", "manifest.b3.prev"]
    );
}

#[test]
fn refresh_without_force_refuses_mismatch_and_unowned() {
    let original = format!(
        "{o}  /usr/bin/ssh\n{o}  /usr/bin/scp\n{o}  /usr/bin/unowned\n",
        o = old()
    );
    let fx = Fx::new(&original);
    for path in ["/usr/bin/scp", "/usr/bin/unowned"] {
        let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh", path]);
        assert_eq!(ran.code, 1, "{path}");
        assert!(
            ran.err.contains(path) && ran.err.contains("--force"),
            "{}",
            ran.err
        );
        assert!(ran.out.is_empty(), "{}", ran.out);
        fx.assert_untouched(&original, &ran);
    }
}

#[test]
fn refresh_without_a_package_database_is_refused() {
    let fx = Fx::new(&two_entries());
    fs::remove_dir_all(fx.dir.join("var")).unwrap();
    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("no supported package database"));
    fx.assert_untouched(&two_entries(), &ran);
}

#[test]
fn force_writes_forced_basis_with_warning() {
    let fx = Fx::new(&two_entries());
    let ran = fx.run(&[
        "refresh",
        "--force",
        "--reason",
        "trojan?",
        "/usr/bin/scp",
        "/usr/bin/ssh",
    ]);
    // scp is not listed: refused even with --force.
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("eyelidd manifest add"));
    fx.assert_untouched(&two_entries(), &ran);

    let ran = fx.run(&[
        "refresh",
        "--force",
        "--reason",
        "hand built",
        "/usr/bin/ssh",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains("(forced)"));
    assert!(ran.err.contains("critical"), "{}", ran.err);
    assert!(fx.manifest().contains(&format!(
        "#@ changed={NOW} by=alice basis=forced reason=hand built\n"
    )));
}

#[test]
fn verified_only_skips_instead_of_failing() {
    let original = format!(
        "{o}  /usr/bin/ssh\n{o}  /usr/bin/scp\n{o}  /usr/bin/unowned\n",
        o = old()
    );
    let fx = Fx::new(&original);
    let ran = fx.run(&[
        "refresh",
        "--verified-only",
        "--no-reload",
        "--reason",
        "hook",
        "/usr/bin/scp",
        "/usr/bin/ssh",
        "/usr/bin/unowned",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let lines: Vec<&str> = ran.out.lines().collect();
    assert_eq!(lines.len(), 3, "{}", ran.out);
    assert!(lines[0].starts_with("skipped /usr/bin/scp ("));
    assert!(lines[1].starts_with("refreshed /usr/bin/ssh "));
    assert_eq!(
        lines[2],
        "skipped /usr/bin/unowned (not owned by any package)"
    );
    let after = fx.manifest();
    assert!(after.contains(&format!("{}  /usr/bin/scp\n", old())));
    assert!(after.contains(&format!("{}  /usr/bin/unowned\n", old())));
    assert!(after.contains(&format!("{}  /usr/bin/ssh\n", cur())));
    assert_eq!(ran.reloads, 0);

    // Everything skipped: nothing to do.
    let fx = Fx::new(&format!("{o}  /usr/bin/scp\n", o = old()));
    let ran = fx.run(&["refresh", "--verified-only", "--all", "--reason", "hook"]);
    assert_eq!(ran.code, 0);
    assert!(ran.out.contains("skipped /usr/bin/scp"));
    fx.assert_untouched(&format!("{o}  /usr/bin/scp\n", o = old()), &ran);
}

#[test]
fn all_refreshes_only_entries_that_changed() {
    let original = format!(
        "{c}  /usr/bin/fresh\n{o}  /usr/bin/ssh\n{o}  /usr/bin/gone\n",
        c = cur(),
        o = old()
    );
    let fx = Fx::new(&original);
    let ran = fx.run(&[
        "refresh",
        "--all",
        "--verified-only",
        "--reason",
        "dpkg post-invoke",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let lines: Vec<&str> = ran.out.lines().collect();
    assert!(
        lines[0].starts_with("refreshed /usr/bin/ssh "),
        "{}",
        ran.out
    );
    assert!(lines[1].starts_with("skipped /usr/bin/gone (file is missing)"));
    assert!(!ran.out.contains("/usr/bin/fresh"));
    assert_eq!(
        fx.manifest(),
        format!(
            "{c}  /usr/bin/fresh\n\
             #@ changed={NOW} by=alice basis=dpkg:openssh-client reason=dpkg post-invoke\n\
             {c}  /usr/bin/ssh\n\
             {o}  /usr/bin/gone\n",
            c = cur(),
            o = old()
        )
    );
}

#[test]
fn package_selects_owned_entries_only() {
    let original = format!(
        "{o}  /usr/bin/ssh\n{o}  /usr/bin/tool\n{o}  /usr/bin/unowned\n",
        o = old()
    );
    let fx = Fx::new(&original);
    let ran = fx.run(&[
        "refresh",
        "--package",
        "openssh-client",
        "--reason",
        "portage",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        ran.out
            .lines()
            .filter(|l| l.starts_with("refreshed"))
            .count(),
        1
    );
    let after = fx.manifest();
    assert!(after.contains(&format!("{}  /usr/bin/ssh\n", cur())));
    assert!(after.contains(&format!("{}  /usr/bin/tool\n", old())));
    assert!(after.contains(&format!("{}  /usr/bin/unowned\n", old())));

    let ran = fx.run(&["refresh", "--package", "nonexistent", "--reason", "x"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("nonexistent"));
}

#[test]
fn add_refuses_listed_and_refresh_refuses_unlisted() {
    let original = two_entries();
    let fx = Fx::new(&original);
    let ran = fx.run(&["add", "--reason", "r", "/usr/bin/fresh", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("/usr/bin/ssh") && ran.err.contains("already listed"));
    fx.assert_untouched(&original, &ran);

    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/fresh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("not listed") && ran.err.contains("add"));
    fx.assert_untouched(&original, &ran);
}

#[test]
fn add_lists_a_verified_file_after_the_last_entry() {
    let original = format!(
        "{o}  /usr/bin/ssh\n#@ removed path=/x changed={NOW} by=bob basis=manual reason=gone\n",
        o = old()
    );
    let fx = Fx::new(&original);
    // Not owned: refused unless forced.
    let ran = fx.run(&["add", "--reason", "new tool", "/usr/bin/fresh"]);
    assert_eq!(ran.code, 1);
    fx.assert_untouched(&original, &ran);

    let ran = fx.run(&["add", "--reason", "new tool", "/usr/bin/tool"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.starts_with(&format!(
        "added /usr/bin/tool {}… (dpkg:tool)\n",
        &cur()[..16]
    )));
    assert_eq!(
        fx.manifest(),
        format!(
            "{o}  /usr/bin/ssh\n\
             #@ changed={NOW} by=alice basis=dpkg:tool reason=new tool\n\
             {c}  /usr/bin/tool\n\
             #@ removed path=/x changed={NOW} by=bob basis=manual reason=gone\n",
            o = old(),
            c = cur()
        )
    );
}

#[test]
fn remove_leaves_a_tombstone() {
    let original = format!(
        "{o}  /usr/bin/ssh\n#@ changed={NOW} by=bob basis=dpkg:tool reason=earlier\n{o}  /usr/bin/tool\n",
        o = old()
    );
    let fx = Fx::new(&original);
    let ran = fx.run(&["remove", "--reason", "package removed", "/usr/bin/tool"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.starts_with(&format!(
        "removed /usr/bin/tool {}… (manual)\n",
        &old()[..16]
    )));
    assert_eq!(
        fx.manifest(),
        format!(
            "{o}  /usr/bin/ssh\n\
             #@ removed path=/usr/bin/tool changed={NOW} by=alice basis=manual reason=package removed\n",
            o = old()
        )
    );
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);
    assert_eq!(ran.reloads, 1);

    let ran = fx.run(&["remove", "--reason", "again", "/usr/bin/tool"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("not listed"));
}

#[test]
fn nothing_to_do_does_not_write_or_reload() {
    let original = format!("{c}  /usr/bin/ssh\n", c = cur());
    let fx = Fx::new(&original);
    for args in [
        vec!["refresh", "--all", "--reason", "r"],
        vec!["refresh", "--reason", "r", "/usr/bin/ssh"],
    ] {
        let ran = fx.run(&args);
        assert_eq!(ran.code, 0, "{}", ran.err);
        assert!(ran.out.contains("nothing to change"));
        fx.assert_untouched(&original, &ran);
    }
}

#[test]
fn reload_runs_once_after_a_write_unless_disabled() {
    let fx = Fx::new(&two_entries());
    let ran = fx.run(&["refresh", "--no-reload", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 0);
    assert_eq!(ran.reloads, 0);
    assert!(!ran.out.contains("reload"));

    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/tool"]);
    assert_eq!((ran.code, ran.reloads), (0, 1));

    let fx = Fx::new(&two_entries());
    let ran = fx.run_as(
        true,
        ReloadOutcome::NotRunning,
        &["refresh", "--reason", "r", "/usr/bin/ssh"],
    );
    assert_eq!((ran.code, ran.reloads), (0, 1));
    assert!(ran.out.contains("next start"));

    // A failed reload is an error, but the manifest stays written.
    let fx = Fx::new(&two_entries());
    let ran = fx.run_as(
        true,
        ReloadOutcome::Failed("boom".to_string()),
        &["refresh", "--reason", "r", "/usr/bin/ssh"],
    );
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("boom"));
    assert!(fx.manifest().contains(&format!("{}  /usr/bin/ssh", cur())));
}

#[test]
fn writes_need_root_but_diff_does_not() {
    let original = two_entries();
    let fx = Fx::new(&original);
    for args in [
        vec!["refresh", "--reason", "r", "/usr/bin/ssh"],
        vec!["add", "--reason", "r", "/usr/bin/tool2"],
        vec!["remove", "--reason", "r", "/usr/bin/ssh"],
    ] {
        let ran = fx.run_as(false, ReloadOutcome::NotRunning, &args);
        assert_eq!(ran.code, 1);
        assert!(ran.err.contains("root"), "{}", ran.err);
        fx.assert_untouched(&original, &ran);
    }
    let ran = fx.run_as(false, ReloadOutcome::NotRunning, &["diff"]);
    // Exit 1 means "differences found"; a root refusal would also print to stderr.
    assert_eq!(ran.code, 1);
    assert!(ran.err.is_empty(), "{}", ran.err);
    assert!(ran.out.contains("changed /usr/bin/ssh "), "{}", ran.out);
    assert_eq!(ran.reloads, 0);
}

#[test]
fn invalid_arguments_exit_2_and_write_nothing() {
    let original = two_entries();
    let fx = Fx::new(&original);
    let long = "x".repeat(201);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec!["refresh", "--reason", "r", "usr/bin/ssh"],
            "path 'usr/bin/ssh' is not absolute",
        ),
        (
            vec!["refresh", "--reason", "r", "/usr/bin/ssh x"],
            "path '/usr/bin/ssh x' contains whitespace or control characters",
        ),
        (
            vec!["refresh", "--reason", "r", "/usr/bin/../bin/ssh"],
            "path '/usr/bin/../bin/ssh' is not a normalized file path",
        ),
        (
            vec!["refresh", "--reason", "r", "/usr/bin/"],
            "path '/usr/bin/' is not a normalized file path",
        ),
        (
            vec!["refresh", "--reason", "r", "/usr//bin/ssh"],
            "path '/usr//bin/ssh' is not a normalized file path",
        ),
        (
            vec!["refresh", "--reason", "r", "/usr/bin/ss\tx"],
            "path '/usr/bin/ss\\tx' contains whitespace or control characters",
        ),
        (vec!["refresh", "/usr/bin/ssh"], "--reason is required"),
        (
            vec!["refresh", "--reason", "", "/usr/bin/ssh"],
            "--reason must not be empty",
        ),
        (
            vec!["refresh", "--reason", "two\nlines", "/usr/bin/ssh"],
            "--reason must not contain control, bidirectional or zero-width characters",
        ),
        (
            vec!["refresh", "--reason", &long, "/usr/bin/ssh"],
            "--reason is longer than 200 characters",
        ),
        (
            vec!["refresh", "--reason", "r"],
            "refresh needs PATH, --package or --all",
        ),
        (
            vec!["add", "--reason", "r"],
            "at least one PATH is required",
        ),
        (
            vec!["add", "--reason", "r", "--all", "/usr/bin/ssh"],
            "--all does not apply to this command",
        ),
        (
            vec!["remove", "--reason", "r", "--force", "/usr/bin/ssh"],
            "--force does not apply to this command",
        ),
        (
            vec![
                "refresh",
                "--force",
                "--verified-only",
                "--reason",
                "r",
                "/usr/bin/ssh",
            ],
            "--force and --verified-only are incompatible",
        ),
        (
            vec!["refresh", "--bogus", "/usr/bin/ssh"],
            "unknown option '--bogus'",
        ),
        (
            vec!["diff", "--reason", "r"],
            "--reason does not apply to this command",
        ),
        (vec!["frobnicate"], "unknown command 'frobnicate'"),
    ];
    for (args, msg) in cases {
        let ran = fx.run(&args);
        assert_eq!(ran.code, 2, "{args:?}: {}", ran.err);
        assert!(
            ran.err.starts_with(&format!(
                "eyelidd manifest: {msg}\n\nUsage: eyelidd manifest"
            )),
            "{args:?}: {}",
            ran.err
        );
        fx.assert_untouched(&original, &ran);
    }
    // No command at all (the harness would otherwise append --manifest as the command).
    let ran = fx.run_args(true, ReloadOutcome::Reloaded("systemctl"), &[]);
    assert_eq!(ran.code, 2);
    assert!(
        ran.err.starts_with("eyelidd manifest: missing command\n"),
        "{}",
        ran.err
    );
    fx.assert_untouched(&original, &ran);
}

#[test]
fn reason_with_exactly_200_characters_is_accepted() {
    let fx = Fx::new(&two_entries());
    let reason = "é".repeat(200);
    let ran = fx.run(&[
        "refresh",
        "--no-reload",
        "--reason",
        &reason,
        "/usr/bin/ssh",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(fx.manifest().contains(&format!("reason={reason}\n")));
}

#[test]
fn help_prints_usage_and_succeeds() {
    let fx = Fx::new("");
    for args in [vec!["--help"], vec!["refresh", "-h"]] {
        let ran = fx.run(&args);
        assert_eq!(ran.code, 0);
        assert!(ran.out.starts_with("Usage: eyelidd manifest"));
        assert!(ran.err.is_empty());
    }
}

#[test]
fn diff_reports_each_entry_and_the_exit_status() {
    let fx = Fx::new(&format!(
        "{c}  /usr/bin/fresh\n{o}  /usr/bin/ssh\n{o}  /usr/bin/gone\n",
        c = cur(),
        o = old()
    ));
    let ran = fx.run(&["diff"]);
    assert_eq!(ran.code, 1);
    assert_eq!(
        ran.out,
        format!(
            "ok /usr/bin/fresh {c}…→{c}…\nchanged /usr/bin/ssh {o}…→{c}…\nmissing /usr/bin/gone {o}…→-…\n",
            c = &cur()[..16],
            o = &old()[..16]
        )
    );
    assert_eq!(ran.reloads, 0);

    let ran = fx.run(&["diff", "/usr/bin/fresh"]);
    assert_eq!(ran.code, 0);
    assert_eq!(
        ran.out,
        format!("ok /usr/bin/fresh {c}…→{c}…\n", c = &cur()[..16])
    );

    let ran = fx.run(&["diff", "/usr/bin/fresh", "/usr/bin/tool"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("/usr/bin/tool is not listed"));

    fx.write("usr/bin/dir/x", "");
    fx.write(
        "etc/eyelid/manifest.b3",
        &format!("{o}  /usr/bin/dir\n", o = old()),
    );
    let ran = fx.run(&["diff"]);
    assert_eq!(ran.code, 1);
    assert!(ran.out.starts_with("unreadable /usr/bin/dir "));
}

#[test]
fn missing_manifest_is_an_error() {
    let fx = Fx::new("");
    fs::remove_file(fx.manifest_path()).unwrap();
    for args in [vec!["diff"], vec!["refresh", "--all", "--reason", "r"]] {
        let ran = fx.run(&args);
        assert_eq!(ran.code, 1);
        assert!(ran.err.contains("cannot read"));
    }
}

#[test]
fn user_comes_from_loginuid_then_sudo_user_then_passwd_then_uid() {
    let passwd = "root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n";
    assert_eq!(resolve_user(None, Some("bob"), 0, passwd), "bob");
    assert_eq!(resolve_user(None, None, 1000, passwd), "alice");
    assert_eq!(resolve_user(None, Some("bad name"), 0, passwd), "root");
    assert_eq!(resolve_user(None, Some(""), 1000, passwd), "alice");
    assert_eq!(resolve_user(None, None, 4242, passwd), "uid4242");
    assert_eq!(resolve_user(None, None, 0, ""), "uid0");
    // The audit login uid wins over a forgeable $SUDO_USER and over the (root) real uid.
    assert_eq!(resolve_user(Some(1000), Some("bob"), 0, passwd), "alice");
    assert_eq!(resolve_user(Some(4242), Some("bob"), 0, passwd), "uid4242");
    // An unset login uid (4294967295) does not count.
    assert_eq!(parse_loginuid("4294967295\n"), None);
    assert_eq!(parse_loginuid("1000\n"), Some(1000));
    assert_eq!(parse_loginuid("junk"), None);
}

#[test]
fn write_commands_refuse_a_manifest_other_than_the_configured_one() {
    let original = two_entries();
    let fx = Fx::new(&original);
    fx.write("tmp/other.b3", &two_entries());
    let other = fx.dir.join("tmp/other.b3");
    let args: Vec<String> = [
        "refresh",
        "--reason",
        "r",
        "--manifest",
        other.to_str().unwrap(),
        "/usr/bin/ssh",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let ran = fx.run_args(true, ReloadOutcome::NotRunning, &args);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("configured manifest"), "{}", ran.err);
    assert_eq!(fs::read_to_string(&other).unwrap(), two_entries());
    assert!(!other.with_file_name("other.b3.prev").exists());
    fx.assert_untouched(&original, &ran);

    // `diff` may read any file.
    let mut args = args;
    args[0] = "diff".to_string();
    args.drain(1..3);
    let ran = fx.run_args(true, ReloadOutcome::NotRunning, &args);
    assert!(ran.out.contains("/usr/bin/ssh"), "{}{}", ran.out, ran.err);
}

#[test]
fn configured_manifest_follows_the_daemon_and_rules_config() {
    let fx = Fx::new(&two_entries());
    fx.write(
        "etc/eyelid/eyelid.toml",
        "[telemetry]\nrules = \"/etc/eyelid/rules.toml\"\n",
    );
    fx.write(
        "etc/eyelid/rules.toml",
        "[hash_mismatch]\nmanifest = \"/srv/trusted.b3\"\n",
    );
    fx.write("srv/trusted.b3", &two_entries());
    // The default location is no longer the configured one.
    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("trusted.b3"), "{}", ran.err);
    assert_eq!(fx.manifest(), two_entries());

    let configured = fx.dir.join("srv/trusted.b3");
    let args: Vec<String> = ["refresh", "--no-reload", "--reason", "r", "/usr/bin/ssh"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let ran = fx.run_args(true, ReloadOutcome::NotRunning, &args);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(fs::read_to_string(&configured)
        .unwrap()
        .contains(&format!("{}  /usr/bin/ssh", cur())));
    assert_eq!(fx.manifest(), two_entries());
}

#[test]
fn symlinked_manifest_is_refused() {
    let original = two_entries();
    let fx = Fx::new(&original);
    fx.write("real.b3", &original);
    fs::remove_file(fx.manifest_path()).unwrap();
    std::os::unix::fs::symlink(fx.dir.join("real.b3"), fx.manifest_path()).unwrap();
    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("symlink"), "{}", ran.err);
    assert_eq!(
        fs::read_to_string(fx.dir.join("real.b3")).unwrap(),
        original
    );
    assert!(!fx.prev_path().exists());
    assert_eq!(ran.reloads, 0);
}

#[test]
fn manifest_not_owned_by_root_is_refused() {
    let original = two_entries();
    let fx = Fx::new(&original);
    fx.owner
        .set(Some(fs::metadata(&fx.dir).unwrap().uid().wrapping_add(1)));
    let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("owned by"), "{}", ran.err);
    fx.assert_untouched(&original, &ran);
}

#[test]
fn group_or_world_writable_manifest_is_refused() {
    let original = two_entries();
    let fx = Fx::new(&original);
    for mode in [0o664, 0o646, 0o666] {
        fs::set_permissions(fx.manifest_path(), fs::Permissions::from_mode(mode)).unwrap();
        let ran = fx.run(&["refresh", "--reason", "r", "/usr/bin/ssh"]);
        assert_eq!(ran.code, 1, "{mode:o}");
        assert!(ran.err.contains("writable"), "{}", ran.err);
        fx.assert_untouched(&original, &ran);
    }
}

#[test]
fn empty_or_unparsable_manifest_is_refused() {
    for content in ["", "# only comments\n", "garbage\n"] {
        let fx = Fx::new(content);
        let ran = fx.run(&["add", "--reason", "r", "--force", "/usr/bin/fresh"]);
        assert_eq!(ran.code, 1, "{content:?}");
        assert!(ran.err.contains("no entries"), "{}", ran.err);
        fx.assert_untouched(content, &ran);
    }
}

#[test]
fn previous_copy_keeps_the_original_mode() {
    let fx = Fx::new(&two_entries());
    fs::set_permissions(fx.manifest_path(), fs::Permissions::from_mode(0o600)).unwrap();
    let ran = fx.run(&["refresh", "--no-reload", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(fx.prev_path()), 0o600);
    assert_eq!(mode(fx.manifest_path()), 0o644);
}

#[test]
fn deceptive_characters_in_the_reason_are_usage_errors() {
    let original = two_entries();
    let fx = Fx::new(&original);
    for reason in [
        "fine\u{202e}gnp.exe",
        "zero\u{200b}width",
        "bom\u{feff}",
        "line\u{2028}sep",
        "isolate\u{2066}x",
    ] {
        let ran = fx.run(&["refresh", "--reason", reason, "/usr/bin/ssh"]);
        assert_eq!(ran.code, 2, "{reason:?}");
        fx.assert_untouched(&original, &ran);
    }
}

#[test]
fn concurrent_writers_are_excluded_by_the_directory_lock() {
    let fx = Fx::new(&two_entries());
    let held = open_target(&fx.manifest_path(), fs::metadata(&fx.dir).unwrap().uid()).unwrap();
    let dir = File::open(fx.manifest_path().parent().unwrap()).unwrap();
    // SAFETY: flock on a descriptor we own.
    let rc = unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, -1);
    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
    drop(held);
    // SAFETY: as above.
    let rc = unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0);
}

#[test]
fn symlinked_live_file_cannot_be_blessed() {
    let original = two_entries();
    let fx = Fx::new(&original);
    // /usr/bin/ssh now points at content that would match the package record.
    fx.write("elsewhere", "hello\n");
    fs::remove_file(fx.dir.join("usr/bin/ssh")).unwrap();
    std::os::unix::fs::symlink(fx.dir.join("elsewhere"), fx.dir.join("usr/bin/ssh")).unwrap();
    let ran = fx.run(&["refresh", "--force", "--reason", "r", "/usr/bin/ssh"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("symlink"), "{}", ran.err);
    fx.assert_untouched(&original, &ran);
}

#[test]
fn timestamp_has_the_annotation_format() {
    let ts = now_timestamp();
    let ann = Annotation {
        changed: ts,
        by: "a".to_string(),
        basis: "forced".to_string(),
        reason: "r".to_string(),
    };
    assert_eq!(Annotation::parse(&ann.render()), Some(ann));
}

#[test]
fn option_without_its_value_is_a_usage_error() {
    let args: Vec<String> = ["refresh", "/usr/bin/ssh", "--reason"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(
        parse_args(&args).err().as_deref(),
        Some("--reason needs a text")
    );
}

const TOP: &str = "/usr/local/bin/eyelid-top";
const LOGGER: &str = "/usr/local/bin/eyelid-log";
const NOTIFY: &str = "/usr/local/bin/eyelid-notify";

/// Manifest listing eyelid-top and eyelid-log (stale) and eyelid-notify (current); the live
/// files hold "hello\n".
fn installed_fx() -> (Fx, String) {
    let manifest = format!(
        "{}  {TOP}\n{}  {LOGGER}\n{}  {NOTIFY}\n",
        old(),
        old(),
        cur()
    );
    let fx = Fx::new(&manifest);
    for p in [TOP, LOGGER, NOTIFY] {
        fx.write(p.trim_start_matches('/'), "hello\n");
    }
    (fx, manifest)
}

#[test]
fn installed_refresh_records_the_install_basis_without_a_package_database() {
    let (fx, original) = installed_fx();
    let ran = fx.run(&["refresh", "--installed", "--reason", "upgrade", TOP, NOTIFY]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let basis = format!("install:eyelid-{}", env!("CARGO_PKG_VERSION"));
    assert_eq!(
        ran.out,
        format!(
            "refreshed {TOP} {}…→{}… ({basis})\nskipped {NOTIFY} (already current)\nreloaded eyelidd (systemctl)\n",
            &old()[..16],
            &cur()[..16]
        )
    );
    assert_eq!(
        fx.manifest(),
        format!(
            "#@ changed={NOW} by=alice basis={basis} reason=upgrade\n{}  {TOP}\n{}  {LOGGER}\n{}  {NOTIFY}\n",
            cur(),
            old(),
            cur()
        )
    );
    assert_eq!(fs::read_to_string(fx.prev_path()).unwrap(), original);
    assert_eq!(ran.reloads, 1);
}

#[test]
fn installed_refresh_refuses_other_paths_and_writes_nothing() {
    let (fx, original) = installed_fx();
    let ran = fx.run(&[
        "refresh",
        "--installed",
        "--reason",
        "r",
        TOP,
        "/usr/bin/ssh",
    ]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err
            .contains("refusing /usr/bin/ssh: --installed only attests eyelid's own binaries"),
        "{}",
        ran.err
    );
    fx.assert_untouched(&original, &ran);
}

#[test]
fn installed_refresh_skips_unchanged_and_unlisted_without_writing() {
    let (fx, original) = installed_fx();
    let unlisted = "/usr/local/sbin/eyelid-init";
    fx.write("usr/local/sbin/eyelid-init", "hello\n");
    let ran = fx.run(&["refresh", "--installed", "--reason", "r", NOTIFY, unlisted]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran
        .out
        .contains(&format!("skipped {NOTIFY} (already current)")));
    assert!(ran
        .out
        .contains(&format!("skipped {unlisted} (not listed in the manifest)")));
    assert!(ran.out.ends_with("nothing to change\n"), "{}", ran.out);
    fx.assert_untouched(&original, &ran);
}

#[test]
fn installed_honors_no_reload() {
    let (fx, _) = installed_fx();
    let ran = fx.run(&[
        "refresh",
        "--installed",
        "--no-reload",
        "--reason",
        "r",
        TOP,
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(ran.reloads, 0);
    assert!(fx.prev_path().exists());
}

#[test]
fn installed_conflicts_are_usage_errors() {
    let (fx, original) = installed_fx();
    for (flag, extra) in [
        ("--force", None),
        ("--verified-only", None),
        ("--all", None),
        ("--package", Some("tool")),
    ] {
        let mut args = vec!["refresh", "--installed", "--reason", "r", flag];
        args.extend(extra);
        args.push(TOP);
        let ran = fx.run(&args);
        assert_eq!(ran.code, 2, "{flag}");
        assert!(
            ran.err
                .contains(&format!("--installed and {flag} are incompatible")),
            "{}",
            ran.err
        );
        fx.assert_untouched(&original, &ran);
    }
    let ran = fx.run(&["refresh", "--installed", TOP]);
    assert_eq!(
        (ran.code, ran.err.contains("--reason is required")),
        (2, true)
    );
    let ran = fx.run(&["add", "--installed", "--reason", "r", TOP]);
    assert_eq!(ran.code, 2);
}
