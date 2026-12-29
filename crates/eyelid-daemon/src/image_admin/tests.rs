use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const NOW: &str = "2026-12-24T15:04:05Z";

struct Fx {
    /// Fake filesystem root: holds `etc/eyelid/images` and `proc/<pid>/mountinfo`.
    root: PathBuf,
    /// Where layer directories live (outside `root`, like a graph driver's).
    layers: PathBuf,
}

struct Ran {
    code: i32,
    out: String,
    err: String,
    reloads: usize,
}

impl Fx {
    fn new() -> Fx {
        static N: AtomicUsize = AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "eyelid-image-admin-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("root")).unwrap();
        fs::create_dir_all(base.join("layers")).unwrap();
        let base = base.canonicalize().unwrap();
        Fx {
            root: base.join("root"),
            layers: base.join("layers"),
        }
    }

    fn images(&self) -> PathBuf {
        self.root.join("etc/eyelid/images")
    }

    /// A layer directory holding `files` (path inside the layer, mode, content).
    fn layer(&self, name: &str, files: &[(&str, u32, &str)]) -> String {
        let dir = self.layers.join(name);
        for (rel, mode, content) in files {
            let path = dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, content).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(*mode)).unwrap();
        }
        fs::create_dir_all(&dir).unwrap();
        dir.to_str().unwrap().to_string()
    }

    fn run_with(&self, is_root: bool, outcome: ReloadOutcome, args: &[&str]) -> Ran {
        let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut reloads = 0;
        let mut reload = || {
            reloads += 1;
            outcome.clone()
        };
        let mut env = Env {
            is_root,
            root: self.root.clone(),
            owner_uid: fs::metadata(&self.root).unwrap().uid(),
            by: "alice".to_string(),
            now: NOW.to_string(),
            reload: &mut reload,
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

    fn run_as(&self, is_root: bool, args: &[&str]) -> Ran {
        self.run_with(is_root, ReloadOutcome::Reloaded("systemctl"), args)
    }

    fn run(&self, args: &[&str]) -> Ran {
        self.run_as(true, args)
    }

    fn manifest_of(&self, layer: &str) -> LayerManifest {
        let name = layer_file_name(layer);
        let text = fs::read_to_string(self.images().join(&name)).unwrap();
        LayerManifest::parse_named(&name, &text).unwrap()
    }

    fn image_files(&self) -> Vec<String> {
        let Ok(dir) = fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let mut v: Vec<String> = dir
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.root.parent().unwrap());
    }
}

fn digest(content: &str) -> [u8; 32] {
    Blake3Hasher::new(0).hash_bytes(content.as_bytes())
}

#[test]
fn layers_writes_one_manifest_per_layer_with_only_the_executables() {
    let fx = Fx::new();
    let base = fx.layer(
        "base",
        &[
            ("usr/bin/true", 0o755, "true-v1"),
            ("usr/bin/data", 0o644, "not executable"),
            ("opt/my app/run", 0o700, "spaced"),
            ("usr/bin/setuid", 0o4711, "x"),
        ],
    );
    std::os::unix::fs::symlink("true", format!("{base}/usr/bin/ln")).unwrap();
    std::os::unix::fs::symlink("/usr/bin/true", format!("{base}/usr/bin/abs")).unwrap();
    let top = fx.layer("top", &[("app/server", 0o755, "server")]);

    let ran = fx.run(&[
        "--layers",
        &format!("{top}:{base}"),
        "--name",
        "example.com/app:1",
    ]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    let images = fx.images();
    assert!(ran.out.contains(&format!(
        "layer {top}: 1 executables -> {}",
        images.join(layer_file_name(&top)).display()
    )));
    assert!(ran
        .out
        .contains(&format!("layer {base}: 3 executables -> ")));
    assert!(ran.out.contains("reloaded eyelidd (systemctl)"));
    assert_eq!(ran.reloads, 1, "one reload for all layers");

    let m = fx.manifest_of(&base);
    assert_eq!(m.layer, base);
    assert_eq!(m.image.as_deref(), Some("example.com/app:1"));
    assert_eq!(m.created.as_deref(), Some(NOW));
    assert_eq!(m.len(), 3);
    assert_eq!(m.get("/usr/bin/true"), Some(&digest("true-v1")));
    assert_eq!(m.get("/opt/my app/run"), Some(&digest("spaced")));
    assert!(m.get("/usr/bin/setuid").is_some());
    assert_eq!(m.get("/usr/bin/data"), None, "no execute bit");
    assert_eq!(m.get("/usr/bin/ln"), None, "symlinks are not followed");
    assert_eq!(m.get("/usr/bin/abs"), None);
    assert_eq!(
        fx.manifest_of(&top).get("/app/server"),
        Some(&digest("server"))
    );

    let meta = fs::metadata(images.join(layer_file_name(&base))).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o644);
    assert_eq!(fx.image_files().len(), 2, "no temp files left");
}

#[test]
fn a_layer_reached_through_a_symlink_is_recorded_by_its_canonical_path() {
    let fx = Fx::new();
    let real = fx.layer("abc123/diff", &[("bin/sh", 0o755, "sh")]);
    let link = fx.layers.join("l-short");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let ran = fx.run(&["--layers", link.to_str().unwrap()]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(fx.manifest_of(&real).get("/bin/sh"), Some(&digest("sh")));
    assert_eq!(fx.image_files(), [layer_file_name(&real)]);
    // The same layer named twice is audited once.
    let again = fx.run(&["--force", "--layers", &format!("{real}:{}", link.display())]);
    assert_eq!(again.out.matches("executables ->").count(), 1);
}

#[test]
fn an_audited_layer_is_replaced_only_with_force() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("usr/bin/true", 0o755, "v1")]);
    let other = fx.layer("other", &[("usr/bin/x", 0o755, "x")]);
    assert_eq!(fx.run(&["--layers", &layer]).code, 0);
    let before = fs::read(fx.images().join(layer_file_name(&layer))).unwrap();

    fs::write(format!("{layer}/usr/bin/true"), "v2").unwrap();
    let ran = fx.run(&["--layers", &format!("{other}:{layer}")]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("already has a manifest") && ran.err.contains("--force"),
        "{}",
        ran.err
    );
    assert_eq!(
        fs::read(fx.images().join(layer_file_name(&layer))).unwrap(),
        before,
        "existing manifest untouched"
    );
    assert_eq!(
        fx.image_files(),
        [layer_file_name(&layer)],
        "a refusal writes nothing, not even for the other layer"
    );

    let ran = fx.run(&["--layers", &layer, "--force"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(
        fx.manifest_of(&layer).get("/usr/bin/true"),
        Some(&digest("v2"))
    );
}

#[test]
fn pid_audits_the_lower_layers_of_the_overlay_root() {
    let fx = Fx::new();
    let top = fx.layer("top", &[("usr/bin/a", 0o755, "a")]);
    let base = fx.layer("base", &[("usr/bin/b", 0o755, "b")]);
    let upper = fx.layer("upper", &[("usr/bin/dropped", 0o755, "d")]);
    let info = format!(
        "10 1 0:5 / /proc rw - proc proc rw\n\
         20 1 0:50 / / rw - overlay overlay rw,lowerdir={top}:{base},upperdir={upper},workdir=/w\n\
         21 20 0:51 / /data rw - ext4 /dev/sdb1 rw\n"
    );
    let proc = fx.root.join("proc/4242");
    fs::create_dir_all(&proc).unwrap();
    fs::write(proc.join("mountinfo"), info).unwrap();
    let ran = fx.run(&["--pid", "4242", "--name", "example.com/app:2"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert_eq!(fx.manifest_of(&top).get("/usr/bin/a"), Some(&digest("a")));
    assert_eq!(
        fx.manifest_of(&base).image.as_deref(),
        Some("example.com/app:2")
    );
    assert_eq!(
        fx.image_files().len(),
        2,
        "the writable upper layer is never audited"
    );

    let plain = fx.root.join("proc/4243");
    fs::create_dir_all(&plain).unwrap();
    fs::write(
        plain.join("mountinfo"),
        "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n",
    )
    .unwrap();
    let ran = fx.run(&["--pid", "4243"]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("not an overlayfs mount"), "{}", ran.err);
    assert_eq!(fx.run(&["--pid", "4244"]).code, 1, "no such process");
}

#[test]
fn prune_removes_only_manifests_of_vanished_layers() {
    let fx = Fx::new();
    let keep = fx.layer("keep", &[("bin/a", 0o755, "a")]);
    let gone = fx.layer("gone", &[("bin/b", 0o755, "b")]);
    assert_eq!(fx.run(&["--layers", &format!("{keep}:{gone}")]).code, 0);
    let stray = fx.images().join("0123456789abcdef.b3");
    fs::write(&stray, "not a manifest\n").unwrap();
    let note = fx.images().join("README");
    fs::write(&note, "keep me").unwrap();
    fs::remove_dir_all(&gone).unwrap();

    let ran = fx.run(&["--prune"]);
    assert_eq!(ran.code, 0, "{}", ran.err);
    assert!(ran.out.contains(&format!(
        "removed {} (layer {gone} no longer exists)",
        fx.images().join(layer_file_name(&gone)).display()
    )));
    assert_eq!(ran.out.matches("removed ").count(), 1);
    let mut want = vec![
        layer_file_name(&keep),
        "0123456789abcdef.b3".into(),
        "README".into(),
    ];
    want.sort();
    assert_eq!(fx.image_files(), want);

    let again = fx.run(&["--prune"]);
    assert_eq!((again.code, again.out.as_str()), (0, "nothing to prune\n"));
}

#[test]
fn prune_without_an_images_directory_has_nothing_to_do() {
    let fx = Fx::new();
    let ran = fx.run(&["--prune"]);
    assert_eq!((ran.code, ran.out.as_str()), (0, "nothing to prune\n"));
    assert!(!fx.images().exists(), "prune never creates the directory");
}

#[test]
fn images_directory_uses_the_configured_rules_file() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("bin/a", 0o755, "a")]);
    fs::create_dir_all(fx.root.join("etc/eyelid")).unwrap();
    fs::write(
        fx.root.join("etc/eyelid/eyelid.toml"),
        "[telemetry]\nrules = \"/etc/eyelid/rules.toml\"\n",
    )
    .unwrap();
    fs::write(
        fx.root.join("etc/eyelid/rules.toml"),
        "[image_mismatch]\nimage_manifests = \"/srv/images\"\n",
    )
    .unwrap();
    assert_eq!(fx.run(&["--layers", &layer]).code, 0);
    assert!(fx
        .root
        .join("srv/images")
        .join(layer_file_name(&layer))
        .exists());
}

#[test]
fn refusals_name_the_reason_and_write_nothing() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("bin/a", 0o755, "a")]);
    let ran = fx.run_as(false, &["--layers", &layer]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("must be run as root"));
    let missing = format!("{}/absent", fx.layers.display());
    let ran = fx.run(&["--layers", &format!("{layer}:{missing}")]);
    assert_eq!(ran.code, 1);
    assert!(ran.err.contains("cannot resolve layer"), "{}", ran.err);
    assert!(fx.image_files().is_empty());
    // An images directory others can write to could not be trusted by the daemon.
    fs::create_dir_all(fx.images()).unwrap();
    fs::set_permissions(fx.images(), fs::Permissions::from_mode(0o777)).unwrap();
    let ran = fx.run(&["--layers", &layer]);
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("writable by group or others"),
        "{}",
        ran.err
    );
    assert!(fx.image_files().is_empty());
}

#[test]
fn usage_errors_exit_2_and_help_exits_0() {
    let fx = Fx::new();
    for args in [
        &[][..],
        &["--layers", "/a", "--prune"],
        &["--pid", "1", "--layers", "/a"],
        &["--pid", "0"],
        &["--pid", "x"],
        &["--layers", "relative"],
        &["--layers", "/a::/b"],
        &["--layers", "/a", "--name", "a b"],
        &["--prune", "--force"],
        &["--prune", "--name", "x"],
        &["--no-reload=1"],
        &["--layers"],
        &["--bogus"],
    ] {
        let ran = fx.run(args);
        assert_eq!(ran.code, 2, "{args:?}: {}", ran.err);
        assert!(ran.err.contains("Usage:"));
    }
    let help = fx.run(&["-h"]);
    assert_eq!(help.code, 0);
    assert!(help.out.contains("--prune"));
}

#[test]
fn manifest_command_dispatches_image() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("bin/a", 0o755, "a")]);
    let args: Vec<String> = ["image", "--layers", &layer]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut reload = || ReloadOutcome::NotRunning;
    let mut env = Env {
        is_root: true,
        root: fx.root.clone(),
        owner_uid: fs::metadata(&fx.root).unwrap().uid(),
        by: "alice".to_string(),
        now: NOW.to_string(),
        reload: &mut reload,
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(
        crate::manifest_admin::execute(&args, &mut env, &mut out, &mut err),
        0
    );
    assert_eq!(fx.image_files(), [layer_file_name(&layer)]);
}

#[test]
fn the_daemon_is_reloaded_once_after_a_write_or_prune_unless_told_not_to() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("bin/a", 0o755, "a")]);
    let ran = fx.run(&["--layers", &layer, "--no-reload"]);
    assert_eq!((ran.code, ran.reloads), (0, 0), "{}", ran.err);
    assert!(!ran.out.contains("reloaded"));

    // Refusals write nothing and reload nothing.
    let ran = fx.run(&["--layers", &layer]);
    assert_eq!((ran.code, ran.reloads), (1, 0));
    let ran = fx.run_as(false, &["--layers", &layer, "--force"]);
    assert_eq!((ran.code, ran.reloads), (1, 0));
    let ran = fx.run(&["--layers", "relative"]);
    assert_eq!((ran.code, ran.reloads), (2, 0));

    let ran = fx.run(&["--layers", &layer, "--force"]);
    assert_eq!((ran.code, ran.reloads), (0, 1));

    // Prune reloads only when it removed something.
    assert_eq!(fx.run(&["--prune"]).reloads, 0);
    fs::remove_dir_all(&layer).unwrap();
    let ran = fx.run(&["--prune", "--no-reload"]);
    assert_eq!((ran.code, ran.reloads), (0, 0));
    let ran = fx.run(&["--prune"]);
    assert_eq!(ran.reloads, 0, "already pruned");
    let layer = fx.layer("again", &[("bin/a", 0o755, "a")]);
    fx.run(&["--layers", &layer, "--no-reload"]);
    fs::remove_dir_all(&layer).unwrap();
    let ran = fx.run(&["--prune"]);
    assert_eq!((ran.code, ran.reloads), (0, 1));
    assert!(ran.out.contains("reloaded eyelidd (systemctl)"));
}

#[test]
fn reload_outcomes_are_reported_like_the_other_manifest_commands() {
    let fx = Fx::new();
    let layer = fx.layer("base", &[("bin/a", 0o755, "a")]);
    let ran = fx.run_with(true, ReloadOutcome::NotRunning, &["--layers", &layer]);
    assert_eq!(ran.code, 0);
    assert!(ran
        .out
        .contains("eyelidd is not running; the change applies at the next start"));
    let ran = fx.run_with(
        true,
        ReloadOutcome::Failed("boom".into()),
        &["--layers", &layer, "--force"],
    );
    assert_eq!(ran.code, 1);
    assert!(
        ran.err.contains("reloading eyelidd failed: boom"),
        "{}",
        ran.err
    );
    assert!(fx.image_files().len() == 1, "the manifests stay written");
}
