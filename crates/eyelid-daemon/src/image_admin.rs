//! `eyelidd manifest image`: root-only audit of container image layers for `image_mismatch`.
//!
//! Hashes every executable of the lower layers of an overlayfs container root (or of layer
//! directories given by path) and writes one manifest per layer into the images directory;
//! `--prune` drops the manifests of layers that no longer exist. The daemon only reads the
//! directory (on start and reload).

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use eyelid_telemetry::helper::origin::root_overlay_lowerdirs;
use eyelid_telemetry::image_manifest::{
    is_image_name, is_listable_path, layer_file_name, LayerManifest,
};
use eyelid_telemetry::Blake3Hasher;

use crate::admin_common::{atomic_write, configured_rules, host_path};
use crate::config::DEFAULT_IMAGES_DIR;
use crate::manifest_admin::{Env, ReloadOutcome};

const USAGE: &str = "\
Usage: eyelidd manifest image (--pid PID | --layers DIR[:DIR...] | --prune) [OPTIONS]

Audit the executables of container image layers for the image_mismatch rule.

Sources (exactly one):
      --pid <PID>         Lower layers of the overlayfs root of the container process PID
      --layers <LIST>     Colon-separated layer directories, as printed by
                          docker inspect -f '{{.GraphDriver.Data.LowerDir}}' <image>
      --prune             Remove the manifests of layers that no longer exist

Options:
      --name <REF>        Image name recorded in the manifests (no whitespace)
      --force             Replace the manifest of an already audited layer
      --no-reload         Do not reload the daemon afterwards
  -h, --help              Print this help and exit

Manifests go to the configured [image_mismatch] image_manifests directory
(/etc/eyelid/images). Needs root. Afterwards the daemon is reloaded.
Exit status: 0 success, 1 refused or failed, 2 usage.
";

/// Most bytes read from a `/proc/<pid>/mountinfo`.
const MAX_MOUNTINFO: u64 = 1 << 20;

enum Source {
    Pid(u32),
    Layers(Vec<String>),
    Prune,
}

struct Options {
    source: Source,
    name: Option<String>,
    force: bool,
    no_reload: bool,
}

enum Parsed {
    Help,
    Run(Options),
}

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Parsed::Help);
    }
    let (mut pid, mut layers, mut prune) = (None, None, false);
    let (mut name, mut force, mut no_reload) = (None, false, false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |what: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{flag} needs {what}"))
        };
        match flag {
            "--pid" => {
                let v = value("a process id")?;
                pid = Some(
                    v.parse::<u32>()
                        .ok()
                        .filter(|p| *p > 0)
                        .ok_or_else(|| format!("invalid process id '{v}'"))?,
                );
            }
            "--layers" => layers = Some(value("a directory list")?),
            "--name" => name = Some(value("an image name")?),
            "--force" | "--prune" | "--no-reload" if inline.is_some() => {
                return Err(format!("{flag} takes no value"));
            }
            "--force" => force = true,
            "--no-reload" => no_reload = true,
            "--prune" => prune = true,
            _ => return Err(format!("unknown option or argument '{arg}'")),
        }
    }
    let source = match (pid, layers, prune) {
        (Some(p), None, false) => Source::Pid(p),
        (None, Some(list), false) => {
            let dirs: Vec<String> = list.split(':').map(str::to_string).collect();
            if dirs.iter().any(|d| !d.starts_with('/')) {
                return Err("--layers needs absolute directories, separated by ':'".to_string());
            }
            Source::Layers(dirs)
        }
        (None, None, true) => Source::Prune,
        (None, None, false) => return Err("one of --pid, --layers or --prune is required".into()),
        _ => return Err("--pid, --layers and --prune are mutually exclusive".to_string()),
    };
    if let Some(n) = &name {
        if !is_image_name(n) {
            return Err("--name must be 1 to 200 characters without whitespace".to_string());
        }
    }
    if matches!(source, Source::Prune) && (name.is_some() || force) {
        return Err("--prune takes no other option".to_string());
    }
    Ok(Parsed::Run(Options {
        source,
        name,
        force,
        no_reload,
    }))
}

/// Executes `eyelidd manifest image` (`args` exclude those words), writing to `out`/`err`.
pub fn execute(args: &[String], env: &mut Env, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let opts = match parse_args(args) {
        Ok(Parsed::Help) => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        Ok(Parsed::Run(o)) => o,
        Err(msg) => {
            let _ = writeln!(err, "eyelidd manifest image: {msg}\n");
            let _ = err.write_all(USAGE.as_bytes());
            return 2;
        }
    };
    let fail = |err: &mut dyn Write, msg: &str| {
        let _ = writeln!(err, "eyelidd manifest image: {msg}");
        1
    };
    if !env.is_root {
        return fail(err, "must be run as root");
    }
    let dir = match images_dir(&env.root) {
        Ok(d) => d,
        Err(e) => return fail(err, &e),
    };
    match &opts.source {
        Source::Prune => {
            let (status, removed) = prune(&dir, env, out, err);
            if removed > 0 && !opts.no_reload {
                status.max(reload(env, out, err))
            } else {
                status
            }
        }
        Source::Pid(pid) => match pid_layers(&env.root, *pid) {
            Ok(layers) => audit_and_reload(&opts, &layers, &dir, env, out, err),
            Err(e) => fail(err, &e),
        },
        Source::Layers(layers) => audit_and_reload(&opts, layers, &dir, env, out, err),
    }
}

fn audit_and_reload(
    opts: &Options,
    layers: &[String],
    dir: &Path,
    env: &mut Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let status = audit(opts, layers, dir, env, out, err);
    if status == 0 && !opts.no_reload {
        reload(env, out, err)
    } else {
        status
    }
}

/// Reloads the daemon after a write, reporting like the other `eyelidd manifest` commands.
fn reload(env: &mut Env, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    match (env.reload)() {
        ReloadOutcome::Reloaded(via) => {
            let _ = writeln!(out, "reloaded eyelidd ({via})");
            0
        }
        ReloadOutcome::NotRunning => {
            let _ = writeln!(
                out,
                "eyelidd is not running; the change applies at the next start"
            );
            0
        }
        ReloadOutcome::Failed(why) => {
            let _ = writeln!(
                err,
                "eyelidd manifest image: manifests changed but reloading eyelidd failed: {why}"
            );
            1
        }
    }
}

/// Where the daemon loads layer manifests from, below `root`.
fn images_dir(root: &Path) -> Result<PathBuf, String> {
    let configured = configured_rules(root)?
        .and_then(|r| r.image_mismatch)
        .map_or_else(|| PathBuf::from(DEFAULT_IMAGES_DIR), |c| c.image_manifests);
    Ok(host_path(root, &configured.to_string_lossy()))
}

/// The lower layers of the overlayfs root of process `pid`, topmost first.
fn pid_layers(root: &Path, pid: u32) -> Result<Vec<String>, String> {
    let path = host_path(root, &format!("/proc/{pid}/mountinfo"));
    let mut text = String::new();
    File::open(&path)
        .and_then(|f| f.take(MAX_MOUNTINFO).read_to_string(&mut text))
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let layers = root_overlay_lowerdirs(&text)
        .ok_or_else(|| format!("the root of process {pid} is not an overlayfs mount"))?;
    if layers.is_empty() {
        return Err(format!(
            "the overlayfs root of process {pid} has no lower layers"
        ));
    }
    if let Some(bad) = layers.iter().find(|l| !l.starts_with('/')) {
        return Err(format!("lower layer '{bad}' is not an absolute path"));
    }
    Ok(layers)
}

/// The images directory, created when missing, with the exclusive lock held on it. Refuses a
/// directory that is not a real directory owned by `owner_uid` and closed to group and others.
fn open_images_dir(dir: &Path, owner_uid: u32) -> Result<File, String> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .and_then(|()| fs::set_permissions(dir, fs::Permissions::from_mode(0o755)))
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        Err(e) => return Err(format!("cannot stat {}: {e}", dir.display())),
        Ok(_) => {}
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(|e| format!("cannot open {} as a directory: {e}", dir.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", dir.display()))?;
    if meta.uid() != owner_uid || meta.mode() & 0o022 != 0 {
        return Err(format!(
            "refusing {}: not owned by uid {owner_uid} or writable by group or others",
            dir.display()
        ));
    }
    // SAFETY: flock on a descriptor we own has no memory-safety preconditions.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!(
            "cannot lock {}: {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(file)
}

fn refuse(err: &mut dyn Write, msg: &str) -> i32 {
    let _ = writeln!(err, "eyelidd manifest image: {msg}; nothing written");
    1
}

/// Executables of a layer: path inside the container and digest.
type Entries = Vec<(String, [u8; 32])>;

/// One audited layer, ready to write.
struct Audited {
    layer: String,
    file: PathBuf,
    entries: Entries,
    skipped: usize,
}

fn audit(
    opts: &Options,
    layers: &[String],
    dir: &Path,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let _lock = match open_images_dir(dir, env.owner_uid) {
        Ok(l) => l,
        Err(e) => return refuse(err, &e),
    };
    let mut seen = HashSet::new();
    let mut audited = Vec::new();
    for dir_arg in layers {
        let layer = match fs::canonicalize(dir_arg) {
            Ok(p) if p.is_dir() => p,
            Ok(p) => return refuse(err, &format!("layer {} is not a directory", p.display())),
            Err(e) => return refuse(err, &format!("cannot resolve layer {dir_arg}: {e}")),
        };
        let Some(layer) = layer.to_str().map(str::to_string) else {
            return refuse(
                err,
                &format!("layer {} is not valid UTF-8", layer.display()),
            );
        };
        if layer.chars().any(char::is_control) {
            return refuse(
                err,
                &format!("layer {} contains control characters", layer.escape_debug()),
            );
        }
        if !seen.insert(layer.clone()) {
            continue;
        }
        let file = dir.join(layer_file_name(&layer));
        if fs::symlink_metadata(&file).is_ok() && !opts.force {
            return refuse(
                err,
                &format!(
                    "layer {layer} already has a manifest ({}); use --force to replace it",
                    file.display()
                ),
            );
        }
        let (entries, skipped) = match hash_layer(Path::new(&layer)) {
            Ok(r) => r,
            Err(e) => return refuse(err, &format!("layer {layer}: {e}")),
        };
        audited.push(Audited {
            layer,
            file,
            entries,
            skipped,
        });
    }
    for a in &audited {
        let text = LayerManifest::render(&a.layer, opts.name.as_deref(), &env.now, &a.entries);
        if let Err(e) = atomic_write(&a.file, text.as_bytes(), 0o644) {
            let _ = writeln!(
                err,
                "eyelidd manifest image: cannot write {}: {e}",
                a.file.display()
            );
            return 1;
        }
        if a.skipped > 0 {
            let _ = writeln!(
                err,
                "eyelidd manifest image: layer {}: {} executable(s) skipped (path not UTF-8 or not representable in a manifest)",
                a.layer, a.skipped
            );
        }
        let _ = writeln!(
            out,
            "layer {}: {} executables -> {}",
            a.layer,
            a.entries.len(),
            a.file.display()
        );
    }
    0
}

/// Digest of every regular file with an execute bit below `layer`, keyed by its path inside
/// the container, and the number of such files that cannot be listed. Symlinks are never
/// followed and directories on another file system are not entered; a file that cannot be
/// read is an error.
fn hash_layer(layer: &Path) -> io::Result<(Entries, usize)> {
    let dev = fs::symlink_metadata(layer)?.dev();
    let mut hasher = Blake3Hasher::new(0);
    let mut entries = Vec::new();
    let mut skipped = 0;
    let mut stack = vec![(layer.to_path_buf(), String::new())];
    while let Some((dir, inside)) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            let name = entry.file_name();
            let inside_name = name
                .to_str()
                .map(|n| format!("{inside}/{n}"))
                .filter(|p| is_listable_path(p));
            if kind.is_dir() {
                if fs::symlink_metadata(&path)?.dev() == dev {
                    match inside_name {
                        Some(p) => stack.push((path, p)),
                        // An unrepresentable directory name hides everything below it.
                        None => skipped += 1,
                    }
                }
            } else if kind.is_file() {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                    .open(&path)?;
                let meta = file.metadata()?;
                if !meta.is_file() || meta.mode() & 0o111 == 0 {
                    continue;
                }
                let Some(inside_name) = inside_name else {
                    skipped += 1;
                    continue;
                };
                entries.push((inside_name, hasher.hash_open_file(file)?));
            }
        }
    }
    Ok((entries, skipped))
}

/// Removes the manifests whose layer directory is gone.
/// Returns the exit status and the number of manifests removed.
fn prune(dir: &Path, env: &Env, out: &mut dyn Write, err: &mut dyn Write) -> (i32, usize) {
    let _lock = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let _ = writeln!(out, "nothing to prune");
            return (0, 0);
        }
        _ => match open_images_dir(dir, env.owner_uid) {
            Ok(l) => l,
            Err(e) => {
                let _ = writeln!(err, "eyelidd manifest image: {e}");
                return (1, 0);
            }
        },
    };
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            let _ = writeln!(
                err,
                "eyelidd manifest image: cannot read {}: {e}",
                dir.display()
            );
            return (1, 0);
        }
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".b3"))
        .map(|e| e.path())
        .collect();
    files.sort();
    let mut status = 0;
    let mut removed = 0;
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let manifest = match fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.is_file())
            .and_then(|_| fs::read_to_string(&path).ok())
            .map(|c| LayerManifest::parse_named(&name, &c))
        {
            Some(Ok(m)) => m,
            _ => {
                let _ = writeln!(
                    err,
                    "eyelidd manifest image: leaving {}: not a valid layer manifest",
                    path.display()
                );
                continue;
            }
        };
        match fs::symlink_metadata(&manifest.layer) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::remove_file(&path) {
                Ok(()) => {
                    removed += 1;
                    let _ = writeln!(
                        out,
                        "removed {} (layer {} no longer exists)",
                        path.display(),
                        manifest.layer
                    );
                }
                Err(e) => {
                    let _ = writeln!(
                        err,
                        "eyelidd manifest image: cannot remove {}: {e}",
                        path.display()
                    );
                    status = 1;
                }
            },
            _ => {}
        }
    }
    if removed == 0 && status == 0 {
        let _ = writeln!(out, "nothing to prune");
    }
    (status, removed)
}

#[cfg(test)]
mod tests;
