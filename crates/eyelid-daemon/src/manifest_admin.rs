//! `eyelidd manifest`: root-only, audited maintenance of the `hash_mismatch` manifest.
//!
//! The daemon never writes the manifest. This command replaces individual digests
//! after package upgrades (verified against the package database), adds and removes
//! entries, annotates every change (`#@ changed=… by=… basis=… reason=…`), keeps the
//! previous file as `<manifest>.prev`, writes atomically and reloads the daemon, which
//! then raises one `manifest_change` alert per entry.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use eyelid_common::util::{format_utc, hex_encode_32, is_deceptive_char, now_epoch_ns};
use eyelid_telemetry::{Annotation, Blake3Hasher, ManifestDoc, Tombstone};

use crate::config::{DaemonConfig, RulesConfig, DEFAULT_MANIFEST_PATH};
use crate::pkgdb::{clean_command, read_regular, PkgDb, Verification};
use crate::privileges;

/// Daemon configuration file the write commands resolve the manifest from.
const DEFAULT_CONFIG_PATH: &str = "/etc/eyelid/eyelid.toml";

const MAX_REASON_CHARS: usize = 200;
/// Basis recorded for removals: nothing in a package database can vouch for them.
const REMOVE_BASIS: &str = "manual";

const USAGE: &str = "\
Usage: eyelidd manifest <diff|refresh|add|remove> [OPTIONS] [PATH...]

Commands:
  diff      Compare listed entries (all when no PATH) with the files on disk
  refresh   Replace the digest of PATHs, of --package PKG, or of --all differing entries
  add       List new PATHs
  remove    Drop PATHs and leave a tombstone

Options:
      --manifest <PATH>   Manifest file for diff [default: the daemon's configured manifest,
                          /etc/eyelid/manifest.b3]. refresh, add and remove only accept the
                          configured manifest
      --reason <TEXT>     Why (required for refresh, add, remove; at most 200 characters)
      --force             Skip package verification (basis 'forced', raises a critical alert)
      --all               refresh: every entry whose file differs from the manifest
      --package <PKG>     refresh: entries owned by the package (repeatable)
      --verified-only     refresh, add: skip paths that cannot be verified instead of failing
      --no-reload         Do not reload the daemon afterwards
  -h, --help              Print this help and exit

refresh, add and remove need root. Exit status: 0 success, 1 refused or failed, 2 usage.
";

/// Result of asking the running daemon to reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReloadOutcome {
    /// The reload command succeeded (name of the init system's tool).
    Reloaded(&'static str),
    /// The service is not running; the change applies at the next start.
    NotRunning,
    /// The reload command failed.
    Failed(String),
}

/// Everything the command needs from its environment; injectable for tests.
pub struct Env<'a> {
    /// Whether write commands are permitted (euid 0 in production).
    pub is_root: bool,
    /// Filesystem root for the package database and the files being hashed ("/" in production).
    pub root: PathBuf,
    /// User that must own the manifest (0 in production).
    pub owner_uid: u32,
    /// Operator recorded in annotations.
    pub by: String,
    /// Current time, `YYYY-MM-DDTHH:MM:SSZ`.
    pub now: String,
    /// Reloads the daemon; called at most once, after a successful write.
    pub reload: &'a mut dyn FnMut() -> ReloadOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cmd {
    Diff,
    Refresh,
    Add,
    Remove,
}

#[derive(Debug)]
struct Options {
    cmd: Cmd,
    /// `--manifest`, when given.
    manifest: Option<PathBuf>,
    reason: Option<String>,
    force: bool,
    all: bool,
    packages: Vec<String>,
    verified_only: bool,
    no_reload: bool,
    paths: Vec<String>,
}

enum Parsed {
    Help,
    Run(Box<Options>),
}

/// Runs `eyelidd manifest <args>` against the real system and returns the exit status.
pub fn run(args: Vec<OsString>) -> i32 {
    let args: Vec<String> = match args
        .into_iter()
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("eyelidd manifest: arguments must be valid UTF-8");
            return 2;
        }
    };
    let mut reload = system_reload;
    let mut env = Env {
        is_root: privileges::is_root(),
        root: PathBuf::from("/"),
        owner_uid: 0,
        by: invoking_user(),
        now: now_timestamp(),
        reload: &mut reload,
    };
    execute(
        &args,
        &mut env,
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
}

/// Executes one invocation (`args` exclude `eyelidd manifest`), writing to `out`/`err`.
pub fn execute(args: &[String], env: &mut Env, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let opts = match parse_args(args) {
        Ok(Parsed::Help) => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        Ok(Parsed::Run(o)) => *o,
        Err(msg) => {
            let _ = writeln!(err, "eyelidd manifest: {msg}\n");
            let _ = err.write_all(USAGE.as_bytes());
            return 2;
        }
    };
    if opts.cmd != Cmd::Diff && !env.is_root {
        let _ = writeln!(
            err,
            "eyelidd manifest: refresh, add and remove must be run as root"
        );
        return 1;
    }
    let configured = match configured_manifest(&env.root) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "eyelidd manifest: {e}");
            return 1;
        }
    };
    if opts.cmd == Cmd::Diff {
        let manifest = opts.manifest.clone().unwrap_or(configured);
        let content = match fs::read_to_string(&manifest) {
            Ok(c) => c,
            Err(e) => {
                let _ = writeln!(
                    err,
                    "eyelidd manifest: cannot read {}: {e}",
                    manifest.display()
                );
                return 1;
            }
        };
        let doc = ManifestDoc::parse(&content);
        return diff(&opts, &doc, env, out, err);
    }
    // Write commands only ever touch the manifest the daemon is configured to load: an
    // arbitrary path would let a caller overwrite any file as root.
    if let Some(given) = &opts.manifest {
        if *given != configured {
            let _ = writeln!(
                err,
                "eyelidd manifest: refusing {}: refresh, add and remove only operate on the configured manifest {}",
                given.display(),
                configured.display()
            );
            return 1;
        }
    }
    // The lock (on the manifest's directory, which the atomic rename leaves in place) is
    // held until the new manifest is written.
    let target = match open_target(&configured, env.owner_uid) {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(
                err,
                "eyelidd manifest: refusing {}: {e}",
                configured.display()
            );
            return 1;
        }
    };
    let doc = ManifestDoc::parse(&target.content);
    modify(&opts, &configured, &target, doc, env, out, err)
}

// ---------------------------------------------------------------- manifest location and trust

/// Where the daemon loads its manifest from: `[telemetry] rules` of the daemon config
/// (when the file exists) -> that rules file's `[hash_mismatch] manifest`, else the default.
/// Paths are resolved below `root`.
fn configured_manifest(root: &Path) -> Result<PathBuf, String> {
    let config_file = host_path(root, DEFAULT_CONFIG_PATH);
    let mut rules_path = None;
    match fs::read_to_string(&config_file) {
        Ok(text) => {
            let mut config = DaemonConfig::default();
            config
                .apply_toml_str(&text)
                .map_err(|e| format!("invalid {}: {e}", config_file.display()))?;
            rules_path = config.rules_path;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot read {}: {e}", config_file.display())),
    }
    let mut manifest = None;
    if let Some(rules_path) = rules_path {
        let file = host_path(root, &rules_path.to_string_lossy());
        let text = fs::read_to_string(&file)
            .map_err(|e| format!("cannot read rules file {}: {e}", file.display()))?;
        let rules = RulesConfig::parse(&text)
            .map_err(|e| format!("invalid rules file {}: {e}", file.display()))?;
        manifest = rules.hash_mismatch.map(|h| h.manifest);
    }
    let manifest = manifest.unwrap_or_else(|| PathBuf::from(DEFAULT_MANIFEST_PATH));
    Ok(host_path(root, &manifest.to_string_lossy()))
}

/// The manifest, opened for modification: directory lock held, content read from the
/// verified file.
struct Target {
    _lock: File,
    content: String,
    mode: u32,
}

/// Takes the exclusive lock and reads the manifest, refusing anything but a regular file
/// (never a symlink) owned by `owner_uid`, not writable by group or others, with at least
/// one entry. The checks are made on the opened file, so they cannot race a swap.
fn open_target(manifest: &Path, owner_uid: u32) -> Result<Target, String> {
    let dir = manifest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let lock = File::open(dir).map_err(|e| format!("cannot open {}: {e}", dir.display()))?;
    // SAFETY: flock on a descriptor we own has no memory-safety preconditions.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!(
            "cannot lock {}: {}",
            dir.display(),
            io::Error::last_os_error()
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(manifest)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => "the manifest is a symlink".to_string(),
            _ => format!("cannot read the manifest: {e}"),
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat the manifest: {e}"))?;
    if !meta.is_file() {
        return Err("the manifest is not a regular file".to_string());
    }
    if meta.uid() != owner_uid {
        return Err(format!(
            "the manifest is owned by uid {}, expected {owner_uid}",
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "the manifest is writable by group or others (mode {mode:04o})"
        ));
    }
    let mut content = String::new();
    file.read_to_string(&mut content)
        .map_err(|e| format!("cannot read the manifest: {e}"))?;
    if ManifestDoc::parse(&content).paths().is_empty() {
        return Err("the manifest has no entries".to_string());
    }
    Ok(Target {
        _lock: lock,
        content,
        mode,
    })
}

// ---------------------------------------------------------------- arguments

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Parsed::Help);
    }
    let mut it = args.iter();
    let cmd = match it.next().map(String::as_str) {
        Some("diff") => Cmd::Diff,
        Some("refresh") => Cmd::Refresh,
        Some("add") => Cmd::Add,
        Some("remove") => Cmd::Remove,
        Some(other) => return Err(format!("unknown command '{other}'")),
        None => return Err("missing command".to_string()),
    };
    let mut o = Options {
        cmd,
        manifest: None,
        reason: None,
        force: false,
        all: false,
        packages: Vec::new(),
        verified_only: false,
        no_reload: false,
        paths: Vec::new(),
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut only_paths = false;
    while let Some(arg) = it.next() {
        if only_paths || !arg.starts_with('-') || arg == "-" {
            o.paths.push(arg.clone());
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |what: &str| -> Result<String, String> {
            match inline.clone().or_else(|| it.next().cloned()) {
                Some(v) => Ok(v),
                None => Err(format!("{name} needs {what}")),
            }
        };
        match name {
            "--" => only_paths = true,
            "--manifest" => o.manifest = Some(PathBuf::from(value("a path")?)),
            "--reason" => {
                o.reason = Some(value("a text")?);
                seen.push("--reason");
            }
            "--package" => {
                o.packages.push(value("a package name")?);
                seen.push("--package");
            }
            "--force" | "--all" | "--verified-only" | "--no-reload" if inline.is_some() => {
                return Err(format!("{name} takes no value"));
            }
            "--force" => {
                o.force = true;
                seen.push("--force");
            }
            "--all" => {
                o.all = true;
                seen.push("--all");
            }
            "--verified-only" => {
                o.verified_only = true;
                seen.push("--verified-only");
            }
            "--no-reload" => {
                o.no_reload = true;
                seen.push("--no-reload");
            }
            _ => return Err(format!("unknown option '{arg}'")),
        }
    }

    let allowed: &[&str] = match cmd {
        Cmd::Diff => &[],
        Cmd::Refresh => &[
            "--reason",
            "--force",
            "--all",
            "--package",
            "--verified-only",
            "--no-reload",
        ],
        Cmd::Add => &["--reason", "--force", "--verified-only", "--no-reload"],
        Cmd::Remove => &["--reason", "--no-reload"],
    };
    if let Some(bad) = seen.iter().find(|s| !allowed.contains(s)) {
        return Err(format!("{bad} does not apply to this command"));
    }
    if o.force && o.verified_only {
        return Err("--force and --verified-only are incompatible".to_string());
    }
    if cmd != Cmd::Diff {
        let reason = o.reason.as_deref().ok_or("--reason is required")?;
        if reason.trim().is_empty() {
            return Err("--reason must not be empty".to_string());
        }
        if reason.chars().count() > MAX_REASON_CHARS {
            return Err(format!(
                "--reason is longer than {MAX_REASON_CHARS} characters"
            ));
        }
        if reason.chars().any(is_deceptive_char) {
            return Err(
                "--reason must not contain control, bidirectional or zero-width characters"
                    .to_string(),
            );
        }
        if o.packages.iter().any(|p| !is_plain(p)) {
            return Err("--package must be a name without whitespace".to_string());
        }
        let selects = !o.paths.is_empty() || o.all || !o.packages.is_empty();
        if !selects {
            return Err(match cmd {
                Cmd::Refresh => "refresh needs PATH, --package or --all".to_string(),
                _ => "at least one PATH is required".to_string(),
            });
        }
    }
    for p in &o.paths {
        check_path(p)?;
    }
    Ok(Parsed::Run(Box::new(o)))
}

fn is_plain(s: &str) -> bool {
    !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Absolute, normalized, no whitespace or control characters.
fn check_path(p: &str) -> Result<(), String> {
    if !p.starts_with('/') {
        return Err(format!("path '{}' is not absolute", escape(p)));
    }
    if !is_plain(p) {
        return Err(format!(
            "path '{}' contains whitespace or control characters",
            escape(p)
        ));
    }
    if p == "/"
        || p[1..]
            .split('/')
            .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(format!(
            "path '{}' is not a normalized file path",
            escape(p)
        ));
    }
    Ok(())
}

fn escape(s: &str) -> String {
    s.escape_debug().to_string()
}

// ---------------------------------------------------------------- helpers

fn host_path(root: &Path, path: &str) -> PathBuf {
    root.join(path.trim_start_matches('/'))
}

/// `diff` only: hashes the file, whatever it is.
fn live_digest(root: &Path, path: &str) -> io::Result<[u8; 32]> {
    Blake3Hasher::new(0).hash_file(host_path(root, path))
}

/// A live file read once: the manifest digest and the package check both use `bytes`.
struct LiveFile {
    digest: [u8; 32],
    bytes: Vec<u8>,
}

/// Reads a regular, non-symlink file once.
fn read_live(root: &Path, path: &str) -> io::Result<LiveFile> {
    let bytes = read_regular(&host_path(root, path))?;
    Ok(LiveFile {
        digest: Blake3Hasher::new(0).hash_bytes(&bytes),
        bytes,
    })
}

fn short(d: &[u8; 32]) -> String {
    hex_encode_32(d)[..16].to_string()
}

fn describe_io(e: &io::Error) -> String {
    if e.kind() == io::ErrorKind::NotFound {
        "file is missing".to_string()
    } else if e.raw_os_error() == Some(libc::ELOOP) {
        "file is a symlink (refusing to follow it)".to_string()
    } else {
        format!("cannot read file: {e}")
    }
}

// ---------------------------------------------------------------- diff

fn diff(
    opts: &Options,
    doc: &ManifestDoc,
    env: &Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let paths = if opts.paths.is_empty() {
        doc.paths()
    } else {
        opts.paths.clone()
    };
    let mut seen = HashSet::new();
    let mut differs = false;
    for path in paths {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Some(old) = doc.get(&path) else {
            let _ = writeln!(
                err,
                "eyelidd manifest: {path} is not listed in the manifest"
            );
            differs = true;
            continue;
        };
        let (status, new) = match live_digest(&env.root, &path) {
            Ok(d) if d == old => ("ok", short(&d)),
            Ok(d) => ("changed", short(&d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => ("missing", "-".to_string()),
            Err(_) => ("unreadable", "-".to_string()),
        };
        differs |= status != "ok";
        let _ = writeln!(out, "{status} {path} {}…→{new}…", short(&old));
    }
    i32::from(differs)
}

// ---------------------------------------------------------------- refresh / add / remove

enum Action {
    Set {
        path: String,
        digest: [u8; 32],
        basis: String,
    },
    Remove {
        path: String,
    },
}

/// Lazily detected package database.
struct Packages {
    root: PathBuf,
    db: Option<Option<PkgDb>>,
}

impl Packages {
    fn get(&mut self) -> Option<&PkgDb> {
        self.db
            .get_or_insert_with(|| PkgDb::detect(&self.root))
            .as_ref()
    }

    /// Basis for a change to `path`, or the reason it cannot be verified.
    fn basis(&mut self, path: &str, bytes: &[u8]) -> Result<String, String> {
        let Some(db) = self.get() else {
            return Err("no supported package database found".to_string());
        };
        match db.verify_bytes(Path::new(path), bytes) {
            Verification::Verified { manager, package } => {
                Ok(format!("{}:{package}", manager.as_str()))
            }
            Verification::Mismatch { manager, package } => Err(format!(
                "file differs from what {} package {package} installed",
                manager.as_str()
            )),
            Verification::NotOwned => Err("not owned by any package".to_string()),
            Verification::Unavailable(why) => Err(format!("cannot verify: {why}")),
        }
    }
}

/// Outcome of planning: lines to print, changes to make, refusals already reported.
#[derive(Default)]
struct Plan {
    lines: Vec<String>,
    actions: Vec<Action>,
    refused: bool,
}

impl Plan {
    fn refuse(&mut self, err: &mut dyn Write, path: &str, why: &str) {
        let _ = writeln!(err, "eyelidd manifest: refusing {path}: {why}");
        self.refused = true;
    }

    fn skip(&mut self, path: &str, why: &str) {
        self.lines.push(format!("skipped {path} ({why})"));
    }
}

fn modify(
    opts: &Options,
    manifest: &Path,
    target: &Target,
    mut doc: ManifestDoc,
    env: &mut Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let reason = opts.reason.clone().unwrap_or_default();
    let mut pkgs = Packages {
        root: env.root.clone(),
        db: None,
    };
    let plan = match opts.cmd {
        Cmd::Refresh => plan_refresh(opts, &doc, env, &mut pkgs, err),
        Cmd::Add => plan_add(opts, &doc, env, &mut pkgs, err),
        _ => plan_remove(opts, &doc, err),
    };
    if plan.refused {
        let _ = writeln!(err, "eyelidd manifest: nothing written");
        return 1;
    }
    if plan.actions.is_empty() {
        for l in &plan.lines {
            let _ = writeln!(out, "{l}");
        }
        let _ = writeln!(out, "nothing to change");
        return 0;
    }

    for action in &plan.actions {
        match action {
            Action::Set {
                path,
                digest,
                basis,
            } => {
                let ann = Annotation {
                    changed: env.now.clone(),
                    by: env.by.clone(),
                    basis: basis.clone(),
                    reason: reason.clone(),
                };
                if !ann.is_valid() {
                    let _ = writeln!(
                        err,
                        "eyelidd manifest: cannot annotate {path}: invalid user name, basis or reason; nothing written"
                    );
                    return 1;
                }
                doc.set(path, *digest, ann);
            }
            Action::Remove { path } => {
                let tomb = Tombstone {
                    path: path.clone(),
                    changed: env.now.clone(),
                    by: env.by.clone(),
                    basis: REMOVE_BASIS.to_string(),
                    reason: reason.clone(),
                };
                if !tomb.is_valid() {
                    let _ = writeln!(
                        err,
                        "eyelidd manifest: cannot annotate {path}: invalid user name or reason; nothing written"
                    );
                    return 1;
                }
                doc.remove(path, tomb);
            }
        }
    }

    if plan
        .actions
        .iter()
        .any(|a| matches!(a, Action::Set { basis, .. } if basis == "forced"))
    {
        let _ = writeln!(
            err,
            "eyelidd manifest: warning: --force skips package verification; this change will raise a critical manifest_change alert"
        );
    }
    if let Err(e) = write_manifest(manifest, &target.content, target.mode, &doc.render()) {
        let _ = writeln!(
            err,
            "eyelidd manifest: cannot write {}: {e}",
            manifest.display()
        );
        return 1;
    }
    for l in &plan.lines {
        let _ = writeln!(out, "{l}");
    }
    if opts.no_reload {
        return 0;
    }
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
                "eyelidd manifest: manifest written but reloading eyelidd failed: {why}"
            );
            1
        }
    }
}

/// Decides the basis for `path`, or records a skip (--verified-only) or refusal.
fn decide_basis(
    opts: &Options,
    pkgs: &mut Packages,
    plan: &mut Plan,
    err: &mut dyn Write,
    path: &str,
    bytes: &[u8],
) -> Option<String> {
    if opts.force {
        return Some("forced".to_string());
    }
    match pkgs.basis(path, bytes) {
        Ok(b) => Some(b),
        Err(why) if opts.verified_only => {
            plan.skip(path, &why);
            None
        }
        Err(why) => {
            plan.refuse(err, path, &format!("{why} (use --force to override)"));
            None
        }
    }
}

fn plan_refresh(
    opts: &Options,
    doc: &ManifestDoc,
    env: &Env,
    pkgs: &mut Packages,
    err: &mut dyn Write,
) -> Plan {
    let mut plan = Plan::default();
    let listed = doc.paths();
    let listed_set: HashSet<&str> = listed.iter().map(String::as_str).collect();
    let mut seen: HashSet<String> = HashSet::new();
    // (path, named explicitly)
    let mut candidates: Vec<(String, bool)> = Vec::new();

    for p in &opts.paths {
        if !listed_set.contains(p.as_str()) {
            plan.refuse(
                err,
                p,
                "not listed in the manifest (use `eyelidd manifest add`)",
            );
        } else if seen.insert(p.clone()) {
            candidates.push((p.clone(), true));
        }
    }
    for pkg in &opts.packages {
        let files = match pkgs.get() {
            None => Err("no supported package database found".to_string()),
            Some(db) => db.files_of(pkg).map_err(|e| e.to_string()),
        };
        match files {
            Ok(files) => {
                for f in files {
                    if let Some(f) = f.to_str() {
                        if listed_set.contains(f) && seen.insert(f.to_string()) {
                            candidates.push((f.to_string(), false));
                        }
                    }
                }
            }
            Err(e) => plan.refuse(err, &format!("--package {pkg}"), &e),
        }
    }
    if opts.all {
        for p in &listed {
            if seen.insert(p.clone()) {
                candidates.push((p.clone(), false));
            }
        }
    }

    for (path, explicit) in candidates {
        let Some(old) = doc.get(&path) else { continue };
        let live = match read_live(&env.root, &path) {
            Ok(l) => l,
            Err(e) => {
                let why = describe_io(&e);
                if explicit && !opts.verified_only {
                    plan.refuse(err, &path, &why);
                } else {
                    plan.skip(&path, &why);
                }
                continue;
            }
        };
        let new = live.digest;
        if new == old {
            if explicit {
                plan.skip(&path, "already current");
            }
            continue;
        }
        let Some(basis) = decide_basis(opts, pkgs, &mut plan, err, &path, &live.bytes) else {
            continue;
        };
        plan.lines.push(format!(
            "refreshed {path} {}…→{}… ({basis})",
            short(&old),
            short(&new)
        ));
        plan.actions.push(Action::Set {
            path,
            digest: new,
            basis,
        });
    }
    plan
}

fn plan_add(
    opts: &Options,
    doc: &ManifestDoc,
    env: &Env,
    pkgs: &mut Packages,
    err: &mut dyn Write,
) -> Plan {
    let mut plan = Plan::default();
    let mut seen = HashSet::new();
    for path in &opts.paths {
        if !seen.insert(path.as_str()) {
            continue;
        }
        if doc.get(path).is_some() {
            plan.refuse(err, path, "already listed (use `eyelidd manifest refresh`)");
            continue;
        }
        let live = match read_live(&env.root, path) {
            Ok(l) => l,
            Err(e) => {
                let why = describe_io(&e);
                if opts.verified_only {
                    plan.skip(path, &why);
                } else {
                    plan.refuse(err, path, &why);
                }
                continue;
            }
        };
        let new = live.digest;
        let Some(basis) = decide_basis(opts, pkgs, &mut plan, err, path, &live.bytes) else {
            continue;
        };
        plan.lines
            .push(format!("added {path} {}… ({basis})", short(&new)));
        plan.actions.push(Action::Set {
            path: path.clone(),
            digest: new,
            basis,
        });
    }
    plan
}

fn plan_remove(opts: &Options, doc: &ManifestDoc, err: &mut dyn Write) -> Plan {
    let mut plan = Plan::default();
    let mut seen = HashSet::new();
    for path in &opts.paths {
        if !seen.insert(path.as_str()) {
            continue;
        }
        let Some(old) = doc.get(path) else {
            plan.refuse(err, path, "not listed in the manifest");
            continue;
        };
        plan.lines
            .push(format!("removed {path} {}… ({REMOVE_BASIS})", short(&old)));
        plan.actions.push(Action::Remove { path: path.clone() });
    }
    plan
}

// ---------------------------------------------------------------- writing

fn tmp_sibling(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        now_epoch_ns()
    ))
}

/// Creates `path` atomically with `mode`: O_EXCL temp file in the same directory,
/// fsync, rename, fsync of the directory.
fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = tmp_sibling(path);
    let result = (|| {
        let mut f: File = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // The umask may have narrowed the mode.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

/// Keeps the current file (with its mode) as `<manifest>.prev`, then replaces the
/// manifest with a 0644 file.
fn write_manifest(manifest: &Path, current: &str, current_mode: u32, new: &str) -> io::Result<()> {
    let mut prev = manifest.as_os_str().to_owned();
    prev.push(".prev");
    atomic_write(Path::new(&prev), current.as_bytes(), current_mode)?;
    atomic_write(manifest, new.as_bytes(), 0o644)
}

// ---------------------------------------------------------------- environment

fn now_timestamp() -> String {
    let s = format_utc(now_epoch_ns());
    format!("{}Z", &s[..19])
}

fn is_user_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '$'))
}

/// The passwd name of `uid`, else `uid<N>`.
fn user_of_uid(uid: u32, passwd: &str) -> String {
    let uid_text = uid.to_string();
    passwd
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let name = f.next()?;
            f.next()?;
            (f.next()? == uid_text && is_user_name(name)).then(|| name.to_string())
        })
        .next()
        .unwrap_or_else(|| format!("uid{uid}"))
}

/// The operator: the user that logged in (`loginuid`, which `sudo` and `su` cannot
/// change and the caller cannot forge through the environment), else a valid `$SUDO_USER`,
/// else the real uid's name.
fn resolve_user(loginuid: Option<u32>, sudo_user: Option<&str>, uid: u32, passwd: &str) -> String {
    if let Some(login) = loginuid {
        return user_of_uid(login, passwd);
    }
    if let Some(u) = sudo_user.filter(|u| is_user_name(u)) {
        return u.to_string();
    }
    user_of_uid(uid, passwd)
}

/// `/proc/self/loginuid` content, unless unset (4294967295).
fn parse_loginuid(text: &str) -> Option<u32> {
    text.trim().parse::<u32>().ok().filter(|u| *u != u32::MAX)
}

fn invoking_user() -> String {
    let loginuid = fs::read_to_string("/proc/self/loginuid")
        .ok()
        .and_then(|t| parse_loginuid(&t));
    let sudo = std::env::var("SUDO_USER").ok();
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    resolve_user(loginuid, sudo.as_deref(), uid, &passwd)
}

fn command_succeeds(program: &str, args: &[&str]) -> Result<bool, io::Error> {
    clean_command(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
}

/// Reloads the running daemon through the init system.
fn system_reload() -> ReloadOutcome {
    let (tool, active, reload): (&'static str, &[&str], &[&str]) =
        if Path::new("/run/systemd/system").exists() {
            (
                "systemctl",
                &["is-active", "--quiet", "eyelidd"],
                &["reload", "eyelidd"],
            )
        } else {
            ("rc-service", &["eyelidd", "status"], &["eyelidd", "reload"])
        };
    match command_succeeds(tool, active) {
        Ok(true) => {}
        Ok(false) => return ReloadOutcome::NotRunning,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ReloadOutcome::NotRunning,
        Err(e) => return ReloadOutcome::Failed(format!("{tool}: {e}")),
    }
    match command_succeeds(tool, reload) {
        Ok(true) => ReloadOutcome::Reloaded(tool),
        Ok(false) => ReloadOutcome::Failed(format!("`{tool} {}` failed", reload.join(" "))),
        Err(e) => ReloadOutcome::Failed(format!("{tool}: {e}")),
    }
}

#[cfg(test)]
mod tests;
