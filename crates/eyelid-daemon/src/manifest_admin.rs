//! `eyelidd manifest`: root-only, audited maintenance of the `hash_mismatch` manifest.
//!
//! The daemon never writes the manifest. This command replaces individual digests
//! after package upgrades (verified against the package database), adds and removes
//! entries, annotates every change (`#@ changed=… by=… basis=… reason=…`), keeps the
//! previous file as `<manifest>.prev`, writes atomically and reloads the daemon, which
//! then raises one `manifest_change` alert per entry.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use eyelid_common::conf::{is_reason, MAX_REASON_CHARS};
use eyelid_common::util::hex_encode_32;
use eyelid_telemetry::{
    install_basis, Annotation, Blake3Hasher, ManifestDoc, Tombstone, EYELID_INSTALL_PATHS,
};

use crate::admin_common::{
    configured_rules, host_path, invoking_user, now_timestamp, open_locked, system_reload,
    write_with_prev, Locked,
};
#[cfg(test)]
use crate::admin_common::{parse_loginuid, resolve_user};
use crate::config::DEFAULT_MANIFEST_PATH;
use crate::pkgdb::{read_regular, PkgDb, Verification};
use crate::privileges;

/// Basis recorded for removals: nothing in a package database can vouch for them.
const REMOVE_BASIS: &str = "manual";

const USAGE: &str = "\
Usage: eyelidd manifest <diff|refresh|add|remove> [OPTIONS] [PATH...]
       eyelidd manifest image (--pid PID | --layers DIR[:DIR...] | --prune) [OPTIONS]

Commands:
  diff      Compare listed entries (all when no PATH) with the files on disk
  refresh   Replace the digest of PATHs, of --package PKG, or of --all differing entries
  add       List new PATHs
  remove    Drop PATHs and leave a tombstone
  image     Audit container image layers for image_mismatch (see: eyelidd manifest image --help)

Options:
      --manifest <PATH>   Manifest file for diff [default: the daemon's configured manifest,
                          /etc/eyelid/manifest.b3]. refresh, add and remove only accept the
                          configured manifest
      --reason <TEXT>     Why (required for refresh, add, remove; at most 200 characters)
      --force             Skip package verification (basis 'forced', raises a critical alert)
      --installed         refresh: attest eyelid's own binaries (basis 'install:eyelid-<version>',
                          medium alert); only the five paths eyelid installs are accepted
      --all               refresh: every entry whose file differs from the manifest
      --package <PKG>     refresh: entries owned by the package (repeatable)
      --verified-only     refresh, add: skip paths that cannot be verified instead of failing
      --no-reload         Do not reload the daemon afterwards
  -h, --help              Print this help and exit

refresh, add and remove need root. Exit status: 0 success, 1 refused or failed, 2 usage.
";

pub use crate::admin_common::ReloadOutcome;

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
    installed: bool,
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
    if args.first().is_some_and(|a| a == "image") {
        return crate::image_admin::execute(&args[1..], env, out, err);
    }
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

/// Where the daemon loads its manifest from: the rules file named by the daemon config's
/// `[telemetry] rules` -> its `[hash_mismatch] manifest`, else the default. Paths are resolved
/// below `root`.
fn configured_manifest(root: &Path) -> Result<PathBuf, String> {
    let manifest = configured_rules(root)?
        .and_then(|r| r.hash_mismatch)
        .map_or_else(|| PathBuf::from(DEFAULT_MANIFEST_PATH), |h| h.manifest);
    Ok(host_path(root, &manifest.to_string_lossy()))
}

/// The manifest, opened for modification: directory lock held, content read from the
/// verified file.
struct Target {
    _lock: Locked,
    content: String,
    mode: u32,
}

/// Takes the exclusive lock and reads the manifest, refusing anything but a regular file
/// (never a symlink) owned by `owner_uid`, not writable by group or others, with at least
/// one entry. The checks are made on the opened file, so they cannot race a swap.
fn open_target(manifest: &Path, owner_uid: u32) -> Result<Target, String> {
    let mut locked = open_locked(manifest, owner_uid, "the manifest", false)?;
    let content = locked.content.take().unwrap_or_default();
    if ManifestDoc::parse(&content).paths().is_empty() {
        return Err("the manifest has no entries".to_string());
    }
    let mode = locked.mode;
    Ok(Target {
        _lock: locked,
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
        installed: false,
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
            "--force" | "--installed" | "--all" | "--verified-only" | "--no-reload"
                if inline.is_some() =>
            {
                return Err(format!("{name} takes no value"));
            }
            "--force" => {
                o.force = true;
                seen.push("--force");
            }
            "--installed" => {
                o.installed = true;
                seen.push("--installed");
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
            "--installed",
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
    if o.installed {
        for (flag, set) in [
            ("--force", o.force),
            ("--verified-only", o.verified_only),
            ("--all", o.all),
            ("--package", !o.packages.is_empty()),
        ] {
            if set {
                return Err(format!("--installed and {flag} are incompatible"));
            }
        }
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
        if !is_reason(reason) {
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
    if let Err(e) = write_with_prev(manifest, &target.content, target.mode, &doc.render()) {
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
        if opts.installed {
            if !EYELID_INSTALL_PATHS.contains(&p.as_str()) {
                plan.refuse(
                    err,
                    p,
                    "--installed only attests eyelid's own binaries (use a package or --force)",
                );
            } else if seen.insert(p.clone()) {
                candidates.push((p.clone(), true));
            }
        } else if !listed_set.contains(p.as_str()) {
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
        if opts.installed {
            plan_installed(&mut plan, doc, env, err, &path);
            continue;
        }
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

/// `--installed`: re-lists one of eyelid's own binaries under the running version's basis.
/// An unlisted path is skipped (this never adds), an unchanged file is a no-op.
fn plan_installed(plan: &mut Plan, doc: &ManifestDoc, env: &Env, err: &mut dyn Write, path: &str) {
    let Some(old) = doc.get(path) else {
        plan.skip(path, "not listed in the manifest");
        return;
    };
    let live = match read_live(&env.root, path) {
        Ok(l) => l,
        Err(e) => {
            plan.refuse(err, path, &describe_io(&e));
            return;
        }
    };
    if live.digest == old {
        plan.skip(path, "already current");
        return;
    }
    let basis = install_basis(env!("CARGO_PKG_VERSION"));
    plan.lines.push(format!(
        "refreshed {path} {}…→{}… ({basis})",
        short(&old),
        short(&live.digest)
    ));
    plan.actions.push(Action::Set {
        path: path.to_string(),
        digest: live.digest,
        basis,
    });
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

#[cfg(test)]
mod tests;
