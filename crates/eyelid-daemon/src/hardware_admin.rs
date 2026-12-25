//! `eyelidd hardware`: inspection and root-only, audited maintenance of the hardware baseline.
//!
//! The daemon never writes the baseline (`/etc/eyelid/hardware.toml` unless `[hardware_change]
//! baseline` says otherwise). `show` and `diff` read the live inventory (sysfs and procfs, read
//! directly as root) and the baseline; `accept` and `remove` change the baseline, annotate every
//! change (`#@ changed=… by=… basis=… reason=…`), keep the previous file as `<baseline>.prev`,
//! write atomically and reload the daemon, which then raises one `hardware_baseline_change`
//! alert per item. Accepting a changed USB identity or a changed DMI item needs `--force` and
//! is recorded with basis `forced` (critical alert). `accept --all` on an absent baseline
//! creates it with basis `install` (used by the installer).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use eyelid_common::conf::{is_reason, MAX_REASON_CHARS};
use eyelid_common::device::attr;
use eyelid_common::util::escape_untrusted;
use eyelid_common::{DeviceClass, DeviceItem};
use eyelid_hw::baseline::{
    changed_attrs, compare, Annotation, Baseline, ItemDiff, LoadError, MAX_FILE_BYTES,
};
use eyelid_hw::sysfs::{DirectReader, HostRoot};

pub use crate::admin_common::ReloadOutcome;
use crate::admin_common::{
    atomic_write, configured_rules, host_path, invoking_user, now_timestamp, open_locked,
    system_reload, write_with_prev,
};
use crate::config::DEFAULT_HARDWARE_BASELINE_PATH;
use crate::privileges;

const USAGE: &str = "\
Usage: eyelidd hardware <show|diff|accept|remove> [OPTIONS] [ID...]

Commands:
  show      Print the live hardware inventory (--baseline: the baseline file instead)
  diff      Compare the live inventory with the baseline
  accept    Record live hardware in the baseline (IDs, or --all differences)
  remove    Drop IDs from the baseline and leave a tombstone

IDs are CLASS:KEY as printed by show (classes: usb pci dmi block net cpu).

Options:
      --class <CLASS>   Only this class (repeatable). show, diff, accept --all
      --baseline        show: print the baseline file instead of the live inventory
      --reason <TEXT>   Why (required for accept and remove; at most 200 characters)
      --all             accept: every live difference from the baseline. When the baseline
                        does not exist yet, create it from the live inventory (basis 'install')
      --force           accept: allow changing a known USB identity (its interfaces), re-adding
                        a removed USB device, or changing the DMI item; remove: dropping the
                        DMI item (basis 'forced', raises a critical alert)
      --no-reload       Do not reload the daemon afterwards
  -h, --help            Print this help and exit

diff needs root too (DMI serials are root-only); show omits them as non-root.
The baseline is the file of `[hardware_change] baseline` in the daemon's rules, default
/etc/eyelid/hardware.toml. accept and remove need root.
Exit status: show 0 success, 1 failed. diff 0 same, 1 differs, 3 failed (also when not root).
accept and remove 0 success, 1 refused or failed. 2 usage for all.
";

/// Everything the command needs from its environment; injectable for tests.
pub struct Env<'a> {
    /// Whether write commands are permitted (euid 0 in production).
    pub is_root: bool,
    /// Filesystem root the daemon configuration and the baseline are resolved below ("/" in
    /// production).
    pub root: PathBuf,
    /// The sysfs and procfs the live inventory is read from.
    pub host: HostRoot,
    /// User that must own the baseline (0 in production).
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
    Show,
    Diff,
    Accept,
    Remove,
}

#[derive(Debug)]
struct Options {
    cmd: Cmd,
    classes: Vec<DeviceClass>,
    baseline: bool,
    reason: Option<String>,
    force: bool,
    all: bool,
    no_reload: bool,
    ids: Vec<(DeviceClass, String)>,
}

impl Options {
    /// The classes the command works on: the `--class` selection, else all.
    fn selected(&self) -> Vec<DeviceClass> {
        if self.classes.is_empty() {
            DeviceClass::ALL.to_vec()
        } else {
            self.classes.clone()
        }
    }

    /// Whether `item` passes the ID filter (no IDs: everything).
    fn wants(&self, class: DeviceClass, key: &str) -> bool {
        self.ids.is_empty() || self.ids.iter().any(|(c, k)| *c == class && k == key)
    }
}

enum Parsed {
    Help,
    Run(Box<Options>),
}

/// Runs `eyelidd hardware <args>` against the real system and returns the exit status.
pub fn run(args: Vec<OsString>) -> i32 {
    let args: Vec<String> = match args
        .into_iter()
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
    {
        Ok(a) => a,
        Err(_) => {
            eprintln!("eyelidd hardware: arguments must be valid UTF-8");
            return 2;
        }
    };
    let mut reload = system_reload;
    let mut env = Env {
        is_root: privileges::is_root(),
        root: PathBuf::from("/"),
        host: HostRoot::system(),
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

/// Executes one invocation (`args` exclude `eyelidd hardware`), writing to `out`/`err`.
pub fn execute(args: &[String], env: &mut Env, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let opts = match parse_args(args) {
        Ok(Parsed::Help) => {
            let _ = out.write_all(USAGE.as_bytes());
            return 0;
        }
        Ok(Parsed::Run(o)) => *o,
        Err(msg) => {
            let _ = writeln!(err, "eyelidd hardware: {msg}\n");
            let _ = err.write_all(USAGE.as_bytes());
            return 2;
        }
    };
    let fail_code = if opts.cmd == Cmd::Diff { 3 } else { 1 };
    if matches!(opts.cmd, Cmd::Accept | Cmd::Remove) && !env.is_root {
        let _ = writeln!(
            err,
            "eyelidd hardware: accept and remove must be run as root"
        );
        return 1;
    }
    if opts.cmd == Cmd::Diff && !env.is_root {
        let _ = writeln!(
            err,
            "eyelidd hardware: diff must be run as root (DMI serials and disk identities are root-only, a non-root diff would report false changes)"
        );
        return fail_code;
    }
    match opts.cmd {
        Cmd::Show if !opts.baseline => {
            if !env.is_root {
                let _ = writeln!(
                    err,
                    "eyelidd hardware: warning: not root; root-only attributes (DMI serials, disk serials) are omitted"
                );
            }
            show_live(&opts, env, out);
            0
        }
        Cmd::Show | Cmd::Diff => {
            let path = match baseline_path(&env.root) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "eyelidd hardware: {e}");
                    return fail_code;
                }
            };
            let baseline = match Baseline::load(&path) {
                Ok(b) => b,
                Err(LoadError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                    let _ = writeln!(
                        err,
                        "eyelidd hardware: no baseline at {} (create it with `eyelidd hardware accept --all`)",
                        path.display()
                    );
                    return fail_code;
                }
                Err(e) => {
                    let _ = writeln!(err, "eyelidd hardware: cannot load {}: {e}", path.display());
                    return fail_code;
                }
            };
            if opts.cmd == Cmd::Show {
                show_baseline(&opts, &baseline, out);
                0
            } else {
                diff(&opts, &baseline, env, out)
            }
        }
        Cmd::Accept | Cmd::Remove => {
            let path = match baseline_path(&env.root) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(err, "eyelidd hardware: {e}");
                    return 1;
                }
            };
            modify(&opts, &path, env, out, err)
        }
    }
}

/// The baseline file the daemon is configured to use, below `root`.
fn baseline_path(root: &Path) -> Result<PathBuf, String> {
    let path = configured_rules(root)?.map_or_else(
        || PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH),
        |r| r.hardware_baseline(),
    );
    Ok(host_path(root, &path.to_string_lossy()))
}

// ---------------------------------------------------------------- arguments

fn parse_args(args: &[String]) -> Result<Parsed, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(Parsed::Help);
    }
    let mut it = args.iter();
    let cmd = match it.next().map(String::as_str) {
        Some("show") => Cmd::Show,
        Some("diff") => Cmd::Diff,
        Some("accept") => Cmd::Accept,
        Some("remove") => Cmd::Remove,
        Some(other) => return Err(format!("unknown command '{other}'")),
        None => return Err("missing command".to_string()),
    };
    let mut o = Options {
        cmd,
        classes: Vec::new(),
        baseline: false,
        reason: None,
        force: false,
        all: false,
        no_reload: false,
        ids: Vec::new(),
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut only_ids = false;
    while let Some(arg) = it.next() {
        if only_ids || !arg.starts_with('-') || arg == "-" {
            o.ids.push(parse_id(arg)?);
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
            "--" => only_ids = true,
            "--class" => {
                let c = value("a class")?;
                let class = DeviceClass::parse(&c).ok_or_else(|| {
                    format!(
                        "unknown class '{}' (usb pci dmi block net cpu)",
                        escape_untrusted(&c)
                    )
                })?;
                if !o.classes.contains(&class) {
                    o.classes.push(class);
                }
                seen.push("--class");
            }
            "--reason" => {
                o.reason = Some(value("a text")?);
                seen.push("--reason");
            }
            "--baseline" | "--force" | "--all" | "--no-reload" if inline.is_some() => {
                return Err(format!("{name} takes no value"));
            }
            "--baseline" => {
                o.baseline = true;
                seen.push("--baseline");
            }
            "--force" => {
                o.force = true;
                seen.push("--force");
            }
            "--all" => {
                o.all = true;
                seen.push("--all");
            }
            "--no-reload" => {
                o.no_reload = true;
                seen.push("--no-reload");
            }
            _ => return Err(format!("unknown option '{}'", escape_untrusted(arg))),
        }
    }

    let allowed: &[&str] = match cmd {
        Cmd::Show => &["--class", "--baseline"],
        Cmd::Diff => &["--class"],
        Cmd::Accept => &["--class", "--reason", "--all", "--force", "--no-reload"],
        Cmd::Remove => &["--reason", "--force", "--no-reload"],
    };
    if let Some(bad) = seen.iter().find(|s| !allowed.contains(s)) {
        return Err(format!("{bad} does not apply to this command"));
    }
    match cmd {
        Cmd::Accept => {
            if o.all == !o.ids.is_empty() {
                return Err("accept needs either --all or one or more IDs".to_string());
            }
            if !o.classes.is_empty() && !o.all {
                return Err("--class only applies to accept --all".to_string());
            }
        }
        Cmd::Remove if o.ids.is_empty() => return Err("remove needs one or more IDs".to_string()),
        _ => {}
    }
    if matches!(cmd, Cmd::Accept | Cmd::Remove) {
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
    }
    Ok(Parsed::Run(Box::new(o)))
}

/// `class:key`, the class being one of the inventory classes.
fn parse_id(s: &str) -> Result<(DeviceClass, String), String> {
    let (class, key) = s.split_once(':').ok_or_else(|| {
        format!(
            "'{}' is not an ID (expected CLASS:KEY)",
            escape_untrusted(s)
        )
    })?;
    let class = DeviceClass::parse(class)
        .ok_or_else(|| format!("unknown class in ID '{}'", escape_untrusted(s)))?;
    if key.is_empty() {
        return Err(format!("'{}' has an empty key", escape_untrusted(s)));
    }
    Ok((class, key.to_string()))
}

// ---------------------------------------------------------------- output

fn id_of(item: &DeviceItem) -> String {
    format!("{}:{}", item.class, escape_untrusted(&item.key))
}

fn print_item(out: &mut dyn Write, item: &DeviceItem) {
    let _ = writeln!(out, "{}", id_of(item));
    for (name, value) in &item.attrs {
        let _ = writeln!(
            out,
            "  {}={}",
            escape_untrusted(name),
            escape_untrusted(value)
        );
    }
}

fn scan(env: &Env, class: DeviceClass) -> Vec<DeviceItem> {
    env.host.scan(class, &DirectReader)
}

fn show_live(opts: &Options, env: &Env, out: &mut dyn Write) {
    for class in opts.selected() {
        for item in scan(env, class)
            .iter()
            .filter(|i| opts.wants(class, &i.key))
        {
            print_item(out, item);
        }
    }
}

fn show_baseline(opts: &Options, baseline: &Baseline, out: &mut dyn Write) {
    for class in opts.selected() {
        for item in baseline.items(class).filter(|i| opts.wants(class, &i.key)) {
            print_item(out, item);
            if let Some(a) = baseline.annotation(class, &item.key) {
                let _ = writeln!(out, "  #@ {}", escape_untrusted(&a.render()[3..]));
            }
        }
    }
}

// ---------------------------------------------------------------- diff

/// Differences between the baseline and the live inventory of the selected classes.
fn differences(opts: &Options, baseline: &Baseline, env: &Env) -> Vec<ItemDiff> {
    let mut all = Vec::new();
    for class in opts.selected() {
        all.extend(
            compare(baseline, class, &scan(env, class))
                .into_iter()
                .filter(|d| opts.wants(class, &d.item().key)),
        );
    }
    all
}

fn diff(opts: &Options, baseline: &Baseline, env: &Env, out: &mut dyn Write) -> i32 {
    let diffs = differences(opts, baseline, env);
    if diffs.is_empty() {
        let _ = writeln!(out, "no differences");
        return 0;
    }
    for d in &diffs {
        match d {
            ItemDiff::Added(item) | ItemDiff::Removed(item) => {
                let _ = write!(out, "{} ", d.kind());
                print_item(out, item);
            }
            ItemDiff::Changed { old, new } => {
                let _ = writeln!(out, "changed {}", id_of(new));
                for name in changed_attrs(old, new) {
                    let show = |i: &DeviceItem| {
                        i.attr(name).map_or_else(
                            || "(absent)".to_string(),
                            |v| escape_untrusted(v).into_owned(),
                        )
                    };
                    let _ = writeln!(
                        out,
                        "  {}: {} -> {}",
                        escape_untrusted(name),
                        show(old),
                        show(new)
                    );
                }
            }
        }
    }
    1
}

// ---------------------------------------------------------------- accept / remove

const BASIS_INSTALL: &str = "install";
const BASIS_OPERATOR: &str = "operator";
const BASIS_FORCED: &str = "forced";

enum Action {
    Accept {
        item: DeviceItem,
        basis: &'static str,
    },
    Remove {
        class: DeviceClass,
        key: String,
        basis: &'static str,
    },
}

/// Outcome of planning: lines to print, changes to make, refusals already reported.
#[derive(Default)]
struct Plan {
    lines: Vec<String>,
    actions: Vec<Action>,
    refused: usize,
}

impl Plan {
    fn refuse(&mut self, err: &mut dyn Write, id: &str, why: &str) {
        self.refused += 1;
        let _ = writeln!(err, "eyelidd hardware: refusing {id}: {why}");
    }

    /// Plans accepting `new`, which differs from the known `old` (when there is one).
    /// `tombstoned`: the baseline recorded the removal of this key. A removed USB or DMI
    /// identity cannot be compared with anything any more, so re-adding it counts as a change
    /// of identity (otherwise remove + accept would launder the change without `--force`).
    fn accept(
        &mut self,
        opts: &Options,
        err: &mut dyn Write,
        old: Option<&DeviceItem>,
        tombstoned: bool,
        new: &DeviceItem,
    ) {
        let id = id_of(new);
        let identity_class = matches!(new.class, DeviceClass::Usb | DeviceClass::Dmi);
        let reason = match old {
            Some(old) if identity_changed(old, new) => Some(format!(
                "its identity changed ({})",
                changed_attrs(old, new).join(", ")
            )),
            None if tombstoned && identity_class => {
                Some("it was removed from the baseline earlier".to_string())
            }
            _ => None,
        };
        let basis = match reason {
            Some(why) if !opts.force => {
                self.refuse(err, &id, &format!("{why}; use --force to accept it anyway"));
                return;
            }
            Some(_) => BASIS_FORCED,
            None => BASIS_OPERATOR,
        };
        let verb = if old.is_some() { "updated" } else { "accepted" };
        self.lines.push(format!("{verb} {id} ({basis})"));
        self.actions.push(Action::Accept {
            item: new.clone(),
            basis,
        });
    }

    /// Plans dropping an item. Dropping the DMI item needs `--force` and is recorded as
    /// `forced`, like changing it: otherwise remove + accept would replace it unnoticed.
    fn remove(&mut self, opts: &Options, err: &mut dyn Write, class: DeviceClass, key: &str) {
        let basis = if class == DeviceClass::Dmi {
            if !opts.force {
                self.refuse(
                    err,
                    &format!("{class}:{}", escape_untrusted(key)),
                    "removing the DMI item needs --force",
                );
                return;
            }
            BASIS_FORCED
        } else {
            BASIS_OPERATOR
        };
        self.lines.push(format!(
            "removed {class}:{} ({basis})",
            escape_untrusted(key)
        ));
        self.actions.push(Action::Remove {
            class,
            key: key.to_string(),
            basis,
        });
    }
}

/// The changes that make a known item look like different hardware: a USB device whose
/// interfaces differ (the `usb_identity_mismatch` case), or any change of the DMI item.
fn identity_changed(old: &DeviceItem, new: &DeviceItem) -> bool {
    old != new
        && match new.class {
            DeviceClass::Usb => old.attr(attr::INTERFACES) != new.attr(attr::INTERFACES),
            DeviceClass::Dmi => true,
            _ => false,
        }
}

fn describe_load_error(e: &LoadError) -> String {
    match e {
        LoadError::Io(e) => format!("cannot read it: {e}"),
        LoadError::Parse(e) => format!("it does not parse ({e})"),
    }
}

fn modify(
    opts: &Options,
    path: &Path,
    env: &mut Env,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let reason = opts.reason.clone().unwrap_or_default();
    // The lock (on the baseline's directory, which the atomic rename leaves in place) is held
    // until the new baseline is written.
    let locked = match open_locked(path, env.owner_uid, "the baseline", true) {
        Ok(l) => l,
        Err(e) => {
            let _ = writeln!(err, "eyelidd hardware: refusing {}: {e}", path.display());
            return 1;
        }
    };
    let ann = |basis: &str| Annotation {
        changed: env.now.clone(),
        by: env.by.clone(),
        basis: basis.to_string(),
        reason: reason.clone(),
    };

    let Some(content) = locked.content.as_deref() else {
        // No baseline yet: only `accept --all` may create it.
        if opts.cmd != Cmd::Accept || !opts.all {
            let _ = writeln!(
                err,
                "eyelidd hardware: {} does not exist; create it with `eyelidd hardware accept --all`",
                path.display()
            );
            return 1;
        }
        let annotation = ann(BASIS_INSTALL);
        if !annotation.is_valid() {
            let _ = writeln!(
                err,
                "eyelidd hardware: cannot annotate: invalid user name or reason; nothing written"
            );
            return 1;
        }
        let inventory: Vec<(DeviceClass, Vec<DeviceItem>)> = opts
            .selected()
            .into_iter()
            .map(|c| (c, scan(env, c)))
            .collect();
        let baseline = Baseline::from_inventory(&inventory, annotation);
        if let Err(e) = atomic_write(path, baseline.render().as_bytes(), 0o644) {
            let _ = writeln!(
                err,
                "eyelidd hardware: cannot write {}: {e}",
                path.display()
            );
            return 1;
        }
        for (class, items) in &inventory {
            let _ = writeln!(
                out,
                "accepted {class}: {} items ({BASIS_INSTALL})",
                items.len()
            );
        }
        let _ = writeln!(out, "created {}", path.display());
        return reload(opts, env, out, err);
    };

    if content.len() as u64 > MAX_FILE_BYTES {
        let _ = writeln!(
            err,
            "eyelidd hardware: refusing {}: larger than {MAX_FILE_BYTES} bytes",
            path.display()
        );
        return 1;
    }
    let mut baseline = match Baseline::parse(content) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(
                err,
                "eyelidd hardware: refusing {}: {}; fix or restore it first, it is never modified",
                path.display(),
                describe_load_error(&LoadError::Parse(e))
            );
            return 1;
        }
    };

    let plan = match opts.cmd {
        Cmd::Remove => plan_remove(opts, &baseline, err),
        _ if opts.all => plan_accept_all(opts, &baseline, env, err),
        _ => plan_accept_ids(opts, &baseline, env, err),
    };
    if plan.refused > 0 {
        let _ = writeln!(err, "eyelidd hardware: nothing written");
        return 1;
    }
    if plan.actions.is_empty() {
        let _ = writeln!(out, "nothing to change");
        return 0;
    }

    let mut forced = false;
    for action in &plan.actions {
        let (annotation, label) = match action {
            Action::Accept { item, basis } => (ann(basis), id_of(item)),
            Action::Remove { class, key, basis } => {
                (ann(basis), format!("{class}:{}", escape_untrusted(key)))
            }
        };
        if !annotation.is_valid() {
            let _ = writeln!(
                err,
                "eyelidd hardware: cannot annotate {label}: invalid user name, basis or reason; nothing written"
            );
            return 1;
        }
        match action {
            Action::Accept { item, basis } => {
                forced |= *basis == BASIS_FORCED;
                baseline.accept(item.clone(), annotation);
            }
            Action::Remove { class, key, basis } => {
                forced |= *basis == BASIS_FORCED;
                baseline.remove(*class, key, annotation);
            }
        }
    }
    if forced {
        let _ = writeln!(
            err,
            "eyelidd hardware: warning: --force accepted changed identities; this will raise a critical hardware_baseline_change alert"
        );
    }
    if let Err(e) = write_with_prev(path, content, locked.mode, &baseline.render()) {
        let _ = writeln!(
            err,
            "eyelidd hardware: cannot write {}: {e}",
            path.display()
        );
        return 1;
    }
    for l in &plan.lines {
        let _ = writeln!(out, "{l}");
    }
    reload(opts, env, out, err)
}

fn reload(opts: &Options, env: &mut Env, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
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
                "eyelidd hardware: baseline written but reloading eyelidd failed: {why}"
            );
            1
        }
    }
}

fn plan_accept_ids(opts: &Options, baseline: &Baseline, env: &Env, err: &mut dyn Write) -> Plan {
    let mut plan = Plan::default();
    let mut live: Vec<Option<Vec<DeviceItem>>> = vec![None; DeviceClass::ALL.len()];
    let mut seen: Vec<&(DeviceClass, String)> = Vec::new();
    for id in &opts.ids {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let (class, key) = id;
        let items = live[*class as usize].get_or_insert_with(|| scan(env, *class));
        let label = format!("{class}:{}", escape_untrusted(key));
        let Some(new) = items.iter().find(|i| i.key == *key) else {
            plan.refuse(err, &label, "not present on this host now");
            continue;
        };
        let old = baseline.get(*class, key);
        if old == Some(new) {
            plan.lines.push(format!("unchanged {label}"));
            continue;
        }
        plan.accept(
            opts,
            err,
            old,
            baseline.tombstone(*class, key).is_some(),
            new,
        );
    }
    plan
}

fn plan_accept_all(opts: &Options, baseline: &Baseline, env: &Env, err: &mut dyn Write) -> Plan {
    let mut plan = Plan::default();
    for d in differences(opts, baseline, env) {
        match &d {
            ItemDiff::Added(new) => plan.accept(
                opts,
                err,
                None,
                baseline.tombstone(new.class, &new.key).is_some(),
                new,
            ),
            ItemDiff::Changed { old, new } => plan.accept(opts, err, Some(old), false, new),
            ItemDiff::Removed(old) => plan.remove(opts, err, old.class, &old.key),
        }
    }
    plan
}

fn plan_remove(opts: &Options, baseline: &Baseline, err: &mut dyn Write) -> Plan {
    let mut plan = Plan::default();
    let mut seen: Vec<&(DeviceClass, String)> = Vec::new();
    for id in &opts.ids {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        let (class, key) = id;
        if baseline.get(*class, key).is_none() {
            plan.refuse(
                err,
                &format!("{class}:{}", escape_untrusted(key)),
                "not in the baseline",
            );
            continue;
        }
        plan.remove(opts, err, *class, key);
    }
    plan
}

#[cfg(test)]
mod tests;
