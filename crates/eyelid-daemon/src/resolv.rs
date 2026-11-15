//! `/etc/resolv.conf` enforcement: pure rendering helpers plus [`GuardCore`], the file-touching
//! state machine run by the resolver guard process (see `resolv_guard`).
//!
//! Policy ("strict"): the file must name exactly one nameserver, the daemon's own listener.
//! Every other line (`search`, `domain`, `options`, comments) is kept. Nameservers that another
//! program wrote are not discarded silently: they are reported (so the change is auditable) and
//! remembered, so that on shutdown the most recent set is put back.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Marker line placed above the nameserver the daemon manages (same text as `install.sh`).
pub const MARKER: &str = "# eyelid-managed: route DNS through eyelidd";

/// Longest address list carried in a [`Report`].
const MAX_REPORTED: usize = 8;

/// Largest `resolv.conf` read; anything beyond is ignored.
const MAX_FILE_BYTES: u64 = 64 * 1024;

fn is_nameserver_line(line: &str) -> bool {
    let t = line.trim();
    !(t.starts_with('#') || t.starts_with(';')) && t.split_whitespace().next() == Some("nameserver")
}

/// Address of a `nameserver` line, if the line is one and carries an address.
fn nameserver_of(line: &str) -> Option<&str> {
    if !is_nameserver_line(line) {
        return None;
    }
    line.split_whitespace().nth(1)
}

/// Nameserver addresses in file order (comments ignored, IPv6 scope ids kept verbatim).
pub fn parse_nameservers(content: &str) -> Vec<String> {
    content.lines().filter_map(nameserver_of).map(str::to_owned).collect()
}

/// Start of the comment that keeps a replaced nameserver line in the file. The full form is
/// `# eyelid-replaced <generation>: <original line>`; glibc ignores it, but the original
/// survives for an operator or a restarted guard.
const REPLACED_TAG: &str = "# eyelid-replaced";

/// Most replaced-nameserver comments kept in one file (oldest dropped first).
const MAX_REPLACED_KEPT: usize = 16;

/// `(generation, original line)` of a replaced-nameserver comment.
fn replaced_entry(line: &str) -> Option<(u32, &str)> {
    let rest = line.trim().strip_prefix(REPLACED_TAG)?;
    let (generation, original) = rest.split_once(':')?;
    Some((generation.trim().parse().ok()?, original.trim()))
}

/// Nameservers kept as comments by the most recent enforcement that replaced any, in file
/// order. After a guard crash these are what to put back.
pub fn parse_replaced(content: &str) -> Vec<String> {
    let entries: Vec<(u32, &str)> = content.lines().filter_map(replaced_entry).collect();
    let Some(latest) = entries.iter().map(|e| e.0).max() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for (_, original) in entries.into_iter().filter(|e| e.0 == latest) {
        if let Some(ns) = nameserver_of(original) {
            if !out.iter().any(|o| o == ns) {
                out.push(ns.to_owned());
            }
        }
    }
    out
}

/// Every line that is neither a nameserver line nor our marker, verbatim.
fn preserved_lines(content: &str) -> impl Iterator<Item = &str> {
    content.lines().filter(|l| !is_nameserver_line(l) && l.trim() != MARKER)
}

/// `content` with its nameservers replaced by the single nameserver `ours` (marked).
///
/// The nameserver lines that were there are not discarded: each is kept as a
/// `# eyelid-replaced <generation>: ...` comment (newest generation first, at most
/// [`MAX_REPLACED_KEPT`] in total, no new generation when it would repeat the latest one).
pub fn render_enforced(content: &str, ours: &str) -> String {
    let kept: Vec<&str> = preserved_lines(content).collect();
    let existing: Vec<(u32, &str)> = kept.iter().filter_map(|l| replaced_entry(l)).collect();
    let latest_gen = existing.iter().map(|e| e.0).max().unwrap_or(0);
    let latest_texts: Vec<&str> = existing.iter().filter(|e| e.0 == latest_gen).map(|e| e.1).collect();

    let mut new_texts: Vec<&str> = Vec::new();
    for line in content.lines().filter(|l| is_nameserver_line(l)) {
        let text = line.trim();
        if nameserver_of(text) == Some(ours) || new_texts.contains(&text) {
            continue; // our own line is simply dropped
        }
        new_texts.push(text);
    }
    let add_group = !new_texts.is_empty() && new_texts != latest_texts;

    let mut out = format!("{MARKER}\nnameserver {ours}\n");
    if add_group {
        for text in &new_texts {
            out.push_str(&format!("{REPLACED_TAG} {}: {text}\n", latest_gen + 1));
        }
    }
    let total = existing.len() + if add_group { new_texts.len() } else { 0 };
    let keep_existing = existing.len().saturating_sub(total.saturating_sub(MAX_REPLACED_KEPT));
    let mut seen = 0;
    for line in kept {
        if replaced_entry(line).is_some() {
            seen += 1;
            if seen > keep_existing {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `content` with its nameservers replaced by `restore` (no marker, no replaced-nameserver
/// comments), for shutdown.
pub fn render_restored(content: &str, restore: &[String]) -> String {
    let mut out = String::new();
    for ns in restore {
        out.push_str("nameserver ");
        out.push_str(ns);
        out.push('\n');
    }
    for line in preserved_lines(content).filter(|l| replaced_entry(l).is_none()) {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// What the guard did (or failed to do) about the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// First takeover: the file did not point at the daemon and now does.
    Enforced,
    /// Another program changed the nameservers; they were captured and replaced again.
    Reverted,
    /// Shutdown: the last captured nameservers were put back.
    Restored,
    /// The file could not be read or written (or is a symlink and was left alone).
    Failed,
    /// The file keeps being rewritten by another program.
    Contested,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforced => "enforced",
            Self::Reverted => "reverted",
            Self::Restored => "restored",
            Self::Failed => "failed",
            Self::Contested => "contested",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "enforced" => Self::Enforced,
            "reverted" => Self::Reverted,
            "restored" => Self::Restored,
            "failed" => Self::Failed,
            "contested" => Self::Contested,
            _ => return None,
        })
    }
}

/// One audit record about `resolv.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub action: Action,
    /// Nameservers found in the file when the guard looked.
    pub found: Vec<String>,
    /// Nameservers the guard wrote (empty for `Failed` and `Contested`).
    pub wrote: Vec<String>,
    pub error: Option<String>,
    pub timestamp_ns: u64,
}

impl Report {
    pub fn new(action: Action, mut found: Vec<String>, mut wrote: Vec<String>, error: Option<String>) -> Self {
        found.truncate(MAX_REPORTED);
        wrote.truncate(MAX_REPORTED);
        Self { action, found, wrote, error, timestamp_ns: eyelid_common::util::now_epoch_ns() }
    }

    /// Wire and log form: the unnested `resolver_change` record.
    pub fn to_json(&self) -> String {
        let mut v = serde_json::json!({
            "event_type": "resolver_change",
            "timestamp_ns": self.timestamp_ns,
            "action": self.action.as_str(),
            "found": self.found,
            "wrote": self.wrote,
        });
        if let (Some(err), Some(obj)) = (&self.error, v.as_object_mut()) {
            obj.insert("error".to_string(), serde_json::Value::String(err.clone()));
        }
        v.to_string()
    }

    pub fn from_json(bytes: &[u8]) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let list = |key: &str| -> Option<Vec<String>> {
            v.get(key)?.as_array()?.iter().map(|x| x.as_str().map(str::to_owned)).collect()
        };
        Some(Self {
            action: Action::parse(v.get("action")?.as_str()?)?,
            found: list("found")?,
            wrote: list("wrote")?,
            error: v.get("error").and_then(|e| e.as_str()).map(str::to_owned),
            timestamp_ns: v.get("timestamp_ns")?.as_u64()?,
        })
    }

    /// Human-readable line for ANSI output and the daemon's stderr.
    pub fn summary(&self) -> String {
        match self.action {
            Action::Failed | Action::Contested => format!(
                "resolv.conf {}: {}",
                self.action.as_str(),
                self.error.as_deref().unwrap_or("unknown error")
            ),
            _ => format!(
                "resolv.conf {}: found [{}] wrote [{}]",
                self.action.as_str(),
                self.found.join(", "),
                self.wrote.join(", ")
            ),
        }
    }
}

fn read_nofollow(path: &Path) -> io::Result<String> {
    let f = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let mut buf = Vec::new();
    f.take(MAX_FILE_BYTES).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn write_in_place(path: &Path, content: &str) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o644)
        .open(path)?;
    f.write_all(content.as_bytes())?;
    f.sync_all()
}

/// Replaces `path` atomically (temp file in the same directory, owner and mode copied from the
/// existing file, then `rename`). If the rename is refused (the file is a bind mount or the
/// directory is read-only for renames) it falls back to rewriting the file in place.
fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let tmp = dir.join(format!(".{}.eyelid.{}", name.to_string_lossy(), std::process::id()));
    let existing = fs::symlink_metadata(path).ok();

    let _ = fs::remove_file(&tmp);
    let staged = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o644)
            .open(&tmp)?;
        f.write_all(content.as_bytes())?;
        if let Some(m) = &existing {
            f.set_permissions(fs::Permissions::from_mode(m.mode() & 0o7777))?;
            let _ = fchown(&f, Some(m.uid()), Some(m.gid()));
        }
        f.sync_all()
    })();
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            let _ = fs::remove_file(&tmp);
            write_in_place(path, content).map_err(|e| {
                io::Error::new(e.kind(), format!("rename failed ({rename_err}); in-place write failed ({e})"))
            })
        }
    }
}

/// The guard's decision logic over one file. Holds no descriptors, so it can be driven by a test
/// or by the guard process loop alike.
pub struct GuardCore {
    path: PathBuf,
    ours: String,
    /// Latest nameservers another program set, put back on [`restore`](Self::restore).
    restore_to: Vec<String>,
    /// True once the file has been seen pointing at us, so later fixes count as reverts.
    seen_enforced: bool,
    /// Last failure text already reported, so an unchanged failure is not repeated.
    last_error: Option<String>,
}

impl GuardCore {
    pub fn new(path: PathBuf, ours: String) -> Self {
        Self { path, ours, restore_to: Vec::new(), seen_enforced: false, last_error: None }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn fail(&mut self, found: Vec<String>, msg: String) -> Option<Report> {
        if self.last_error.as_deref() == Some(msg.as_str()) {
            return None;
        }
        self.last_error = Some(msg.clone());
        Some(Report::new(Action::Failed, found, Vec::new(), Some(msg)))
    }

    fn read(&mut self) -> Result<String, Option<Report>> {
        match read_nofollow(&self.path) {
            Ok(c) => Ok(c),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(self.fail(
                Vec::new(),
                format!("{} is a symlink (managed elsewhere); left untouched", self.path.display()),
            )),
            Err(e) => Err(self.fail(Vec::new(), format!("cannot read {}: {e}", self.path.display()))),
        }
    }

    /// Looks at the file and fixes it if needed. `None`: already compliant, or an unchanged
    /// failure that was reported before.
    pub fn check(&mut self) -> Option<Report> {
        let content = match self.read() {
            Ok(c) => c,
            Err(report) => return report,
        };
        let found = parse_nameservers(&content);
        // A guard that crashed left the originals behind as comments: pick them up again.
        if self.restore_to.is_empty() {
            self.restore_to = parse_replaced(&content);
        }
        if found.len() == 1 && found[0] == self.ours {
            self.seen_enforced = true;
            self.last_error = None;
            return None;
        }

        let captured: Vec<String> = found.iter().filter(|n| **n != self.ours).cloned().collect();
        if !captured.is_empty() {
            self.restore_to = captured;
        }
        let action = if self.seen_enforced { Action::Reverted } else { Action::Enforced };
        match write_atomic(&self.path, &render_enforced(&content, &self.ours)) {
            Ok(()) => {
                self.seen_enforced = true;
                self.last_error = None;
                Some(Report::new(action, found, vec![self.ours.clone()], None))
            }
            Err(e) => self.fail(found, format!("cannot write {}: {e}", self.path.display())),
        }
    }

    /// Puts the last captured nameservers back in place of ours. `None` when there is nothing
    /// to restore (the file never named another nameserver) or it is already restored.
    pub fn restore(&mut self) -> Option<Report> {
        if self.restore_to.is_empty() {
            return None;
        }
        let content = match self.read() {
            Ok(c) => c,
            Err(report) => return report,
        };
        let found = parse_nameservers(&content);
        if found == self.restore_to {
            return None;
        }
        match write_atomic(&self.path, &render_restored(&content, &self.restore_to)) {
            Ok(()) => Some(Report::new(Action::Restored, found, self.restore_to.clone(), None)),
            Err(e) => self.fail(found, format!("cannot restore {}: {e}", self.path.display())),
        }
    }
}

/// Window over which repeated rewrites count as a fight with another program.
const CONTEST_WINDOW: Duration = Duration::from_secs(10);
/// Enforcements within [`CONTEST_WINDOW`] that raise a `contested` report.
const CONTEST_THRESHOLD: usize = 5;

/// Detects another program that keeps rewriting the file, so one `contested` report is raised
/// per window instead of one noisy report per rewrite.
#[derive(Default)]
pub struct ContestTracker {
    events: VecDeque<Instant>,
    reported_at: Option<Instant>,
}

impl ContestTracker {
    /// Records an enforcement at `now`; true when a `contested` report should be raised.
    pub fn record(&mut self, now: Instant) -> bool {
        self.events.push_back(now);
        while self.events.front().is_some_and(|t| now.duration_since(*t) > CONTEST_WINDOW) {
            self.events.pop_front();
        }
        let due = self.reported_at.map_or(true, |r| now.duration_since(r) >= CONTEST_WINDOW);
        if self.events.len() >= CONTEST_THRESHOLD && due {
            self.reported_at = Some(now);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OURS: &str = "127.0.0.1";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let p = crate::test_support::unique_temp_path(prefix, "");
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn file(&self) -> PathBuf {
            self.0.join("resolv.conf")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn core(dir: &TempDir) -> GuardCore {
        GuardCore::new(dir.file(), OURS.to_string())
    }

    #[test]
    fn test_parse_nameservers_ignores_comments_and_keeps_scope_ids() {
        let text = "# nameserver 9.9.9.9\n; nameserver 8.8.8.8\nnameserver 1.1.1.1\n\tnameserver   fe80::1%eth0  # trailing\nnameserver\nsearch lab\nnameservers 4.4.4.4\n";
        assert_eq!(parse_nameservers(text), vec!["1.1.1.1", "fe80::1%eth0"]);
    }

    #[test]
    fn test_render_enforced_keeps_other_lines_and_is_idempotent() {
        let text = "# generated by dhcpcd\ndomain home\nnameserver 100.64.0.23\nnameserver 9.9.9.9\nsearch lab.example\noptions edns0\n";
        let out = render_enforced(text, OURS);
        assert_eq!(
            out,
            format!("{MARKER}\nnameserver 127.0.0.1\n# eyelid-replaced 1: nameserver 100.64.0.23\n# eyelid-replaced 1: nameserver 9.9.9.9\n# generated by dhcpcd\ndomain home\nsearch lab.example\noptions edns0\n")
        );
        assert_eq!(parse_nameservers(&out), vec![OURS], "commented entries are not active nameservers");
        assert_eq!(render_enforced(&out, OURS), out, "re-rendering must not stack markers or comments");
        assert_eq!(render_enforced("", OURS), format!("{MARKER}\nnameserver 127.0.0.1\n"));
        // Our own line is dropped, not commented.
        assert_eq!(
            render_enforced("nameserver 127.0.0.1\n", OURS),
            format!("{MARKER}\nnameserver 127.0.0.1\n")
        );
    }

    #[test]
    fn test_render_restored_replaces_ours_and_drops_marker_and_comments() {
        let managed = render_enforced("domain home\nnameserver 100.64.0.23\n", OURS);
        assert!(managed.contains(REPLACED_TAG));
        let out = render_restored(&managed, &["100.64.0.23".to_string()]);
        assert_eq!(out, "nameserver 100.64.0.23\ndomain home\n");
    }

    #[test]
    fn test_check_takes_over_then_reverts_foreign_changes() {
        let dir = TempDir::new("resolv_takeover");
        fs::write(dir.file(), "nameserver 100.64.0.23\ndomain home\n").unwrap();
        fs::set_permissions(dir.file(), fs::Permissions::from_mode(0o640)).unwrap();
        let mut g = core(&dir);

        let r = g.check().expect("first takeover");
        assert_eq!(r.action, Action::Enforced);
        assert_eq!(r.found, vec!["100.64.0.23"]);
        assert_eq!(r.wrote, vec![OURS]);
        let now = fs::read_to_string(dir.file()).unwrap();
        assert_eq!(now, render_enforced("nameserver 100.64.0.23\ndomain home\n", OURS));
        assert!(now.contains("# eyelid-replaced 1: nameserver 100.64.0.23"), "the old entry is kept as a comment");
        assert_eq!(fs::metadata(dir.file()).unwrap().mode() & 0o777, 0o640, "mode preserved");
        assert!(g.check().is_none(), "compliant file needs no action");

        // Another program (DHCP, VPN, ...) rewrites it.
        fs::write(dir.file(), "nameserver 10.8.0.1\nnameserver 10.8.0.2\nsearch vpn\n").unwrap();
        let r = g.check().expect("revert");
        assert_eq!(r.action, Action::Reverted);
        assert_eq!(r.found, vec!["10.8.0.1", "10.8.0.2"], "what the other program set is reported");
        assert_eq!(parse_nameservers(&fs::read_to_string(dir.file()).unwrap()), vec![OURS]);
        assert!(fs::read_to_string(dir.file()).unwrap().contains("search vpn"));
        assert!(g.check().is_none());
    }

    #[test]
    fn test_replaced_nameservers_are_commented_in_generations_without_duplicates() {
        let first = render_enforced("nameserver 10.0.0.1\n", OURS);
        assert_eq!(first, format!("{MARKER}\nnameserver {OURS}\n# eyelid-replaced 1: nameserver 10.0.0.1\n"));
        assert_eq!(parse_replaced(&first), vec!["10.0.0.1"]);

        // A second program sets a different nameserver: it becomes generation 2, newest first.
        let second = render_enforced(&format!("{first}nameserver 10.0.0.2\n"), OURS);
        assert_eq!(
            second,
            format!("{MARKER}\nnameserver {OURS}\n# eyelid-replaced 2: nameserver 10.0.0.2\n# eyelid-replaced 1: nameserver 10.0.0.1\n")
        );
        assert_eq!(parse_replaced(&second), vec!["10.0.0.2"], "recovery uses the newest generation only");

        // The same program re-asserting the same nameserver does not pile up history.
        let third = render_enforced(&format!("{second}nameserver 10.0.0.2\n"), OURS);
        assert_eq!(third, second);
    }

    #[test]
    fn test_replaced_comment_history_is_capped_and_keeps_the_newest() {
        let mut content = String::new();
        for i in 0..(MAX_REPLACED_KEPT + 4) {
            content = render_enforced(&format!("{content}nameserver 10.0.0.{i}\n"), OURS);
        }
        let kept: Vec<&str> = content.lines().filter(|l| l.starts_with(REPLACED_TAG)).collect();
        assert_eq!(kept.len(), MAX_REPLACED_KEPT);
        assert!(content.contains(&format!("nameserver 10.0.0.{}", MAX_REPLACED_KEPT + 3)), "newest kept");
        assert!(!content.contains("nameserver 10.0.0.0\n"), "oldest dropped");
    }

    #[test]
    fn test_guard_that_lost_its_memory_recovers_the_originals_from_the_file() {
        let dir = TempDir::new("resolv_recover");
        fs::write(dir.file(), "nameserver 100.64.0.23\ndomain home\n").unwrap();
        let mut first = core(&dir);
        first.check().expect("takeover");
        assert!(fs::read_to_string(dir.file()).unwrap().contains("# eyelid-replaced 1: nameserver 100.64.0.23"));
        drop(first); // the guard crashed: nothing in memory

        let mut second = core(&dir);
        assert!(second.check().is_none(), "file already points at us");
        let r = second.restore().expect("originals recovered from the comments");
        assert_eq!(r.action, Action::Restored);
        assert_eq!(r.wrote, vec!["100.64.0.23"]);
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), "nameserver 100.64.0.23\ndomain home\n");
    }

    #[test]
    fn test_check_handles_ours_plus_others_and_missing_or_empty_file() {
        let dir = TempDir::new("resolv_shapes");
        let mut g = core(&dir);

        // Missing file: created with only our nameserver.
        let r = g.check().expect("create");
        assert_eq!(r.action, Action::Enforced);
        assert!(r.found.is_empty());
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), format!("{MARKER}\nnameserver {OURS}\n"));

        // install.sh style "ours first, then the originals": strict mode removes the rest.
        fs::write(dir.file(), format!("{MARKER}\nnameserver {OURS}\nnameserver 100.64.0.23\n")).unwrap();
        let r = g.check().expect("strict fix");
        assert_eq!(r.action, Action::Reverted);
        assert_eq!(r.found, vec![OURS, "100.64.0.23"]);
        assert_eq!(parse_nameservers(&fs::read_to_string(dir.file()).unwrap()), vec![OURS]);

        // Emptied file.
        fs::write(dir.file(), "").unwrap();
        assert_eq!(g.check().expect("refill").action, Action::Reverted);
    }

    #[test]
    fn test_restore_puts_back_the_latest_captured_nameservers() {
        let dir = TempDir::new("resolv_restore");
        fs::write(dir.file(), "nameserver 100.64.0.23\ndomain home\n").unwrap();
        let mut g = core(&dir);
        g.check().unwrap();
        fs::write(dir.file(), "nameserver 192.168.50.1\ndomain home\n").unwrap(); // DHCP renewal
        g.check().unwrap();

        let r = g.restore().expect("restore");
        assert_eq!(r.action, Action::Restored);
        assert_eq!(r.wrote, vec!["192.168.50.1"]);
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), "nameserver 192.168.50.1\ndomain home\n");
        assert!(g.restore().is_none(), "already restored");
    }

    #[test]
    fn test_restore_without_anything_captured_leaves_the_file_alone() {
        let dir = TempDir::new("resolv_norestore");
        let managed = render_enforced("", OURS);
        fs::write(dir.file(), &managed).unwrap();
        let mut g = core(&dir);
        assert!(g.check().is_none());
        assert!(g.restore().is_none());
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), managed);
    }

    #[test]
    fn test_symlinked_resolv_conf_is_never_touched_and_reported_once() {
        let dir = TempDir::new("resolv_symlink");
        let target = dir.0.join("stub-resolv.conf");
        fs::write(&target, "nameserver 127.0.0.53\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.file()).unwrap();
        let mut g = core(&dir);

        let r = g.check().expect("symlink is a failure");
        assert_eq!(r.action, Action::Failed);
        assert!(r.error.unwrap().contains("symlink"));
        assert!(g.check().is_none(), "unchanged failure is not repeated");
        assert_eq!(fs::read_to_string(&target).unwrap(), "nameserver 127.0.0.53\n");
        assert!(g.restore().is_none());
    }

    #[test]
    fn test_write_failure_is_reported_once_and_recovers() {
        if unsafe { libc::geteuid() } == 0 {
            return; // root ignores directory permissions
        }
        let dir = TempDir::new("resolv_readonly");
        fs::write(dir.file(), "nameserver 100.64.0.23\n").unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(dir.file(), fs::Permissions::from_mode(0o444)).unwrap();
        let mut g = core(&dir);

        let r = g.check().expect("write must fail");
        assert_eq!(r.action, Action::Failed);
        assert_eq!(r.found, vec!["100.64.0.23"]);
        assert!(g.check().is_none(), "same failure is not repeated");
        assert_eq!(fs::read_to_string(dir.file()).unwrap(), "nameserver 100.64.0.23\n");

        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(g.check().expect("recovered").action, Action::Enforced);
    }

    #[test]
    fn test_atomic_write_leaves_no_temp_files() {
        let dir = TempDir::new("resolv_tmp");
        fs::write(dir.file(), "nameserver 1.1.1.1\n").unwrap();
        core(&dir).check().unwrap();
        let names: Vec<_> = fs::read_dir(&dir.0).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("resolv.conf")]);
    }

    #[test]
    fn test_report_json_roundtrip_and_shape() {
        let r = Report::new(Action::Failed, vec!["1.1.1.1".into()], vec![], Some("boom".into()));
        let v: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
        assert_eq!(v["event_type"], "resolver_change");
        assert_eq!(v["action"], "failed");
        assert_eq!(v["error"], "boom");
        assert_eq!(Report::from_json(r.to_json().as_bytes()), Some(r));

        let ok = Report::new(Action::Reverted, vec!["a".into()], vec!["b".into()], None);
        assert!(serde_json::from_str::<serde_json::Value>(&ok.to_json()).unwrap().get("error").is_none());
        assert_eq!(Report::from_json(b"{\"action\":\"bogus\"}"), None);
        assert_eq!(Report::from_json(b"not json"), None);
    }

    #[test]
    fn test_report_lists_are_capped() {
        let many: Vec<String> = (0..20).map(|i| format!("10.0.0.{i}")).collect();
        let r = Report::new(Action::Reverted, many.clone(), many, None);
        assert_eq!(r.found.len(), MAX_REPORTED);
        assert_eq!(r.wrote.len(), MAX_REPORTED);
    }

    #[test]
    fn test_contest_tracker_reports_once_per_window() {
        let t0 = Instant::now();
        let mut c = ContestTracker::default();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        for i in 0..CONTEST_THRESHOLD - 1 {
            assert!(!c.record(at(i as u64 * 100)), "below the threshold");
        }
        assert!(c.record(at(500)), "threshold reached");
        assert!(!c.record(at(600)), "already reported in this window");
        assert!(!c.record(at(9_000)));
        // A quiet period empties the window; a fresh burst reports again.
        let later = Duration::from_secs(30);
        for i in 0..CONTEST_THRESHOLD - 1 {
            assert!(!c.record(t0 + later + Duration::from_millis(i as u64)));
        }
        assert!(c.record(t0 + later + Duration::from_millis(10)));
    }
}
