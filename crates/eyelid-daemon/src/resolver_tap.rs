//! Resolver writer tap (ARCHITECTURE.md section 3): a `fanotify` watch that says which process
//! wrote the resolver files, for `dns_resolver_change`.
//!
//! It is a second group like the log tap's ([`log_tap::Group`]): class `NOTIF`, report mode
//! `DFID_NAME`, one inode mark per directory that holds a watched entry. The entries are every
//! `resolv_conf` file and every symlink target along its chain
//! (`/etc/resolv.conf` -> `/run/systemd/resolve/stub-resolv.conf` marks `/etc` and
//! `/run/systemd/resolve`). An event is kept when its entry name is one of the watched names;
//! the pid of the acting process becomes a [`WriterRecord`] with its lineage, resolved while the
//! process (or its exec record in [`Lineage`]) still exists.
//!
//! The paths are resolved again, and marked again, when something on them changes: every path
//! also has anchors, the `(directory, name)` pairs of its existing components that are symlinks
//! or the file itself, and of the first component that does not exist yet ([`path_anchors`]).
//! A create, move or delete of an anchor name, a marked directory that is deleted or moved, a
//! queue overflow, or a different `resolv_conf` list after a `SIGHUP` reload ([`Sink::files`])
//! asks for it, at most once per [`REMARK_EVERY`]. Marks are per inode and `fanotify_init` is
//! not available any more after the privilege drop, so the group stays: marks are only added
//! (idempotent; the kernel drops those of deleted directories).
//!
//! `fanotify_init` needs `CAP_SYS_ADMIN`, so [`ResolverTap::open`] runs from `Coordinator::new`
//! while the daemon is still root. The tap is best-effort: without it the writer is unknown.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use eyelid_telemetry::lineage::{self, Lineage, ProcLookup};
use eyelid_telemetry::resolver_writers::{WriterQueue, WriterRecord};

use crate::log_tap::{self, Group, RawEvent, POLL_TIMEOUT_MS};

/// Events the tap subscribes to: an entry written, replaced, removed or re-linked.
const EVENT_BITS: u64 = libc::FAN_CLOSE_WRITE
    | libc::FAN_MOVED_TO
    | libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_MOVED_FROM
    | libc::FAN_ATTRIB;

/// Events that create, remove or move a directory entry: the ones that change what a path means.
const STRUCTURE_BITS: u64 =
    libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_FROM | libc::FAN_MOVED_TO;

/// A marked directory that is deleted or moved away.
const SELF_BITS: u64 = libc::FAN_DELETE_SELF | libc::FAN_MOVE_SELF;

/// `FAN_EVENT_ON_CHILD`: a directory mark sees nothing of the files inside without it.
/// `FAN_ONDIR`: the next path component is usually a directory, whose creation is reported only
/// with it (as are the directory's own `*_SELF` events).
const MARK_MASK: u64 = EVENT_BITS | SELF_BITS | libc::FAN_EVENT_ON_CHILD | libc::FAN_ONDIR;

/// At most one re-resolve and re-mark per this long; events in between are coalesced.
pub const REMARK_EVERY: Duration = Duration::from_secs(1);

/// Longest symlink chain followed per file.
const MAX_LINKS: usize = 16;

/// The same writer touching the same entry again within this long is one record.
const REPEAT_WINDOW: Duration = Duration::from_secs(1);

/// The watched `(directory, entry name)` pairs: each file and each symlink target along its
/// chain. A target that does not exist yet is still watched (its creation is a write).
pub fn chain_entries(files: &[PathBuf]) -> Vec<(PathBuf, String)> {
    let mut entries: Vec<(PathBuf, String)> = Vec::new();
    for file in files {
        let mut cur = file.clone();
        for _ in 0..MAX_LINKS {
            let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) else {
                break;
            };
            let entry = (parent.to_path_buf(), name.to_string_lossy().into_owned());
            if !entries.contains(&entry) {
                entries.push(entry);
            }
            let Ok(target) = std::fs::read_link(&cur) else {
                break;
            };
            cur = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
        }
    }
    entries
}

/// The `(directory, name)` pairs whose change means the paths of `files` resolve differently:
/// walking each path from its root, every symlink component (its directory and name; the walk
/// continues in the link target, `..` and relative targets included), the first component that
/// does not exist (so the directory created later is seen), and the final component when it
/// exists (replaced by a rename, or by a link). Directories are physical: no symlink is left in
/// them.
pub fn path_anchors(files: &[PathBuf]) -> Vec<(PathBuf, String)> {
    enum Step {
        Root,
        Cur,
        Parent,
        Name(OsString),
    }
    fn steps(path: &Path) -> VecDeque<Step> {
        use std::path::Component;
        path.components()
            .map(|c| match c {
                Component::RootDir | Component::Prefix(_) => Step::Root,
                Component::CurDir => Step::Cur,
                Component::ParentDir => Step::Parent,
                Component::Normal(n) => Step::Name(n.to_owned()),
            })
            .collect()
    }
    fn push(out: &mut Vec<(PathBuf, String)>, dir: &Path, name: &std::ffi::OsStr) {
        let dir = if dir.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            dir.to_path_buf()
        };
        let anchor = (dir, name.to_string_lossy().into_owned());
        if !out.contains(&anchor) {
            out.push(anchor);
        }
    }
    let mut out = Vec::new();
    for file in files {
        let mut todo = steps(file);
        let mut cur = PathBuf::new();
        let mut links = 0;
        while let Some(step) = todo.pop_front() {
            match step {
                Step::Root => cur = PathBuf::from("/"),
                Step::Cur => {}
                Step::Parent => {
                    cur.pop();
                }
                Step::Name(name) => {
                    let next = cur.join(&name);
                    match std::fs::symlink_metadata(&next) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            push(&mut out, &cur, &name);
                            links += 1;
                            let Some(target) = std::fs::read_link(&next)
                                .ok()
                                .filter(|_| links <= MAX_LINKS)
                            else {
                                break;
                            };
                            for step in steps(&target).into_iter().rev() {
                                todo.push_front(step);
                            }
                        }
                        Ok(_) => {
                            if todo.is_empty() {
                                push(&mut out, &cur, &name);
                            }
                            cur = next;
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            push(&mut out, &cur, &name);
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
    out
}

/// A watched entry: its directory (identity and real path) and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    /// [`log_tap::dir_key`] of the directory.
    pub key: Vec<u8>,
    pub dir: PathBuf,
    pub name: String,
}

/// The path of the watched entry `ev` is about, if it is a write-like event on one: same
/// directory (by file handle) and same name. Overflows and events without an acting process
/// carry nothing to attribute.
pub fn watched_entry(entries: &[Watched], ev: &RawEvent) -> Option<PathBuf> {
    if ev.mask & libc::FAN_Q_OVERFLOW != 0 || ev.mask & EVENT_BITS == 0 || ev.pid <= 0 {
        return None;
    }
    let (name, dir) = (ev.name.as_deref()?, ev.dir.as_deref()?);
    entries
        .iter()
        .find(|w| w.name == name && w.key == dir)
        .map(|w| w.dir.join(&w.name))
}

/// When the paths must be resolved and marked again: set by events that change what a path
/// means and by a different `resolv_conf` list, spent by [`Remark::take_due`].
#[derive(Debug, Default)]
struct Remark {
    pending: bool,
    last: Option<Instant>,
}

impl Remark {
    /// Notes `ev` if it is one that changes a path: a marked directory deleted or moved, a
    /// create, move or delete of an anchor name in its directory, or a queue overflow (events
    /// may have been lost).
    fn observe(&mut self, anchors: &[Watched], ev: &RawEvent) {
        let hit = if ev.mask & libc::FAN_Q_OVERFLOW != 0 || ev.mask & SELF_BITS != 0 {
            true
        } else if ev.mask & STRUCTURE_BITS != 0 {
            match (ev.name.as_deref(), ev.dir.as_deref()) {
                (Some(name), Some(dir)) => anchors.iter().any(|a| a.name == name && a.key == dir),
                _ => false,
            }
        } else {
            false
        };
        self.pending |= hit;
    }

    /// Notes that the configured list is not the one the watch was built for.
    fn files(&mut self, built_for: &[PathBuf], configured: &[PathBuf]) {
        self.pending |= built_for != configured;
    }

    /// True once when a change is pending and the last re-mark is at least
    /// [`REMARK_EVERY`] ago; the change then counts as handled.
    fn take_due(&mut self, now: Instant) -> bool {
        let due = self.pending
            && self
                .last
                .is_none_or(|at| now.saturating_duration_since(at) >= REMARK_EVERY);
        if due {
            self.pending = false;
            self.last = Some(now);
        }
        due
    }
}

/// What is marked for a list of resolver files: the entries whose writers are attributed and
/// the anchors whose changes ask for a re-mark.
#[derive(Debug, Default)]
struct Watch {
    entries: Vec<Watched>,
    anchors: Vec<Watched>,
}

/// Opens `dir` and marks its inode unless `marked` has it; `Ok(None)` when it is not there.
/// The keys marked now go to `now_marked`.
fn mark_dir(
    group: &Group,
    marked: &[Vec<u8>],
    now_marked: &mut Vec<Vec<u8>>,
    dir: &Path,
) -> io::Result<Option<(Vec<u8>, PathBuf)>> {
    let handle = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(dir)
    {
        Ok(h) => h,
        // A directory that is not there has no entries to write.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let key = log_tap::dir_key(handle.as_fd())?;
    if !now_marked.contains(&key) {
        if !marked.contains(&key) {
            group.mark_dir(handle.as_fd(), MARK_MASK)?;
        }
        now_marked.push(key.clone());
    }
    Ok(Some((
        key,
        std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()),
    )))
}

/// Resolves `files` and marks what is not marked yet. `marked` is replaced by the keys of the
/// directories in use now. With `strict` an error on an entry's directory is returned (the
/// startup wants it); otherwise it only drops that directory. Anchor directories are best-effort
/// either way.
fn scan(
    group: &Group,
    marked: &mut Vec<Vec<u8>>,
    files: &[PathBuf],
    strict: bool,
) -> io::Result<Watch> {
    let mut watch = Watch::default();
    let mut now_marked = Vec::new();
    for (dir, name) in chain_entries(files) {
        match mark_dir(group, marked, &mut now_marked, &dir) {
            Ok(Some((key, dir))) => watch.entries.push(Watched { key, dir, name }),
            Ok(None) => {}
            Err(e) if strict => return Err(e),
            Err(_) => {}
        }
    }
    for (dir, name) in path_anchors(files) {
        if let Ok(Some((key, dir))) = mark_dir(group, marked, &mut now_marked, &dir) {
            watch.anchors.push(Watched { key, dir, name });
        }
    }
    *marked = now_marked;
    Ok(watch)
}

/// Why the tap is unavailable, for the startup notice.
pub fn disabled_reason(err: &io::Error) -> String {
    if err.kind() == io::ErrorKind::NotFound {
        return "no directory of the resolver files exists".to_owned();
    }
    log_tap::unavailable_reason(err, Path::new("/")).unwrap_or_else(|| err.to_string())
}

/// After the kernel queue overflowed, "no writer seen" proves nothing for this long.
const OVERFLOW_DISTRUST_NS: u64 = 60_000_000_000;

/// At most one overflow notice per this long.
const OVERFLOW_NOTICE_EVERY: Duration = Duration::from_secs(60);

/// An open `fanotify` group with the directories of the resolver entries marked.
#[derive(Debug)]
pub struct ResolverTap {
    group: Group,
    /// The `resolv_conf` list the watch was built for.
    files: Vec<PathBuf>,
    watch: Watch,
    /// Keys of the directories marked by the last scan.
    marked: Vec<Vec<u8>>,
}

/// Where the tap hands a record on and how it resolves a writer.
pub struct Sink<'a> {
    /// The configured `resolv_conf` list now (it changes on a `SIGHUP` reload).
    pub files: &'a dyn Fn() -> Vec<PathBuf>,
    pub queue: &'a WriterQueue,
    pub lineage: &'a Lineage,
    pub procs: &'a dyn ProcLookup,
    /// Operator notice (`rules` category): the watch lost events or stopped.
    pub notice: &'a dyn Fn(&str),
}

/// What [`ResolverTap::handle`] remembers between batches.
#[derive(Debug, Default)]
struct State {
    /// The previous record's `(pid, entry, time)`, which swallows the burst of events one
    /// rewrite makes.
    last: Option<(u32, PathBuf, Instant)>,
    overflow_notice: Option<Instant>,
}

impl ResolverTap {
    /// `fanotify_init` plus the marks for `files` (see [`scan`]), with raw errors (see
    /// [`disabled_reason`]). A directory that does not exist now is watched through its nearest
    /// existing ancestor. Needs `CAP_SYS_ADMIN`.
    pub fn open(files: &[PathBuf]) -> io::Result<ResolverTap> {
        let group = Group::init()?;
        let mut marked = Vec::new();
        let watch = scan(&group, &mut marked, files, true)?;
        if watch.entries.is_empty() && watch.anchors.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(ResolverTap {
            group,
            files: files.to_vec(),
            watch,
            marked,
        })
    }

    /// Resolves and marks the paths of `files` again.
    fn remark(&mut self, files: Vec<PathBuf>) {
        if let Ok(watch) = scan(&self.group, &mut self.marked, &files, false) {
            self.watch = watch;
        }
        self.files = files;
    }

    /// Turns events into writer records. A kernel queue overflow distrusts the queue for a
    /// while and is noticed, at most once per [`OVERFLOW_NOTICE_EVERY`].
    fn handle(
        entries: &[Watched],
        events: &[RawEvent],
        sink: &Sink<'_>,
        now: Instant,
        now_ns: u64,
        state: &mut State,
    ) {
        for ev in events {
            if ev.mask & libc::FAN_Q_OVERFLOW != 0 {
                sink.queue.distrust_until(now_ns + OVERFLOW_DISTRUST_NS);
                if state
                    .overflow_notice
                    .is_none_or(|at| now.saturating_duration_since(at) >= OVERFLOW_NOTICE_EVERY)
                {
                    state.overflow_notice = Some(now);
                    (sink.notice)(
                        "resolver writer watch lost events (kernel queue overflow): \
                         the writer of resolver changes is not judged for 60 s",
                    );
                }
                continue;
            }
            let Some(path) = watched_entry(entries, ev) else {
                continue;
            };
            let pid = ev.pid as u32;
            if state.last.as_ref().is_some_and(|(p, q, at)| {
                *p == pid && *q == path && now.saturating_duration_since(*at) < REPEAT_WINDOW
            }) {
                continue;
            }
            let steps = lineage::resolve(sink.lineage, sink.procs, pid, now_ns);
            sink.queue.push(WriterRecord {
                timestamp_ns: now_ns,
                pid,
                comm: steps.first().and_then(|s| s.comm.clone()),
                lineage: steps,
                path: path.to_string_lossy().into_owned(),
            });
            state.last = Some((pid, path, now));
        }
    }

    /// Reads events until `shutdown` is set, queueing a record per write and re-marking when a
    /// path changes or the `resolv_conf` list does. `liveness` advances on every pass (at most
    /// [`POLL_TIMEOUT_MS`] apart: nothing here blocks longer). A read error ends the loop with a
    /// notice (the daemon keeps running without the tap). The queue is marked inactive on
    /// return.
    pub fn run(&mut self, shutdown: &AtomicBool, sink: &Sink<'_>, liveness: &AtomicU64) {
        let mut state = State::default();
        let mut remark = Remark::default();
        while !shutdown.load(Ordering::Relaxed) {
            liveness.fetch_add(1, Ordering::Relaxed);
            sink.queue.set_exes_resolvable(sink.procs.exes_available());
            match self.group.poll(POLL_TIMEOUT_MS) {
                Ok(events) => {
                    for ev in &events {
                        remark.observe(&self.watch.anchors, ev);
                    }
                    Self::handle(
                        &self.watch.entries,
                        &events,
                        sink,
                        Instant::now(),
                        eyelid_common::util::now_epoch_ns(),
                        &mut state,
                    );
                }
                Err(err) => {
                    eyelid_common::error!("Error: resolver writer watch stopped: {err}");
                    sink.queue.set_active(false);
                    (sink.notice)(&format!("resolver writer watch stopped: {err}"));
                    return;
                }
            }
            let configured = (sink.files)();
            remark.files(&self.files, &configured);
            if remark.take_due(Instant::now()) {
                self.remark(configured);
            }
        }
        if let Ok(events) = self.group.poll(0) {
            Self::handle(
                &self.watch.entries,
                &events,
                sink,
                Instant::now(),
                eyelid_common::util::now_epoch_ns(),
                &mut state,
            );
        }
        sink.queue.set_active(false);
    }
}

#[cfg(test)]
mod tests;
