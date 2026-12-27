//! Resolver writer tap (ARCHITECTURE.md section 3): a `fanotify` watch that says which process
//! wrote the resolver files, for `dns_resolver_change`.
//!
//! It is a second group like the log tap's ([`log_tap::Group`]): class `NOTIF`, report mode
//! `DFID_NAME`, one inode mark per directory that holds a watched entry. The entries are every
//! `resolv_conf` file and every symlink target along its chain, resolved when the tap opens
//! (`/etc/resolv.conf` -> `/run/systemd/resolve/stub-resolv.conf` marks `/etc` and
//! `/run/systemd/resolve`). An event is kept when its entry name is one of the watched names;
//! the pid of the acting process becomes a [`WriterRecord`] with its lineage, resolved while the
//! process (or its exec record in [`Lineage`]) still exists.
//!
//! `fanotify_init` needs `CAP_SYS_ADMIN`, so [`ResolverTap::open`] runs from `Coordinator::new`
//! while the daemon is still root. The tap is best-effort: without it the writer is unknown.

use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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

/// `FAN_EVENT_ON_CHILD`: a directory mark sees nothing of the files inside without it.
const MARK_MASK: u64 = EVENT_BITS | libc::FAN_EVENT_ON_CHILD;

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
    entries: Vec<Watched>,
}

/// Where the tap hands a record on and how it resolves a writer.
pub struct Sink<'a> {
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
    /// `fanotify_init` plus one mark per existing directory of the entries of `files`, with raw
    /// errors (see [`disabled_reason`]). A directory that does not exist now is not watched.
    /// Needs `CAP_SYS_ADMIN`.
    pub fn open(files: &[PathBuf]) -> io::Result<ResolverTap> {
        let group = Group::init()?;
        let mut entries = Vec::new();
        let mut marked: Vec<Vec<u8>> = Vec::new();
        for (dir, name) in chain_entries(files) {
            let handle = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                .open(&dir)
            {
                Ok(h) => h,
                // A directory that is not there has no entries to write.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let key = log_tap::dir_key(handle.as_fd())?;
            if !marked.contains(&key) {
                group.mark_dir(handle.as_fd(), MARK_MASK)?;
                marked.push(key.clone());
            }
            entries.push(Watched {
                key,
                dir: std::fs::canonicalize(&dir).unwrap_or(dir),
                name,
            });
        }
        if entries.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(ResolverTap { group, entries })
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

    /// Reads events until `shutdown` is set, queueing a record per write. A read error ends the
    /// loop with a notice (the daemon keeps running without the tap). The queue is marked
    /// inactive on return.
    pub fn run(&self, shutdown: &AtomicBool, sink: &Sink<'_>) {
        let mut state = State::default();
        let mut records = |events: Vec<RawEvent>| {
            Self::handle(
                &self.entries,
                &events,
                sink,
                Instant::now(),
                eyelid_common::util::now_epoch_ns(),
                &mut state,
            )
        };
        while !shutdown.load(Ordering::Relaxed) {
            sink.queue.set_exes_resolvable(sink.procs.exes_available());
            match self.group.poll(POLL_TIMEOUT_MS) {
                Ok(events) => records(events),
                Err(err) => {
                    eyelid_common::error!("Error: resolver writer watch stopped: {err}");
                    sink.queue.set_active(false);
                    (sink.notice)(&format!("resolver writer watch stopped: {err}"));
                    return;
                }
            }
        }
        if let Ok(events) = self.group.poll(0) {
            records(events);
        }
        sink.queue.set_active(false);
    }
}

#[cfg(test)]
mod tests;
