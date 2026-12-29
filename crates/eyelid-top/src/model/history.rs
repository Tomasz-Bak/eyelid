//! Merging a backfilled log history into the live model.

use super::alerts::{alert_of, insert_sorted, AlertEntry, MAX_ALERTS};
use super::hardware::Hardware;
use super::{
    parse_baseline_notice, ConnKey, DaemonBaseline, Model, RunSnapshot, MAX_CONNS, MAX_DNS_RECENT,
    MAX_DOMAINS, MAX_EVENTS, MAX_PROCS,
};
use eyelid_common::{DeviceClass, DeviceEvent, HwInventory};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::notification::Notification;
use eyelid_logfmt::reader::Item;
use std::collections::hash_map::Entry;
use std::collections::{HashSet, VecDeque};

/// Most live hardware frames buffered while a history is being collected.
pub const MAX_HISTORY_BUFFER: usize = 8192;
/// Most exited pids and closed connections remembered while a history is being collected.
const MAX_LIVE_REMOVALS: usize = 1 << 20;

/// What a backfill accumulates, off the UI thread: alerts, hardware state and the process,
/// connection, DNS and event state of the part of the log before the live replay window.
#[derive(Debug, Default)]
pub struct HistoryFold {
    /// Ordered by time, ties by arrival, at most `MAX_ALERTS`.
    pub alerts: VecDeque<Notification>,
    pub hardware: Hardware,
    /// The last baseline announcement of the daemon in the history.
    pub daemon_baseline: Option<DaemonBaseline>,
    /// Processes, connections, DNS and events, folded with the live model's own rules
    /// (only its record state is used).
    records: Model,
}

impl HistoryFold {
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one item read from `segment` (`None` when unknown).
    pub fn ingest(&mut self, item: &Item, segment: Option<u64>) {
        let Item::Frame(frame) = item else {
            return;
        };
        match &frame.body {
            Body::Record(rec) => self.records.apply(rec.clone()),
            Body::Boot(b) => self.records.begin_run(b),
            Body::DeviceEvent(ev) => self.hardware.apply_event(ev),
            Body::HwInventory(inv) => self.hardware.apply_inventory(inv),
            Body::Notice(n) => {
                if let Some(b) = parse_baseline_notice(&n.message) {
                    self.daemon_baseline = Some(b);
                }
            }
            _ => {
                if let Some(n) = alert_of(frame, segment) {
                    insert_sorted(&mut self.alerts, n, MAX_ALERTS, |n| n.timestamp_ns);
                }
            }
        }
    }
}

#[derive(Debug)]
pub(super) enum LiveHw {
    Event(DeviceEvent),
    Inventory(HwInventory),
}

/// Live hardware frames seen since [`Model::start_history`].
#[derive(Debug, Default)]
pub(super) struct HistoryBuf {
    frames: Vec<LiveHw>,
    overflow: bool,
    /// Hardware frames were ingested before buffering started, so they are in neither the
    /// fold nor `frames`.
    missed: bool,
    /// Pids whose exit the live model saw: the history's processes with these pids are gone.
    exited: HashSet<u32>,
    /// Connections the live model saw close.
    closed: HashSet<ConnKey>,
    /// Snapshots of the daemon runs that started in the live part.
    pub(super) snapshots: Vec<RunSnapshot>,
    /// `exited` or `closed` hit their cap: the merged processes or connections may hold
    /// some that are gone.
    removals_lost: bool,
}

impl HistoryBuf {
    pub(super) fn push(&mut self, frame: LiveHw) {
        if self.frames.len() < MAX_HISTORY_BUFFER {
            self.frames.push(frame);
        } else {
            self.overflow = true;
        }
    }

    pub(super) fn note_exit(&mut self, pid: u32) {
        if self.exited.len() < MAX_LIVE_REMOVALS {
            self.exited.insert(pid);
        } else {
            self.removals_lost = true;
        }
    }

    pub(super) fn note_close(&mut self, key: ConnKey) {
        if self.closed.len() < MAX_LIVE_REMOVALS {
            self.closed.insert(key);
        } else {
            self.removals_lost = true;
        }
    }
}

impl Model {
    /// Starts buffering live hardware frames; restarting discards an earlier buffer.
    pub fn start_history(&mut self) {
        let missed = DeviceClass::ALL
            .into_iter()
            .any(|c| self.hardware.generation(c) != 0);
        self.history = Some(HistoryBuf {
            missed,
            ..HistoryBuf::default()
        });
    }

    /// True while buffering and frames were lost to the cap.
    #[cfg(test)]
    pub fn history_overflowed(&self) -> bool {
        self.history.as_ref().is_some_and(|h| h.overflow)
    }

    /// Drops the buffer without merging.
    pub fn abandon_history(&mut self) {
        self.history = None;
    }

    /// Merges a finished history: alerts by time (history first on equal times), hardware =
    /// the history's state with the buffered live frames applied after it, processes and
    /// connections = the history's that the live part did not see end, under the live ones,
    /// DNS queries and events = the history's before the live ones, event counters = the sums
    /// of both parts. Returns true when the
    /// merge is approximate: buffered frames were lost to the cap, or hardware frames were
    /// ingested before `start_history` (or it was not called), so the hardware is the history
    /// overlaid with the live state, which is exact for any class with a complete live
    /// inventory; or live exits and closes were lost to their cap.
    pub fn merge_history(&mut self, fold: HistoryFold) -> bool {
        let buf = self.history.take();
        let removals_lost = buf.as_ref().is_none_or(|b| b.removals_lost);
        let mut older = fold.records;
        if let Some(b) = &buf {
            for s in &b.snapshots {
                older.prune_to_snapshot(s);
            }
            for pid in &b.exited {
                older.procs.remove(pid);
                older.remove_pid_conns(*pid);
            }
            for key in &b.closed {
                older.remove_conn(key);
            }
        }
        self.merge_records(older);
        let (frames, overflow) =
            buf.map_or((Vec::new(), true), |b| (b.frames, b.overflow || b.missed));

        // A live announcement is newer than anything in the history.
        if self.daemon_baseline.is_none() {
            self.daemon_baseline = fold.daemon_baseline;
        }
        let live = std::mem::take(&mut self.alerts);
        let mut merged = VecDeque::with_capacity(live.len() + fold.alerts.len());
        let mut live = live.into_iter().peekable();
        for n in fold.alerts {
            while let Some(e) = live.next_if(|e| e.n.timestamp_ns < n.timestamp_ns) {
                merged.push_back(e);
            }
            merged.push_back(AlertEntry {
                n,
                seq: self.next_seq,
                seen: false,
            });
            self.next_seq += 1;
        }
        merged.extend(live);
        while merged.len() > MAX_ALERTS {
            merged.pop_front();
        }
        self.alerts = merged;

        let mut hw = fold.hardware;
        let live_gen = DeviceClass::ALL.map(|c| self.hardware.generation(c));
        hw.bump_generations(1 + live_gen.into_iter().max().unwrap_or(0));
        if overflow {
            hw.overlay(&self.hardware);
        } else {
            for f in &frames {
                match f {
                    LiveHw::Event(ev) => hw.apply_event(ev),
                    LiveHw::Inventory(inv) => hw.apply_inventory(inv),
                }
            }
        }
        self.hardware = hw;
        overflow || removals_lost
    }

    /// Lays the live record state over `older` (the history's, already rid of what the live
    /// part saw end): live entries win, rings keep the newest entries, row numbers of live
    /// rows are kept when the rings allow.
    fn merge_records(&mut self, older: Model) {
        // The cutoff keeps every frame in exactly one of the two parts: the sum is exact.
        let c = &older.counters;
        self.counters.exec += c.exec;
        self.counters.exit += c.exit;
        self.counters.socket += c.socket;
        self.counters.dns += c.dns;
        self.counters.encrypted_dns += c.encrypted_dns;
        for (pid, p) in older.procs {
            if self.procs.len() < MAX_PROCS && !self.procs.contains_key(&pid) {
                self.procs.insert(pid, p);
            }
        }
        for (key, c) in older.conns {
            if self.conns.len() < MAX_CONNS && !self.conns.contains_key(&key) {
                self.insert_conn(c);
            }
        }
        for (name, d) in older.domains {
            let room = self.domains.len() < MAX_DOMAINS;
            match self.domains.entry(name) {
                Entry::Occupied(mut live) => live.get_mut().queries += d.queries,
                Entry::Vacant(slot) if room => {
                    slot.insert(d);
                }
                Entry::Vacant(_) => {}
            }
        }
        self.dns_first_seq = prepend(
            &mut self.dns_recent,
            older.dns_recent,
            MAX_DNS_RECENT,
            self.dns_first_seq,
        );
        self.events_first_seq = prepend(
            &mut self.events,
            older.events,
            MAX_EVENTS,
            self.events_first_seq,
        );
    }
}

/// Puts the newest of `older` before `ring` within `cap` and returns the sequence number of
/// the new first row: `first_seq` minus the rows added, so live rows keep theirs (numbering
/// starts at [`super::SEQ_BASE`], far above any ring's size).
fn prepend<T>(ring: &mut VecDeque<T>, older: VecDeque<T>, cap: usize, first_seq: u64) -> u64 {
    let room = cap.saturating_sub(ring.len());
    let skip = older.len().saturating_sub(room);
    let added = older.len() - skip;
    for item in older.into_iter().skip(skip).rev() {
        ring.push_front(item);
    }
    first_seq.saturating_sub(added as u64)
}

#[cfg(test)]
mod tests;
