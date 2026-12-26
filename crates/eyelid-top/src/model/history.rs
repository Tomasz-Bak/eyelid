//! Merging a backfilled log history into the live model.

use super::alerts::{alert_of, insert_sorted, AlertEntry, MAX_ALERTS};
use super::hardware::Hardware;
use super::{parse_baseline_notice, DaemonBaseline, Model};
use eyelid_common::{DeviceClass, DeviceEvent, HwInventory};
use eyelid_logfmt::body::Body;
use eyelid_logfmt::notification::Notification;
use eyelid_logfmt::reader::Item;
use std::collections::VecDeque;

/// Most live hardware frames buffered while a history is being collected.
pub const MAX_HISTORY_BUFFER: usize = 8192;

/// What a backfill accumulates, off the UI thread: alerts and hardware state of the part of
/// the log before the live replay window.
#[derive(Debug, Default)]
pub struct HistoryFold {
    /// Ordered by time, ties by arrival, at most `MAX_ALERTS`.
    pub alerts: VecDeque<Notification>,
    pub hardware: Hardware,
    /// The last baseline announcement of the daemon in the history.
    pub daemon_baseline: Option<DaemonBaseline>,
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
}

impl HistoryBuf {
    pub(super) fn push(&mut self, frame: LiveHw) {
        if self.frames.len() < MAX_HISTORY_BUFFER {
            self.frames.push(frame);
        } else {
            self.overflow = true;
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
    /// the history's state with the buffered live frames applied after it. Returns true
    /// when the hardware merge is approximate: buffered frames were lost to the cap, or
    /// hardware frames were ingested before `start_history` (or it was not called), so the
    /// hardware is the history overlaid with the live state, which is exact for any class a live inventory replaced.
    pub fn merge_history(&mut self, fold: HistoryFold) -> bool {
        let buf = self.history.take();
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
        overflow
    }
}

#[cfg(test)]
mod tests;
