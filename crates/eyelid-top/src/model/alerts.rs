//! The alert list: `Alert` and `LogTamper` frames as notifications, ordered by time.

use super::Model;
use eyelid_logfmt::body::Body;
use eyelid_logfmt::decoder::Frame;
use eyelid_logfmt::notification::{Kind, Notification};
use std::collections::VecDeque;

/// Most alerts kept; the oldest are dropped first.
pub const MAX_ALERTS: usize = 10_000;

/// One alert of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEntry {
    pub n: Notification,
    /// Identity of the entry, unique per model (not an ordering key once history is merged).
    pub seq: u64,
    pub seen: bool,
}

/// The notification of a frame, read from `segment` when known, that belongs in the alert
/// list.
pub(super) fn alert_of(frame: &Frame, segment: Option<u64>) -> Option<Notification> {
    match frame.body {
        Body::Alert(_) | Body::LogTamper(_) => Notification::from_frame(frame, segment)
            .filter(|n| matches!(n.kind, Kind::Alert | Kind::LogTamper)),
        _ => None,
    }
}

/// Inserts `n` into a ring ordered by time, after every entry with an equal or older
/// timestamp, then drops the oldest entries beyond `cap`.
pub(super) fn insert_sorted<T>(
    ring: &mut VecDeque<T>,
    item: T,
    cap: usize,
    ts: impl Fn(&T) -> u64,
) -> bool {
    let t = ts(&item);
    let pos = ring.partition_point(|e| ts(e) <= t);
    if cap == 0 || (ring.len() >= cap && pos == 0) {
        return false;
    }
    ring.insert(pos, item);
    if ring.len() > cap {
        ring.pop_front();
    }
    true
}

impl Model {
    pub(super) fn push_alert(&mut self, n: Notification) {
        let seq = self.next_seq;
        let entry = AlertEntry {
            n,
            seq,
            seen: false,
        };
        if insert_sorted(&mut self.alerts, entry, MAX_ALERTS, |e| e.n.timestamp_ns) {
            self.next_seq += 1;
        }
    }

    /// Unseen alerts per severity, low to critical.
    pub fn unseen_counts(&self) -> [u64; 4] {
        let mut counts = [0; 4];
        for e in self.alerts.iter().filter(|e| !e.seen) {
            counts[e.n.severity as usize - 1] += 1;
        }
        counts
    }

    /// Marks the alert `seq` seen; unknown (already dropped) sequence numbers are ignored.
    pub fn mark_seen(&mut self, seq: u64) {
        if let Some(e) = self.alerts.iter_mut().rev().find(|e| e.seq == seq) {
            e.seen = true;
        }
    }

    pub fn mark_all_seen(&mut self) {
        for e in &mut self.alerts {
            e.seen = true;
        }
    }
}

#[cfg(test)]
mod tests;
