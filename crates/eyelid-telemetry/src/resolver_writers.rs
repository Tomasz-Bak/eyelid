//! Who wrote the resolver files: the hand-over from the resolver tap thread to the DNS rule
//! checker.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::lineage::{self, Lineage, Step};

/// Records kept; the oldest is dropped beyond this.
const QUEUE_CAP: usize = 64;

/// One write to a watched resolver entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterRecord {
    pub timestamp_ns: u64,
    pub pid: u32,
    pub comm: Option<String>,
    /// The writer first, then its ancestors.
    pub lineage: Vec<Step>,
    /// The directory entry written.
    pub path: String,
}

/// Bounded queue of [`WriterRecord`]s plus what the consumer may conclude from it.
#[derive(Debug)]
pub struct WriterQueue {
    active: AtomicBool,
    exes: AtomicBool,
    /// No conclusion from "no record" before this time (epoch ns): events were lost.
    distrust_until_ns: AtomicU64,
    lineage: Option<Arc<Lineage>>,
    queue: Mutex<VecDeque<WriterRecord>>,
}

impl WriterQueue {
    /// `active`: whether a resolver tap feeds the queue. `exes`: whether lineage steps can
    /// carry executables. `lineage`: the exec table, to complete unknown steps at report time.
    pub fn new(active: bool, exes: bool, lineage: Option<Arc<Lineage>>) -> Self {
        Self {
            active: AtomicBool::new(active),
            exes: AtomicBool::new(exes),
            distrust_until_ns: AtomicU64::new(0),
            lineage,
            queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Whether the tap is running and has not lost events lately at `now_ns`: without it "no
    /// record" says nothing about the writer.
    pub fn active_at(&self, now_ns: u64) -> bool {
        self.active.load(Ordering::Relaxed)
            && now_ns >= self.distrust_until_ns.load(Ordering::Relaxed)
    }

    /// Whether executables are resolvable at all (the exe helper is connected); without them
    /// no writer can be judged by executable.
    pub fn exes_resolvable(&self) -> bool {
        self.exes.load(Ordering::Relaxed)
    }

    pub fn set_exes_resolvable(&self, exes: bool) {
        self.exes.store(exes, Ordering::Relaxed);
    }

    /// Records taken until `until_ns` may be missing writes (the kernel queue overflowed).
    pub fn distrust_until(&self, until_ns: u64) {
        self.distrust_until_ns
            .fetch_max(until_ns, Ordering::Relaxed);
    }

    /// Completes the unknown lineage ends of `records` from the exec table.
    pub fn complete(&self, records: &mut [WriterRecord], now_ns: u64) {
        let Some(table) = &self.lineage else {
            return;
        };
        for r in records {
            lineage::complete(table, &mut r.lineage, now_ns);
            if r.comm.is_none() {
                r.comm = r.lineage.first().and_then(|s| s.comm.clone());
            }
        }
    }

    /// Whether the queue holds a record and every lineage in it is fully known; otherwise a
    /// later look may find more (the write beat its exec record, or the writer record itself).
    pub fn settled(&self) -> bool {
        let q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        !q.is_empty() && q.iter().all(|r| !lineage::has_unknown(&r.lineage))
    }

    pub fn set_active(&self, active: bool) {
        self.active.store(active, Ordering::Relaxed);
    }

    pub fn push(&self, record: WriterRecord) {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= QUEUE_CAP {
            q.pop_front();
        }
        q.push_back(record);
    }

    /// Takes every queued record, oldest first.
    pub fn take(&self) -> Vec<WriterRecord> {
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        q.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(pid: u32) -> WriterRecord {
        WriterRecord {
            timestamp_ns: 0,
            pid,
            comm: None,
            lineage: Vec::new(),
            path: "/tmp/resolv.conf".into(),
        }
    }

    #[test]
    fn oldest_records_are_dropped_beyond_the_cap() {
        let q = WriterQueue::new(true, true, None);
        for pid in 0..QUEUE_CAP as u32 + 5 {
            q.push(rec(pid));
        }
        let got = q.take();
        assert_eq!(got.len(), QUEUE_CAP);
        assert_eq!(got[0].pid, 5);
        assert!(!q.settled(), "taken: nothing left");
    }
}
