//! Background jobs with cancellation, progress and a pollable wake-up descriptor.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

/// Control state shared between the UI thread and the worker.
struct Shared {
    cancel: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    /// True while a wake-up byte is (about to be) in the pipe; keeps it at most one byte so
    /// the worker never blocks on a full pipe.
    notified: AtomicBool,
    wake: Mutex<io::PipeWriter>,
}

/// `Some(Ok(v))` finished, `Some(Err(()))` panicked, `None` still running.
type Slot<T> = Arc<Mutex<Option<Result<T, ()>>>>;

impl Shared {
    fn notify(&self) {
        if !self.notified.swap(true, Ordering::SeqCst) {
            if let Ok(mut w) = self.wake.lock() {
                // The reader may be gone (job dropped); nothing to wake then.
                let _ = w.write_all(&[1]);
            }
        }
    }
}

/// The worker's view of its job.
pub struct JobCtx {
    shared: Arc<Shared>,
}

impl JobCtx {
    /// True once the UI asked the job to stop; long loops should check it regularly.
    pub fn cancelled(&self) -> bool {
        self.shared.cancel.load(Ordering::Relaxed)
    }

    /// Reports progress (any units) and wakes the UI.
    pub fn progress(&self, done: u64, total: u64) {
        self.shared.done.store(done, Ordering::Relaxed);
        self.shared.total.store(total, Ordering::Relaxed);
        self.shared.notify();
    }
}

/// Result of [`Job::poll`].
#[derive(Debug, PartialEq, Eq)]
pub enum JobState<T> {
    Running {
        done: u64,
        total: u64,
    },
    /// The job finished; delivered once.
    Done(T),
    /// The job's closure panicked. Only happens in unwind builds; with `panic = "abort"`
    /// (the release profile) a panic anywhere ends the process.
    Panicked,
    /// The result was already delivered by an earlier poll.
    Taken,
}

/// A computation on its own thread.
pub struct Job<T: Send + 'static> {
    shared: Arc<Shared>,
    slot: Slot<T>,
    reader: io::PipeReader,
    finished: bool,
}

impl<T: Send + 'static> Job<T> {
    /// Starts `f` on a thread named `name`. The closure gets a [`JobCtx`] to observe
    /// cancellation and report progress.
    pub fn spawn<F>(name: &str, f: F) -> io::Result<Job<T>>
    where
        F: FnOnce(&JobCtx) -> T + Send + 'static,
    {
        let (reader, writer) = io::pipe()?;
        let shared = Arc::new(Shared {
            cancel: AtomicBool::new(false),
            done: AtomicU64::new(0),
            total: AtomicU64::new(0),
            notified: AtomicBool::new(false),
            wake: Mutex::new(writer),
        });
        let slot: Slot<T> = Arc::new(Mutex::new(None));
        let worker_slot = Arc::clone(&slot);
        let ctx = JobCtx {
            shared: Arc::clone(&shared),
        };
        thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let out = catch_unwind(AssertUnwindSafe(|| f(&ctx))).map_err(|_| ());
                if let Ok(mut s) = worker_slot.lock() {
                    *s = Some(out);
                }
                ctx.shared.notify();
            })?;
        Ok(Job {
            shared,
            slot,
            reader,
            finished: false,
        })
    }

    /// Read end of the wake-up pipe: readable when progress changed or the job finished.
    /// Pass it to the event loop and call [`poll`](Job::poll), which drains it.
    pub fn wake_fd(&self) -> RawFd {
        self.reader.as_raw_fd()
    }

    /// Asks the job to stop; it must notice via [`JobCtx::cancelled`].
    pub fn cancel(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }

    /// Drains the wake-up pipe and reports the job's state. `Done` is returned once.
    pub fn poll(&mut self) -> JobState<T> {
        if self.shared.notified.swap(false, Ordering::SeqCst) {
            // Exactly one byte was or will be written for this flag flip.
            let mut b = [0u8; 1];
            let _ = self.reader.read(&mut b);
        }
        if self.finished {
            return JobState::Taken;
        }
        let taken = self.slot.lock().ok().and_then(|mut r| r.take());
        match taken {
            Some(Ok(v)) => {
                self.finished = true;
                JobState::Done(v)
            }
            Some(Err(())) => {
                self.finished = true;
                JobState::Panicked
            }
            None => JobState::Running {
                done: self.shared.done.load(Ordering::Relaxed),
                total: self.shared.total.load(Ordering::Relaxed),
            },
        }
    }
}

impl<T: Send + 'static> Drop for Job<T> {
    /// Cancels a running job; the thread is detached, so dropping never blocks.
    fn drop(&mut self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests;
