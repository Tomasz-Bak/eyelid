use super::*;
use crate::term::wait_readable;
use std::sync::mpsc;
use std::time::Duration;

fn readable(fd: RawFd, ms: i32) -> bool {
    wait_readable(&[fd], ms).unwrap()[0]
}

#[test]
fn result_is_delivered_once_with_progress_and_wake() {
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (mid_tx, mid_rx) = mpsc::channel::<()>();
    let mut job = Job::spawn("test-job", move |ctx| {
        ctx.progress(3, 10);
        mid_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        ctx.progress(10, 10);
        42u32
    })
    .unwrap();

    mid_rx.recv().unwrap();
    assert!(readable(job.wake_fd(), 5000), "progress must wake the fd");
    assert_eq!(job.poll(), JobState::Running { done: 3, total: 10 });
    assert!(!readable(job.wake_fd(), 0), "poll drains the wake fd");

    go_tx.send(()).unwrap();
    assert!(readable(job.wake_fd(), 5000));
    let mut state = job.poll();
    // Progress and completion may have coalesced or arrived separately.
    while matches!(state, JobState::Running { .. }) {
        assert!(readable(job.wake_fd(), 5000));
        state = job.poll();
    }
    assert_eq!(state, JobState::Done(42));
    assert_eq!(job.poll(), JobState::Taken);
    assert!(!readable(job.wake_fd(), 0));
}

#[test]
fn many_progress_reports_never_block_the_worker() {
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let mut job = Job::spawn("flood", move |ctx| {
        for i in 0..100_000u64 {
            ctx.progress(i, 100_000);
        }
        done_tx.send(()).unwrap();
        7u8
    })
    .unwrap();
    // Nobody polls while it floods: a full pipe would block the worker and time this out.
    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("job stalled");
    assert!(readable(job.wake_fd(), 5000));
    assert_eq!(job.poll(), JobState::Done(7));
    assert!(
        !readable(job.wake_fd(), 0),
        "at most one wake byte was queued"
    );
}

#[test]
fn cancel_is_observed_by_the_job() {
    let mut job = Job::spawn("cancellable", |ctx| {
        let mut spins = 0u64;
        while !ctx.cancelled() {
            spins += 1;
            std::thread::sleep(Duration::from_millis(1));
        }
        spins > 0
    })
    .unwrap();
    job.cancel();
    loop {
        assert!(readable(job.wake_fd(), 5000));
        if let JobState::Done(_) = job.poll() {
            break;
        }
    }
}

#[test]
fn a_panicking_job_reports_panicked() {
    let mut job = Job::spawn("boom", |_ctx| -> u8 { panic!("expected test panic") }).unwrap();
    assert!(readable(job.wake_fd(), 5000));
    assert_eq!(job.poll(), JobState::Panicked);
    assert_eq!(job.poll(), JobState::Taken);
}

#[test]
fn dropping_a_running_job_cancels_it_without_blocking() {
    let (seen_tx, seen_rx) = mpsc::channel::<bool>();
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (dropped_tx, dropped_rx) = mpsc::channel::<()>();
    let job = Job::spawn("dropped", move |ctx| {
        started_tx.send(()).unwrap();
        while !ctx.cancelled() {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Stay alive until the test has seen `drop` return: a joining drop would deadlock here.
        release_rx.recv().unwrap();
        // The UI side (and its pipe) is gone by now; progress must not fail or block.
        ctx.progress(1, 1);
        let _ = seen_tx.send(true);
    })
    .unwrap();
    started_rx.recv().unwrap();
    std::thread::spawn(move || {
        drop(job);
        let _ = dropped_tx.send(());
    });
    assert!(
        dropped_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
        "drop must not wait for the worker"
    );
    release_tx.send(()).unwrap();
    assert_eq!(seen_rx.recv_timeout(Duration::from_secs(5)), Ok(true));
}
