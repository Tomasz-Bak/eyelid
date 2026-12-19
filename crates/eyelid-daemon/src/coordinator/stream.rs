//! Telemetry stream output: ANSI lines on stdout, or the framed, hash-chained, sealed binary
//! log written to stdout or to rotating segments, plus the daemon's own markers (`boot`,
//! `heartbeat`, `notice`, `reload`, `shutdown`, `log_tamper`).

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use eyelid_common::events::TelemetryRecord;
use eyelid_common::Alert;
use eyelid_common::util::now_epoch_ns;
use eyelid_logfmt::body::{
    Body, Boot, Heartbeat as HeartbeatBody, LogTamper, Notice, NoticeLevel, PrevSegment, Reload,
    Retire, SealInfo, SegmentEnd, SegmentStart, Shutdown,
};
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::segment::segment_name;

use crate::log_guard;
use crate::log_keeper::{KeeperClient, KeeperError, OpenReason, Opened};
use crate::log_tap::{describe, Tamper};
use crate::seal_store::SealStore;

/// Pause between rotation attempts after a failure, so a stuck keeper is not asked per frame.
const ROTATION_RETRY: Duration = Duration::from_secs(1);

/// Path of the kernel's per-boot random id.
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Reads the kernel boot id; `None` when unreadable or empty (the field is then omitted from
/// the stream rather than failing startup).
fn read_boot_id() -> Option<String> {
    let id = std::fs::read_to_string(BOOT_ID_PATH).ok()?;
    let id = id.trim();
    (!id.is_empty()).then(|| id.to_string())
}

/// What the `boot` stream line reports about this daemon run.
pub(super) struct BootInfo {
    /// Epoch nanoseconds at emit time.
    pub(super) timestamp_ns: u64,
    pub(super) boot_id: Option<String>,
    /// Epoch nanoseconds of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`); `None` if the
    /// clocks could not be read, in which case the field is omitted.
    pub(super) boot_time_ns: Option<u64>,
    daemon_pid: u32,
    version: &'static str,
    bpf: bool,
    observe: bool,
}

impl BootInfo {
    pub(super) fn capture(bpf: bool, observe: bool) -> Self {
        Self {
            timestamp_ns: now_epoch_ns(),
            boot_id: read_boot_id(),
            boot_time_ns: eyelid_bpf::realtime_boot_offset_ns().ok(),
            daemon_pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION"),
            bpf,
            observe,
        }
    }
}

/// Schedules `heartbeat` frames on the monotonic clock: the first one an interval after the
/// boot frame, then one per interval, `beat` counting from 1 for this daemon run.
pub(super) struct Heartbeat {
    interval: Duration,
    next: Instant,
    seq: u64,
}

impl Heartbeat {
    /// `None` when the interval is zero (heartbeats disabled) or so large that the first due
    /// time is not representable as an `Instant`.
    pub(super) fn new(interval: Duration, start: Instant) -> Option<Self> {
        if interval.is_zero() {
            return None;
        }
        let next = start.checked_add(interval)?;
        Some(Self { interval, next, seq: 0 })
    }

    /// Returns the `beat` of the heartbeat due at `now`, if any. After a stall longer than one
    /// interval the schedule restarts from `now` instead of emitting a catch-up burst.
    pub(super) fn poll(&mut self, now: Instant) -> Option<u64> {
        if now < self.next {
            return None;
        }
        self.seq += 1;
        self.next += self.interval;
        if self.next <= now {
            self.next = now + self.interval;
        }
        Some(self.seq)
    }
}

// ---- ANSI lines ------------------------------------------------------------------------

/// Writes one pre-formatted line to stdout and flushes it.
fn print_line(line: &str) {
    println!("{line}");
    let _ = io::stdout().flush();
}

fn ansi_boot(boot: &BootInfo) -> String {
    format!(
        "\x1b[1;34m[BOOT]\x1b[0m     eyelidd {} pid {} boot_id {} bpf={} observe={}",
        boot.version,
        boot.daemon_pid,
        boot.boot_id.as_deref().unwrap_or("-"),
        boot.bpf,
        boot.observe
    )
}

fn ansi_shutdown(boot_id: Option<&str>) -> String {
    format!("\x1b[1;34m[SHUTDOWN]\x1b[0m eyelidd stopped, boot_id {}", boot_id.unwrap_or("-"))
}

fn ansi_notice(message: &str) -> String {
    format!("\x1b[1;33m[WARN]\x1b[0m     {message}")
}

fn ansi_reload(label: &str, count: usize, path: &Path, elapsed_ms: u128) -> String {
    format!(
        "\x1b[1;32m[RELOAD]\x1b[0m   {label} reloaded: {count} rules from '{}' ({elapsed_ms}ms)",
        path.display()
    )
}

fn ansi_tamper(t: &Tamper) -> String {
    format!("\x1b[1;31m[TAMPER]\x1b[0m   {}", describe(t))
}

// ---- binary output ---------------------------------------------------------------------

/// Asks for a new segment file; implemented by the log keeper client and by test fakes.
pub(crate) trait SegmentSource {
    fn open(&mut self, reason: OpenReason) -> Result<Opened, KeeperError>;

    /// The reply to an earlier request that timed out; waits up to the keeper's reply timeout.
    fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>>;
}

impl SegmentSource for KeeperClient {
    fn open(&mut self, reason: OpenReason) -> Result<Opened, KeeperError> {
        KeeperClient::open(self, reason)
    }

    fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
        KeeperClient::take_outstanding(self)
    }
}

/// Writes one whole frame with a single `write(2)` sequence: partial writes continue, `EINTR`
/// retries, any other error is fatal (the supervisor restarts the daemon).
fn write_frame(fd: RawFd, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a live slice and `fd` is an open descriptor owned by the sink.
        let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            eprintln!("eyelidd: error: log write failed: {err}");
            std::process::exit(1);
        }
        bytes = &bytes[n as usize..];
    }
}

/// The open segment and what is needed to rotate it.
struct SegmentWriter {
    file: File,
    segment: u64,
    dir: PathBuf,
    bytes: u64,
    created: Instant,
    source: Box<dyn SegmentSource + Send>,
    max_bytes: u64,
    max_age: Duration,
    /// A rotation attempt failed and no success followed yet (one notice per streak).
    failing: bool,
    /// The keeper is gone: never rotate again.
    lost: bool,
    retry_after: Duration,
    retry_at: Option<Instant>,
}

enum Output {
    /// Binary to fd 1, one segment (index 0), no rotation.
    Stdout,
    Segments(SegmentWriter),
}

impl Output {
    fn fd(&self) -> RawFd {
        match self {
            Output::Stdout => libc::STDOUT_FILENO,
            Output::Segments(w) => w.file.as_raw_fd(),
        }
    }

    fn segment(&self) -> u64 {
        match self {
            Output::Stdout => 0,
            Output::Segments(w) => w.segment,
        }
    }

    /// Flushes the segment's data to disk (nothing to do for stdout).
    fn sync_data(&self) -> io::Result<()> {
        match self {
            Output::Stdout => Ok(()),
            Output::Segments(w) => w.file.sync_data(),
        }
    }
}

pub(crate) struct BinarySink {
    enc: FrameEncoder,
    store: Option<SealStore>,
    out: Output,
    persist_warned: bool,
}

fn saturating_u32(v: impl TryInto<u32>) -> u32 {
    v.try_into().unwrap_or(u32::MAX)
}

impl BinarySink {
    /// Encodes and writes one frame; no rotation check.
    fn emit(&mut self, body: &Body) {
        let fd = self.out.fd();
        let bytes = self.enc.encode(body);
        let len = bytes.len() as u64;
        write_frame(fd, bytes);
        if let Output::Segments(w) = &mut self.out {
            w.bytes += len;
        }
    }

    /// Emits a frame, then rotates when the segment reached its size limit.
    fn write(&mut self, body: &Body) {
        self.emit(body);
        self.after_frame();
    }

    /// Rotates when the segment reached its size limit.
    fn after_frame(&mut self) {
        if let Output::Segments(w) = &self.out {
            if !w.lost && w.bytes >= w.max_bytes {
                self.rotate(OpenReason::Size);
            }
        }
    }

    fn notice_frame(&mut self, message: &str) {
        self.emit(&Body::Notice(Notice {
            timestamp_ns: now_epoch_ns(),
            level: NoticeLevel::Warning,
            message: message.to_owned(),
        }));
    }

    /// stderr plus a notice frame, without a rotation check.
    fn notice_inner(&mut self, message: &str) {
        eprintln!("Warning: {message}");
        self.notice_frame(message);
    }

    fn check_age(&mut self) {
        if let Output::Segments(w) = &self.out {
            if !w.lost && w.created.elapsed() >= w.max_age {
                self.rotate(OpenReason::Age);
            }
        }
    }

    fn rotate(&mut self, reason: OpenReason) {
        let Output::Segments(w) = &mut self.out else { return };
        if w.lost || w.retry_at.is_some_and(|t| Instant::now() < t) {
            return;
        }
        match w.source.open(reason) {
            Ok(opened) => self.switch(opened),
            Err(KeeperError::Lost) => {
                w.lost = true;
                self.notice_inner("log rotation disabled: log keeper lost");
            }
            Err(err) => {
                w.retry_at = Some(Instant::now() + w.retry_after);
                if !w.failing {
                    w.failing = true;
                    let why = match err {
                        KeeperError::Refused(reason) => format!("refused: {reason}"),
                        KeeperError::Failed(err) => err.to_string(),
                        KeeperError::Timeout => "log keeper timed out".to_owned(),
                        KeeperError::Lost => unreachable!("handled above"),
                    };
                    self.notice_inner(&format!("log rotation failed: {why}; keeping the current segment"));
                }
            }
        }
    }

    /// Before the last frame: takes in a keeper reply still outstanding after a timeout. The
    /// keeper has already created that segment and retired old ones, so the log continues in
    /// it and the retirements are recorded rather than lost with the process.
    fn settle_outstanding(&mut self) {
        let Output::Segments(w) = &mut self.out else { return };
        if let Some(Ok(opened)) = w.source.take_outstanding() {
            self.switch(opened);
        }
    }

    /// Ends the current segment and continues the chain in `opened`.
    fn switch(&mut self, opened: Opened) {
        let Opened { file, segment, retired, notices, .. } = opened;
        self.emit(&Body::SegmentEnd(SegmentEnd { timestamp_ns: now_epoch_ns(), next_segment: segment }));
        let (link, seq) = self.enc.state();
        let Output::Segments(w) = &mut self.out else { return };
        let old = w.segment;
        w.file = file;
        w.segment = segment;
        w.bytes = 0;
        w.created = Instant::now();
        w.failing = false;
        w.retry_at = None;
        self.emit(&Body::SegmentStart(SegmentStart {
            timestamp_ns: now_epoch_ns(),
            segment,
            prev: Some(PrevSegment { segment: old, link, seq, truncated: false }),
            prev_unreadable: false,
        }));
        self.keeper_events(retired, notices);
        self.persist_seal();
    }

    /// Frames for what the keeper reports about an open: retirements, then notices.
    fn keeper_events(&mut self, retired: Vec<Retire>, notices: Vec<String>) {
        for r in retired {
            self.emit(&Body::Retire(r));
        }
        for message in notices {
            self.notice_inner(&message);
        }
    }

    /// Saves the current key and segment; one notice per failure streak. The segment's frames
    /// reach the disk first, so the saved state never runs ahead of the data it covers.
    fn persist_seal(&mut self) {
        let segment = self.out.segment();
        let Some(epoch) = self.enc.key_epoch() else { return };
        if self.store.is_none() {
            return;
        }
        let synced = self.out.sync_data();
        let Some(store) = self.store.as_mut() else { return };
        let Some(key) = self.enc.ratchet_to(epoch) else { return };
        let saved = synced.and_then(|()| store.persist(key, segment));
        match saved {
            Ok(()) => self.persist_warned = false,
            Err(err) if !self.persist_warned => {
                self.persist_warned = true;
                self.notice_inner(&format!(
                    "seal key could not be saved: {err}; forward security is weakened until it can"
                ));
            }
            Err(_) => {}
        }
    }

    fn heartbeat(&mut self, beat: u64, now_ns: u64) {
        self.emit(&Body::Heartbeat(HeartbeatBody { timestamp_ns: now_ns, beat }));
        if let (Some(store), Some(cur)) = (&self.store, self.enc.key_epoch()) {
            let e_now = store.epoch_at(now_ns);
            if e_now > cur {
                self.enc.ratchet_to(e_now);
                self.persist_seal();
            }
        }
        self.after_frame();
    }
}

/// A stream whose first segment is open and holds its `SegmentStart`.
pub(crate) struct Started {
    pub(crate) stream: Stream,
    /// Seal parameters for the boot frame; `None` when this run is unsealed.
    pub(crate) seal: Option<SealInfo>,
    /// Retirements the keeper reported with the open.
    pub(crate) retired: Vec<Retire>,
    /// Keeper notices plus any raised while starting the run.
    pub(crate) notices: Vec<String>,
}

/// The telemetry stream, shared as `Arc<Stream>`.
pub(crate) enum Stream {
    Ansi,
    Binary(Mutex<BinarySink>),
}

impl Stream {
    fn sink(sink: &Mutex<BinarySink>) -> std::sync::MutexGuard<'_, BinarySink> {
        sink.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Binary to stdout: one segment, index 0, no predecessor. Stdout is never sealed, so no
    /// seal state is involved.
    pub(crate) fn binary_stdout() -> Self {
        let mut sink = BinarySink {
            enc: FrameEncoder::new(None),
            store: None,
            out: Output::Stdout,
            persist_warned: false,
        };
        sink.emit(&Body::SegmentStart(SegmentStart {
            timestamp_ns: now_epoch_ns(),
            segment: 0,
            prev: None,
            prev_unreadable: false,
        }));
        Stream::Binary(Mutex::new(sink))
    }

    /// Binary into the segment `opened` (the run's first). The `SegmentStart` frame is written
    /// before anything fallible: only then does `store` start the run (`begin_run`). When that
    /// fails the run continues unsealed and `Started::notices` says so. The caller writes the
    /// boot frame with `Started::seal` and then hands the retirements and notices to
    /// [`Stream::keeper_events`].
    pub(crate) fn binary_segments(
        store: Option<SealStore>,
        now_ns: u64,
        mut opened: Opened,
        source: Box<dyn SegmentSource + Send>,
        dir: PathBuf,
        max_bytes: u64,
        max_age: Duration,
    ) -> Started {
        let retired = std::mem::take(&mut opened.retired);
        let mut notices = std::mem::take(&mut opened.notices);
        let segment = opened.segment;
        let start = Body::SegmentStart(SegmentStart {
            timestamp_ns: now_epoch_ns(),
            segment,
            prev: opened.prev.take(),
            prev_unreadable: opened.prev_unreadable,
        });
        let mut sink = BinarySink {
            enc: FrameEncoder::new(None),
            store: None,
            out: Output::Segments(SegmentWriter {
                file: opened.file,
                segment,
                dir,
                bytes: 0,
                created: Instant::now(),
                source,
                max_bytes,
                max_age,
                failing: false,
                lost: false,
                retry_after: ROTATION_RETRY,
                retry_at: None,
            }),
            persist_warned: false,
        };
        sink.emit(&start);

        let mut key = None;
        let mut seal = None;
        if let Some(mut store) = store {
            // The start frame is on disk before the run is recorded.
            let begun = sink.out.sync_data().and_then(|()| store.begin_run(now_ns, segment));
            match begun {
                Ok(run) => {
                    key = Some(run.key);
                    seal = Some(run.info);
                    if let Some(err) = run.cleanup_error {
                        // The run number is committed: carry on sealed, as `persist_seal` does.
                        notices.push(format!(
                            "seal key could not be saved: {err}; forward security is weakened until it can"
                        ));
                    }
                    sink.store = Some(store);
                }
                Err(err) => notices.push(format!(
                    "log sealing disabled: seal state could not be updated: {err}"
                )),
            }
        }
        // The start frame carries no seal, so replaying it into an encoder that holds the run's
        // key (the frame itself is already on disk) leaves that encoder exactly where the
        // keyless one is: seq 0 with the start frame's link.
        sink.enc = FrameEncoder::new(key);
        let _ = sink.enc.encode(&start);
        Started { stream: Stream::Binary(Mutex::new(sink)), seal, retired, notices }
    }

    pub(crate) fn record(&self, rec: &TelemetryRecord) {
        match self {
            Stream::Ansi => print_line(&rec.format_ansi()),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::Record(rec.clone())),
        }
    }

    /// Detection alert: an `alert` frame in the binary log, a colored line in ANSI mode.
    /// Alerts go to the log only; stderr stays reserved for warnings.
    pub(crate) fn alert(&self, alert: &Alert) {
        match self {
            Stream::Ansi => print_line(&alert.format_line(true)),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::Alert(alert.clone())),
        }
    }

    pub(super) fn boot(&self, info: &BootInfo, seal: Option<SealInfo>) {
        match self {
            Stream::Ansi => print_line(&ansi_boot(info)),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::Boot(Boot {
                timestamp_ns: info.timestamp_ns,
                daemon_pid: info.daemon_pid,
                version: info.version.to_owned(),
                bpf: info.bpf,
                observe: info.observe,
                boot_id: info.boot_id.clone(),
                boot_time_ns: info.boot_time_ns,
                seal,
            })),
        }
    }

    /// Prints an operator-visible warning to stderr and the telemetry stream.
    pub(crate) fn notice(&self, message: &str) {
        match self {
            Stream::Ansi => {
                eprintln!("Warning: {message}");
                print_line(&ansi_notice(message));
            }
            Stream::Binary(sink) => {
                let mut sink = Self::sink(sink);
                sink.notice_inner(message);
                sink.after_frame();
            }
        }
    }

    /// The frames that follow `SegmentStart` at startup, in the order the history rules need:
    /// `Boot`, the keeper's `Retire` frames and notices (a `Notice` ends the prologue where
    /// retirements are still allowed), then the operator notices raised during setup.
    pub(super) fn startup(
        &self,
        boot: &BootInfo,
        seal: Option<SealInfo>,
        retired: Vec<Retire>,
        keeper_notices: Vec<String>,
        startup_notices: Vec<String>,
    ) {
        self.boot(boot, seal);
        self.keeper_events(retired, keeper_notices);
        for message in startup_notices {
            self.notice(&message);
        }
        // `begin_run` already saved the new run counter, and the keeper already deleted the
        // retired files durably: the frames recording both go to disk now, not at the first
        // persist, so a power cut cannot leave a run-counter gap or unaccounted retirements.
        if let Stream::Binary(sink) = self {
            let mut sink = Self::sink(sink);
            if let Err(err) = sink.out.sync_data() {
                sink.notice_inner(&format!("startup frames could not be synced to disk: {err}"));
            }
        }
    }

    /// Retire frames and notices the keeper returned with the run's first segment.
    pub(super) fn keeper_events(&self, retired: Vec<Retire>, notices: Vec<String>) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).keeper_events(retired, notices);
        }
    }

    pub(super) fn reload(&self, target: &str, label: &str, rules: usize, path: &Path, elapsed_ms: u128) {
        match self {
            Stream::Ansi => print_line(&ansi_reload(label, rules, path, elapsed_ms)),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::Reload(Reload {
                timestamp_ns: now_epoch_ns(),
                target: target.to_owned(),
                rules: saturating_u32(rules),
                elapsed_ms: saturating_u32(elapsed_ms),
                path: path.to_string_lossy().into_owned(),
            })),
        }
    }

    /// Liveness frame (binary only); seals, then ratchets and saves the key on an epoch change.
    pub(super) fn heartbeat(&self, beat: u64, now_ns: u64) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).heartbeat(beat, now_ns);
        }
    }

    /// Last frame of a clean shutdown; never rotates after it (a keeper reply still
    /// outstanding is taken in first, so its retirements precede it).
    pub(super) fn shutdown(&self, now_ns: u64, boot_id: Option<&str>) {
        match self {
            Stream::Ansi => print_line(&ansi_shutdown(boot_id)),
            Stream::Binary(sink) => {
                let mut sink = Self::sink(sink);
                sink.settle_outstanding();
                sink.emit(&Body::Shutdown(Shutdown {
                    timestamp_ns: now_ns,
                    boot_id: boot_id.map(str::to_owned),
                }));
            }
        }
    }

    pub(crate) fn tamper(&self, now_ns: u64, t: &Tamper) {
        match self {
            Stream::Ansi => print_line(&ansi_tamper(t)),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::LogTamper(LogTamper {
                timestamp_ns: now_ns,
                pid: t.pid,
                ops: t.ops,
                comm: t.comm.clone(),
                path: t.path.clone(),
            })),
        }
    }

    /// Rotates when the open segment is older than its limit.
    pub(super) fn check_rotation_age(&self) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).check_age();
        }
    }

    /// Runs one orphaned-output check of the open segment and emits a notice on a
    /// healthy/broken transition. Segments mode only.
    pub(super) fn check_log_output(&self, guard: &mut log_guard::LogGuard) {
        let Stream::Binary(sink) = self else { return };
        let mut sink = Self::sink(sink);
        let Output::Segments(w) = &sink.out else { return };
        let path = w.dir.join(segment_name(w.segment));
        let Some(verdict) = log_guard::check(w.file.as_fd(), &path) else { return };
        if let Some(message) = guard.observe(verdict, Some(&path)) {
            sink.notice_inner(&message);
        }
    }
}

#[cfg(test)]
impl Stream {
    /// Test hook: asks the source for a new segment as if the size limit was reached.
    fn rotate_now(&self) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).rotate(OpenReason::Size);
        }
    }

    fn without_retry_pause(&self) {
        if let Stream::Binary(sink) = self {
            if let Output::Segments(w) = &mut Self::sink(sink).out {
                w.retry_after = Duration::ZERO;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    use eyelid_common::events::ProcessExitEvent;
    use eyelid_logfmt::decoder::{Anomaly, Frame, SealCheck, StreamDecoder};
    use eyelid_logfmt::history::{HistoryReport, HistoryVerifier};
    use eyelid_logfmt::reader::{FrameReader, Item};
    use eyelid_logfmt::seal::{select_active, Seed, FILE_LEN, SLOT_LEN, SLOT_STRIDE};
    use eyelid_logfmt::segment::list_segments;

    use super::*;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "eyelid-stream-{name}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[derive(Clone, Copy)]
    enum Plan {
        Ok,
        Refuse,
        Lose,
    }

    struct FakeSource {
        dir: PathBuf,
        next: u64,
        plan: Arc<Mutex<VecDeque<Plan>>>,
        calls: Arc<AtomicU64>,
        /// A reply "still in flight" that `take_outstanding` hands over once.
        outstanding: Arc<Mutex<Option<Opened>>>,
    }

    impl FakeSource {
        fn create(&mut self) -> Opened {
            let segment = self.next;
            self.next += 1;
            let file = std::fs::OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(self.dir.join(segment_name(segment)))
                .unwrap();
            Opened {
                file,
                segment,
                prev: None,
                prev_unreadable: false,
                retired: Vec::new(),
                notices: Vec::new(),
            }
        }
    }

    impl SegmentSource for FakeSource {
        fn open(&mut self, _reason: OpenReason) -> Result<Opened, KeeperError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let next = self.plan.lock().unwrap().pop_front().unwrap_or(Plan::Ok);
            match next {
                Plan::Ok => Ok(self.create()),
                Plan::Refuse => Err(KeeperError::Refused("not yet".into())),
                Plan::Lose => Err(KeeperError::Lost),
            }
        }

        fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
            self.outstanding.lock().unwrap().take().map(Ok)
        }
    }

    struct Rig {
        stream: Arc<Stream>,
        logs: PathBuf,
        key_path: PathBuf,
        seed: Seed,
        plan: Arc<Mutex<VecDeque<Plan>>>,
        calls: Arc<AtomicU64>,
        outstanding: Arc<Mutex<Option<Opened>>>,
        source_dir: PathBuf,
    }

    fn boot_info() -> BootInfo {
        BootInfo {
            timestamp_ns: 1,
            boot_id: None,
            boot_time_ns: None,
            daemon_pid: 1,
            version: "test",
            bpf: false,
            observe: false,
        }
    }

    /// Sealed binary stream over fake segments, already past SegmentStart and Boot.
    fn rig(name: &str, plan: Vec<Plan>, max_bytes: u64) -> Rig {
        let dir = temp_dir(name);
        let logs = dir.join("log");
        std::fs::create_dir_all(&logs).unwrap();
        let seed = Seed::from_hex(&"ab".repeat(32)).unwrap();
        let key_path = dir.join("seal.key");
        let store = SealStore::create_for_test(&key_path, &seed, 900, 0);
        let plan = Arc::new(Mutex::new(VecDeque::from(plan)));
        let calls = Arc::new(AtomicU64::new(0));
        let outstanding = Arc::new(Mutex::new(None));
        let mut source = FakeSource {
            dir: logs.clone(),
            next: 1,
            plan: Arc::clone(&plan),
            calls: Arc::clone(&calls),
            outstanding: Arc::clone(&outstanding),
        };
        let first = source.create();
        let started = Stream::binary_segments(
            Some(store),
            0,
            first,
            Box::new(source),
            logs.clone(),
            max_bytes,
            Duration::from_secs(3600),
        );
        assert!(started.seal.is_some());
        started.stream.startup(&boot_info(), started.seal, started.retired, started.notices, Vec::new());
        started.stream.without_retry_pause();
        Rig {
            stream: Arc::new(started.stream),
            logs: logs.clone(),
            key_path,
            seed,
            plan,
            calls,
            outstanding,
            source_dir: logs,
        }
    }

    /// Decodes one file without a seed.
    fn frames_of(path: &Path) -> Vec<Frame> {
        FrameReader::from_decoder(File::open(path).unwrap(), StreamDecoder::new())
            .map(|item| item.unwrap())
            .filter_map(|item| match item {
                Item::Frame(f) => Some(f),
                Item::Anomaly(a) => panic!("anomaly {a:?}"),
            })
            .collect()
    }

    fn lone_segment(name: &str) -> (PathBuf, Opened) {
        let logs = temp_dir(name);
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(logs.join(segment_name(5)))
            .unwrap();
        let opened = Opened {
            file,
            segment: 5,
            prev: None,
            prev_unreadable: false,
            retired: Vec::new(),
            notices: Vec::new(),
        };
        (logs, opened)
    }

    struct NoSource;

    impl SegmentSource for NoSource {
        fn open(&mut self, _reason: OpenReason) -> Result<Opened, KeeperError> {
            Err(KeeperError::Lost)
        }

        fn take_outstanding(&mut self) -> Option<Result<Opened, KeeperError>> {
            None
        }
    }

    fn exit_record(n: u64) -> TelemetryRecord {
        TelemetryRecord::ProcessExit(ProcessExitEvent::new(n as u32, 0, n))
    }

    /// Decodes every segment in order with one decoder; returns frames per file, the anomalies
    /// and the history report.
    fn read_all(rig: &Rig) -> (Vec<Vec<Frame>>, Vec<Anomaly>, HistoryReport) {
        let mut dec = StreamDecoder::new().with_seed(&rig.seed);
        let mut verifier = HistoryVerifier::new(true);
        let mut files = Vec::new();
        let mut anomalies = Vec::new();
        for (index, path) in list_segments(&rig.logs).unwrap() {
            dec.reset();
            let reader = FrameReader::from_decoder(File::open(&path).unwrap(), dec);
            verifier.begin_file(&path, Some(index));
            let mut frames = Vec::new();
            let mut reader = reader;
            for item in reader.by_ref() {
                let item = item.unwrap();
                verifier.observe(&item);
                match item {
                    Item::Frame(f) => frames.push(f),
                    Item::Anomaly(a) => anomalies.push(a),
                }
            }
            verifier.end_file();
            dec = reader.into_decoder();
            files.push(frames);
        }
        (files, anomalies, verifier.finish())
    }

    fn notices(frames: &[Frame], needle: &str) -> usize {
        frames
            .iter()
            .filter(|f| matches!(&f.body, Body::Notice(n) if n.message.contains(needle)))
            .count()
    }

    #[test]
    fn unreadable_predecessor_is_recorded_in_the_segment_start() {
        let (logs, mut opened) = lone_segment("unreadable");
        opened.prev_unreadable = true;
        let started = Stream::binary_segments(
            None,
            0,
            opened,
            Box::new(NoSource),
            logs.clone(),
            u64::MAX,
            Duration::from_secs(3600),
        );
        started.stream.boot(&boot_info(), started.seal);
        let frames = frames_of(&logs.join(segment_name(5)));
        match &frames[0].body {
            Body::SegmentStart(s) => {
                assert_eq!(s.segment, 5);
                assert!(s.prev.is_none());
                assert!(s.prev_unreadable);
            }
            other => panic!("first frame is {other:?}"),
        }
    }

    #[test]
    fn retirement_at_start_followed_by_a_startup_notice_verifies_clean() {
        let (logs, mut opened) = lone_segment("startup-order");
        opened.prev = Some(PrevSegment { segment: 4, link: [0; 16], seq: 0, truncated: false });
        opened.retired = vec![Retire {
            timestamp_ns: 1,
            segment: 4,
            bytes: 10,
            last_ts: 1,
            reason: eyelid_logfmt::body::RetireReason::RetainBytes,
        }];
        opened.notices = vec!["keeper notice".to_owned()];
        let started = Stream::binary_segments(
            None,
            0,
            opened,
            Box::new(NoSource),
            logs.clone(),
            u64::MAX,
            Duration::from_secs(3600),
        );
        started.stream.startup(
            &boot_info(),
            started.seal,
            started.retired,
            started.notices,
            vec!["log sealing disabled: no seal key".to_owned()],
        );
        started.stream.shutdown(9, None);

        let path = logs.join(segment_name(5));
        let kinds: Vec<&str> = frames_of(&path)
            .iter()
            .map(|f| match &f.body {
                Body::SegmentStart(_) => "start",
                Body::Boot(_) => "boot",
                Body::Retire(_) => "retire",
                Body::Notice(n) if n.message == "keeper notice" => "keeper",
                Body::Notice(_) => "startup",
                Body::Shutdown(_) => "shutdown",
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(kinds, ["start", "boot", "retire", "keeper", "startup", "shutdown"]);

        let mut verifier = HistoryVerifier::new(false);
        verifier.begin_file(&path, Some(5));
        for item in FrameReader::from_decoder(File::open(&path).unwrap(), StreamDecoder::new()) {
            verifier.observe(&item.unwrap());
        }
        verifier.end_file();
        assert_eq!(verifier.finish().anomalies, vec![]);
    }

    #[test]
    fn failing_begin_run_still_writes_the_start_and_continues_unsealed() {
        let (logs, opened) = lone_segment("beginfail");
        let seed = Seed::from_hex(&"ab".repeat(32)).unwrap();
        let key_path = logs.join("seal.key");
        let mut store = SealStore::create_for_test(&key_path, &seed, 900, 0);
        store.make_read_only_for_test(&key_path);
        let started = Stream::binary_segments(
            Some(store),
            0,
            opened,
            Box::new(NoSource),
            logs.clone(),
            u64::MAX,
            Duration::from_secs(3600),
        );
        assert!(started.seal.is_none());
        assert!(
            started.notices.iter().any(|n| n.contains("log sealing disabled")),
            "{:?}",
            started.notices
        );
        started.stream.boot(&boot_info(), started.seal);
        started.stream.keeper_events(started.retired, started.notices);
        started.stream.heartbeat(1, 5);

        let frames = frames_of(&logs.join(segment_name(5)));
        assert!(matches!(frames[0].body, Body::SegmentStart(_)));
        match &frames[1].body {
            Body::Boot(b) => assert!(b.seal.is_none()),
            other => panic!("second frame is {other:?}"),
        }
        assert_eq!(notices(&frames, "log sealing disabled"), 1);
        let beat = frames.iter().find(|f| matches!(f.body, Body::Heartbeat(_))).unwrap();
        assert_eq!(beat.seal, SealCheck::Unsealed);
        for (i, f) in frames.iter().enumerate() {
            assert_eq!(f.seq, i as u64);
        }
    }

    #[test]
    fn shutdown_takes_in_an_outstanding_keeper_reply_first() {
        let rig = rig("outstanding", vec![], u64::MAX);
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(rig.source_dir.join(segment_name(2)))
            .unwrap();
        *rig.outstanding.lock().unwrap() = Some(Opened {
            file,
            segment: 2,
            prev: None,
            prev_unreadable: false,
            // Like the real keeper, which deletes the files before reporting them: the retired
            // segment is gone (it was never created here) and older than segment 2.
            retired: vec![Retire {
                timestamp_ns: 9,
                segment: 0,
                bytes: 3,
                last_ts: 4,
                reason: eyelid_logfmt::body::RetireReason::RetainBytes,
            }],
            notices: Vec::new(),
        });
        rig.stream.shutdown(now_epoch_ns(), None);

        let (files, anomalies, report) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        assert_eq!(files.len(), 2);
        let kinds: Vec<&str> = files[1]
            .iter()
            .map(|f| match f.body {
                Body::SegmentStart(_) => "start",
                Body::Retire(_) => "retire",
                Body::Shutdown(_) => "shutdown",
                _ => "other",
            })
            .collect();
        assert_eq!(kinds, vec!["start", "retire", "shutdown"]);
    }

    #[test]
    fn alert_round_trips_as_an_alert_frame() {
        let rig = rig("alert", vec![], u64::MAX);
        let alert = Alert {
            timestamp_ns: 77,
            rule: "hash_mismatch".into(),
            severity: eyelid_common::Severity::Critical,
            pid: Some(4242),
            comm: Some("sh".into()),
            summary: "binary /bin/sh does not match the manifest".into(),
            details: vec![("path".into(), "/bin/sh".into()), ("uid".into(), "0".into())],
        };
        rig.stream.alert(&alert);
        let (files, anomalies, report) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        let found: Vec<&Alert> = files[0]
            .iter()
            .filter_map(|f| match &f.body {
                Body::Alert(a) => Some(a),
                _ => None,
            })
            .collect();
        assert_eq!(found, vec![&alert]);
    }

    #[test]
    fn concurrent_writers_keep_seq_contiguous() {
        let rig = rig("concurrent", vec![], u64::MAX);
        let writers: Vec<_> = (0..4u64)
            .map(|t| {
                let stream = Arc::clone(&rig.stream);
                thread::spawn(move || {
                    for i in 0..5_000 {
                        stream.record(&exit_record(t * 10_000 + i));
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        let (files, anomalies, _) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(files.len(), 1);
        // SegmentStart + Boot + records.
        assert_eq!(files[0].len(), 2 + 20_000);
        for (i, f) in files[0].iter().enumerate() {
            assert_eq!(f.seq, i as u64);
        }
    }

    #[test]
    fn forced_rotations_under_concurrent_writers_verify() {
        let rig = rig("rotate", vec![], u64::MAX);
        let writers: Vec<_> = (0..4u64)
            .map(|t| {
                let stream = Arc::clone(&rig.stream);
                thread::spawn(move || {
                    for i in 0..4_000 {
                        stream.record(&exit_record(t * 10_000 + i));
                    }
                })
            })
            .collect();
        for _ in 0..3 {
            thread::sleep(Duration::from_millis(3));
            rig.stream.rotate_now();
        }
        for w in writers {
            w.join().unwrap();
        }
        rig.stream.shutdown(now_epoch_ns(), None);

        let (files, anomalies, report) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        assert!(report.runs.iter().all(|r| r.anomalies == 0 && r.invalid_seals == 0));
        assert_eq!(files.len(), 4);
        let indexes: Vec<u64> = list_segments(&rig.logs).unwrap().iter().map(|(i, _)| *i).collect();
        let total: usize = files
            .iter()
            .flatten()
            .filter(|f| matches!(f.body, Body::Record(_)))
            .count();
        assert_eq!(total, 16_000);

        for n in 0..files.len() {
            let last = files[n].last().unwrap();
            if n + 1 < files.len() {
                match &last.body {
                    Body::SegmentEnd(e) => assert_eq!(e.next_segment, indexes[n + 1]),
                    other => panic!("segment {n} ends with {other:?}"),
                }
                assert!(matches!(last.seal, SealCheck::Valid { .. }), "{:?}", last.seal);
                let first = &files[n + 1][0];
                assert_eq!(first.seq, 0);
                match &first.body {
                    Body::SegmentStart(s) => {
                        assert_eq!(s.segment, indexes[n + 1]);
                        assert_eq!(
                            s.prev,
                            Some(PrevSegment {
                                segment: indexes[n],
                                link: last.link,
                                seq: last.seq,
                                truncated: false
                            })
                        );
                    }
                    other => panic!("segment {} starts with {other:?}", n + 1),
                }
            } else {
                assert!(matches!(last.body, Body::Shutdown(_)));
            }
        }
    }

    #[test]
    fn refused_rotation_keeps_the_file_and_notifies_once_per_streak() {
        let rig = rig(
            "refused",
            vec![Plan::Refuse, Plan::Refuse, Plan::Refuse, Plan::Ok, Plan::Refuse],
            u64::MAX,
        );
        for _ in 0..3 {
            rig.stream.rotate_now();
            rig.stream.record(&exit_record(1));
        }
        assert_eq!(list_segments(&rig.logs).unwrap().len(), 1);
        rig.stream.rotate_now(); // succeeds
        rig.stream.rotate_now(); // new streak
        rig.stream.record(&exit_record(2));
        let (files, anomalies, _) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert_eq!(files.len(), 2);
        assert_eq!(notices(&files[0], "log rotation failed"), 1);
        assert_eq!(notices(&files[1], "log rotation failed"), 1);
        // The records written during the streak are all in the first file.
        let records = files[0].iter().filter(|f| matches!(f.body, Body::Record(_))).count();
        assert_eq!(records, 3);
    }

    #[test]
    fn lost_keeper_disables_rotation() {
        let rig = rig("lost", vec![Plan::Lose], u64::MAX);
        rig.stream.rotate_now();
        rig.stream.rotate_now();
        rig.stream.rotate_now();
        assert_eq!(rig.calls.load(Ordering::SeqCst), 1);
        assert!(rig.plan.lock().unwrap().is_empty());
        let (files, _, _) = read_all(&rig);
        assert_eq!(files.len(), 1);
        assert_eq!(notices(&files[0], "log rotation disabled"), 1);
    }

    #[test]
    fn size_limit_rotates_from_the_write_path() {
        let rig = rig("size", vec![], 300);
        for i in 0..50 {
            rig.stream.record(&exit_record(i));
        }
        let (files, anomalies, report) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        assert!(report.anomalies.is_empty(), "{:?}", report.anomalies);
        assert!(files.len() > 2);
    }

    #[test]
    fn heartbeat_across_an_epoch_boundary_seals_old_then_new_epoch() {
        let rig = rig("epoch", vec![], u64::MAX);
        let s = 1_000_000_000u64;
        rig.stream.heartbeat(1, 899 * s);
        rig.stream.heartbeat(2, 900 * s);
        rig.stream.heartbeat(3, 901 * s);
        let (files, anomalies, _) = read_all(&rig);
        assert!(anomalies.is_empty(), "{anomalies:?}");
        let epochs: Vec<u64> = files[0]
            .iter()
            .filter(|f| matches!(f.body, Body::Heartbeat(_)))
            .map(|f| match f.seal {
                SealCheck::Valid { epoch } => epoch,
                other => panic!("heartbeat seal {other:?}"),
            })
            .collect();
        assert_eq!(epochs, vec![0, 0, 1]);

        let bytes = std::fs::read(&rig.key_path).unwrap();
        assert_eq!(bytes.len(), FILE_LEN);
        let (active, state) = select_active(&bytes).unwrap();
        assert_eq!(state.epoch, 1);
        let other = 1 - active;
        assert!(bytes[other * SLOT_STRIDE..other * SLOT_STRIDE + SLOT_LEN].iter().all(|b| *b == 0));
    }
}
