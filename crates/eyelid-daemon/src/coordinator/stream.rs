//! Telemetry stream output: ANSI lines on stdout, or the framed, hash-chained, sealed binary
//! log written to stdout or to rotating segments, plus the daemon's own markers (`boot`,
//! `heartbeat`, `notice`, `reload`, `shutdown`, `log_tamper`).

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use eyelid_common::events::{format_time, TelemetryRecord};
use eyelid_common::util::now_epoch_ns;
use eyelid_common::{Alert, DeviceEvent, HwInventory};
use eyelid_logfmt::body::{
    Body, Boot, Heartbeat as HeartbeatBody, LogTamper, Notice, NoticeLevel, PrevSegment, Reload,
    Retire, SealInfo, SegmentEnd, SegmentStart, Shutdown,
};
use eyelid_logfmt::encoder::FrameEncoder;
use eyelid_logfmt::notice::{NoticeCategory, NoticePolicy};
use eyelid_logfmt::render::{format_device_event, format_hw_inventory};
use eyelid_logfmt::segment::segment_name;

use crate::devices::DeviceSink;
use crate::log_guard;
use crate::log_keeper::{KeeperClient, KeeperError, OpenReason, Opened};
use crate::log_tap::{describe, Tamper};
use crate::seal_store::SealStore;

/// A notice waiting to be written: its category and text.
pub(crate) type PendingNotice = (NoticeCategory, String);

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
    /// This run loaded and attached its taps (`Origin::Loaded`).
    taps_loaded: bool,
}

impl BootInfo {
    /// `taps`: the origin of the taps this run uses, `None` without taps.
    pub(super) fn capture(bpf: bool, observe: bool, taps: Option<&eyelid_bpf::Origin>) -> Self {
        Self {
            timestamp_ns: now_epoch_ns(),
            boot_id: read_boot_id(),
            boot_time_ns: eyelid_bpf::realtime_boot_offset_ns().ok(),
            daemon_pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION"),
            bpf,
            observe,
            taps_loaded: matches!(taps, Some(eyelid_bpf::Origin::Loaded { .. })),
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
        Some(Self {
            interval,
            next,
            seq: 0,
        })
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
        "\x1b[1;34m[BOOT]\x1b[0m     eyelidd {} pid {} boot_id {} bpf={} observe={} taps_loaded={}",
        boot.version,
        boot.daemon_pid,
        boot.boot_id.as_deref().unwrap_or("-"),
        boot.bpf,
        boot.observe,
        boot.taps_loaded
    )
}

fn ansi_shutdown(boot_id: Option<&str>) -> String {
    format!(
        "\x1b[1;34m[SHUTDOWN]\x1b[0m eyelidd stopped, boot_id {}",
        boot_id.unwrap_or("-")
    )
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
            eyelid_common::error!("eyelidd: error: log write failed: {err}");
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
    /// The latest manifest fingerprint notice, repeated at the start of every segment so the
    /// newest segment always holds the baseline a later start compares against.
    manifest_notice: Option<String>,
    /// The same for the hardware baseline fingerprint notice.
    hardware_notice: Option<String>,
    /// Severity written with each notice.
    notices: NoticePolicy,
}

/// The fingerprint a `<prefix><path>: <N> entries, fingerprint <hex>` notice prints.
fn notice_baseline(prefix: &str, message: &str) -> Option<eyelid_logfmt::seal::BaselineFp> {
    let (path, fingerprint) = super::parse_fingerprint_notice(prefix, message)?;
    eyelid_logfmt::seal::BaselineFp::from_notice(path, fingerprint)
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

    fn notice_frame(&mut self, category: NoticeCategory, message: &str) {
        self.emit(&Body::Notice(Notice {
            timestamp_ns: now_epoch_ns(),
            level: NoticeLevel::Warning,
            message: message.to_owned(),
            category: category.as_str().to_owned(),
            severity: self.notices.severity(category),
        }));
    }

    /// stderr plus a notice frame, without a rotation check.
    fn notice_inner(&mut self, category: NoticeCategory, message: &str) {
        eyelid_common::warn!("Warning: {message}");
        self.notice_frame(category, message);
    }

    fn check_age(&mut self) {
        if let Output::Segments(w) = &self.out {
            if !w.lost && w.created.elapsed() >= w.max_age {
                self.rotate(OpenReason::Age);
            }
        }
    }

    fn rotate(&mut self, reason: OpenReason) {
        let Output::Segments(w) = &mut self.out else {
            return;
        };
        if w.lost || w.retry_at.is_some_and(|t| Instant::now() < t) {
            return;
        }
        match w.source.open(reason) {
            Ok(opened) => self.switch(opened),
            Err(KeeperError::Lost) => {
                w.lost = true;
                self.notice_inner(
                    NoticeCategory::Log,
                    "log rotation disabled: log keeper lost",
                );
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
                    self.notice_inner(
                        NoticeCategory::Log,
                        &format!("log rotation failed: {why}; keeping the current segment"),
                    );
                }
            }
        }
    }

    /// Before the last frame: takes in a keeper reply still outstanding after a timeout. The
    /// keeper has already created that segment and retired old ones, so the log continues in
    /// it and the retirements are recorded rather than lost with the process.
    fn settle_outstanding(&mut self) {
        let Output::Segments(w) = &mut self.out else {
            return;
        };
        if let Some(Ok(opened)) = w.source.take_outstanding() {
            self.switch(opened);
        }
    }

    /// Ends the current segment and continues the chain in `opened`.
    fn switch(&mut self, opened: Opened) {
        let Opened {
            file,
            segment,
            retired,
            notices,
            ..
        } = opened;
        self.emit(&Body::SegmentEnd(SegmentEnd {
            timestamp_ns: now_epoch_ns(),
            next_segment: segment,
        }));
        let (link, seq) = self.enc.state();
        let Output::Segments(w) = &mut self.out else {
            return;
        };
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
            prev: Some(PrevSegment {
                segment: old,
                link,
                seq,
                truncated: false,
            }),
            prev_unreadable: false,
        }));
        self.keeper_events(
            retired,
            notices
                .into_iter()
                .map(|message| (NoticeCategory::Log, message))
                .collect(),
        );
        if let Some(message) = self.manifest_notice.take() {
            self.notice_frame(NoticeCategory::Manifest, &message);
            self.manifest_notice = Some(message);
        }
        if let Some(message) = self.hardware_notice.take() {
            self.notice_frame(NoticeCategory::HardwareBaseline, &message);
            self.hardware_notice = Some(message);
        }
        self.persist_seal();
    }

    /// Frames for what the keeper reports about an open: retirements, then notices.
    fn keeper_events(&mut self, retired: Vec<Retire>, notices: Vec<PendingNotice>) {
        for r in retired {
            self.emit(&Body::Retire(r));
        }
        for (category, message) in notices {
            self.notice_inner(category, &message);
        }
    }

    /// Saves the current key and segment; one notice per failure streak. The segment's frames
    /// reach the disk first, so the saved state never runs ahead of the data it covers.
    fn persist_seal(&mut self) {
        let segment = self.out.segment();
        let Some(epoch) = self.enc.key_epoch() else {
            return;
        };
        if self.store.is_none() {
            return;
        }
        let synced = self.out.sync_data();
        let Some(store) = self.store.as_mut() else {
            return;
        };
        let Some(key) = self.enc.ratchet_to(epoch) else {
            return;
        };
        let saved = synced.and_then(|()| store.persist(key, segment));
        match saved {
            Ok(()) => self.persist_warned = false,
            Err(err) if !self.persist_warned => {
                self.persist_warned = true;
                self.notice_inner(
                    NoticeCategory::Seal,
                    &format!(
                        "seal key could not be saved: {err}; forward security is weakened until it can"
                    ),
                );
            }
            Err(_) => {}
        }
    }

    fn heartbeat(&mut self, beat: u64, now_ns: u64) {
        self.emit(&Body::Heartbeat(HeartbeatBody {
            timestamp_ns: now_ns,
            beat,
        }));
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
    pub(crate) notices: Vec<PendingNotice>,
}

impl DeviceSink for Stream {
    fn device_event(&self, event: &DeviceEvent) {
        Stream::device_event(self, event);
    }

    fn inventory(&self, part: &HwInventory) {
        Stream::hw_inventory(self, part);
    }

    fn alert(&self, alert: &Alert) {
        Stream::alert(self, alert);
    }

    fn notice(&self, message: &str) {
        Stream::notice(self, NoticeCategory::Devices, message);
    }
}

/// The telemetry stream, shared as `Arc<Stream>`.
#[expect(
    clippy::large_enum_variant,
    reason = "one long-lived value per daemon; its size is irrelevant"
)]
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
    pub(crate) fn binary_stdout(notices: NoticePolicy) -> Self {
        let mut sink = BinarySink {
            enc: FrameEncoder::new(None),
            store: None,
            out: Output::Stdout,
            persist_warned: false,
            manifest_notice: None,
            hardware_notice: None,
            notices,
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
    #[expect(
        clippy::too_many_arguments,
        reason = "called from one place; the arguments are the stream's whole configuration"
    )]
    pub(crate) fn binary_segments(
        store: Option<SealStore>,
        now_ns: u64,
        mut opened: Opened,
        source: Box<dyn SegmentSource + Send>,
        dir: PathBuf,
        max_bytes: u64,
        max_age: Duration,
        policy: NoticePolicy,
    ) -> Started {
        let retired = std::mem::take(&mut opened.retired);
        let mut notices: Vec<PendingNotice> = std::mem::take(&mut opened.notices)
            .into_iter()
            .map(|message| (NoticeCategory::Log, message))
            .collect();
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
            manifest_notice: None,
            hardware_notice: None,
            notices: policy,
        };
        sink.emit(&start);

        let mut key = None;
        let mut seal = None;
        if let Some(mut store) = store {
            // The start frame is on disk before the run is recorded.
            let begun = sink
                .out
                .sync_data()
                .and_then(|()| store.begin_run(now_ns, segment));
            match begun {
                Ok(run) => {
                    key = Some(run.key);
                    seal = Some(run.info);
                    if let Some(err) = run.cleanup_error {
                        // The run number is committed: carry on sealed, as `persist_seal` does.
                        notices.push((
                            NoticeCategory::Seal,
                            format!(
                                "seal key could not be saved: {err}; forward security is weakened until it can"
                            ),
                        ));
                    }
                    sink.store = Some(store);
                }
                Err(err) => notices.push((
                    NoticeCategory::Seal,
                    format!("log sealing disabled: seal state could not be updated: {err}"),
                )),
            }
        }
        // The start frame carries no seal, so replaying it into an encoder that holds the run's
        // key (the frame itself is already on disk) leaves that encoder exactly where the
        // keyless one is: seq 0 with the start frame's link.
        sink.enc = FrameEncoder::new(key);
        let _ = sink.enc.encode(&start);
        Started {
            stream: Stream::Binary(Mutex::new(sink)),
            seal,
            retired,
            notices,
        }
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
                taps_loaded: info.taps_loaded,
                boot_id: info.boot_id.clone(),
                boot_time_ns: info.boot_time_ns,
                seal,
            })),
        }
    }

    /// Prints an operator-visible warning to stderr and the telemetry stream.
    pub(crate) fn notice(&self, category: NoticeCategory, message: &str) {
        match self {
            Stream::Ansi => {
                eyelid_common::warn!("Warning: {message}");
                print_line(&ansi_notice(message));
            }
            Stream::Binary(sink) => {
                let mut sink = Self::sink(sink);
                sink.notice_inner(category, message);
                sink.after_frame();
            }
        }
    }

    /// Records the manifest notice repeated at every segment rotation, without writing it now
    /// (startup writes it with the other startup notices).
    pub(super) fn remember_manifest_notice(&self, message: String) {
        if let Stream::Binary(sink) = self {
            let mut sink = Self::sink(sink);
            if let (Some(store), Some(fp)) =
                (&mut sink.store, notice_baseline("manifest ", &message))
            {
                store.set_manifest_fp(fp);
            }
            sink.manifest_notice = Some(message);
        }
    }

    /// Writes the manifest fingerprint notice and repeats it at every later segment start.
    pub(super) fn manifest_notice(&self, message: &str) {
        self.remember_manifest_notice(message.to_owned());
        self.notice(NoticeCategory::Manifest, message);
        self.persist_seal();
    }

    /// Saves the seal state now (binary only): the fingerprints a notice just logged.
    fn persist_seal(&self) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).persist_seal();
        }
    }

    /// Records the hardware baseline notice repeated at every segment rotation, without
    /// writing it now.
    pub(super) fn remember_hardware_notice(&self, message: String) {
        if let Stream::Binary(sink) = self {
            let mut sink = Self::sink(sink);
            if let (Some(store), Some(fp)) = (
                &mut sink.store,
                notice_baseline("hardware baseline ", &message),
            ) {
                store.set_hardware_fp(fp);
            }
            sink.hardware_notice = Some(message);
        }
    }

    /// Writes the hardware baseline fingerprint notice and repeats it at every later segment start.
    pub(super) fn hardware_notice(&self, message: &str) {
        self.remember_hardware_notice(message.to_owned());
        self.notice(NoticeCategory::HardwareBaseline, message);
        self.persist_seal();
    }

    /// A kernel device event or rescan finding: a `device_event` frame, or a line in ANSI mode.
    pub(crate) fn device_event(&self, event: &DeviceEvent) {
        match self {
            Stream::Ansi => print_line(&format!(
                "[{}] {}",
                format_time(event.timestamp_ns),
                format_device_event(event, true)
            )),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::DeviceEvent(event.clone())),
        }
    }

    /// One part of a class inventory: an `hw_inventory` frame, or a line in ANSI mode.
    pub(crate) fn hw_inventory(&self, inv: &HwInventory) {
        match self {
            Stream::Ansi => print_line(&format!(
                "[{}] {}",
                format_time(inv.timestamp_ns),
                format_hw_inventory(inv, true)
            )),
            Stream::Binary(sink) => Self::sink(sink).write(&Body::HwInventory(inv.clone())),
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
        keeper_notices: Vec<PendingNotice>,
        startup_notices: Vec<PendingNotice>,
    ) {
        self.boot(boot, seal);
        self.keeper_events(retired, keeper_notices);
        for (category, message) in startup_notices {
            self.notice(category, &message);
        }
        // The startup notices carry the fingerprints the seal state keeps.
        self.persist_seal();
        // `begin_run` already saved the new run counter, and the keeper already deleted the
        // retired files durably: the frames recording both go to disk now, not at the first
        // persist, so a power cut cannot leave a run-counter gap or unaccounted retirements.
        if let Stream::Binary(sink) = self {
            let mut sink = Self::sink(sink);
            if let Err(err) = sink.out.sync_data() {
                sink.notice_inner(
                    NoticeCategory::Log,
                    &format!("startup frames could not be synced to disk: {err}"),
                );
            }
        }
    }

    /// Retire frames and notices the keeper returned with the run's first segment.
    pub(super) fn keeper_events(&self, retired: Vec<Retire>, notices: Vec<PendingNotice>) {
        if let Stream::Binary(sink) = self {
            Self::sink(sink).keeper_events(retired, notices);
        }
    }

    pub(super) fn reload(
        &self,
        target: &str,
        label: &str,
        rules: usize,
        path: &Path,
        elapsed_ms: u128,
    ) {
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
        let Output::Segments(w) = &sink.out else {
            return;
        };
        let path = w.dir.join(segment_name(w.segment));
        let Some(verdict) = log_guard::check(w.file.as_fd(), &path) else {
            return;
        };
        if let Some(message) = guard.observe(verdict, Some(&path)) {
            sink.notice_inner(NoticeCategory::Log, &message);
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
mod tests;
