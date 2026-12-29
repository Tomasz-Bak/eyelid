//! Coordinator engine orchestrating passive DNS observation, telemetry tracking, and POSIX
//! signal handling.

pub(crate) mod stream;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eyelid_common::events::{DnsEvent, TelemetryRecord};
use eyelid_dns::{Conflict, DnsSink, Observer, PacketSocket, ATTRIBUTION_GRACE_MS};
use eyelid_hw::rules::RULE_HARDWARE_BASELINE_CHANGE;
use eyelid_hw::sysfs::{DirectReader, HostRoot, PrivReader};
use eyelid_hw::uevent::{Recv, UeventSocket};
use eyelid_logfmt::body::{Body, Retire, SealInfo};
use eyelid_logfmt::decoder::StreamDecoder;
use eyelid_logfmt::notice::NoticeCategory;
use eyelid_logfmt::reader::{FrameReader, Item};
use eyelid_logfmt::seal::BaselineFp;
use eyelid_logfmt::segment::list_segments;
use eyelid_telemetry::helper::HelperClient;
use eyelid_telemetry::image_manifest::LayerManifest;
use eyelid_telemetry::lineage::{self, Lineage, ProcFs};
use eyelid_telemetry::resolver_writers::WriterQueue;
use eyelid_telemetry::rules::{RULE_DNS_BLOCKLIST, RULE_HASH_MISMATCH, RULE_MANIFEST_CHANGE};
use eyelid_telemetry::{
    install_basis_version, Blocklist, DnsFinding, DnsRuleChecker, DomainCache, Manifest,
    ManifestChange, Rules, Ruleset, SocketTable, TapProcessor, Whitelist,
    DEFAULT_DOMAIN_CACHE_CAPACITY, EYELID_DAEMON_PATH, EYELID_INSTALL_PATHS, INSTALL_BASIS_PREFIX,
};

use crate::config::{DaemonConfig, OutputFormat, RulesConfig};
use crate::devices::{self, BaselineSource, DeviceMonitor, Hardware, NoPrivReader, SharedHardware};
use crate::exe_helper::{self, HelperProcess};
use crate::log_guard;
use crate::log_keeper::{self, KeeperClient, KeeperError, KeeperProcess, OpenReason};
use crate::log_tap::{self, LogTap};
use crate::pkgdb::{PkgDb, Verification};
use crate::privileges;
use crate::resolver_tap::{self, ResolverTap};
use crate::sd_notify::{self, Notifier, Watchdog};
use crate::seal_store::SealStore;
use crate::signals;
use crate::snapshot;
use stream::{BootInfo, Heartbeat, PendingNotice, Stream};

/// Interval between periodic orphaned-output checks.
const LOG_GUARD_INTERVAL: Duration = Duration::from_secs(5);
/// Interval between main coordinator tick iterations.
const MAIN_TICK: Duration = Duration::from_millis(100);
/// Interval between periodic stale socket cleanups.
const SOCKET_CLEANUP_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout in milliseconds for eBPF tap ringbuf polling.
const TAP_POLL_TIMEOUT_MS: i32 = 100;
/// The same timeout as a `Duration`, for the observer's wait on the snapshot gate.
const TAP_POLL_TIMEOUT: Duration = Duration::from_millis(TAP_POLL_TIMEOUT_MS as u64);
/// Interval between checks of the kernel's lost-event counter.
const DROP_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Master runtime coordinator managing subsystems and lifecycle.
pub struct Coordinator {
    /// Runtime daemon configuration.
    pub config: DaemonConfig,
    /// DNS capture socket, opened while still privileged and moved into the observer thread.
    pub capture: Option<PacketSocket>,
    /// Thread-safe active socket table tracking open sockets and mapping client ports to PIDs.
    pub socket_table: Arc<SocketTable>,
    /// Bounded IP→domain cache fed by DNS answers, used to enrich ESTABLISHED socket events.
    pub domain_cache: Arc<DomainCache>,
    /// Thread-safe in-memory trusted binary whitelist.
    pub whitelist: Arc<Whitelist>,
    /// Active detection ruleset, shared with the tap processor and swapped on `SIGHUP`.
    pub rules: Arc<Rules>,
    /// Active eBPF process and socket taps (if loaded).
    pub taps: Option<eyelid_bpf::Taps>,
    /// Exe helper connection and process (forked while root; moved into the tap processor by `run`).
    pub exe_helper: Option<(HelperClient, HelperProcess)>,
    /// Tamper tap on the log directory (opened while root; moved into its thread by `run`).
    pub log_tap: Option<LogTap>,
    /// Resolver writer tap (opened while root; moved into its thread by `run`).
    pub resolver_tap: Option<ResolverTap>,
    /// Writers the resolver tap found, read by the DNS rule checker; inactive without the tap.
    pub resolver_writers: Arc<WriterQueue>,
    /// Execs and exits seen by the tap processor: the resolver tap's writer lineage and the name
    /// of a log tamper actor that already exited.
    lineage: Option<Arc<Lineage>>,
    /// Log keeper (forked while root; rotates and retires segments for `run`).
    pub keeper: Option<(KeeperClient, KeeperProcess)>,
    /// Forward-secure seal state (opened while root; moved into the stream by `run`).
    pub seal_store: Option<SealStore>,
    /// Operator notices raised during setup, emitted right after the boot frame.
    pub startup_notices: Vec<PendingNotice>,
    /// Seal parameters of this run, set by `open_stream` for the boot frame.
    seal_info: Option<SealInfo>,
    /// Retirements and notices the keeper returned with the run's first segment.
    keeper_events: Option<(Vec<Retire>, Vec<PendingNotice>)>,
    /// The last manifest ever loaded, kept while `hash_mismatch` is disabled so that the next
    /// load is diffed against it.
    last_manifest: Mutex<Option<LastManifest>>,
    /// Root the package database is read from when re-verifying annotated manifest changes.
    pkg_root: PathBuf,
    /// The running daemon, against which `install:` annotations are re-verified.
    identity: SelfIdentity,
    /// The manifest notice written at startup, handed to the stream for every segment rotation.
    manifest_notice: Option<String>,
    /// Alerts raised while starting up (manifest changed while the daemon was stopped).
    startup_alerts: Vec<eyelid_common::Alert>,
    /// Device rules and hardware baseline, shared with the device thread and swapped on `SIGHUP`.
    pub hardware: Arc<SharedHardware>,
    /// The hardware baseline notice written at startup, handed to the stream for every rotation.
    hardware_notice: Option<String>,
    /// Uevent socket and startup inventory read while root (`[devices] monitor`).
    device_boot: Option<DeviceBoot>,
    /// Interval between periodic stale socket cleanups (default `SOCKET_CLEANUP_INTERVAL`).
    pub cleanup_interval: Duration,
    /// Service-manager notifications, connected while still root (inert outside systemd).
    notifier: Notifier,
}

impl Coordinator {
    /// Creates and initializes the `Coordinator`.
    ///
    /// Opens the DNS capture socket before privilege dropping (it needs `CAP_NET_RAW`); if that
    /// is denied, a diagnostic remediation hint is printed.
    pub fn new(config: DaemonConfig) -> io::Result<Self> {
        let notifier = Notifier::from_env();
        let capture = if config.observe {
            Some(open_capture()?)
        } else {
            None
        };
        let socket_table = Arc::new(SocketTable::with_exit_grace(
            Duration::from_millis(config.response_timeout_ms)
                + Duration::from_millis(config.late_window_ms)
                + Duration::from_millis(eyelid_dns::ATTRIBUTION_GRACE_MS),
        ));
        let domain_cache = Arc::new(DomainCache::new(DEFAULT_DOMAIN_CACHE_CAPACITY));
        let whitelist = load_whitelist(&config);
        let mut startup_notices = Vec::new();
        let identity = SelfIdentity::running();
        let (rules, loaded_manifest, hardware) = load_rules(&config, &mut startup_notices)?;
        let hardware_notice = hardware.source.as_ref().map(BaselineSource::notice);
        let device_boot = config
            .devices
            .monitor
            .then(|| open_devices(&mut startup_notices));
        let manifest_notice = loaded_manifest.as_ref().map(LoadedManifest::notice);
        let (taps, exe_helper) = if config.bpf {
            let (taps, helper) = load_taps(&config, &mut startup_notices)?;
            (Some(taps), Some(helper))
        } else {
            (None, None)
        };
        let (keeper, log_tap, seal_store) = open_log_services(&config, &mut startup_notices)?;
        // The previous runs' log and seal state are read before this run opens its own segment.
        let startup_alerts = startup_alerts(
            &config,
            loaded_manifest.as_ref(),
            hardware.source.as_ref(),
            seal_store.as_ref(),
            &identity,
        );
        let hardware = Arc::new(SharedHardware::new(hardware));
        let last_manifest = Mutex::new(loaded_manifest.map(LastManifest::from));
        let resolver_tap = open_resolver_tap(capture.is_some(), &rules, &mut startup_notices);
        let lineage = (resolver_tap.is_some() || (log_tap.is_some() && taps.is_some()))
            .then(|| Arc::new(Lineage::new(lineage::DEFAULT_CAPACITY)));
        // Executables resolve through the exe helper only: without it (`--no-bpf`) a lineage
        // has no paths and `writers` cannot be checked.
        let resolver_writers = Arc::new(WriterQueue::new(
            resolver_tap.is_some(),
            exe_helper.is_some(),
            lineage.clone(),
        ));

        Ok(Self {
            config,
            capture,
            socket_table,
            domain_cache,
            whitelist,
            rules,
            taps,
            exe_helper,
            log_tap,
            resolver_tap,
            resolver_writers,
            lineage,
            keeper,
            seal_store,
            startup_notices,
            seal_info: None,
            keeper_events: None,
            last_manifest,
            pkg_root: PathBuf::from("/"),
            identity,
            manifest_notice,
            startup_alerts,
            hardware,
            hardware_notice,
            device_boot,
            cleanup_interval: SOCKET_CLEANUP_INTERVAL,
            notifier,
        })
    }

    /// Runs the coordinator runtime loop.
    ///
    /// 1. Drops elevated privileges (root via `--user`/`--group`; file/ambient capabilities
    ///    outright), keeping only the already-open capture socket and tap descriptors.
    /// 2. Spawns the DNS observer thread, which emits one `dns_query` record per exchange.
    /// 3. Formats and streams telemetry records to STDOUT according to `config.format`.
    /// 4. Handles dynamic whitelist reload on `SIGHUP`.
    /// 5. Performs graceful shutdown on `SIGINT` / `SIGTERM`.
    pub fn run(mut self) -> io::Result<()> {
        self.drop_privileges()?;

        let format = self.config.format;
        let shutdown = Arc::new(AtomicBool::new(false));

        let (stream, keeper_proc) = self.open_stream()?;
        let stream = Arc::new(stream);
        // The boot frame follows the segment start: nothing below emits before it.
        if let Some(notice) = self.manifest_notice.take() {
            stream.remember_manifest_notice(notice);
        }
        if let Some(notice) = self.hardware_notice.take() {
            stream.remember_hardware_notice(notice);
        }
        let boot = BootInfo::capture(
            self.config.bpf,
            self.config.observe,
            self.taps.as_ref().map(eyelid_bpf::Taps::origin),
        );
        let (retired, keeper_notices) = self.keeper_events.take().unwrap_or_default();
        stream.startup(
            &boot,
            self.seal_info.take(),
            retired,
            keeper_notices,
            std::mem::take(&mut self.startup_notices),
        );
        for alert in std::mem::take(&mut self.startup_alerts) {
            stream.alert(&alert);
        }
        // The exe helper (cloned: the tap thread keeps its own handle) reads the root-only
        // attributes once the privileges are gone.
        let priv_reader: Arc<dyn PrivReader> = match &self.exe_helper {
            Some((client, _)) => Arc::new(client.clone()),
            None => Arc::new(NoPrivReader),
        };
        let device_setup = self.announce_devices(priv_reader, &stream);
        let mut heartbeat = (format == OutputFormat::Binary)
            .then(|| {
                Heartbeat::new(
                    Duration::from_secs(self.config.heartbeat_secs),
                    Instant::now(),
                )
            })
            .flatten();
        let mut log_guard = log_guard::LogGuard::new();
        let mut last_guard_check = Instant::now();
        stream.check_log_output(&mut log_guard);

        // The boot-time snapshot (BPF taps only) is emitted by the tap thread before it polls.
        // The DNS observer waits on this channel until the snapshot is out (the tap thread drops
        // the sender), so no live event precedes it; without taps there is nothing to wait for.
        let (snapshot_done_tx, snapshot_done_rx) = mpsc::channel::<()>();
        let snapshot_gate = self.taps.is_some().then_some(snapshot_done_rx);

        let resolver_helper = self.exe_helper.as_ref().map(|(c, _)| c.clone());
        let resolver_live = Arc::new(AtomicU64::new(0));
        let resolver_tap_handle =
            self.spawn_resolver_tap(&shutdown, &stream, resolver_helper, &resolver_live);
        let observer_live = Arc::new(AtomicU64::new(0));
        let tap_live = Arc::new(AtomicU64::new(0));
        let observer_handle = self.capture.take().map(|socket| {
            self.spawn_observer(socket, snapshot_gate, &shutdown, &stream, &observer_live)
        });
        let (tap_handle, mut helper_proc) = self.spawn_tap_thread(
            snapshot_done_tx,
            (boot.boot_time_ns, boot.timestamp_ns),
            &shutdown,
            &stream,
            &tap_live,
        );
        let skip_pids: Vec<u32> = std::iter::once(std::process::id())
            .chain(keeper_proc.as_ref().map(KeeperProcess::pid))
            .collect();
        let log_live = Arc::new(AtomicU64::new(0));
        let log_tap_handle = self.spawn_log_tap(&shutdown, &stream, skip_pids, &log_live);
        let device_live = Arc::new(AtomicU64::new(0));
        let device_handle = device_setup.and_then(|(monitor, socket)| {
            self.spawn_device_thread(monitor, socket, &shutdown, &stream, &device_live)
        });

        // Workers that actually run must keep advancing their counters for the watchdog.
        let live = sd_notify::started([
            (observer_handle.is_some(), observer_live),
            (tap_handle.is_some(), tap_live),
            (device_handle.is_some(), device_live),
            (log_tap_handle.is_some(), log_live),
            (resolver_tap_handle.is_some(), resolver_live),
        ]);
        let mut watchdog = Watchdog::from_env(Instant::now(), live.len());
        let mut status = sd_notify::status_line(
            self.config.bpf,
            self.config.observe,
            self.seal_info.is_some(),
        );
        if device_handle.is_some() {
            status.push_str("; devices: on");
        }
        if log_tap_handle.is_some() {
            status.push_str("; log tap: on");
        }
        if resolver_tap_handle.is_some() {
            status.push_str("; resolver tap: on");
        }
        self.notifier.ready(&status);

        let mut last_cleanup = Instant::now();
        while !signals::is_shutdown_requested() {
            thread::sleep(MAIN_TICK);

            if signals::check_and_clear_reload_requested() {
                self.notifier.reloading();
                self.reload(&stream);
                self.notifier.ready(&status);
            }
            if let Some(wd) = watchdog.as_mut() {
                wd.poll(Instant::now(), &live, &self.notifier);
            }

            stream.check_rotation_age();

            if last_cleanup.elapsed() >= self.cleanup_interval {
                last_cleanup = Instant::now();
                self.evict_stale_sockets();
            }

            // Periodic orphaned-output check (stdout is a file that was unlinked/rotated away)
            if last_guard_check.elapsed() >= LOG_GUARD_INTERVAL {
                last_guard_check = Instant::now();
                stream.check_log_output(&mut log_guard);
            }

            // Heartbeat: proves the daemon was alive; a gap or beat jump in the log shows loss.
            if let Some(beat) = heartbeat.as_mut().and_then(|hb| hb.poll(Instant::now())) {
                stream.heartbeat(beat, eyelid_common::util::now_epoch_ns());
            }
        }

        // Graceful shutdown requested
        self.notifier.stopping();
        shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = observer_handle {
            let _ = handle.join();
        }
        if let Some(handle) = device_handle {
            let _ = handle.join();
        }
        // Joined before the tap result is inspected, so every exit path stops it first.
        if let Some(handle) = log_tap_handle {
            let _ = handle.join();
        }
        // It holds an exe helper client: joined before the tap thread's helper reaping.
        if let Some(handle) = resolver_tap_handle {
            let _ = handle.join();
        }
        if let Some(handle) = tap_handle {
            let tap_result = handle.join();
            // The tap thread owned the helper client, so the helper has seen EOF by now.
            if let Some(helper) = helper_proc.take() {
                helper.reap();
            }
            match tap_result {
                Ok(result) => result?,
                Err(_) => return Err(io::Error::other("tap thread panicked")),
            }
        }

        // Last frame of a clean shutdown; a tap failure returned above without it.
        stream.shutdown(eyelid_common::util::now_epoch_ns(), boot.boot_id.as_deref());
        // Every other holder of the stream is joined, so dropping it closes the keeper's socket
        // and lets the keeper exit.
        drop(stream);
        if let Some(proc) = keeper_proc {
            proc.reap();
        }
        Ok(())
    }

    /// Builds the output stream: ANSI lines, binary to stdout, or binary into log segments (the
    /// run's first segment is opened through the keeper). Also returns the keeper process.
    fn open_stream(&mut self) -> io::Result<(Stream, Option<KeeperProcess>)> {
        if self.config.format == OutputFormat::Ansi {
            return Ok((Stream::Ansi, None));
        }
        let store = self.seal_store.take();
        let Some((mut client, proc)) = self.keeper.take() else {
            // Binary to stdout is never sealed: no seal state is touched.
            return Ok((Stream::binary_stdout(self.config.notices), None));
        };
        let dir = self
            .config
            .log
            .dir
            .clone()
            .ok_or_else(|| io::Error::other("log keeper running without a log directory"))?;
        let opened = client
            .open(OpenReason::Start)
            .map_err(|err| keeper_error(&dir, err))?;
        // The segment's start frame is written before the run is recorded in the seal state; a
        // seal state that cannot be saved turns sealing off for this run instead of stopping it.
        let started = Stream::binary_segments(
            store,
            eyelid_common::util::now_epoch_ns(),
            opened,
            Box::new(client),
            dir,
            self.config.log.segment_max_bytes,
            self.config.log.segment_max_age,
            self.config.notices,
        );
        self.seal_info = started.seal;
        self.keeper_events = Some((started.retired, started.notices));
        Ok((started.stream, Some(proc)))
    }

    /// Drops root (via `--user`/`--group`) or, when started unprivileged, any file/ambient
    /// capabilities; only descriptors opened beforehand stay usable.
    fn drop_privileges(&self) -> io::Result<()> {
        if !privileges::is_root() {
            // Started unprivileged with file or ambient capabilities: the capture socket is
            // open, so nothing needs them any more.
            return privileges::drop_capabilities();
        }
        match (&self.config.user, &self.config.group) {
            (Some(user), Some(group)) => privileges::drop_privileges(user, group),
            (Some(user), None) => privileges::drop_privileges(user, user),
            (None, Some(group)) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Privilege dropping group '{group}' specified without target user (--user <name> required)"
                ),
            )),
            (None, None) => Ok(()),
        }
    }

    /// Spawns the DNS observer thread. `snapshot_gate` holds it back until the tap thread has
    /// emitted the boot-time snapshot.
    fn spawn_observer(
        &self,
        socket: PacketSocket,
        snapshot_gate: Option<mpsc::Receiver<()>>,
        shutdown: &Arc<AtomicBool>,
        stream: &Arc<Stream>,
        liveness: &Arc<AtomicU64>,
    ) -> JoinHandle<()> {
        let stream = Arc::clone(stream);
        let record_domains = self.taps.is_some();
        // Attribution needs the tap thread's socket table, filled by the optional fib probes;
        // without them nothing could ever resolve, so events are never held back waiting for it.
        let attribution_grace = if self.taps.as_ref().is_some_and(|t| t.fib_attached()) {
            Duration::from_millis(ATTRIBUTION_GRACE_MS)
        } else {
            Duration::ZERO
        };
        let mut observer = Observer::new(
            Arc::clone(&self.socket_table),
            Duration::from_millis(self.config.response_timeout_ms),
            attribution_grace,
        )
        .with_late_window(Duration::from_millis(self.config.late_window_ms));
        let mut sink = DnsStreamSink {
            stream: Arc::clone(&stream),
            rules: eyelid_telemetry::DnsRuleChecker::new(Arc::clone(&self.rules))
                .with_writers(Arc::clone(&self.resolver_writers)),
            domain_cache: record_domains.then(|| Arc::clone(&self.domain_cache)),
            findings: Vec::new(),
        };
        let shutdown = Arc::clone(shutdown);
        let liveness = Arc::clone(liveness);
        thread::spawn(move || {
            if let Some(gate) = snapshot_gate {
                // Returns on the tap thread's drop of the sender (also if it died early); the
                // wait is sliced so the watchdog counter keeps advancing during a long scan.
                while let Err(mpsc::RecvTimeoutError::Timeout) = gate.recv_timeout(TAP_POLL_TIMEOUT)
                {
                    liveness.fetch_add(1, Ordering::Relaxed);
                }
            }
            // The resolvers are read (and announced) before the first query is judged.
            sink.tick();
            let result =
                eyelid_dns::observer::run(&socket, &mut observer, &shutdown, &liveness, &mut sink);
            if let Err(e) = result {
                eyelid_common::error!("Error: DNS capture failed: {e}");
                signals::set_shutdown_requested(true);
            }
        })
    }

    /// Spawns the eBPF tap thread when taps were loaded. Also returns the exe helper process,
    /// whose client moves into the tap processor; the caller reaps it after the thread ends.
    fn spawn_tap_thread(
        &mut self,
        snapshot_done: mpsc::Sender<()>,
        snapshot_clock: (Option<u64>, u64),
        shutdown: &Arc<AtomicBool>,
        stream: &Arc<Stream>,
        liveness: &Arc<AtomicU64>,
    ) -> (Option<JoinHandle<io::Result<()>>>, Option<HelperProcess>) {
        let (helper_client, helper_proc) = match self.exe_helper.take() {
            Some((client, proc)) => (Some(client), Some(proc)),
            None => (None, None),
        };
        let Some(mut taps) = self.taps.take() else {
            return (None, helper_proc);
        };
        let mut processor = TapProcessor::new(
            Arc::clone(&self.socket_table),
            Arc::clone(&self.domain_cache),
            Arc::clone(&self.whitelist),
            self.config.hash_cache_capacity,
        )
        .with_rules(Arc::clone(&self.rules));
        if let Some(lineage) = &self.lineage {
            processor = processor.with_lineage(Arc::clone(lineage));
        }
        if let Some(client) = helper_client {
            processor = processor.with_exe_helper(client);
        }
        let stream = Arc::clone(stream);
        let shutdown = Arc::clone(shutdown);
        let liveness = Arc::clone(liveness);
        let handle = thread::spawn(move || {
            // Processes that predate the taps (their exec is not in the ring buffer): same path
            // as live execs. With adopted taps the backlog is drained first (decoded, not yet
            // processed): a later process whose exec is not in it forked without exec and is
            // snapshotted too. The backlog is processed after the snapshot, so no live event
            // precedes it. One poll takes only what is in the ring now; later events stay there.
            let mut backlog = Vec::new();
            let mut backlog_execs = None;
            if matches!(taps.origin(), eyelid_bpf::Origin::Adopted) {
                if let Err(e) = taps.poll(0, |rec| backlog.push(rec)) {
                    eyelid_common::error!("Error: eBPF tap poller failed: {e}");
                    signals::set_shutdown_requested(true);
                    return Err(e);
                }
                backlog_execs = Some(snapshot::exec_pids(&backlog));
            }
            let clock = snapshot::ScanClock::system(
                snapshot_clock.0,
                snapshot_clock.1,
                taps.attached_at_boot_ns(),
            );
            for rec in snapshot::scan(Path::new("/proc"), &clock, backlog_execs.as_ref()) {
                liveness.fetch_add(1, Ordering::Relaxed);
                handle_tap_record(&mut processor, &stream, rec);
            }
            drop(snapshot_done);
            for rec in backlog {
                liveness.fetch_add(1, Ordering::Relaxed);
                handle_tap_record(&mut processor, &stream, rec);
            }
            let mut last_drop_check: Option<Instant> = None;
            let mut drops_readable = true;
            while !shutdown.load(Ordering::Relaxed) {
                // Polling wakes at least every TAP_POLL_TIMEOUT_MS, so this proves the loop runs.
                liveness.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = taps.poll(TAP_POLL_TIMEOUT_MS, |rec| {
                    handle_tap_record(&mut processor, &stream, rec)
                }) {
                    eyelid_common::error!("Error: eBPF tap poller failed: {e}");
                    signals::set_shutdown_requested(true);
                    return Err(e);
                }
                // First check right after the backlog: losses from before the daemon started.
                if drops_readable
                    && last_drop_check.is_none_or(|t| t.elapsed() >= DROP_CHECK_INTERVAL)
                {
                    last_drop_check = Some(Instant::now());
                    drops_readable = report_drops(&mut taps, &stream);
                }
            }
            let _ = taps.poll(0, |rec| handle_tap_record(&mut processor, &stream, rec));
            if drops_readable {
                report_drops(&mut taps, &stream);
            }
            Ok(())
        });
        (Some(handle), helper_proc)
    }

    /// Writes the startup inventory (`HwInventory` per class) and its alerts, after `Boot` and
    /// the other startup alerts. Returns the monitor and the uevent socket for the device
    /// thread; `None` when device monitoring is off.
    fn announce_devices(
        &mut self,
        priv_reader: Arc<dyn PrivReader>,
        stream: &Stream,
    ) -> Option<(DeviceMonitor, Option<UeventSocket>)> {
        let boot = self.device_boot.take()?;
        let mut monitor = DeviceMonitor::new(
            HostRoot::system(),
            priv_reader,
            Arc::clone(&self.hardware),
            boot.initial,
        );
        monitor.announce(stream);
        Some((monitor, boot.socket))
    }

    /// Starts the `devices` thread: kernel device events (when the uevent socket opened), the
    /// periodic rescan, and the alerts both raise. Failing to spawn only loses device monitoring.
    fn spawn_device_thread(
        &self,
        mut monitor: DeviceMonitor,
        socket: Option<UeventSocket>,
        shutdown: &Arc<AtomicBool>,
        stream: &Arc<Stream>,
        liveness: &Arc<AtomicU64>,
    ) -> Option<JoinHandle<()>> {
        let shutdown = Arc::clone(shutdown);
        let stream = Arc::clone(stream);
        let liveness = Arc::clone(liveness);
        let rescan = (self.config.devices.rescan_secs > 0)
            .then(|| Duration::from_secs(self.config.devices.rescan_secs));
        thread::Builder::new()
            .name("devices".into())
            .spawn(move || {
                let mut recv = socket.map(|s| move |timeout_ms: i32| s.recv(timeout_ms));
                devices::run(
                    &mut monitor,
                    recv.as_mut()
                        .map(|f| f as &mut dyn FnMut(i32) -> io::Result<Recv>),
                    rescan,
                    &shutdown,
                    &liveness,
                    &*stream,
                );
            })
            .map_err(|err| {
                eyelid_common::warn!(
                    "eyelidd: device monitoring disabled: cannot start thread: {err}"
                )
            })
            .ok()
    }

    /// Starts the log tamper tap after the privilege drop with the descriptor opened while still
    /// root; stopped by the same shutdown flag. Failing to spawn only loses the tap.
    fn spawn_log_tap(
        &mut self,
        shutdown: &Arc<AtomicBool>,
        stream: &Arc<Stream>,
        skip_pids: Vec<u32>,
        liveness: &Arc<AtomicU64>,
    ) -> Option<JoinHandle<()>> {
        let tap = self.log_tap.take()?;
        let lineage = self.lineage.clone();
        let shutdown = Arc::clone(shutdown);
        let stream = Arc::clone(stream);
        let liveness = Arc::clone(liveness);
        thread::Builder::new()
            .name("log-tap".into())
            .spawn(move || {
                tap.run(
                    &shutdown,
                    &liveness,
                    &skip_pids,
                    lineage.as_deref(),
                    |ts, t| stream.tamper(ts, t),
                );
            })
            .map_err(|err| {
                eyelid_common::warn!("eyelidd: log tap disabled: cannot start thread: {err}")
            })
            .ok()
    }

    /// Starts the resolver writer tap after the privilege drop with the descriptor opened while
    /// still root; stopped by the same shutdown flag. Failing to spawn only loses the tap.
    fn spawn_resolver_tap(
        &mut self,
        shutdown: &Arc<AtomicBool>,
        stream: &Arc<Stream>,
        helper: Option<HelperClient>,
        liveness: &Arc<AtomicU64>,
    ) -> Option<JoinHandle<()>> {
        let mut tap = self.resolver_tap.take()?;
        let lineage = self.lineage.clone()?;
        let queue = Arc::clone(&self.resolver_writers);
        let shutdown = Arc::clone(shutdown);
        let thread_queue = Arc::clone(&queue);
        let stream = Arc::clone(stream);
        let rules = Arc::clone(&self.rules);
        let liveness = Arc::clone(liveness);
        thread::Builder::new()
            .name("resolver-tap".into())
            .spawn(move || {
                let procs = ProcFs::new(helper);
                tap.run(
                    &shutdown,
                    &resolver_tap::Sink {
                        files: &|| rules.read().dns_resolvers.resolv_conf.clone(),
                        queue: &thread_queue,
                        lineage: &lineage,
                        procs: &procs,
                        notice: &|message| stream.notice(NoticeCategory::Rules, message),
                    },
                    &liveness,
                );
            })
            .map_err(|err| {
                queue.set_active(false);
                eyelid_common::warn!(
                    "eyelidd: resolver writer watch disabled: cannot start thread: {err}"
                )
            })
            .ok()
    }

    /// `SIGHUP` handler body: re-reads the whitelist file and the detection rules with their
    /// manifest, keeping the previous ones when they cannot be read.
    fn reload(&self, stream: &Stream) {
        let start = Instant::now();
        if self.config.whitelist_path.is_none() {
            eyelid_common::warn!(
                "Warning: Reload requested via SIGHUP, but no whitelist path configured."
            );
        }
        if let Some(path) = &self.config.whitelist_path {
            match self.whitelist.load_from_file(path) {
                Ok(count) => {
                    let elapsed_ms = start.elapsed().as_millis();
                    stream.reload("whitelist", "Whitelist", count, path, elapsed_ms);
                }
                Err(err) => eyelid_common::warn!(
                    "Warning: Reload failed: unable to read whitelist file '{}': {}. Previous rules retained.",
                    path.display(),
                    err
                ),
            }
        }
        self.reload_rules(stream);
    }

    /// Re-reads `rules.toml` and its manifest. Any failure keeps the previous ruleset and is
    /// reported as a notice: a silently dropped rule would be an unmonitored gap.
    fn reload_rules(&self, stream: &Stream) {
        let Some(path) = &self.config.rules_path else {
            return;
        };
        let start = Instant::now();
        let monitor_devices = self.config.devices.monitor;
        let loaded = read_rules_config(path).and_then(|cfg| {
            let built = build_ruleset(&cfg)?;
            let hardware = if monitor_devices {
                Hardware::load(&cfg)?
            } else {
                Hardware::disabled()
            };
            Ok((built, hardware))
        });
        match loaded {
            Ok((built, hardware)) => {
                let enabled = built.ruleset.enabled_count();
                let was_enabled = self.rules.read().hash_mismatch.enabled;
                let mut last = self.last_manifest.lock().unwrap_or_else(|e| e.into_inner());
                let alerts = match (&built.manifest, last.as_ref()) {
                    (Some(loaded), Some(prev)) => manifest_change_alerts(
                        &prev.manifest,
                        &loaded.parsed,
                        &self.pkg_root,
                        &self.identity,
                    ),
                    (None, Some(prev)) if was_enabled => vec![hash_mismatch_disabled_alert(prev)],
                    _ => Vec::new(),
                };
                let previous_hardware = self.hardware.get();
                let mut alerts = alerts;
                alerts.extend(devices::reload_alerts(&previous_hardware, &hardware));
                let new_baseline = hardware.source.clone();
                self.hardware.replace(hardware);
                let image_notices = built.notices;
                self.rules.replace(built.ruleset);
                let elapsed_ms = start.elapsed().as_millis();
                stream.reload("rules", "Rules", enabled, path, elapsed_ms);
                if let Some(source) = new_baseline {
                    stream.reload(
                        "hardware",
                        "Hardware baseline",
                        source.entries,
                        &source.path,
                        elapsed_ms,
                    );
                    stream.hardware_notice(&source.notice());
                }
                if let Some(loaded) = built.manifest {
                    stream.reload(
                        "manifest",
                        "Manifest",
                        loaded.entries,
                        &loaded.path,
                        elapsed_ms,
                    );
                    stream.manifest_notice(&loaded.notice());
                    *last = Some(LastManifest::from(loaded));
                }
                for notice in &image_notices {
                    stream.notice(NoticeCategory::Manifest, notice);
                }
                drop(last);
                for alert in &alerts {
                    stream.alert(alert);
                }
            }
            Err(err) => stream.notice(
                NoticeCategory::Rules,
                &format!("rules reload failed: {err}; previous rules retained"),
            ),
        }
    }

    /// Drops sockets not refreshed within `stale_socket_timeout_secs` and exited processes' sockets past their grace.
    fn evict_stale_sockets(&self) {
        let now_ns = eyelid_common::util::now_epoch_ns();
        let timeout_ns = self
            .config
            .stale_socket_timeout_secs
            .saturating_mul(eyelid_common::util::NANOS_PER_SEC);
        self.socket_table
            .cleanup_stale(now_ns, now_ns.saturating_sub(timeout_ns));
    }
}

/// Startup failure for a keeper that could not open the run's first segment.
fn keeper_error(dir: &Path, err: KeeperError) -> io::Error {
    let why = match err {
        KeeperError::Refused(reason) => format!("refused: {reason}"),
        KeeperError::Failed(err) => err.to_string(),
        KeeperError::Timeout => "timed out".to_owned(),
        KeeperError::Lost => "log keeper lost".to_owned(),
    };
    io::Error::other(format!(
        "cannot open a log segment in '{}': {why}",
        dir.display()
    ))
}

/// Log keeper (client and process), log tamper tap and seal store opened for a binary log.
type LogServices = (
    Option<(KeeperClient, KeeperProcess)>,
    Option<LogTap>,
    Option<SealStore>,
);

/// Log directory, keeper, tamper tap and seal state, all opened while still root. Only for the
/// binary format: ANSI output has no log files. A log directory that cannot be opened and an
/// unusable sealing configuration stop startup; a missing or unusable seal key and a missing
/// tamper tap only degrade (sealing off, no tap) and are reported. Binary to stdout is never
/// sealed.
///
/// Order matters: the keeper is forked before the seal key is read, so no key material exists
/// in the parent when a helper is forked (the exe helper is forked even earlier).
fn open_log_services(
    config: &DaemonConfig,
    notices: &mut Vec<PendingNotice>,
) -> io::Result<LogServices> {
    if config.format != OutputFormat::Binary {
        return Ok((None, None, None));
    }
    let Some(dir) = config.log.dir.as_deref() else {
        notices.push((
            NoticeCategory::Seal,
            "log sealing disabled: stdout mode".to_owned(),
        ));
        return Ok((None, None, None));
    };
    let dir_file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("cannot open the log directory '{}': {err}", dir.display()),
            )
        })?;
    // A duplicate of the keeper's directory descriptor: the tap marks the very inode the keeper
    // works in.
    let tap_dir = dir_file.try_clone()?;
    let keeper = log_keeper::spawn(
        OwnedFd::from(dir_file),
        dir,
        config.log.policy(),
        config.user.as_deref(),
        config.group.as_deref(),
    )?;
    // Best-effort: fanotify_init needs CAP_SYS_ADMIN, so this runs while still root. It never
    // prevents startup.
    let tap = match LogTap::open(dir, tap_dir.as_fd()) {
        Ok(tap) => Some(tap),
        Err(err) => {
            match log_tap::unavailable_reason(&err, dir) {
                Some(reason) => eyelid_common::warn!("eyelidd: log tap disabled: {reason}"),
                None => eyelid_common::warn!("eyelidd: log tap disabled: {err}"),
            }
            None
        }
    };
    drop(tap_dir);
    // Only now does the seal key enter this process.
    let store = open_seal_store(config, notices)?;
    Ok((Some(keeper), tap, store))
}

/// The resolver writer tap, opened while still root. Only with the DNS observer and an enabled
/// `dns_resolver_change`; best-effort like the log tap: a failure is a notice and the writer is
/// unknown.
fn open_resolver_tap(
    observe: bool,
    rules: &Rules,
    notices: &mut Vec<(NoticeCategory, String)>,
) -> Option<ResolverTap> {
    let (enabled, files) = {
        let rs = rules.read();
        (
            rs.dns_resolver_change.enabled,
            rs.dns_resolvers.resolv_conf.clone(),
        )
    };
    if !observe || !enabled {
        return None;
    }
    match ResolverTap::open(&files) {
        Ok(tap) => Some(tap),
        Err(err) => {
            let reason = resolver_tap::disabled_reason(&err);
            eyelid_common::warn!("eyelidd: resolver writer watch disabled: {reason}");
            notices.push((
                NoticeCategory::Rules,
                format!("resolver writer watch disabled: {reason}"),
            ));
            None
        }
    }
}

/// Opens the seal state. A missing or unusable file only turns sealing off (a notice); a seal
/// state the sealing configuration cannot work with is a startup error.
fn open_seal_store(
    config: &DaemonConfig,
    notices: &mut Vec<PendingNotice>,
) -> io::Result<Option<SealStore>> {
    match SealStore::open(&config.seal_key) {
        Ok(Some(store)) => {
            config
                .validate_sealing(store.epoch_len_s())
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
            Ok(Some(store))
        }
        Ok(None) => {
            notices.push((
                NoticeCategory::Seal,
                format!(
                    "log sealing disabled: no seal key at {} (run eyelid-log setup-keys)",
                    config.seal_key.display()
                ),
            ));
            Ok(None)
        }
        Err(err) => {
            notices.push((
                NoticeCategory::Seal,
                seal_open_notice(&config.seal_key, &err, privileges::is_root()),
            ));
            Ok(None)
        }
    }
}

/// Notice for a seal state file that exists but cannot be used. Unprivileged, the file (root
/// only, mode 0600) cannot be opened at all, which gets the plan's setup hint.
fn seal_open_notice(path: &Path, err: &io::Error, root: bool) -> String {
    if err.kind() == io::ErrorKind::WouldBlock {
        // Another eyelidd holds the key's lock; the run goes on unsealed.
        return format!("log sealing disabled: {err}");
    }
    if root {
        format!("log sealing disabled: {err}")
    } else {
        format!(
            "log sealing disabled: cannot open seal key at {}: {err} (run eyelid-log setup-keys)",
            path.display()
        )
    }
}

/// Opens the passive DNS capture socket (needs `CAP_NET_RAW`); on denial prints the
/// capability remediation hint.
fn open_capture() -> io::Result<PacketSocket> {
    PacketSocket::open().map_err(|err| {
        if err.kind() == io::ErrorKind::PermissionDenied {
            eyelid_common::error!("{}", privileges::check_capabilities().format_remediation());
        }
        io::Error::new(
            err.kind(),
            format!("cannot open the DNS capture socket: {err}"),
        )
    })
}

/// Loads the configured whitelist; failures only warn and leave it empty.
fn load_whitelist(config: &DaemonConfig) -> Arc<Whitelist> {
    let whitelist = Arc::new(Whitelist::new());
    if let Some(path) = &config.whitelist_path {
        match whitelist.load_from_file(path) {
            Ok(count) if count > 0 => {
                eyelid_common::info!(
                    "eyelidd: loaded {} trusted binary rules from '{}'",
                    count,
                    path.display()
                );
            }
            Ok(_) => {
                eyelid_common::warn!("Warning: whitelist '{}' contains no valid '<blake3-hash>  <path>' lines; nothing will be suppressed", path.display());
            }
            Err(err) => {
                eyelid_common::warn!(
                    "Warning: Failed to load whitelist from '{}': {}",
                    path.display(),
                    err
                );
            }
        }
    } else {
        eyelid_common::info!(
            "eyelidd: no [telemetry] whitelist configured; process events are not filtered"
        );
    }
    whitelist
}

/// The manifest a ruleset loaded: where from, how many entries, and the fingerprint of the
/// file content as read.
#[derive(Debug)]
struct LoadedManifest {
    path: PathBuf,
    entries: usize,
    fingerprint: String,
    parsed: Manifest,
}

/// The last manifest the daemon loaded and where it came from.
struct LastManifest {
    path: PathBuf,
    manifest: Manifest,
}

impl From<LoadedManifest> for LastManifest {
    fn from(loaded: LoadedManifest) -> Self {
        Self {
            path: loaded.path,
            manifest: loaded.parsed,
        }
    }
}

/// Uevent socket and startup inventory, read while still root.
struct DeviceBoot {
    /// `None` when the socket could not be opened: only the periodic rescan runs then.
    socket: Option<UeventSocket>,
    /// The full inventory, indexed by class.
    initial: Vec<devices::Scan>,
}

/// Opens the kernel uevent socket and scans every device class as root (privileged attributes
/// such as DMI serials are readable now). A socket that cannot be opened is a notice, not an error.
fn open_devices(notices: &mut Vec<PendingNotice>) -> DeviceBoot {
    let socket = match UeventSocket::open() {
        Ok(socket) => Some(socket),
        Err(err) => {
            notices.push((
                NoticeCategory::Devices,
                format!("device event monitoring disabled: cannot open the uevent socket: {err}"),
            ));
            None
        }
    };
    let initial = devices::scan_all(&HostRoot::system(), &DirectReader);
    DeviceBoot { socket, initial }
}

/// Parses a `<prefix><path>: <N> entries, fingerprint <hex>` notice into path and fingerprint.
fn parse_fingerprint_notice<'a>(prefix: &str, message: &'a str) -> Option<(&'a str, &'a str)> {
    let (head, fingerprint) = message
        .strip_prefix(prefix)?
        .rsplit_once(", fingerprint ")?;
    let (path, count) = head.rsplit_once(": ")?;
    count.ends_with(" entries").then_some((path, fingerprint))
}

/// The running daemon: what `install:` annotations are re-verified against.
struct SelfIdentity {
    /// Version of this daemon (`CARGO_PKG_VERSION`).
    version: String,
    /// BLAKE3 digest of the binary this process runs.
    exe_digest: Box<dyn Fn() -> io::Result<[u8; 32]> + Send + Sync>,
}

impl SelfIdentity {
    fn running() -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            exe_digest: Box::new(|| {
                eyelid_telemetry::Blake3Hasher::new(0).hash_file("/proc/self/exe")
            }),
        }
    }
}

/// Rule of the alert for a seal state that has seen a newer segment than the log directory holds.
const RULE_LOG_HISTORY_MISSING: &str = "log_history_missing";

/// Alerts raised before the run starts its own segment, from the previous runs' log and, with
/// a seal key, the seal state. Nothing in stdout mode.
fn startup_alerts(
    config: &DaemonConfig,
    manifest: Option<&LoadedManifest>,
    hardware: Option<&BaselineSource>,
    store: Option<&SealStore>,
    identity: &SelfIdentity,
) -> Vec<eyelid_common::Alert> {
    let (OutputFormat::Binary, Some(dir)) = (config.format, config.log.dir.as_deref()) else {
        return Vec::new();
    };
    let mut alerts = Vec::new();
    if let Some(store) = store {
        alerts.extend(history_alerts(dir, store.last_segment()));
    }
    if let Some(loaded) = manifest {
        let sealed = store.and_then(SealStore::manifest_fp);
        alerts.extend(baseline_alerts(
            dir,
            loaded,
            Path::new("/"),
            identity,
            0,
            sealed,
        ));
    }
    if let Some(source) = hardware {
        let sealed = store.and_then(SealStore::hardware_fp);
        alerts.extend(hardware_baseline_alerts(dir, source, sealed));
    }
    alerts
}

/// Critical alert when the seal state has started a segment (`last_segment`) newer than any
/// the log directory holds: the log was removed while the daemon was not running. A directory
/// without segments counts as index 0 (segments start at 1, a fresh seal state says 0).
fn history_alerts(dir: &Path, last_segment: u64) -> Vec<eyelid_common::Alert> {
    let newest = list_segments(dir)
        .ok()
        .and_then(|segments| segments.last().map(|(index, _)| *index))
        .unwrap_or(0);
    if last_segment <= newest {
        return Vec::new();
    }
    vec![eyelid_common::Alert {
        timestamp_ns: eyelid_common::util::now_epoch_ns(),
        rule: RULE_LOG_HISTORY_MISSING.to_owned(),
        severity: eyelid_common::Severity::Critical,
        pid: None,
        comm: None,
        summary: "log history missing while eyelidd was not running".to_owned(),
        details: vec![
            ("last_segment".to_owned(), last_segment.to_string()),
            ("newest_present".to_owned(), newest.to_string()),
        ],
    }]
}

/// Alerts when the last fingerprint recorded for this manifest differs from the loaded one: it
/// was edited while the daemon was not running. The baseline is the last `manifest <path>`
/// notice of the newest log segment holding one; with none (log wiped or empty) it is the
/// seal state's fingerprint (`sealed`, used only for the path it was recorded for: a changed
/// configured path starts without a baseline). Neither means no baseline and no alert.
///
/// When `<manifest>.prev` (trusted like the manifest: regular file owned by `owner_uid`, not
/// group/other-writable) is the logged version, the change is the one `eyelidd manifest` made
/// and is reported per entry as on a reload. Anything else is one Critical alert.
fn baseline_alerts(
    dir: &Path,
    loaded: &LoadedManifest,
    pkg_root: &Path,
    identity: &SelfIdentity,
    owner_uid: u32,
    sealed: Option<BaselineFp>,
) -> Vec<eyelid_common::Alert> {
    let path = loaded.path.to_string_lossy();
    match recorded_fingerprint(dir, "manifest ", &path, sealed) {
        Some(old) if old != loaded.fingerprint => {
            if let Some(alerts) = alerts_since_prev(loaded, &old, pkg_root, identity, owner_uid) {
                return alerts;
            }
            vec![eyelid_common::Alert {
                timestamp_ns: eyelid_common::util::now_epoch_ns(),
                rule: RULE_MANIFEST_CHANGE.to_owned(),
                severity: eyelid_common::Severity::Critical,
                pid: None,
                comm: None,
                summary: "manifest changed while eyelidd was not running".to_owned(),
                details: vec![
                    ("path".to_owned(), path.into_owned()),
                    ("old".to_owned(), old),
                    ("new".to_owned(), loaded.fingerprint.clone()),
                ],
            }]
        }
        _ => Vec::new(),
    }
}

/// Per-entry alerts for the difference between `<manifest>.prev` and the loaded manifest, when
/// `.prev` is trusted and is the version whose fingerprint (`old`) the log recorded. `None`
/// when it is not, or when no entry differs (the change is then unexplained).
fn alerts_since_prev(
    loaded: &LoadedManifest,
    old: &str,
    pkg_root: &Path,
    identity: &SelfIdentity,
    owner_uid: u32,
) -> Option<Vec<eyelid_common::Alert>> {
    let mut prev_path = loaded.path.clone().into_os_string();
    prev_path.push(".prev");
    let content = read_trusted(Path::new(&prev_path), owner_uid)?;
    if Manifest::fingerprint_hex(&content) != old {
        return None;
    }
    let alerts = manifest_change_alerts(
        &Manifest::parse(&content),
        &loaded.parsed,
        pkg_root,
        identity,
    );
    (!alerts.is_empty()).then_some(alerts)
}

/// Entries of `<manifest>.prev` for `stale_binary`; empty when it is absent or not trusted
/// (see [`read_trusted`]), so an unreadable file only means fewer matches.
fn load_previous_manifest(manifest: &Path, owner_uid: u32) -> Manifest {
    let mut prev = manifest.as_os_str().to_owned();
    prev.push(".prev");
    read_trusted(Path::new(&prev), owner_uid)
        .map_or_else(Manifest::default, |c| Manifest::parse(&c))
}

/// The audited layers of `dir` (`*.b3` files, see [`LayerManifest`]), keyed by layer path. A
/// file that is not trusted (see [`read_trusted`]), does not parse or names another layer than
/// its file name hashes to is skipped with one notice; a missing directory holds no layers.
fn load_image_layers(dir: &Path, owner_uid: u32) -> (HashMap<String, LayerManifest>, Vec<String>) {
    let mut layers = HashMap::new();
    let mut notices = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (layers, notices),
        Err(e) => {
            notices.push(format!(
                "image manifests {}: cannot read: {e}",
                dir.display()
            ));
            return (layers, notices);
        }
    };
    let mut files: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".b3"))
        .map(|e| e.path())
        .collect();
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parsed = read_trusted(&path, owner_uid)
            .ok_or_else(|| {
                "not a regular file owned by root and writable only by its owner".to_owned()
            })
            .and_then(|content| LayerManifest::parse_named(&name, &content));
        match parsed {
            Ok(manifest) => {
                layers.insert(manifest.layer.clone(), manifest);
            }
            Err(why) => notices.push(format!("image manifest {}: skipped, {why}", path.display())),
        }
    }
    (layers, notices)
}

/// Reads a regular file (never a symlink) owned by `owner_uid` and not writable by group or
/// others; the checks are made on the opened file.
fn read_trusted(path: &Path, owner_uid: u32) -> Option<String> {
    use io::Read as _;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != owner_uid || meta.permissions().mode() & 0o022 != 0 {
        return None;
    }
    let mut content = String::new();
    file.read_to_string(&mut content).ok()?;
    Some(content)
}

/// The fingerprint a `<prefix><path>: ...` notice last recorded: in the newest log segment
/// holding one for `path`, else the seal state's.
fn recorded_fingerprint(
    dir: &Path,
    prefix: &str,
    path: &str,
    sealed: Option<BaselineFp>,
) -> Option<String> {
    last_fingerprint(dir, prefix, path)
        .or_else(|| sealed.filter(|fp| fp.is_for(path)).map(|fp| fp.hex()))
}

/// The fingerprint of the last `<prefix><path>: ...` notice in the newest segment that has one.
fn last_fingerprint(dir: &Path, prefix: &str, path: &str) -> Option<String> {
    let segments = list_segments(dir).ok()?;
    segments
        .iter()
        .rev()
        .find_map(|(_, segment)| segment_fingerprint(segment, prefix, path))
}

/// The fingerprint of the last matching notice in one segment (up to the first unreadable frame).
fn segment_fingerprint(segment: &Path, prefix: &str, path: &str) -> Option<String> {
    let file = std::fs::File::open(segment).ok()?;
    let mut found = None;
    for item in FrameReader::from_decoder(file, StreamDecoder::new()) {
        let Ok(item) = item else { break };
        let Item::Frame(frame) = item else { continue };
        if let Body::Notice(notice) = frame.body {
            if let Some((p, fingerprint)) = parse_fingerprint_notice(prefix, &notice.message) {
                if p == path {
                    found = Some(fingerprint.to_owned());
                }
            }
        }
    }
    found
}

/// Critical alert when the last fingerprint recorded for the hardware baseline (log, else seal
/// state; see [`baseline_alerts`]) differs from the loaded one: it was edited while the daemon
/// was not running.
fn hardware_baseline_alerts(
    dir: &Path,
    source: &BaselineSource,
    sealed: Option<BaselineFp>,
) -> Vec<eyelid_common::Alert> {
    let path = source.path.to_string_lossy();
    match recorded_fingerprint(dir, "hardware baseline ", &path, sealed) {
        Some(old) if old != source.fingerprint => vec![eyelid_common::Alert {
            timestamp_ns: eyelid_common::util::now_epoch_ns(),
            rule: RULE_HARDWARE_BASELINE_CHANGE.to_owned(),
            severity: eyelid_common::Severity::Critical,
            pid: None,
            comm: None,
            summary: "hardware baseline changed while eyelidd was not running".to_owned(),
            details: vec![
                ("path".to_owned(), path.into_owned()),
                ("old".to_owned(), old),
                ("new".to_owned(), source.fingerprint.clone()),
            ],
        }],
        _ => Vec::new(),
    }
}

/// High alert for a reload that turns `hash_mismatch` off or drops its manifest.
fn hash_mismatch_disabled_alert(last: &LastManifest) -> eyelid_common::Alert {
    eyelid_common::Alert {
        timestamp_ns: eyelid_common::util::now_epoch_ns(),
        rule: RULE_MANIFEST_CHANGE.to_owned(),
        severity: eyelid_common::Severity::High,
        pid: None,
        comm: None,
        summary: "hash_mismatch disabled".to_owned(),
        details: vec![("path".to_owned(), last.path.display().to_string())],
    }
}

/// What re-checking a verified annotation against the package database found.
enum Reverified {
    Ok,
    /// The database or the file contradicts the annotation.
    Failed(String),
    /// The check could not be made.
    Unavailable(String),
}

/// Re-verifies, without executing anything, that `path` still belongs to the package named by
/// `basis` (`dpkg:<pkg>` or `portage:<cat>/<pf>`) with the digest the package recorded, and that
/// the live file is the one the manifest now lists.
fn reverify(root: &Path, path: &Path, basis: &str, listed: &[u8; 32]) -> Reverified {
    let Some((manager, package)) = basis.split_once(':') else {
        return Reverified::Unavailable(format!("basis '{basis}' names no package"));
    };
    if manager == "rpm" {
        return Reverified::Unavailable("rpm packages are not re-verified by the daemon".into());
    }
    let Some(db) = PkgDb::detect(root) else {
        return Reverified::Unavailable("no package database found".into());
    };
    if db.manager().as_str() != manager {
        return Reverified::Unavailable(format!(
            "the system's package database is {}, not {manager}",
            db.manager().as_str()
        ));
    }
    let live = root.join(path.strip_prefix("/").unwrap_or(path));
    let hash = || eyelid_telemetry::Blake3Hasher::new(0).hash_file(&live);
    let digest = match hash() {
        Ok(d) => d,
        Err(err) => {
            return Reverified::Unavailable(format!("cannot read {}: {err}", live.display()))
        }
    };
    if &digest != listed {
        return Reverified::Failed(
            "the file's BLAKE3 digest differs from the manifest entry".into(),
        );
    }
    // `dpkg` names multi-arch packages `name:arch`; the annotation may or may not.
    let bare = |p: &str| p.split(':').next().unwrap_or(p).to_owned();
    let verdict = match db.verify(path) {
        Verification::Verified { package: owner, .. } if bare(&owner) == bare(package) => {
            Reverified::Ok
        }
        Verification::Verified { package: owner, .. } => Reverified::Failed(format!(
            "the file belongs to package {owner}, the annotation names {package}"
        )),
        Verification::Mismatch { package: owner, .. } => Reverified::Failed(format!(
            "the file does not match the digest package {owner} recorded"
        )),
        Verification::NotOwned => Reverified::Failed("no package owns the file".into()),
        Verification::Unavailable(why) => return Reverified::Unavailable(why),
    };
    // The file must not have been swapped while it was being checked.
    match (&verdict, hash()) {
        (Reverified::Ok, Ok(again)) if &again != listed => {
            Reverified::Failed("the file changed while it was being verified".into())
        }
        _ => verdict,
    }
}

/// Re-verifies an `install:eyelid-<version>` annotation: the path is one of eyelid's own
/// binaries, the version is the running daemon's, the live file is the listed digest and, for
/// the daemon binary, so is the running executable. `Err` is the reason it does not hold.
fn reverify_install(
    root: &Path,
    path: &Path,
    basis: &str,
    listed: &[u8; 32],
    identity: &SelfIdentity,
) -> Result<(), String> {
    let path_str = path.to_str().unwrap_or_default();
    if !EYELID_INSTALL_PATHS.contains(&path_str) {
        return Err("an install basis only covers eyelid's own binaries".into());
    }
    let Some(version) = install_basis_version(basis) else {
        return Err(format!("basis '{basis}' names no eyelid version"));
    };
    if version != identity.version {
        return Err(format!(
            "the annotation names eyelid {version}, the running daemon is {}",
            identity.version
        ));
    }
    let live = root.join(path.strip_prefix("/").unwrap_or(path));
    let hash = || eyelid_telemetry::Blake3Hasher::new(0).hash_file(&live);
    match hash() {
        Ok(d) if &d == listed => {}
        Ok(_) => return Err("the file's BLAKE3 digest differs from the manifest entry".into()),
        Err(err) => return Err(format!("cannot read {}: {err}", live.display())),
    }
    if path_str == EYELID_DAEMON_PATH {
        match (identity.exe_digest)() {
            Ok(d) if &d == listed => {}
            Ok(_) => {
                return Err("the running eyelidd binary differs from the manifest entry".into())
            }
            Err(err) => return Err(format!("cannot hash the running eyelidd binary: {err}")),
        }
    }
    // The file must not have been swapped while it was being checked.
    match hash() {
        Ok(d) if &d == listed => Ok(()),
        _ => Err("the file changed while it was being verified".into()),
    }
}

impl LoadedManifest {
    /// Log notice that makes manifest changes made while the daemon was stopped visible.
    fn notice(&self) -> String {
        format!(
            "manifest {}: {} entries, fingerprint {}",
            self.path.display(),
            self.entries,
            self.fingerprint
        )
    }
}

/// A ruleset built from `rules.toml`, with the manifest it loaded.
#[derive(Debug)]
struct BuiltRules {
    ruleset: Ruleset,
    manifest: Option<LoadedManifest>,
    /// `manifest` notices about layer manifests that were skipped.
    notices: Vec<String>,
}

/// One `manifest_change` alert per entry that differs between `old` and `new`.
///
/// An annotation or tombstone counts only when it is new for this change (absent from `old`,
/// and for annotations stamped later than `old`'s). A new annotation naming a package database
/// is re-verified against `pkg_root`: Medium when it holds or cannot be checked, Critical when
/// the database contradicts it. An `install:eyelid-<version>` annotation is Medium when
/// `reverify_install` holds, else Critical. Forced annotations, hand edits and reused annotations are
/// Critical. A removal with a new tombstone is High, any other removal Critical.
fn manifest_change_alerts(
    old: &Manifest,
    new: &Manifest,
    pkg_root: &Path,
    identity: &SelfIdentity,
) -> Vec<eyelid_common::Alert> {
    let timestamp_ns = eyelid_common::util::now_epoch_ns();
    Manifest::diff(old, new)
        .into_iter()
        .map(|change| manifest_change_alert(old, new, pkg_root, identity, change, timestamp_ns))
        .collect()
}

fn manifest_change_alert(
    old: &Manifest,
    new: &Manifest,
    pkg_root: &Path,
    identity: &SelfIdentity,
    change: ManifestChange,
    timestamp_ns: u64,
) -> eyelid_common::Alert {
    let hex = |digest: Option<[u8; 32]>| {
        digest.map_or_else(
            || "-".to_owned(),
            |d| eyelid_common::util::hex_encode_32(&d),
        )
    };
    let path = change.path.display().to_string();
    let mut extra = Vec::new();
    let (verb, severity, facts) = match change.new {
        Some(listed) => {
            let old_annotation = old.annotation(&change.path);
            let fresh = new.annotation(&change.path).filter(|a| {
                Some(*a) != old_annotation && old_annotation.is_none_or(|o| a.changed > o.changed)
            });
            let severity = match fresh {
                Some(a) if a.basis.starts_with(INSTALL_BASIS_PREFIX) => {
                    let (severity, text) =
                        match reverify_install(pkg_root, &change.path, &a.basis, &listed, identity)
                        {
                            Ok(()) => (eyelid_common::Severity::Medium, "ok".to_owned()),
                            Err(why) => {
                                (eyelid_common::Severity::Critical, format!("failed: {why}"))
                            }
                        };
                    extra.push(("reverified".to_owned(), text));
                    severity
                }
                Some(a) if a.is_verified() => {
                    let (severity, text) = match reverify(pkg_root, &change.path, &a.basis, &listed)
                    {
                        Reverified::Ok => (eyelid_common::Severity::Medium, "ok".to_owned()),
                        Reverified::Failed(why) => {
                            (eyelid_common::Severity::Critical, format!("failed: {why}"))
                        }
                        Reverified::Unavailable(why) => (
                            eyelid_common::Severity::Medium,
                            format!("unavailable: {why}"),
                        ),
                    };
                    extra.push(("reverified".to_owned(), text));
                    severity
                }
                Some(_) => eyelid_common::Severity::Critical,
                None => {
                    extra.push((
                        "note".to_owned(),
                        "digest changed without a new annotation".to_owned(),
                    ));
                    eyelid_common::Severity::Critical
                }
            };
            let facts = fresh.map(|a| [&a.basis, &a.by, &a.reason, &a.changed]);
            let verb = if change.old.is_some() {
                "changed"
            } else {
                "added"
            };
            (verb, severity, facts)
        }
        None => {
            let old_tombstone = old.tombstone(&change.path);
            let fresh = new
                .tombstone(&change.path)
                .filter(|t| Some(*t) != old_tombstone);
            let severity = if fresh.is_some() {
                eyelid_common::Severity::High
            } else {
                extra.push((
                    "note".to_owned(),
                    "removed without a new tombstone".to_owned(),
                ));
                eyelid_common::Severity::Critical
            };
            let facts = fresh.map(|t| [&t.basis, &t.by, &t.reason, &t.changed]);
            ("removed", severity, facts)
        }
    };
    let field = |i: usize| facts.map_or("-", |f| f[i].as_str()).to_owned();
    let mut details = vec![
        ("path".to_owned(), path.clone()),
        ("old".to_owned(), hex(change.old)),
        ("new".to_owned(), hex(change.new)),
        ("basis".to_owned(), field(0)),
        ("by".to_owned(), field(1)),
        ("reason".to_owned(), field(2)),
        ("changed".to_owned(), field(3)),
    ];
    details.extend(extra);
    eyelid_common::Alert {
        timestamp_ns,
        rule: RULE_MANIFEST_CHANGE.to_owned(),
        severity,
        pid: None,
        comm: None,
        summary: format!("manifest entry {verb}: {path}"),
        details,
    }
}

/// Reads and parses the rules file; the error is an operator-readable message.
fn read_rules_config(path: &Path) -> Result<RulesConfig, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read rules file '{}': {err}", path.display()))?;
    RulesConfig::parse(&text)
        .map_err(|err| format!("invalid rules file '{}': {err}", path.display()))
}

/// Builds the active ruleset from a parsed rules file, loading the manifest and blocklist of
/// enabled rules. A rule whose file is unusable stays disabled and is reported in the returned
/// `(rule, reason)` list; a manifest with no entries counts as unusable (it could not detect
/// anything), an empty blocklist does not.
fn build_ruleset_lenient(cfg: &RulesConfig) -> (BuiltRules, Vec<(&'static str, String)>) {
    let mut built = BuiltRules {
        ruleset: Ruleset::default(),
        manifest: None,
        notices: Vec::new(),
    };
    let mut unusable = Vec::new();
    let rs = &mut built.ruleset;

    if let Some(rule) = &cfg.hash_mismatch {
        rs.hash_mismatch.severity = rule.severity;
        if rule.enabled {
            match load_manifest(&rule.manifest) {
                Ok((manifest, fingerprint)) => {
                    built.manifest = Some(LoadedManifest {
                        path: rule.manifest.clone(),
                        entries: manifest.len(),
                        fingerprint,
                        parsed: manifest.clone(),
                    });
                    rs.hash_mismatch.enabled = true;
                    rs.hash_mismatch.manifest = manifest;
                }
                Err(err) => unusable.push((RULE_HASH_MISMATCH, err)),
            }
        }
    }
    if let Some(rule) = &cfg.foreign_exec {
        rs.foreign_exec.enabled = rule.enabled;
        rs.foreign_exec.severity = rule.severity;
        rs.foreign_exec.allow = rule.allow.clone();
    }
    if let Some(rule) = &cfg.foreign_exec_dropped {
        rs.foreign_exec_dropped.enabled = rule.enabled;
        rs.foreign_exec_dropped.severity = rule.severity;
    }
    if let Some(rule) = &cfg.image_mismatch {
        rs.image_mismatch.enabled = rule.enabled;
        rs.image_mismatch.severity = rule.severity;
        if rule.enabled {
            let (layers, notices) = load_image_layers(&rule.image_manifests, 0);
            rs.image_mismatch.layers = layers;
            built.notices = notices;
        }
    }
    if let Some(rule) = &cfg.fileless_exec {
        rs.fileless_exec.enabled = rule.enabled;
        rs.fileless_exec.severity = rule.severity;
    }
    if let Some(rule) = &cfg.stale_binary {
        rs.stale_binary.enabled = rule.enabled;
        rs.stale_binary.severity = rule.severity;
        if rule.enabled {
            if let Some(loaded) = &built.manifest {
                rs.stale_binary.previous = load_previous_manifest(&loaded.path, 0);
            }
        }
    }
    if let Some(rule) = &cfg.writable_dir_exec {
        rs.writable_dir_exec.enabled = rule.enabled;
        rs.writable_dir_exec.severity = rule.severity;
        rs.writable_dir_exec.dirs = rule.dirs.clone();
        rs.writable_dir_exec.allow_paths = rule.allow_paths.clone();
        rs.writable_dir_exec.allow_parents = rule.allow_parents.clone();
    }
    if let Some(rule) = &cfg.service_shell {
        rs.service_shell.enabled = rule.enabled;
        rs.service_shell.severity = rule.severity;
        rs.service_shell.shells = rule.shells.clone();
        rs.service_shell.services = rule.services.clone();
    }
    if let Some(rule) = &cfg.privilege_change {
        rs.privilege_change.enabled = rule.enabled;
        rs.privilege_change.severity = rule.severity;
        rs.privilege_change.allow_parents = rule.allow_parents.clone();
    }
    if let Some(rule) = &cfg.shell_connect {
        rs.shell_connect.enabled = rule.enabled;
        rs.shell_connect.severity = rule.severity;
        rs.shell_connect.comms = rule.comms.clone();
        rs.shell_connect.ports = rule.ports.clone();
        rs.shell_connect.ignore_loopback = rule.ignore_loopback;
    }
    if let Some(rule) = &cfg.new_listener {
        rs.new_listener.enabled = rule.enabled;
        rs.new_listener.severity = rule.severity;
        rs.new_listener.allow_ports = rule.allow_ports.clone();
        rs.new_listener.allow_comms = rule.allow_comms.clone();
        rs.new_listener.ignore_loopback = rule.ignore_loopback;
    }
    if let Some(rule) = &cfg.dns_conflicting_response {
        rs.dns_conflicting_response.enabled = rule.enabled;
        rs.dns_conflicting_response.severity = rule.severity;
    }
    if let Some(rule) = &cfg.dns_unlisted_resolver {
        rs.dns_unlisted_resolver.enabled = rule.enabled;
        rs.dns_unlisted_resolver.severity = rule.severity;
        rs.dns_unlisted_resolver.ignore_loopback = rule.ignore_loopback;
        rs.dns_resolvers.resolv_conf = rule.resolv_conf.clone();
        rs.dns_resolvers.allow = rule.allow.clone();
    }
    if let Some(rule) = &cfg.dns_resolver_change {
        rs.dns_resolver_change.enabled = rule.enabled;
        rs.dns_resolver_change.severity = rule.severity;
        rs.dns_resolver_change.allowed_severity = rule.allowed_severity;
        rs.dns_resolver_change.writers = rule.writers.clone();
        rs.dns_resolver_change.writer_severity = rule.writer_severity;
    }
    if let Some(rule) = &cfg.dns_blocklist {
        rs.dns_blocklist.severity = rule.severity;
        if rule.enabled {
            match Blocklist::load_from_file(&rule.blocklist) {
                Ok(blocklist) => {
                    rs.dns_blocklist.enabled = true;
                    rs.dns_blocklist.blocklist = blocklist;
                }
                Err(err) => unusable.push((
                    RULE_DNS_BLOCKLIST,
                    format!(
                        "cannot read blocklist '{}': {err}",
                        rule.blocklist.display()
                    ),
                )),
            }
        }
    }
    (built, unusable)
}

/// Reads and parses the manifest; also returns the fingerprint of the content as read.
fn load_manifest(path: &Path) -> Result<(Manifest, String), String> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read manifest '{}': {err}", path.display()))?;
    let manifest = Manifest::parse(&content);
    if manifest.is_empty() {
        return Err(format!(
            "manifest '{}' has no '<blake3-hash>  <path>' lines",
            path.display()
        ));
    }
    Ok((manifest, Manifest::fingerprint_hex(&content)))
}

/// Strict variant used by reload: any unusable manifest or blocklist is an error, so the
/// previous ruleset stays in place.
fn build_ruleset(cfg: &RulesConfig) -> Result<BuiltRules, String> {
    let (built, unusable) = build_ruleset_lenient(cfg);
    match unusable.into_iter().next() {
        Some((_, err)) => Err(err),
        None => Ok(built),
    }
}

/// Loads the detection rules at startup. A missing or invalid rules file is a startup error
/// (security configuration must not fail open silently); an unusable manifest or blocklist only
/// disables the rule that needs it, with a notice in the log.
fn load_rules(
    config: &DaemonConfig,
    notices: &mut Vec<PendingNotice>,
) -> io::Result<(Arc<Rules>, Option<LoadedManifest>, Hardware)> {
    let Some(path) = &config.rules_path else {
        eyelid_common::info!(
            "eyelidd: no [telemetry] rules configured; detection rules are disabled"
        );
        return Ok((Arc::new(Rules::default()), None, Hardware::disabled()));
    };
    let cfg =
        read_rules_config(path).map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let (built, unusable) = build_ruleset_lenient(&cfg);
    notices.extend(unusable.into_iter().map(|(rule, err)| {
        (
            NoticeCategory::Rules,
            format!("{rule} rule disabled: {err}"),
        )
    }));
    notices.extend(
        built
            .manifest
            .as_ref()
            .map(|m| (NoticeCategory::Manifest, m.notice())),
    );
    notices.extend(
        built
            .notices
            .iter()
            .map(|n| (NoticeCategory::Manifest, n.clone())),
    );
    // An unusable baseline turns the device rules off, like an unusable manifest does.
    let hardware = if config.devices.monitor {
        Hardware::load(&cfg).unwrap_or_else(|err| {
            notices.push((
                NoticeCategory::Rules,
                format!("device rules disabled: {err}"),
            ));
            Hardware::disabled()
        })
    } else {
        Hardware::disabled()
    };
    notices.extend(
        hardware
            .source
            .as_ref()
            .map(|s| (NoticeCategory::HardwareBaseline, s.notice())),
    );
    eyelid_common::info!(
        "eyelidd: loaded {} detection rule(s) from '{}'",
        built.ruleset.enabled_count(),
        path.display()
    );
    Ok((
        Arc::new(Rules::new(built.ruleset)),
        built.manifest,
        hardware,
    ))
}

/// Emits a notice for events the kernel lost to a full ring buffer since the last check.
/// Returns false (after warning once) when the counter cannot be read, e.g. a kernel older than
/// 6.5 refusing map access after the privilege drop.
fn report_drops(taps: &mut eyelid_bpf::Taps, stream: &Stream) -> bool {
    match taps.take_dropped() {
        Ok(0) => {}
        Ok(n) => stream.notice(
            NoticeCategory::Taps,
            &format!("eBPF ring buffer was full: {n} events lost"),
        ),
        Err(err) => {
            eyelid_common::warn!("Warning: cannot read the eBPF lost-event counter, lost events go unreported: {err}");
            return false;
        }
    }
    true
}

/// Forks the exe helper and opens the eBPF taps (adopting pinned ones); both require still
/// being root. Problems an operator should see in the log are pushed to `notices`.
fn load_taps(
    config: &DaemonConfig,
    notices: &mut Vec<PendingNotice>,
) -> io::Result<(eyelid_bpf::Taps, (HelperClient, HelperProcess))> {
    load_taps_as(config, notices, privileges::is_root())
}

/// [`load_taps`] with the "running as root" fact supplied by the caller.
fn load_taps_as(
    config: &DaemonConfig,
    notices: &mut Vec<PendingNotice>,
    is_root: bool,
) -> io::Result<(eyelid_bpf::Taps, (HelperClient, HelperProcess))> {
    if !is_root {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "eBPF taps require starting eyelidd as root (privileges are dropped to --user/--group after loading); pass --no-bpf to run the DNS observer only",
        ));
    }
    let Some(user) = config.user.as_deref() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--user is required with eBPF taps (eyelidd must not keep root after loading them)",
        ));
    };
    // Fork the exe helper while still root and single-threaded; it keeps only the
    // capabilities needed to resolve other users' `/proc/<pid>/exe`.
    let group = config.group.as_deref().unwrap_or(user);
    let helper = exe_helper::spawn(user, group, config.hash_cache_capacity)?;
    let taps = eyelid_bpf::Taps::open()?;
    match taps.origin() {
        eyelid_bpf::Origin::Adopted => eyelid_common::info!(
            "eyelidd: adopted the eBPF taps pinned in {} (attached {:.1}s after boot)",
            eyelid_bpf::PIN_DIR,
            taps.attached_at_boot_ns() as f64 / 1e9
        ),
        eyelid_bpf::Origin::Loaded {
            seed,
            pinned,
            exe_link,
            discarded,
        } => {
            if let Err(why) = exe_link {
                notices.push((
                    NoticeCategory::Taps,
                    format!("exe link check unavailable: {why}"),
                ));
            }
            if let Some(reason) = discarded {
                notices.push((
                    NoticeCategory::Taps,
                    format!("discarded the pinned eBPF taps ({reason}) and loaded new ones"),
                ));
            }
            match seed {
                Ok(s) => eyelid_common::info!("eyelidd: attributed {} pre-existing sockets ({} listening) to their owning processes", s.sockets, s.listeners),
                Err(err) => eyelid_common::warn!("Warning: could not attribute pre-existing sockets: {err}"),
            }
            match pinned {
                Ok(()) => eyelid_common::info!("eyelidd: pinned the eBPF taps in {}; they keep recording while eyelidd is stopped", eyelid_bpf::PIN_DIR),
                Err(err) => eyelid_common::warn!("Warning: eBPF taps not pinned ({err}); events are lost while eyelidd is not running"),
            }
        }
    }
    Ok((taps, helper))
}

/// Runs one tap record through the processor and emits what comes out: the record itself unless
/// suppressed, anything derived from it (such as an encrypted-DNS detection), detection alerts, and an operator
/// notice if the processor raised one (e.g. the exe helper was lost).
fn handle_tap_record(processor: &mut TapProcessor, stream: &Stream, mut rec: TelemetryRecord) {
    if processor.process(&mut rec) {
        stream.record(&rec);
    }
    for derived in processor.take_derived() {
        stream.record(&derived);
    }
    for alert in processor.take_alerts() {
        stream.alert(&alert);
    }
    if let Some(message) = processor.take_notice() {
        stream.notice(NoticeCategory::ExeHelper, &message);
    }
    for message in processor.take_container_notices() {
        stream.notice(NoticeCategory::Containers, &message);
    }
}

/// Writes what the DNS capture finds to the log, after the DNS rules have judged it.
struct DnsStreamSink {
    stream: Arc<Stream>,
    rules: DnsRuleChecker,
    /// Learns domains from paired answers; only with taps, whose sockets use it.
    domain_cache: Option<Arc<DomainCache>>,
    findings: Vec<DnsFinding>,
}

impl DnsStreamSink {
    fn flush(&mut self) {
        for finding in self.findings.drain(..) {
            match finding {
                DnsFinding::Alert(alert) => self.stream.alert(&alert),
                DnsFinding::Notice(message) => {
                    self.stream.notice(NoticeCategory::DnsResolvers, &message);
                }
            }
        }
    }
}

impl DnsSink for DnsStreamSink {
    fn event(&mut self, event: DnsEvent) {
        let now_ns = eyelid_common::util::now_epoch_ns();
        self.rules.check(&event, now_ns, &mut self.findings);
        self.stream.record(&TelemetryRecord::DnsQuery(event));
        self.flush();
    }

    fn answers(&mut self, domain: &str, answers: &[IpAddr], timestamp_ns: u64) {
        if let Some(cache) = &self.domain_cache {
            cache.record(domain, answers, timestamp_ns);
        }
    }

    fn conflict(&mut self, conflict: Conflict) {
        self.rules.conflict(&conflict, &mut self.findings);
        self.flush();
    }

    fn notice(&mut self, message: String) {
        self.stream.notice(NoticeCategory::DnsObserver, &message);
    }

    fn tick(&mut self) {
        let now_ns = eyelid_common::util::now_epoch_ns();
        self.rules.tick(now_ns, &mut self.findings);
        self.flush();
    }
}

#[cfg(test)]
mod tests;
