//! Coordinator engine orchestrating passive DNS observation, telemetry tracking, and POSIX
//! signal handling.

pub(crate) mod stream;

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use eyelid_common::events::{DnsEvent, TelemetryRecord};
use eyelid_dns::{Observer, PacketSocket, ATTRIBUTION_GRACE_MS};
use eyelid_telemetry::helper::HelperClient;
use eyelid_telemetry::{DomainCache, SocketTable, TapProcessor, Whitelist, DEFAULT_DOMAIN_CACHE_CAPACITY};

use crate::config::{DaemonConfig, OutputFormat};
use crate::exe_helper::{self, HelperProcess};
use crate::log_guard;
use crate::log_tap::LogTap;
use crate::privileges;
use crate::signals;
use crate::snapshot;
use stream::{
    boot_line, check_log_output, emit_line, emit_notice, emit_record, heartbeat_line, reload_line,
    shutdown_line, BootInfo, Heartbeat,
};

/// Interval between periodic orphaned-output checks.
const LOG_GUARD_INTERVAL: Duration = Duration::from_secs(5);
/// Interval between main coordinator tick iterations.
const MAIN_TICK: Duration = Duration::from_millis(100);
/// Interval between periodic stale socket cleanups.
const SOCKET_CLEANUP_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout in milliseconds for eBPF tap ringbuf polling.
const TAP_POLL_TIMEOUT_MS: i32 = 100;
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
    /// Active eBPF process and socket taps (if loaded).
    pub taps: Option<eyelid_bpf::Taps>,
    /// Exe helper connection and process (forked while root; moved into the tap processor by `run`).
    pub exe_helper: Option<(HelperClient, HelperProcess)>,
    /// Tamper tap on the log inode (opened while root; moved into its thread by `run`).
    pub log_tap: Option<LogTap>,
    /// Operator notices raised during setup, emitted right after the boot line.
    pub startup_notices: Vec<String>,
    /// Interval between periodic stale socket cleanups (default `SOCKET_CLEANUP_INTERVAL`).
    pub cleanup_interval: Duration,
}

impl Coordinator {
    /// Creates and initializes the `Coordinator`.
    ///
    /// Opens the DNS capture socket before privilege dropping (it needs `CAP_NET_RAW`); if that
    /// is denied, a diagnostic remediation hint is printed.
    pub fn new(config: DaemonConfig) -> io::Result<Self> {
        let capture = if config.observe { Some(open_capture()?) } else { None };
        let socket_table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(DEFAULT_DOMAIN_CACHE_CAPACITY));
        let whitelist = load_whitelist(&config);
        let mut startup_notices = Vec::new();
        let (taps, exe_helper) = if config.bpf {
            let (taps, helper) = load_taps(&config, &mut startup_notices)?;
            (Some(taps), Some(helper))
        } else {
            (None, None)
        };
        // Best-effort: fanotify_init needs CAP_SYS_ADMIN, so this runs while still root. It
        // never prevents startup; open() prints why the tap is disabled.
        let log_tap = match LogTap::open(config.log_path.as_deref()) {
            Ok(tap) => tap,
            Err(err) => {
                eprintln!("eyelidd: log tap disabled: {err}");
                None
            }
        };

        Ok(Self {
            config,
            capture,
            socket_table,
            domain_cache,
            whitelist,
            taps,
            exe_helper,
            log_tap,
            startup_notices,
            cleanup_interval: SOCKET_CLEANUP_INTERVAL,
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

        // Diagnose a misconfigured append-only log before the first write: with the flag set and
        // stdout opened without O_APPEND the boot line itself would fail and abort the daemon.
        if log_guard::stdout_append_mismatch() {
            eprintln!("{}", log_guard::APPEND_MODE_ERROR);
        }
        // The boot line is the first thing on the stream: nothing below emits before it.
        let boot = BootInfo::capture(self.config.bpf, self.config.observe);
        emit_line(&boot_line(format, &boot));
        for message in self.startup_notices.drain(..) {
            emit_notice(format, &message);
        }
        let mut heartbeat = (format == OutputFormat::Ndjson)
            .then(|| Heartbeat::new(Duration::from_secs(self.config.heartbeat_secs), Instant::now()))
            .flatten();
        let mut log_guard = log_guard::LogGuard::new();
        let mut last_guard_check = Instant::now();
        check_log_output(&mut log_guard, self.config.log_path.as_deref(), format);

        // The boot-time snapshot (BPF taps only) is emitted by the tap thread before it polls.
        // The DNS observer waits on this channel until the snapshot is out (the tap thread drops
        // the sender), so no live event precedes it; without taps there is nothing to wait for.
        let (snapshot_done_tx, snapshot_done_rx) = mpsc::channel::<()>();
        let snapshot_gate = self.taps.is_some().then_some(snapshot_done_rx);

        let observer_handle = self
            .capture
            .take()
            .map(|socket| self.spawn_observer(socket, snapshot_gate, &shutdown));
        let (tap_handle, mut helper_proc) =
            self.spawn_tap_thread(snapshot_done_tx, (boot.boot_time_ns, boot.timestamp_ns), &shutdown);
        let log_tap_handle = self.spawn_log_tap(&shutdown);

        let mut last_cleanup = Instant::now();
        while !signals::is_shutdown_requested() {
            thread::sleep(MAIN_TICK);

            if signals::check_and_clear_reload_requested() {
                self.reload();
            }

            if last_cleanup.elapsed() >= self.cleanup_interval {
                last_cleanup = Instant::now();
                self.evict_stale_sockets();
            }

            // Periodic orphaned-output check (stdout is a file that was unlinked/rotated away)
            if last_guard_check.elapsed() >= LOG_GUARD_INTERVAL {
                last_guard_check = Instant::now();
                check_log_output(&mut log_guard, self.config.log_path.as_deref(), format);
            }

            // Heartbeat: proves the daemon was alive; a gap or seq jump in the log shows loss.
            if let Some(seq) = heartbeat.as_mut().and_then(|hb| hb.poll(Instant::now())) {
                if let Some(line) = heartbeat_line(
                    format,
                    boot.boot_id.as_deref(),
                    seq,
                    eyelid_common::util::now_epoch_ns(),
                ) {
                    emit_line(&line);
                }
            }
        }

        // Graceful shutdown requested
        shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = observer_handle {
            let _ = handle.join();
        }
        // Joined before the tap result is inspected, so every exit path stops it first.
        if let Some(handle) = log_tap_handle {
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

        // Last line of a clean shutdown; a tap failure returned above without it.
        emit_line(&shutdown_line(
            format,
            eyelid_common::util::now_epoch_ns(),
            boot.boot_id.as_deref(),
        ));
        Ok(())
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
    ) -> JoinHandle<()> {
        let format = self.config.format;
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
        );
        let domain_cache = Arc::clone(&self.domain_cache);
        let shutdown = Arc::clone(shutdown);
        thread::spawn(move || {
            if let Some(gate) = snapshot_gate {
                // Returns on the tap thread's drop of the sender (also if it died early).
                let _ = gate.recv();
            }
            let result = eyelid_dns::observer::run(
                &socket,
                &mut observer,
                &shutdown,
                |event: DnsEvent| emit_record(format, &TelemetryRecord::DnsQuery(event)),
                // Only answers of exchanges whose query was seen reach the cache.
                |domain, answers, timestamp_ns| {
                    if record_domains {
                        domain_cache.record(domain, answers, timestamp_ns);
                    }
                },
                |message| emit_notice(format, &message),
            );
            if let Err(e) = result {
                eprintln!("Error: DNS capture failed: {e}");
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
        );
        if let Some(client) = helper_client {
            processor = processor.with_exe_helper(client);
        }
        let format = self.config.format;
        let shutdown = Arc::clone(shutdown);
        let handle = thread::spawn(move || {
            // Processes that predate the taps (their exec is not in the ring buffer): same path
            // as live execs. With adopted taps the backlog that follows covers the rest.
            let clock = snapshot::ScanClock::system(snapshot_clock.0, snapshot_clock.1, taps.attached_at_boot_ns());
            for rec in snapshot::scan(Path::new("/proc"), &clock) {
                handle_tap_record(&mut processor, format, rec);
            }
            drop(snapshot_done);
            let mut last_drop_check: Option<Instant> = None;
            let mut drops_readable = true;
            while !shutdown.load(Ordering::Relaxed) {
                if let Err(e) = taps.poll(TAP_POLL_TIMEOUT_MS, |rec| {
                    handle_tap_record(&mut processor, format, rec)
                }) {
                    eprintln!("Error: eBPF tap poller failed: {e}");
                    signals::set_shutdown_requested(true);
                    return Err(e);
                }
                // First check right after the backlog: losses from before the daemon started.
                if drops_readable && last_drop_check.is_none_or(|t| t.elapsed() >= DROP_CHECK_INTERVAL) {
                    last_drop_check = Some(Instant::now());
                    drops_readable = report_drops(&mut taps, format);
                }
            }
            let _ = taps.poll(0, |rec| handle_tap_record(&mut processor, format, rec));
            if drops_readable {
                report_drops(&mut taps, format);
            }
            Ok(())
        });
        (Some(handle), helper_proc)
    }

    /// Starts the log tamper tap after the privilege drop with the descriptor opened while still
    /// root; stopped by the same shutdown flag. Failing to spawn only loses the tap.
    fn spawn_log_tap(&mut self, shutdown: &Arc<AtomicBool>) -> Option<JoinHandle<()>> {
        let tap = self.log_tap.take()?;
        let shutdown = Arc::clone(shutdown);
        let own_pid = std::process::id();
        let format = self.config.format;
        thread::Builder::new()
            .name("log-tap".into())
            .spawn(move || {
                tap.run(&shutdown, own_pid, format, emit_line);
            })
            .map_err(|err| eprintln!("eyelidd: log tap disabled: cannot start thread: {err}"))
            .ok()
    }

    /// `SIGHUP` handler body: re-reads the whitelist file, keeping the previous rules when it
    /// cannot be read.
    fn reload(&self) {
        let format = self.config.format;
        let start = Instant::now();
        if self.config.whitelist_path.is_none() {
            eprintln!("Warning: Reload requested via SIGHUP, but no whitelist path configured.");
        }
        if let Some(path) = &self.config.whitelist_path {
            match self.whitelist.load_from_file(path) {
                Ok(count) => {
                    let elapsed_ms = start.elapsed().as_millis();
                    emit_line(&reload_line(format, "whitelist", "Whitelist", count, path, elapsed_ms));
                }
                Err(err) => eprintln!(
                    "Warning: Reload failed: unable to read whitelist file '{}': {}. Previous rules retained.",
                    path.display(),
                    err
                ),
            }
        }
    }

    /// Drops sockets not refreshed within `stale_socket_timeout_secs`.
    fn evict_stale_sockets(&self) {
        let now_ns = eyelid_common::util::now_epoch_ns();
        let timeout_ns = self
            .config
            .stale_socket_timeout_secs
            .saturating_mul(eyelid_common::util::NANOS_PER_SEC);
        if now_ns > timeout_ns {
            self.socket_table.cleanup_stale(now_ns - timeout_ns);
        }
    }
}

/// Opens the passive DNS capture socket (needs `CAP_NET_RAW`); on denial prints the
/// capability remediation hint.
fn open_capture() -> io::Result<PacketSocket> {
    PacketSocket::open().map_err(|err| {
        if err.kind() == io::ErrorKind::PermissionDenied {
            eprintln!("{}", privileges::check_capabilities().format_remediation());
        }
        io::Error::new(err.kind(), format!("cannot open the DNS capture socket: {err}"))
    })
}

/// Loads the configured whitelist; failures only warn and leave it empty.
fn load_whitelist(config: &DaemonConfig) -> Arc<Whitelist> {
    let whitelist = Arc::new(Whitelist::new());
    if let Some(path) = &config.whitelist_path {
        match whitelist.load_from_file(path) {
            Ok(count) if count > 0 => {
                eprintln!("eyelidd: loaded {} trusted binary rules from '{}'", count, path.display());
            }
            Ok(_) => {
                eprintln!("Warning: whitelist '{}' contains no valid '<blake3-hash>  <path>' lines; nothing will be suppressed", path.display());
            }
            Err(err) => {
                eprintln!("Warning: Failed to load whitelist from '{}': {}", path.display(), err);
            }
        }
    } else {
        eprintln!("eyelidd: no [telemetry] whitelist configured; process events are not filtered");
    }
    whitelist
}

/// Emits a notice for events the kernel lost to a full ring buffer since the last check.
/// Returns false (after warning once) when the counter cannot be read, e.g. a kernel older than
/// 6.5 refusing map access after the privilege drop.
fn report_drops(taps: &mut eyelid_bpf::Taps, format: OutputFormat) -> bool {
    match taps.take_dropped() {
        Ok(0) => {}
        Ok(n) => emit_notice(format, &format!("eBPF ring buffer was full: {n} events lost")),
        Err(err) => {
            eprintln!("Warning: cannot read the eBPF lost-event counter, lost events go unreported: {err}");
            return false;
        }
    }
    true
}

/// Forks the exe helper and opens the eBPF taps (adopting pinned ones); both require still
/// being root. Problems an operator should see in the log are pushed to `notices`.
fn load_taps(
    config: &DaemonConfig,
    notices: &mut Vec<String>,
) -> io::Result<(eyelid_bpf::Taps, (HelperClient, HelperProcess))> {
    if !privileges::is_root() {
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
        eyelid_bpf::Origin::Adopted => eprintln!(
            "eyelidd: adopted the eBPF taps pinned in {} (attached {:.1}s after boot)",
            eyelid_bpf::PIN_DIR,
            taps.attached_at_boot_ns() as f64 / 1e9
        ),
        eyelid_bpf::Origin::Loaded { seed, pinned, discarded } => {
            if let Some(reason) = discarded {
                notices.push(format!("discarded the pinned eBPF taps ({reason}) and loaded new ones"));
            }
            match seed {
                Ok(s) => eprintln!("eyelidd: attributed {} pre-existing sockets ({} listening) to their owning processes", s.sockets, s.listeners),
                Err(err) => eprintln!("Warning: could not attribute pre-existing sockets: {err}"),
            }
            match pinned {
                Ok(()) => eprintln!("eyelidd: pinned the eBPF taps in {}; they keep recording while eyelidd is stopped", eyelid_bpf::PIN_DIR),
                Err(err) => eprintln!("Warning: eBPF taps not pinned ({err}); events are lost while eyelidd is not running"),
            }
        }
    }
    Ok((taps, helper))
}

/// Runs one tap record through the processor and emits what comes out: the record itself unless
/// suppressed, anything derived from it (such as an encrypted-DNS detection), and an operator
/// notice if the processor raised one (e.g. the exe helper was lost).
fn handle_tap_record(processor: &mut TapProcessor, format: OutputFormat, mut rec: TelemetryRecord) {
    if processor.process(&mut rec) {
        emit_record(format, &rec);
    }
    for derived in processor.take_derived() {
        emit_record(format, &derived);
    }
    if let Some(message) = processor.take_notice() {
        emit_notice(format, &message);
    }
}
