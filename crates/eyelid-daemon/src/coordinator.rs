//! Coordinator engine orchestrating passive DNS observation, telemetry tracking, and POSIX
//! signal handling.

use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant};

/// Interval between periodic orphaned-output checks.
const LOG_GUARD_INTERVAL: Duration = Duration::from_secs(5);

/// Interval between main coordinator tick iterations.
const MAIN_TICK: Duration = Duration::from_millis(100);
/// Interval between periodic stale socket cleanups.
const SOCKET_CLEANUP_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout in milliseconds for eBPF tap ringbuf polling.
const TAP_POLL_TIMEOUT_MS: i32 = 100;

use eyelid_common::events::{DnsEvent, TelemetryRecord};
use eyelid_dns::{Blocklist, Observer, PacketSocket, ATTRIBUTION_GRACE_MS};
use eyelid_telemetry::{DomainCache, SocketTable, TapProcessor, Whitelist, DEFAULT_DOMAIN_CACHE_CAPACITY};
use eyelid_telemetry::helper::HelperClient;

use crate::config::{DaemonConfig, OutputFormat};
use crate::exe_helper::{self, HelperProcess};
use crate::log_guard;
use crate::log_tap::LogTap;
use crate::privileges;
use crate::signals;
use crate::snapshot;

/// Master runtime coordinator managing subsystems and lifecycle.
pub struct Coordinator {
    /// Runtime daemon configuration.
    pub config: DaemonConfig,
    /// DNS capture socket, opened while still privileged and moved into the observer thread.
    pub capture: Option<PacketSocket>,
    /// Thread-safe in-memory domain blocklist (detection only: matches are tagged, never blocked).
    pub blocklist: Arc<RwLock<Blocklist>>,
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
    /// Interval between periodic stale socket cleanups (default `SOCKET_CLEANUP_INTERVAL`).
    pub cleanup_interval: Duration,
}

impl Coordinator {
    /// Creates and initializes the `Coordinator`.
    ///
    /// Opens the DNS capture socket before privilege dropping (it needs `CAP_NET_RAW`); if that
    /// is denied, a diagnostic remediation hint is printed.
    pub fn new(config: DaemonConfig) -> std::io::Result<Self> {
        let capture = if config.observe {
            match PacketSocket::open() {
                Ok(socket) => Some(socket),
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        eprintln!("{}", privileges::check_capabilities().format_remediation());
                    }
                    return Err(std::io::Error::new(
                        err.kind(),
                        format!("cannot open the DNS capture socket: {err}"),
                    ));
                }
            }
        } else {
            None
        };

        let mut blocklist = Blocklist::new();
        if let Some(path) = &config.blocklist_path {
            match std::fs::read_to_string(path) {
                Ok(content) => {
                    let count = blocklist.load_from_hosts_or_list(&content);
                    if config.format == OutputFormat::Ansi {
                        println!(
                            "Loaded {} rules from blocklist '{}'",
                            count,
                            path.display()
                        );
                    }
                }
                Err(err) => {
                    eprintln!(
                        "Warning: Failed to load initial blocklist file '{}': {}. Starting with empty blocklist.",
                        path.display(),
                        err
                    );
                }
            }
        }

        let blocklist = Arc::new(RwLock::new(blocklist));
        let socket_table = Arc::new(SocketTable::new());
        let domain_cache = Arc::new(DomainCache::new(DEFAULT_DOMAIN_CACHE_CAPACITY));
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
        let mut exe_helper: Option<(HelperClient, HelperProcess)> = None;
        let taps = if config.bpf {
            if !privileges::is_root() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "eBPF taps require starting eyelidd as root (privileges are dropped to --user/--group after loading); pass --no-bpf to run the DNS observer only",
                ));
            }
            if config.user.is_none() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "--user is required with eBPF taps (eyelidd must not keep root after loading them)",
                ));
            }
            // Fork the exe helper while still root and single-threaded; it keeps only the
            // capabilities needed to resolve other users' `/proc/<pid>/exe`.
            let user = config.user.as_deref().expect("--user presence checked above");
            let group = config.group.as_deref().unwrap_or(user);
            exe_helper = Some(exe_helper::spawn(user, group, config.hash_cache_capacity)?);
            let taps = eyelid_bpf::Taps::load()?;
            match taps.seed_result() {
                Ok(s) => eprintln!("eyelidd: attributed {} pre-existing sockets ({} listening) to their owning processes", s.sockets, s.listeners),
                Err(err) => eprintln!("Warning: could not attribute pre-existing sockets: {}", err),
            }
            Some(taps)
        } else {
            None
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
            blocklist,
            socket_table,
            domain_cache,
            whitelist,
            taps,
            exe_helper,
            log_tap,
            cleanup_interval: SOCKET_CLEANUP_INTERVAL,
        })
    }

    /// Runs the coordinator runtime loop.
    ///
    /// 1. Drops elevated privileges (root via `--user`/`--group`; file/ambient capabilities
    ///    outright), keeping only the already-open capture socket and tap descriptors.
    /// 2. Spawns the DNS observer thread, which emits one `dns_query` record per exchange.
    /// 3. Formats and streams telemetry records to STDOUT according to `config.format`.
    /// 4. Handles dynamic blocklist reload on `SIGHUP`.
    /// 5. Performs graceful shutdown on `SIGINT` / `SIGTERM`.
    pub fn run(mut self) -> std::io::Result<()> {
        if privileges::is_root() {
            if let (Some(user), Some(group)) = (&self.config.user, &self.config.group) {
                privileges::drop_privileges(user, group)?;
            } else if let Some(user) = &self.config.user {
                privileges::drop_privileges(user, user)?;
            } else if let Some(group) = &self.config.group {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "Privilege dropping group '{group}' specified without target user (--user <name> required)"
                    ),
                ));
            }
        } else {
            // Started unprivileged with file or ambient capabilities: the capture socket is
            // open, so nothing needs them any more.
            privileges::drop_capabilities()?;
        }

        let format = self.config.format;
        let record_domains = self.taps.is_some();
        let fib_attached = self.taps.as_ref().is_some_and(|t| t.fib_attached());
        let shutdown = Arc::new(AtomicBool::new(false));

        // Diagnose a misconfigured append-only log before the first write: with the flag set and
        // stdout opened without O_APPEND the boot line itself would fail and abort the daemon.
        if log_guard::stdout_append_mismatch() {
            eprintln!("{}", log_guard::APPEND_MODE_ERROR);
        }
        // The boot line is the first thing on the stream: nothing below emits before it.
        let boot = BootInfo::capture(self.config.bpf, self.config.observe);
        emit_line(&boot_line(format, &boot));
        let mut heartbeat = (format == OutputFormat::Ndjson)
            .then(|| Heartbeat::new(Duration::from_secs(self.config.heartbeat_secs), Instant::now()))
            .flatten();
        let mut log_guard = log_guard::LogGuard::new();
        let mut last_guard_check = Instant::now();
        check_log_output(&mut log_guard, self.config.log_path.as_deref(), format);

        let (helper_client, mut helper_proc) = match self.exe_helper.take() {
            Some((client, proc)) => (Some(client), Some(proc)),
            None => (None, None),
        };
        let processor = self.taps.is_some().then(|| {
            let processor = TapProcessor::new(
                Arc::clone(&self.socket_table),
                Arc::clone(&self.domain_cache),
                Arc::clone(&self.whitelist),
                self.config.hash_cache_capacity,
            );
            match helper_client {
                Some(client) => processor.with_exe_helper(client),
                None => processor,
            }
        });

        // The boot-time snapshot (BPF taps only) is emitted by the tap thread before it polls.
        // The DNS observer waits on this channel until the snapshot is out (the tap thread drops
        // the sender), so no live event precedes it; without taps there is nothing to wait for.
        let (snapshot_done_tx, snapshot_done_rx) = std::sync::mpsc::channel::<()>();
        let snapshot_gate = self.taps.is_some().then_some(snapshot_done_rx);
        let snapshot_clock = (boot.boot_time_ns, boot.timestamp_ns);

        let observer_handle = self.capture.take().map(|socket| {
            // Attribution needs the tap thread's socket table, filled by the optional fib
            // probes; without them nothing could ever resolve, so events are never held back
            // waiting for it.
            let attribution_grace = if fib_attached {
                Duration::from_millis(ATTRIBUTION_GRACE_MS)
            } else {
                Duration::ZERO
            };
            let mut observer = Observer::new(
                Arc::clone(&self.blocklist),
                Arc::clone(&self.socket_table),
                Duration::from_millis(self.config.response_timeout_ms),
                attribution_grace,
            );
            let domain_cache = Arc::clone(&self.domain_cache);
            let shutdown = Arc::clone(&shutdown);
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
        });

        let tap_shutdown = Arc::clone(&shutdown);
        let tap_handle: Option<thread::JoinHandle<std::io::Result<()>>> =
            if let (Some(mut taps), Some(mut processor)) = (self.taps.take(), processor) {
                Some(thread::spawn(move || {
                    // Processes already running when the taps attached: same path as live execs.
                    let clock = snapshot::ScanClock::system(snapshot_clock.0, snapshot_clock.1);
                    for rec in snapshot::scan(Path::new("/proc"), &clock) {
                        handle_tap_record(&mut processor, format, rec);
                    }
                    drop(snapshot_done_tx);
                    while !tap_shutdown.load(Ordering::Relaxed) {
                        if let Err(e) = taps.poll(TAP_POLL_TIMEOUT_MS, |rec| handle_tap_record(&mut processor, format, rec)) {
                            eprintln!("Error: eBPF tap poller failed: {e}");
                            signals::set_shutdown_requested(true);
                            return Err(e);
                        }
                    }
                    let _ = taps.poll(0, |rec| handle_tap_record(&mut processor, format, rec));
                    Ok(())
                }))
            } else {
                None
            };

        // Started after the privilege drop with the descriptor opened while still root; stopped
        // by the same shutdown flag. Failing to spawn only loses the tap.
        let log_tap_handle = self.log_tap.take().and_then(|tap| {
            let tap_shutdown = Arc::clone(&shutdown);
            let own_pid = std::process::id();
            thread::Builder::new()
                .name("log-tap".into())
                .spawn(move || {
                    tap.run(&tap_shutdown, own_pid, format, emit_line);
                })
                .map_err(|err| eprintln!("eyelidd: log tap disabled: cannot start thread: {err}"))
                .ok()
        });

        let mut last_cleanup = std::time::Instant::now();
        let cleanup_interval = self.cleanup_interval;

        while !signals::is_shutdown_requested() {
            thread::sleep(MAIN_TICK);

            // Dynamic blocklist reload check (SIGHUP)
            if signals::check_and_clear_reload_requested() {
                let reload_start = std::time::Instant::now();
                if self.config.blocklist_path.is_none() && self.config.whitelist_path.is_none() {
                    eprintln!("Warning: Reload requested via SIGHUP, but neither blocklist nor whitelist path configured.");
                }
                if let Some(path) = &self.config.blocklist_path {
                    match std::fs::read_to_string(path) {
                        Ok(content) => {
                            let mut new_blocklist = Blocklist::new();
                            let count = new_blocklist.load_from_hosts_or_list(&content);
                            let elapsed_ms = reload_start.elapsed().as_millis();
                            {
                                let mut lock =
                                    self.blocklist.write().unwrap_or_else(|p| p.into_inner());
                                *lock = new_blocklist;
                            }
                            println!(
                                "{}",
                                reload_line(
                                    self.config.format,
                                    "blocklist",
                                    "Blocklist",
                                    count,
                                    path,
                                    elapsed_ms
                                )
                            );
                            let _ = std::io::stdout().flush();
                        }
                        Err(err) => {
                            eprintln!(
                                "Warning: Reload failed: unable to read blocklist file '{}': {}. Previous rules retained.",
                                path.display(),
                                err
                            );
                        }
                    }
                }
                if let Some(path) = &self.config.whitelist_path {
                    match self.whitelist.load_from_file(path) {
                        Ok(count) => {
                            let elapsed_ms = reload_start.elapsed().as_millis();
                            println!(
                                "{}",
                                reload_line(
                                    self.config.format,
                                    "whitelist",
                                    "Whitelist",
                                    count,
                                    path,
                                    elapsed_ms
                                )
                            );
                            let _ = std::io::stdout().flush();
                        }
                        Err(err) => {
                            eprintln!(
                                "Warning: Reload failed: unable to read whitelist file '{}': {}. Previous rules retained.",
                                path.display(),
                                err
                            );
                        }
                    }
                }
            }

            // Periodic stale socket eviction
            if last_cleanup.elapsed() >= cleanup_interval {
                last_cleanup = std::time::Instant::now();
                let now_ns = eyelid_common::util::now_epoch_ns();
                let timeout_ns = self
                    .config
                    .stale_socket_timeout_secs
                    .saturating_mul(eyelid_common::util::NANOS_PER_SEC);
                if now_ns > timeout_ns {
                    self.socket_table.cleanup_stale(now_ns - timeout_ns);
                }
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
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "tap thread panicked",
                    ))
                }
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
}

fn emit_record(format: OutputFormat, record: &TelemetryRecord) {
    match format {
        OutputFormat::Ansi => {
            println!("{}", record.format_ansi());
            let _ = std::io::stdout().flush();
        }
        OutputFormat::Ndjson => {
            if let Ok(json) = serde_json::to_string(record) {
                println!("{}", json);
                let _ = std::io::stdout().flush();
            }
        }
    }
}

/// Writes one pre-formatted stream line to stdout and flushes it.
fn emit_line(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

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
struct BootInfo {
    /// Epoch nanoseconds at emit time.
    timestamp_ns: u64,
    boot_id: Option<String>,
    /// Epoch nanoseconds of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`); `None` if the
    /// clocks could not be read, in which case the field is omitted.
    boot_time_ns: Option<u64>,
    daemon_pid: u32,
    version: &'static str,
    bpf: bool,
    observe: bool,
}

impl BootInfo {
    fn capture(bpf: bool, observe: bool) -> Self {
        Self {
            timestamp_ns: eyelid_common::util::now_epoch_ns(),
            boot_id: read_boot_id(),
            boot_time_ns: eyelid_bpf::realtime_boot_offset_ns().ok(),
            daemon_pid: std::process::id(),
            version: env!("CARGO_PKG_VERSION"),
            bpf,
            observe,
        }
    }
}

/// JSON string literal (quoted and escaped) for `s`.
fn json_string(s: &str) -> String {
    serde_json::Value::String(s.to_owned()).to_string()
}

/// Formats the `boot` line, the first line the daemon writes. In NDJSON:
/// `{"event_type":"boot","timestamp_ns":..,"boot_id":"..","boot_time_ns":..,"daemon_pid":..,"version":"..","bpf":..,"observe":..}`
/// with `boot_id` / `boot_time_ns` omitted when they could not be determined.
fn boot_line(format: OutputFormat, boot: &BootInfo) -> String {
    match format {
        OutputFormat::Ansi => format!(
            "\x1b[1;34m[BOOT]\x1b[0m     eyelidd {} pid {} boot_id {} bpf={} observe={}",
            boot.version,
            boot.daemon_pid,
            boot.boot_id.as_deref().unwrap_or("-"),
            boot.bpf,
            boot.observe
        ),
        OutputFormat::Ndjson => {
            let mut line = format!(
                r#"{{"event_type":"boot","timestamp_ns":{}"#,
                boot.timestamp_ns
            );
            if let Some(id) = &boot.boot_id {
                line.push_str(&format!(r#","boot_id":{}"#, json_string(id)));
            }
            if let Some(ns) = boot.boot_time_ns {
                line.push_str(&format!(r#","boot_time_ns":{ns}"#));
            }
            line.push_str(&format!(
                r#","daemon_pid":{},"version":{},"bpf":{},"observe":{}}}"#,
                boot.daemon_pid,
                json_string(boot.version),
                boot.bpf,
                boot.observe
            ));
            line
        }
    }
}

/// Formats the `shutdown` line written last on a clean shutdown. In NDJSON:
/// `{"event_type":"shutdown","timestamp_ns":..,"boot_id":".."}` (`boot_id` omitted when unknown).
fn shutdown_line(format: OutputFormat, timestamp_ns: u64, boot_id: Option<&str>) -> String {
    match format {
        OutputFormat::Ansi => format!(
            "\x1b[1;34m[SHUTDOWN]\x1b[0m eyelidd stopped, boot_id {}",
            boot_id.unwrap_or("-")
        ),
        OutputFormat::Ndjson => {
            let mut line = format!(r#"{{"event_type":"shutdown","timestamp_ns":{timestamp_ns}"#);
            if let Some(id) = boot_id {
                line.push_str(&format!(r#","boot_id":{}"#, json_string(id)));
            }
            line.push('}');
            line
        }
    }
}

/// Runs one tap record through the processor. Returns the records to emit (the record itself
/// unless suppressed, then anything derived from it such as an encrypted-DNS detection) and an
/// operator notice if the processor raised one (e.g. the exe helper was lost).
fn process_tap_record(
    processor: &mut TapProcessor,
    mut rec: TelemetryRecord,
) -> (Vec<TelemetryRecord>, Option<String>) {
    let mut out = Vec::new();
    if processor.process(&mut rec) {
        out.push(rec);
    }
    out.extend(processor.take_derived());
    (out, processor.take_notice())
}

fn handle_tap_record(processor: &mut TapProcessor, format: OutputFormat, rec: TelemetryRecord) {
    let (records, notice) = process_tap_record(processor, rec);
    for record in &records {
        emit_record(format, record);
    }
    if let Some(message) = notice {
        emit_notice(format, &message);
    }
}

/// Schedules `heartbeat` lines on the monotonic clock: the first one an interval after the
/// boot line, then one per interval, `seq` counting from 1 for this daemon run.
struct Heartbeat {
    interval: Duration,
    next: Instant,
    seq: u64,
}

impl Heartbeat {
    /// `None` when the interval is zero (heartbeats disabled) or so large that the first due
    /// time is not representable as an `Instant`.
    fn new(interval: Duration, start: Instant) -> Option<Self> {
        if interval.is_zero() {
            return None;
        }
        let next = start.checked_add(interval)?;
        Some(Self { interval, next, seq: 0 })
    }

    /// Returns the `seq` of the heartbeat due at `now`, if any. After a stall longer than one
    /// interval the schedule restarts from `now` instead of emitting a catch-up burst.
    fn poll(&mut self, now: Instant) -> Option<u64> {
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

/// Formats a `heartbeat` line proving the daemon was alive at `timestamp_ns`. In NDJSON:
/// `{"event_type":"heartbeat","timestamp_ns":..,"boot_id":"..","seq":..}` (`boot_id` omitted when
/// unknown). ANSI mode prints nothing for it (`None`).
fn heartbeat_line(
    format: OutputFormat,
    boot_id: Option<&str>,
    seq: u64,
    timestamp_ns: u64,
) -> Option<String> {
    match format {
        OutputFormat::Ansi => None,
        OutputFormat::Ndjson => {
            let mut line = format!(r#"{{"event_type":"heartbeat","timestamp_ns":{timestamp_ns}"#);
            if let Some(id) = boot_id {
                line.push_str(&format!(r#","boot_id":{}"#, json_string(id)));
            }
            line.push_str(&format!(r#","seq":{seq}}}"#));
            Some(line)
        }
    }
}

/// Formats an operator-visible warning for the telemetry stream. In NDJSON it is a
/// `{"event_type":"notice"}` line that `eyelid-top` surfaces in its header.
fn notice_line(format: OutputFormat, message: &str) -> String {
    match format {
        OutputFormat::Ansi => format!("\x1b[1;33m[WARN]\x1b[0m     {message}"),
        OutputFormat::Ndjson => serde_json::json!({
            "event_type": "notice",
            "level": "warning",
            "message": message,
        })
        .to_string(),
    }
}

/// Prints an operator-visible warning to stderr and the telemetry stream.
fn emit_notice(format: OutputFormat, message: &str) {
    eprintln!("Warning: {message}");
    println!("{}", notice_line(format, message));
    let _ = std::io::stdout().flush();
}

/// Runs one orphaned-output check and emits a notice on a healthy/broken transition. Skipped
/// when fd 1 is not a regular file.
fn check_log_output(guard: &mut log_guard::LogGuard, log_path: Option<&Path>, format: OutputFormat) {
    if let Some(verdict) = log_guard::check(log_path) {
        if let Some(message) = guard.observe(verdict, log_path) {
            emit_notice(format, &message);
        }
    }
}

fn reload_line(
    format: OutputFormat,
    target: &str,
    label: &str,
    count: usize,
    path: &Path,
    elapsed_ms: u128,
) -> String {
    match format {
        OutputFormat::Ansi => {
            format!(
                "\x1b[1;32m[RELOAD]\x1b[0m   {label} reloaded: {count} rules from '{}' ({elapsed_ms}ms)",
                path.display()
            )
        }
        OutputFormat::Ndjson => {
            serde_json::json!({
                "event_type": "reload",
                "target": target,
                "status": "success",
                "rules": count,
                "path": path.to_string_lossy(),
                "elapsed_ms": elapsed_ms,
            })
            .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{unique_temp_path, TempTestFile};
    use eyelid_common::events::SocketEvent;

    struct SignalReset;

    impl SignalReset {
        fn new() -> Self {
            signals::set_shutdown_requested(false);
            signals::set_reload_requested(false);
            Self
        }
    }

    impl Drop for SignalReset {
        fn drop(&mut self) {
            signals::set_shutdown_requested(false);
            signals::set_reload_requested(false);
        }
    }

    /// Config for tests: no taps (need root) and no capture socket (needs `CAP_NET_RAW`).
    fn test_config() -> DaemonConfig {
        DaemonConfig {
            bpf: false,
            observe: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
        }
    }

    #[test]
    fn test_coordinator_new_and_run_shutdown() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let temp = TempTestFile::new("blocklist", b"0.0.0.0 probe.example\n");
        let config = DaemonConfig {
            blocklist_path: Some(temp.path.clone()),
            ..test_config()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert!(coordinator.capture.is_none(), "observe = false opens no capture socket");
        assert_eq!(coordinator.blocklist.read().unwrap().len(), 1);

        let handle = thread::spawn(move || coordinator.run());
        thread::sleep(Duration::from_millis(250));

        let shutdown_start = std::time::Instant::now();
        signals::set_shutdown_requested(true);

        let res = handle.join().expect("thread join succeeds");
        assert!(res.is_ok());
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(3),
            "shutdown took longer than 3 seconds"
        );
    }

    #[test]
    fn test_coordinator_blocklist_load_and_reload() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let temp = TempTestFile::new("blocklist", b"0.0.0.0 badsite1.com\n");
        let config = DaemonConfig {
            blocklist_path: Some(temp.path.clone()),
            ..test_config()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert_eq!(coordinator.blocklist.read().unwrap().len(), 1);
        assert!(coordinator.blocklist.read().unwrap().is_blocked("badsite1.com"));

        // Update blocklist file
        temp.append(b"0.0.0.0 badsite2.com\n");

        let blocklist_arc = Arc::clone(&coordinator.blocklist);

        let handle = thread::spawn(move || coordinator.run());

        // Trigger reload (reload flag persists until consumed)
        signals::set_reload_requested(true);

        // Wait for coordinator to process reload
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if blocklist_arc.read().unwrap().len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(blocklist_arc.read().unwrap().len(), 2);
        assert!(blocklist_arc.read().unwrap().is_blocked("badsite2.com"));
        // Shutdown
        signals::set_shutdown_requested(true);
        let res = handle.join().expect("thread join succeeds");
        assert!(res.is_ok());
    }

    #[test]
    fn test_coordinator_bpf_requires_root() {
        if privileges::is_root() {
            return;
        }
        let cfg = DaemonConfig {
            bpf: true,
            user: Some("eyelid".into()),
            ..test_config()
        };
        let err = Coordinator::new(cfg).err().expect("must fail without root");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("--no-bpf"));
    }

    #[test]
    fn test_coordinator_observe_without_net_raw_fails_with_remediation_error() {
        if privileges::check_capabilities().has_required() {
            return; // root or CAP_NET_RAW: the socket would open
        }
        let cfg = DaemonConfig { observe: true, ..test_config() };
        let err = Coordinator::new(cfg).err().expect("raw socket needs CAP_NET_RAW");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("DNS capture socket"), "{err}");
    }

    #[test]
    fn test_notice_line_ndjson_is_valid_escaped_json() {
        let line = notice_line(OutputFormat::Ndjson, "helper \"lost\"\n");
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["event_type"], "notice");
        assert_eq!(parsed["level"], "warning");
        assert_eq!(parsed["message"], "helper \"lost\"\n");
    }

    #[test]
    fn test_notice_line_ansi_carries_message() {
        let line = notice_line(OutputFormat::Ansi, "exe helper lost");
        assert!(line.contains("[WARN]") && line.contains("exe helper lost"));
    }

    fn boot_info() -> BootInfo {
        BootInfo {
            timestamp_ns: 1_795_000_000_123_456_789,
            boot_id: Some("0f1e2d3c-aaaa-bbbb-cccc-1234567890ab".into()),
            boot_time_ns: Some(1_794_000_000_000_000_000),
            daemon_pid: 4242,
            version: "0.1.0",
            bpf: true,
            observe: false,
        }
    }

    #[test]
    fn test_boot_line_ndjson_fields_and_order() {
        let line = boot_line(OutputFormat::Ndjson, &boot_info());
        assert_eq!(
            line,
            r#"{"event_type":"boot","timestamp_ns":1795000000123456789,"boot_id":"0f1e2d3c-aaaa-bbbb-cccc-1234567890ab","boot_time_ns":1794000000000000000,"daemon_pid":4242,"version":"0.1.0","bpf":true,"observe":false}"#
        );
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["event_type"], "boot");
        assert_eq!(parsed["daemon_pid"], 4242);
        assert_eq!(parsed["bpf"], true);
        assert_eq!(parsed["observe"], false);
    }

    #[test]
    fn test_boot_line_escapes_strings_and_omits_unknown_fields() {
        let mut info = boot_info();
        info.boot_id = Some("a\"b\\c\n".into());
        let parsed: serde_json::Value =
            serde_json::from_str(&boot_line(OutputFormat::Ndjson, &info)).expect("valid JSON");
        assert_eq!(parsed["boot_id"], "a\"b\\c\n");

        info.boot_id = None;
        info.boot_time_ns = None;
        let parsed: serde_json::Value =
            serde_json::from_str(&boot_line(OutputFormat::Ndjson, &info)).expect("valid JSON");
        assert!(parsed.get("boot_id").is_none());
        assert!(parsed.get("boot_time_ns").is_none());
        assert_eq!(parsed["event_type"], "boot");
        assert_eq!(parsed["version"], "0.1.0");
    }

    #[test]
    fn test_boot_line_ansi_is_one_human_line() {
        let line = boot_line(OutputFormat::Ansi, &boot_info());
        assert!(line.contains("[BOOT]") && line.contains("pid 4242") && line.contains("0f1e2d3c"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn test_shutdown_line_ndjson_and_ansi() {
        let line = shutdown_line(OutputFormat::Ndjson, 99, Some("id\"x"));
        assert_eq!(line, r#"{"event_type":"shutdown","timestamp_ns":99,"boot_id":"id\"x"}"#);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["boot_id"], "id\"x");

        let line = shutdown_line(OutputFormat::Ndjson, 99, None);
        assert_eq!(line, r#"{"event_type":"shutdown","timestamp_ns":99}"#);

        let line = shutdown_line(OutputFormat::Ansi, 99, Some("abc"));
        assert!(line.contains("[SHUTDOWN]") && line.contains("abc"));
    }

    #[test]
    fn test_heartbeat_line_ndjson_and_ansi() {
        let line = heartbeat_line(OutputFormat::Ndjson, Some("id\"x"), 3, 99).expect("ndjson emits");
        assert_eq!(line, r#"{"event_type":"heartbeat","timestamp_ns":99,"boot_id":"id\"x","seq":3}"#);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["seq"], 3);
        assert_eq!(parsed["boot_id"], "id\"x");

        let line = heartbeat_line(OutputFormat::Ndjson, None, 1, 5).expect("ndjson emits");
        assert_eq!(line, r#"{"event_type":"heartbeat","timestamp_ns":5,"seq":1}"#);

        // ANSI mode prints nothing for it.
        assert_eq!(heartbeat_line(OutputFormat::Ansi, Some("abc"), 1, 5), None);
    }

    #[test]
    fn test_heartbeat_schedule_seq_and_cadence() {
        let t0 = Instant::now();
        let mut hb = Heartbeat::new(Duration::from_secs(60), t0).expect("enabled");
        // First one an interval after the start, not at the start.
        assert_eq!(hb.poll(t0), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(59)), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(60)), Some(1));
        // Not again until the next interval; seq counts exactly +1.
        assert_eq!(hb.poll(t0 + Duration::from_secs(61)), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(120)), Some(2));
        // Late polling keeps the grid when still within the next interval ...
        assert_eq!(hb.poll(t0 + Duration::from_secs(150)), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(185)), Some(3));
        assert_eq!(hb.poll(t0 + Duration::from_secs(239)), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(240)), Some(4));
        // ... and a long stall yields one heartbeat, not a catch-up burst.
        assert_eq!(hb.poll(t0 + Duration::from_secs(1000)), Some(5));
        assert_eq!(hb.poll(t0 + Duration::from_secs(1001)), None);
        assert_eq!(hb.poll(t0 + Duration::from_secs(1060)), Some(6));
    }

    #[test]
    fn test_heartbeat_disabled_for_zero_secs() {
        assert!(Heartbeat::new(Duration::ZERO, Instant::now()).is_none());
    }

    #[test]
    fn test_heartbeat_huge_interval_does_not_panic() {
        // `start + interval` would panic on overflow; such an interval just disables it.
        assert!(Heartbeat::new(Duration::from_secs(u64::MAX), Instant::now()).is_none());
        assert!(Heartbeat::new(Duration::MAX, Instant::now()).is_none());
        // The configured maximum still schedules.
        let max = Duration::from_secs(crate::config::MAX_HEARTBEAT_SECS);
        assert!(Heartbeat::new(max, Instant::now()).is_some());
    }

    #[test]
    fn test_log_guard_notice_goes_through_notice_line_once() {
        // The guard's transition message is what the stream's notice carries.
        let path = Path::new("/var/log/eyelid/eyelidd.ndjson");
        let mut guard = log_guard::LogGuard::new();
        let problem = log_guard::Problem::PathMissing { path: path.to_path_buf() };
        let message = guard.observe(Some(problem.clone()), Some(path)).expect("notice on break");
        let line = notice_line(OutputFormat::Ndjson, &message);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["event_type"], "notice");
        assert!(parsed["message"].as_str().unwrap().contains("no longer exists"));
        assert_eq!(guard.observe(Some(problem), Some(path)), None);
    }

    #[test]
    fn test_boot_info_capture_reports_this_process() {
        let info = BootInfo::capture(false, true);
        assert_eq!(info.daemon_pid, std::process::id());
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        assert!(info.timestamp_ns > 0);
        assert!(!info.bpf && info.observe);
        if let Some(boot) = info.boot_time_ns {
            assert!(boot < info.timestamp_ns, "boot precedes now");
        }
    }

    #[test]
    fn test_snapshot_exec_goes_through_the_tap_processor_and_stays_flagged() {
        let mut p = tap_processor();
        let exec = TelemetryRecord::ProcessExec(eyelid_common::events::ProcessEvent {
            pid: 77,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "daemonx".into(),
            filename: "[daemonx]".into(), // exe unreadable: non-path placeholder, nothing to hash
            exe_hash: None,
            exe_path: None,
            snapshot: true,
            timestamp_ns: 5,
        });
        let (out, notice) = process_tap_record(&mut p, exec);
        assert_eq!(notice, None);
        assert_eq!(out.len(), 1);
        match &out[0] {
            TelemetryRecord::ProcessExec(e) => {
                assert!(e.snapshot && e.exe_hash.is_none());
            }
            other => panic!("unexpected {other:?}"),
        }
        // The exit that follows gets a duration measured from the process start time.
        let exit = TelemetryRecord::ProcessExit(eyelid_common::events::ProcessExitEvent::new(77, 0, 5_000_005));
        let (out, _) = process_tap_record(&mut p, exit);
        match &out[0] {
            TelemetryRecord::ProcessExit(e) => assert_eq!(e.duration_ms, Some(5)),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn tap_processor() -> TapProcessor {
        TapProcessor::new(
            Arc::new(SocketTable::new()),
            Arc::new(DomainCache::new(16)),
            Arc::new(Whitelist::new()),
            16,
        )
    }

    fn tap_socket(protocol: u8, dport: u16) -> TelemetryRecord {
        TelemetryRecord::SocketState(SocketEvent {
            pid: u32::MAX,
            protocol,
            family: 2,
            saddr: "10.0.0.2".parse().unwrap(),
            daddr: "9.9.9.9".parse().unwrap(),
            sport: 41000,
            dport,
            old_state: 0,
            new_state: eyelid_common::proto::TCP_ESTABLISHED,
            timestamp_ns: 1,
            remote_domain: None,
        })
    }

    #[test]
    fn test_tap_records_emit_socket_event_then_derived_encrypted_dns() {
        let mut p = tap_processor();

        let (out, notice) = process_tap_record(&mut p, tap_socket(6, 853));
        assert_eq!(notice, None);
        assert_eq!(out.len(), 2);
        assert!(matches!(out[0], TelemetryRecord::SocketState(_)), "socket event first");
        assert!(matches!(out[1], TelemetryRecord::EncryptedDns(_)), "detection second");

        // UDP 853 routing records are suppressed but still yield the detection.
        let (out, _) = process_tap_record(&mut p, tap_socket(17, 853));
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], TelemetryRecord::EncryptedDns(_)));

        // Plaintext DNS routing records exist only for attribution and are dropped silently.
        let (out, _) = process_tap_record(&mut p, tap_socket(17, 53));
        assert!(out.is_empty());

        // Ordinary traffic passes through untouched.
        let (out, _) = process_tap_record(&mut p, tap_socket(6, 22));
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], TelemetryRecord::SocketState(_)));
    }

    #[test]
    fn test_reload_line_escapes_path() {
        let path = Path::new("/tmp/a\"b\\c.txt");
        let line = reload_line(OutputFormat::Ndjson, "blocklist", "Blocklist", 42, path, 10);
        let parsed: serde_json::Value = serde_json::from_str(&line).expect("valid JSON");
        assert_eq!(parsed["event_type"], "reload");
        assert_eq!(parsed["target"], "blocklist");
        assert_eq!(parsed["status"], "success");
        assert_eq!(parsed["rules"], 42);
        assert_eq!(parsed["path"], "/tmp/a\"b\\c.txt");
        assert_eq!(parsed["elapsed_ms"], 10);
    }

    #[test]
    fn test_coordinator_unreadable_lists_fall_back_to_empty() {
        let blocklist_path = unique_temp_path("nonexistent_bl", ".txt");
        let whitelist_path = unique_temp_path("nonexistent_wl", ".txt");

        let config = DaemonConfig {
            blocklist_path: Some(blocklist_path),
            whitelist_path: Some(whitelist_path),
            ..test_config()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert_eq!(coordinator.blocklist.read().unwrap().len(), 0);
        assert_eq!(coordinator.whitelist.len(), 0);
    }

    #[test]
    fn test_coordinator_whitelist_reload() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let line1 = format!("{}  /opt/eyelid-test/a\n", "ab".repeat(32));
        let temp = TempTestFile::new("whitelist", line1.as_bytes());
        let config = DaemonConfig {
            whitelist_path: Some(temp.path.clone()),
            ..test_config()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert_eq!(coordinator.whitelist.len(), 1);

        let line2 = format!("{}  /opt/eyelid-test/b\n", "cd".repeat(32));
        temp.append(line2.as_bytes());

        let whitelist_arc = Arc::clone(&coordinator.whitelist);
        let handle = thread::spawn(move || coordinator.run());

        signals::set_reload_requested(true);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if whitelist_arc.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(whitelist_arc.len(), 2);

        signals::set_shutdown_requested(true);
        let res = handle.join().expect("thread join succeeds");
        assert!(res.is_ok());
    }

    #[test]
    fn test_coordinator_reload_failure_retains_blocklist() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let bl_temp = TempTestFile::new("blocklist", b"0.0.0.0 badsite1.com\n");
        let wl_line1 = format!("{}  /opt/eyelid-test/a\n", "ab".repeat(32));
        let wl_temp = TempTestFile::new("whitelist", wl_line1.as_bytes());

        let config = DaemonConfig {
            blocklist_path: Some(bl_temp.path.clone()),
            whitelist_path: Some(wl_temp.path.clone()),
            ..test_config()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert_eq!(coordinator.blocklist.read().unwrap().len(), 1);
        assert_eq!(coordinator.whitelist.len(), 1);

        let blocklist_arc = Arc::clone(&coordinator.blocklist);
        let whitelist_arc = Arc::clone(&coordinator.whitelist);

        let handle = thread::spawn(move || coordinator.run());

        // Delete blocklist file so reload will fail for blocklist
        let _ = std::fs::remove_file(&bl_temp.path);

        // Append a second whitelist line so reload succeeds for whitelist
        let wl_line2 = format!("{}  /opt/eyelid-test/b\n", "cd".repeat(32));
        wl_temp.append(wl_line2.as_bytes());

        signals::set_reload_requested(true);

        // Wait until whitelist.len() == 2, which proves the reload pass completed
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if whitelist_arc.len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(whitelist_arc.len(), 2);

        // Verify blocklist retained previous rules
        assert_eq!(blocklist_arc.read().unwrap().len(), 1);
        assert!(blocklist_arc.read().unwrap().is_blocked("badsite1.com"));

        signals::set_shutdown_requested(true);
        let res = handle.join().expect("thread join succeeds");
        assert!(res.is_ok());
    }

    #[test]
    fn test_coordinator_evicts_stale_sockets() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let config = DaemonConfig {
            stale_socket_timeout_secs: 1,
            ..test_config()
        };

        let mut coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        coordinator.cleanup_interval = Duration::from_millis(50);

        let now_ns = eyelid_common::util::now_epoch_ns();
        let ten_secs_ns = 10 * eyelid_common::util::NANOS_PER_SEC;

        let event_stale = SocketEvent {
            pid: 1234,
            protocol: 6,
            family: 2,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            sport: 40001,
            dport: 80,
            old_state: 0,
            new_state: eyelid_common::proto::TCP_ESTABLISHED,
            timestamp_ns: now_ns.saturating_sub(ten_secs_ns),
            remote_domain: None,
        };
        let event_fresh = SocketEvent {
            pid: 1234,
            protocol: 6,
            family: 2,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            sport: 40002,
            dport: 80,
            old_state: 0,
            new_state: eyelid_common::proto::TCP_ESTABLISHED,
            timestamp_ns: now_ns,
            remote_domain: None,
        };

        coordinator.socket_table.insert(&event_stale, None);
        coordinator.socket_table.insert(&event_fresh, None);

        let socket_table_arc = Arc::clone(&coordinator.socket_table);
        assert!(socket_table_arc.get(6, 40001).is_some());
        assert!(socket_table_arc.get(6, 40002).is_some());

        let handle = thread::spawn(move || coordinator.run());

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if socket_table_arc.get(6, 40001).is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        assert!(socket_table_arc.get(6, 40001).is_none());
        assert!(socket_table_arc.get(6, 40002).is_some());

        signals::set_shutdown_requested(true);
        let res = handle.join().expect("thread join succeeds");
        assert!(res.is_ok());
    }
}
