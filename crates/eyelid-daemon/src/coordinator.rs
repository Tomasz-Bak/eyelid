//! Coordinator engine orchestrating DNS proxying, telemetry tracking, and POSIX signal handling.

use std::io::Write as _;
use std::net::{IpAddr, UdpSocket};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

/// Interval between main coordinator tick iterations.
const MAIN_TICK: Duration = Duration::from_millis(100);
/// Interval between periodic stale socket cleanups.
const SOCKET_CLEANUP_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout in milliseconds for eBPF tap ringbuf polling.
const TAP_POLL_TIMEOUT_MS: i32 = 100;

use eyelid_common::events::{DnsEvent, TelemetryRecord};
use eyelid_common::proto::DNS_PORT;
use eyelid_dns::{Blocklist, DnsProxy, DnsProxyConfig};
use eyelid_telemetry::{DomainCache, SocketTable, TapProcessor, Whitelist, DEFAULT_DOMAIN_CACHE_CAPACITY};
use eyelid_telemetry::helper::HelperClient;

use crate::config::{DaemonConfig, OutputFormat};
use crate::exe_helper::{self, HelperProcess};
use crate::resolv::{Action as ResolvAction, Report};
use crate::resolv_guard::{self, GuardClient, GuardProcess};
use crate::privileges;
use crate::signals;

/// Master runtime coordinator managing subsystems and lifecycle.
pub struct Coordinator {
    /// Runtime daemon configuration.
    pub config: DaemonConfig,
    /// Pre-bound UDP listening socket for the DNS proxy.
    pub socket: Option<UdpSocket>,
    /// Thread-safe in-memory domain blocklist.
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
    /// Resolver guard connection and process (forked while root; polled by `run`).
    pub resolv_guard: Option<(GuardClient, GuardProcess)>,
    /// Interval between periodic stale socket cleanups (default `SOCKET_CLEANUP_INTERVAL`).
    pub cleanup_interval: Duration,
}

impl Coordinator {
    /// Creates and initializes the `Coordinator`.
    ///
    /// Pre-binds the UDP socket on `config.listen_addr` before privilege dropping.
    /// If binding to a privileged port (< 1024) fails with permission denied,
    /// a diagnostic remediation hint is printed.
    pub fn new(config: DaemonConfig) -> std::io::Result<Self> {
        let socket = match UdpSocket::bind(config.listen_addr) {
            Ok(sock) => Some(sock),
            Err(err) => {
                if privileges::is_privileged_port(config.listen_addr.port())
                    && err.kind() == std::io::ErrorKind::PermissionDenied
                {
                    eprintln!(
                        "Error: Permission denied binding to privileged port {}.\n\
                         Privileged ports (< 1024) require root or CAP_NET_BIND_SERVICE.\n\
                         Remediation:\n  \
                           1. Grant capability: sudo setcap cap_net_bind_service=+ep <binary>\n  \
                           2. Or run as root: sudo eyelidd --user eyelid --group eyelid\n  \
                           3. Or specify an unprivileged port: --listen 127.0.0.1:5353",
                        config.listen_addr.port()
                    );
                }
                return Err(err);
            }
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
        // Fork the resolver guard while still root and single-threaded.
        let resolv_guard = if config.resolver_guard {
            Some(spawn_resolver_guard(&config)?)
        } else {
            None
        };
        let mut exe_helper: Option<(HelperClient, HelperProcess)> = None;
        let taps = if config.bpf {
            if !privileges::is_root() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "eBPF taps require starting eyelidd as root (privileges are dropped to --user/--group after loading); pass --no-bpf to run the DNS proxy only",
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

        Ok(Self {
            config,
            socket,
            blocklist,
            socket_table,
            domain_cache,
            whitelist,
            taps,
            exe_helper,
            resolv_guard,
            cleanup_interval: SOCKET_CLEANUP_INTERVAL,
        })
    }

    /// Runs the coordinator runtime loop.
    ///
    /// 1. Drops elevated root privileges if running as root and user/group are configured.
    /// 2. Spawns DNS proxy worker thread handling datagrams via [`DnsProxy`].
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
        }

        let socket = match self.socket.take() {
            Some(sock) => sock,
            None => UdpSocket::bind(self.config.listen_addr)?,
        };

        let proxy_config = DnsProxyConfig {
            listen_addr: self.config.listen_addr,
            upstream_addr: self.config.upstream_addr,
            action_for_blocked: self.config.action,
            timeout_ms: self.config.timeout_ms,
            workers: self.config.workers,
        };

        let format = self.config.format;
        let record_domains = self.taps.is_some();
        let domain_cache = Arc::clone(&self.domain_cache);
        let proxy = DnsProxy::with_shared_blocklist(
            proxy_config,
            Arc::clone(&self.blocklist),
            Arc::clone(&self.socket_table),
        )
        .with_event_handler(move |event: DnsEvent| {
            if record_domains {
                domain_cache.record_event(&event);
            }
            emit_record(format, &TelemetryRecord::DnsQuery(event));
        });

        let proxy_shutdown = Arc::new(AtomicBool::new(false));
        let proxy_shutdown_clone = Arc::clone(&proxy_shutdown);
        let proxy_handle = thread::spawn(move || {
            if let Err(e) = proxy.run_with_shutdown(&socket, &proxy_shutdown_clone) {
                eprintln!("Error: DNS proxy failed: {e}");
                signals::set_shutdown_requested(true);
            }
        });
        let tap_shutdown = Arc::clone(&proxy_shutdown);
        let (helper_client, mut helper_proc) = match self.exe_helper.take() {
            Some((client, proc)) => (Some(client), Some(proc)),
            None => (None, None),
        };
        // Bound so the client drops before the process handle: the guard restores resolv.conf
        // when it sees the socket close, and `GuardProcess` then waits for that to finish
        // (also on early returns). Bindings drop in reverse order, so the client goes first.
        let (_guard_proc, mut guard_client) = match self.resolv_guard.take() {
            Some((client, proc)) => (Some(proc), Some(client)),
            None => (None, None),
        };
        let tap_handle: Option<thread::JoinHandle<std::io::Result<()>>> =
            if let Some(mut taps) = self.taps.take() {
                let mut processor = TapProcessor::new(
                    Arc::clone(&self.socket_table),
                    Arc::clone(&self.domain_cache),
                    Arc::clone(&self.whitelist),
                    self.config.hash_cache_capacity,
                );
                if let Some(client) = helper_client {
                    processor = processor.with_exe_helper(client);
                }
                Some(thread::spawn(move || {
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

        let mut last_cleanup = std::time::Instant::now();
        let cleanup_interval = self.cleanup_interval;

        while !signals::is_shutdown_requested() {
            thread::sleep(MAIN_TICK);

            // Findings from the resolver guard (resolv.conf enforced, reverted, restored, ...)
            match guard_client.as_mut().map(|c| c.poll()) {
                Some(Ok(reports)) => {
                    for report in &reports {
                        emit_resolver_report(self.config.format, report);
                    }
                }
                Some(Err(e)) => {
                    guard_client = None;
                    emit_notice(
                        self.config.format,
                        &format!("resolver guard lost ({e}): resolv.conf is no longer enforced"),
                    );
                }
                None => {}
            }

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
        }

        // Graceful shutdown requested
        proxy_shutdown.store(true, Ordering::Relaxed);
        let _ = proxy_handle.join();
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

/// Runs one tap record through the processor, emits it unless suppressed, and surfaces any
/// operator notice the processor raised (e.g. the exe helper was lost).
fn handle_tap_record(processor: &mut TapProcessor, format: OutputFormat, mut rec: TelemetryRecord) {
    if processor.process(&mut rec) {
        emit_record(format, &rec);
    }
    if let Some(message) = processor.take_notice() {
        emit_notice(format, &message);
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

/// Emits one `resolver_change` record (NDJSON) or its ANSI line; failures also go to stderr.
fn emit_resolver_report(format: OutputFormat, report: &Report) {
    let failing = matches!(report.action, ResolvAction::Failed | ResolvAction::Contested);
    if failing {
        eprintln!("Warning: {}", report.summary());
    }
    let line = match format {
        OutputFormat::Ndjson => report.to_json(),
        OutputFormat::Ansi => {
            let color = match report.action {
                ResolvAction::Failed | ResolvAction::Contested => "\x1b[1;31m",
                ResolvAction::Reverted => "\x1b[1;33m",
                ResolvAction::Enforced | ResolvAction::Restored => "\x1b[1;36m",
            };
            format!("{color}[RESOLV]\x1b[0m   {}", report.summary())
        }
    };
    println!("{line}");
    let _ = std::io::stdout().flush();
}

/// Forks the resolver guard for `--guard-resolver` / `[resolver] guard = true`.
fn spawn_resolver_guard(config: &DaemonConfig) -> std::io::Result<(GuardClient, GuardProcess)> {
    if config.listen_addr.port() != DNS_PORT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "the resolver guard needs the DNS listener on port {DNS_PORT} (resolv.conf cannot name a port), but it is {}",
                config.listen_addr
            ),
        ));
    }
    if !privileges::is_root() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "the resolver guard rewrites a root-owned file: start eyelidd as root (it drops privileges afterwards) or disable the guard",
        ));
    }
    let ours = match config.listen_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() => "::1".to_string(),
        other => other.to_string(),
    };
    resolv_guard::spawn(config.resolv_conf_path.clone(), ours)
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
    use std::net::SocketAddr;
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


    #[test]
    fn test_coordinator_new_and_run_shutdown() {
        let _lock = signals::TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = SignalReset::new();

        let temp = TempTestFile::new("blocklist", b"0.0.0.0 probe.example\n");
        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let upstream_addr: SocketAddr = "127.0.0.1:9".parse().unwrap();
        let config = DaemonConfig {
            listen_addr,
            upstream_addr,
            blocklist_path: Some(temp.path.clone()),
            bpf: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
        };

        let coordinator = Coordinator::new(config).expect("Coordinator::new succeeds");
        assert!(coordinator.socket.is_some());
        let addr = coordinator
            .socket
            .as_ref()
            .unwrap()
            .local_addr()
            .expect("local_addr");
        assert_eq!(coordinator.blocklist.read().unwrap().len(), 1);

        let handle = thread::spawn(move || coordinator.run());

        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set read timeout");

        let query = eyelid_dns::wire::build_query(
            0x4242,
            "probe.example",
            eyelid_common::proto::QTYPE_A,
            true,
        );
        client.send_to(&query, addr).expect("send probe query");

        let mut buf = [0u8; 512];
        let (amt, _) = client.recv_from(&mut buf).expect("receive probe response");
        let header = eyelid_dns::wire::parse_header(&buf[..amt]).expect("parse response header");
        assert_eq!(header.id, 0x4242);
        assert_eq!(header.rcode, eyelid_dns::wire::RCODE_NXDOMAIN);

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
        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = DaemonConfig {
            listen_addr,
            blocklist_path: Some(temp.path.clone()),
            bpf: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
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
        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let cfg = DaemonConfig {
            listen_addr,
            bpf: true,
            user: Some("eyelid".into()),
            format: OutputFormat::Ndjson,
            ..Default::default()
        };
        let err = Coordinator::new(cfg).err().expect("must fail without root");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("--no-bpf"));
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

    #[test]
    fn test_resolver_guard_rejects_non_dns_port_before_anything_else() {
        let config = DaemonConfig {
            listen_addr: "127.0.0.1:5353".parse().unwrap(),
            resolver_guard: true,
            ..Default::default()
        };
        let err = spawn_resolver_guard(&config).err().expect("port 5353 must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("port 53"), "{err}");
    }

    #[test]
    fn test_resolver_guard_requires_root_start() {
        if privileges::is_root() {
            return;
        }
        let config = DaemonConfig {
            listen_addr: "127.0.0.1:53".parse().unwrap(),
            resolver_guard: true,
            ..Default::default()
        };
        let err = spawn_resolver_guard(&config).err().expect("non-root start must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("root"), "{err}");
    }

    #[test]
    fn test_coordinator_new_surfaces_resolver_guard_errors() {
        let config = DaemonConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            bpf: false,
            resolver_guard: true,
            ..Default::default()
        };
        let err = Coordinator::new(config).err().expect("guard on a non-53 listener must fail startup");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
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
    fn test_coordinator_privileged_port_bind_failure() {
        let content = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .expect("read /proc/sys/net/ipv4/ip_unprivileged_port_start");
        let port_start: u32 = content
            .trim()
            .parse()
            .expect("parse ip_unprivileged_port_start");
        assert!(
            port_start > 1,
            "requires net.ipv4.ip_unprivileged_port_start > 1 (docker-test.sh sets 1024)"
        );
        assert!(!privileges::is_root(), "must run as non-root");

        let config = DaemonConfig {
            listen_addr: "127.0.0.1:1".parse().unwrap(),
            bpf: false,
            ..Default::default()
        };
        let err = Coordinator::new(config).err().expect("bind to port 1 must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn test_coordinator_unreadable_lists_fall_back_to_empty() {
        let blocklist_path = unique_temp_path("nonexistent_bl", ".txt");
        let whitelist_path = unique_temp_path("nonexistent_wl", ".txt");

        let config = DaemonConfig {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            blocklist_path: Some(blocklist_path),
            whitelist_path: Some(whitelist_path),
            bpf: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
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
        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = DaemonConfig {
            listen_addr,
            whitelist_path: Some(temp.path.clone()),
            bpf: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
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

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = DaemonConfig {
            listen_addr,
            blocklist_path: Some(bl_temp.path.clone()),
            whitelist_path: Some(wl_temp.path.clone()),
            bpf: false,
            format: OutputFormat::Ndjson,
            ..Default::default()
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

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = DaemonConfig {
            listen_addr,
            bpf: false,
            format: OutputFormat::Ndjson,
            stale_socket_timeout_secs: 1,
            ..Default::default()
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
