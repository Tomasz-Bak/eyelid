//! `eyelid-notify`: follows the eyelidd binary log and forwards alerts, log-tamper events,
//! daemon notices and decoder anomalies to stderr and to the adapter programs configured in
//! `notify.toml` (one JSON line on stdin each).

mod adapter;

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use eyelid_common::journal::{self, Level};
use eyelid_common::util::now_epoch_ns;
use eyelid_common::Severity;
use eyelid_logfmt::follow::{self, LogSource, READ_CHUNK_MAX};
use eyelid_logfmt::reader::Item;

use adapter::{Adapter, DEFAULT_CONFIG_PATH};
use eyelid_logfmt::notification::{self, Notification};

/// Sleep between polls when the log has nothing new.
const IDLE_SLEEP: Duration = Duration::from_millis(250);
/// Delay between attempts to open a log that does not exist yet.
const OPEN_RETRY: Duration = Duration::from_secs(3);

const USAGE: &str = "\
Usage: eyelid-notify [OPTIONS]
  --log PATH            binary eyelid log to follow (default /var/log/eyelid/current.elog)
  --config PATH         adapter configuration (default /etc/eyelid/notify.toml; optional at
                        the default path, required when given)
  --check-config        parse the adapter configuration, list the adapters and exit
  --min-severity LEVEL  drop notifications below low|medium|high|critical (default low)
  --from-start          process the existing log from its start (default: only new frames)
  -h, --help            show this help
  -V, --version         show version";

/// Set by SIGINT/SIGTERM; the main loop exits when it is true.
static STOP: AtomicBool = AtomicBool::new(false);

/// Parsed command line.
#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Run(Config),
    CheckConfig(Config),
    Help,
    Version,
}

/// Run-time settings.
#[derive(Debug, PartialEq, Eq)]
struct Config {
    log: String,
    /// Adapter configuration path; `None` means the default, which may be absent.
    config: Option<String>,
    min_severity: Severity,
    from_start: bool,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Cli, String> {
    let mut cfg = Config {
        log: follow::default_log_path(),
        config: None,
        min_severity: Severity::Low,
        from_start: false,
    };
    let mut check = false;
    let mut iter = args.into_iter().collect::<Vec<_>>().into_iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n.to_owned(), Some(v.to_owned())),
            _ => (arg.clone(), None),
        };
        let value = |iter: &mut std::vec::IntoIter<String>| {
            inline
                .clone()
                .or_else(|| iter.next())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match name.as_str() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "--from-start" if inline.is_none() => cfg.from_start = true,
            "--check-config" if inline.is_none() => check = true,
            "--log" => cfg.log = value(&mut iter)?,
            "--config" => cfg.config = Some(value(&mut iter)?),
            "--min-severity" => cfg.min_severity = value(&mut iter)?.parse::<Severity>()?,
            _ => return Err(format!("unknown argument '{arg}'")),
        }
    }
    Ok(if check {
        Cli::CheckConfig(cfg)
    } else {
        Cli::Run(cfg)
    })
}

/// Loads the adapters. A missing file at the default path means no adapters; a missing file
/// that was named explicitly, an unreadable file and a parse error are errors.
fn load_adapters(cfg: &Config) -> Result<Vec<Adapter>, String> {
    let path = cfg.config.as_deref().unwrap_or(DEFAULT_CONFIG_PATH);
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound && cfg.config.is_none() => {
            return Ok(Vec::new())
        }
        Err(e) => return Err(format!("cannot read {path}: {e}")),
    };
    adapter::parse_config(&content).map_err(|e| format!("{path}: {e}"))
}

/// Converts one log item read from `segment` (when known) into a notification at or above
/// `min`, if it is one.
fn notification_for(
    item: Item,
    segment: Option<u64>,
    source: &str,
    now_ns: u64,
    min: Severity,
) -> Option<Notification> {
    let n = match item {
        Item::Frame(f) => Notification::from_frame(&f, segment)?,
        Item::Anomaly(a) => Notification::from_anomaly(&a, source, now_ns),
    };
    (n.severity >= min).then_some(n)
}

/// Reads whatever is available from `src` and hands each passing notification to `out`.
///
/// Returns the number of bytes consumed; a value below [`READ_CHUNK_MAX`] means the source is
/// drained for now.
fn pump(
    src: &mut LogSource,
    min: Severity,
    out: &mut dyn FnMut(Notification),
) -> io::Result<usize> {
    let label = src.label().to_owned();
    src.read_items(READ_CHUNK_MAX, &mut |item, segment| {
        if let Some(n) = notification_for(item, segment, &label, now_epoch_ns(), min) {
            out(n);
        }
    })
}

/// Journal priority of a notification's stderr line.
fn level_for(s: Severity) -> Level {
    match s {
        Severity::Critical => Level::Critical,
        Severity::High => Level::Error,
        Severity::Medium => Level::Warning,
        Severity::Low => Level::Info,
    }
}

/// Prints the notification to stderr and sends it, serialized once, to every adapter whose
/// severity floor it meets, one after another. A failing adapter does not stop the others.
fn deliver(n: &Notification, host: &str, adapters: &[Adapter]) {
    journal::emit(level_for(n.severity), format_args!("{}", n.to_line()));
    let mut json = None;
    for a in adapters.iter().filter(|a| a.accepts(n)) {
        let json = json.get_or_insert_with(|| n.to_json(host));
        if let Some(msg) = a.send(n, json, host).describe(a) {
            eyelid_common::warn!("eyelid-notify: {}", notification::sanitize(&msg));
        }
    }
}

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Installs SIGINT/SIGTERM handlers without SA_RESTART so sleeps and reads are interrupted.
fn install_signal_handlers() -> io::Result<()> {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as *const () as usize;
        sa.sa_flags = 0;
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGINT, libc::SIGTERM] {
            if libc::sigaction(sig, &sa, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

/// Sleeps for `d` in short slices so a stop request is honoured promptly.
fn sleep_unless_stopped(d: Duration) {
    let slice = Duration::from_millis(100);
    let mut left = d;
    while !left.is_zero() && !STOP.load(Ordering::SeqCst) {
        let s = left.min(slice);
        std::thread::sleep(s);
        left -= s;
    }
}

/// The machine's host name, or `unknown`.
fn hostname() -> String {
    let mut buf = [0u8; 256];
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return "unknown".to_owned();
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Opens the log, waiting for it to appear. `None` when stopped while waiting.
fn open_log(cfg: &Config) -> Result<Option<LogSource>, String> {
    let replay = if cfg.from_start { u64::MAX } else { 0 };
    let mut warned = false;
    while !STOP.load(Ordering::SeqCst) {
        match LogSource::open_file(Path::new(&cfg.log), replay) {
            Ok(s) => return Ok(Some(s)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !warned {
                    eyelid_common::warn!(
                        "eyelid-notify: {} does not exist yet; retrying every {}s",
                        notification::sanitize(&cfg.log),
                        OPEN_RETRY.as_secs()
                    );
                    warned = true;
                }
                sleep_unless_stopped(OPEN_RETRY);
            }
            Err(e) => {
                return Err(format!(
                    "cannot open {}: {e}",
                    notification::sanitize(&cfg.log)
                ))
            }
        }
    }
    Ok(None)
}

fn run(cfg: Config) -> Result<(), String> {
    install_signal_handlers().map_err(|e| format!("signal handlers: {e}"))?;
    let adapters = load_adapters(&cfg)?;
    if adapters.is_empty() {
        eyelid_common::warn!(
            "eyelid-notify: no adapters configured; notifications go to stderr only"
        );
    }
    let host = hostname();
    let Some(mut src) = open_log(&cfg)? else {
        return Ok(());
    };
    while !STOP.load(Ordering::SeqCst) {
        match pump(&mut src, cfg.min_severity, &mut |n| {
            deliver(&n, &host, &adapters)
        }) {
            Ok(n) if n >= READ_CHUNK_MAX => continue,
            Ok(_) => {}
            Err(e) => eyelid_common::error!(
                "eyelid-notify: read {}: {e}",
                notification::sanitize(src.label())
            ),
        }
        if src.is_ended() {
            break;
        }
        sleep_unless_stopped(IDLE_SLEEP);
    }
    Ok(())
}

fn main() {
    match parse_args(std::env::args().skip(1)) {
        Ok(Cli::Help) => println!("{USAGE}"),
        Ok(Cli::Version) => println!("eyelid-notify {}", env!("CARGO_PKG_VERSION")),
        Ok(Cli::CheckConfig(cfg)) => match load_adapters(&cfg) {
            Ok(adapters) => {
                println!("eyelid-notify: {} adapter(s)", adapters.len());
                for a in &adapters {
                    println!(
                        "  {}: {} (min_severity {}, timeout {}s{})",
                        a.name,
                        a.command.display(),
                        a.min_severity,
                        a.timeout.as_secs(),
                        if a.pass_env.is_empty() {
                            String::new()
                        } else {
                            format!(", pass_env {}", a.pass_env.join(" "))
                        }
                    );
                }
            }
            Err(e) => {
                eprintln!("eyelid-notify: {e}");
                std::process::exit(1);
            }
        },
        Ok(Cli::Run(cfg)) => {
            if let Err(e) = run(cfg) {
                eyelid_common::error!("eyelid-notify: {e}");
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("eyelid-notify: {e}\n{USAGE}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests;
