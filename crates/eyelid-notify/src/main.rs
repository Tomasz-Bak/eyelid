//! `eyelid-notify`: follows the eyelidd binary log and forwards alerts, log-tamper events,
//! daemon notices and decoder anomalies to stderr and to the adapter programs configured in
//! `notify.toml` (one JSON line on stdin each).

mod adapter;
mod notification;

use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use eyelid_common::util::now_epoch_ns;
use eyelid_common::Severity;
use eyelid_logfmt::follow::{self, LogSource, READ_CHUNK_MAX};
use eyelid_logfmt::reader::Item;

use adapter::{Adapter, DEFAULT_CONFIG_PATH};
use notification::Notification;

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
            inline.clone().or_else(|| iter.next()).ok_or_else(|| format!("{name} needs a value"))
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
    Ok(if check { Cli::CheckConfig(cfg) } else { Cli::Run(cfg) })
}

/// Loads the adapters. A missing file at the default path means no adapters; a missing file
/// that was named explicitly, an unreadable file and a parse error are errors.
fn load_adapters(cfg: &Config) -> Result<Vec<Adapter>, String> {
    let path = cfg.config.as_deref().unwrap_or(DEFAULT_CONFIG_PATH);
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::NotFound && cfg.config.is_none() => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot read {path}: {e}")),
    };
    adapter::parse_config(&content).map_err(|e| format!("{path}: {e}"))
}

/// Converts one log item into a notification at or above `min`, if it is one.
fn notification_for(item: Item, source: &str, now_ns: u64, min: Severity) -> Option<Notification> {
    let n = match item {
        Item::Frame(f) => Notification::from_body(&f.body)?,
        Item::Anomaly(a) => Notification::from_anomaly(&a, source, now_ns),
    };
    (n.severity >= min).then_some(n)
}

/// Reads whatever is available from `src` and hands each passing notification to `out`.
///
/// Returns the number of bytes consumed; a value below [`READ_CHUNK_MAX`] means the source is
/// drained for now.
fn pump(src: &mut LogSource, min: Severity, out: &mut dyn FnMut(Notification)) -> io::Result<usize> {
    let label = src.label().to_owned();
    src.read_items(READ_CHUNK_MAX, &mut |item| {
        if let Some(n) = notification_for(item, &label, now_epoch_ns(), min) {
            out(n);
        }
    })
}

/// Prints the notification to stderr and sends it, serialized once, to every adapter whose
/// severity floor it meets, one after another. A failing adapter does not stop the others.
fn deliver(n: &Notification, host: &str, adapters: &[Adapter]) {
    eprintln!("{}", n.to_line());
    let mut json = None;
    for a in adapters.iter().filter(|a| a.accepts(n)) {
        let json = json.get_or_insert_with(|| n.to_json(host));
        if let Some(msg) = a.send(n, json, host).describe(a) {
            eprintln!("eyelid-notify: {}", notification::sanitize(&msg));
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
                    eprintln!(
                        "eyelid-notify: {} does not exist yet; retrying every {}s",
                        notification::sanitize(&cfg.log),
                        OPEN_RETRY.as_secs()
                    );
                    warned = true;
                }
                sleep_unless_stopped(OPEN_RETRY);
            }
            Err(e) => return Err(format!("cannot open {}: {e}", notification::sanitize(&cfg.log))),
        }
    }
    Ok(None)
}

fn run(cfg: Config) -> Result<(), String> {
    install_signal_handlers().map_err(|e| format!("signal handlers: {e}"))?;
    let adapters = load_adapters(&cfg)?;
    if adapters.is_empty() {
        eprintln!("eyelid-notify: no adapters configured; notifications go to stderr only");
    }
    let host = hostname();
    let Some(mut src) = open_log(&cfg)? else { return Ok(()) };
    while !STOP.load(Ordering::SeqCst) {
        match pump(&mut src, cfg.min_severity, &mut |n| deliver(&n, &host, &adapters)) {
            Ok(n) if n >= READ_CHUNK_MAX => continue,
            Ok(_) => {}
            Err(e) => eprintln!("eyelid-notify: read {}: {e}", notification::sanitize(src.label())),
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
                    if a.pass_env.is_empty() { String::new() } else { format!(", pass_env {}", a.pass_env.join(" ")) }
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
                eprintln!("eyelid-notify: {e}");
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
mod tests {
    use super::*;
    use eyelid_common::Alert;
    use eyelid_logfmt::body::{Body, Heartbeat, Notice, NoticeLevel, SegmentStart};
    use eyelid_logfmt::encoder::FrameEncoder;

    fn args(a: &[&str]) -> Result<Cli, String> {
        parse_args(a.iter().map(|s| s.to_string()))
    }

    fn alert(sev: Severity, summary: &str) -> Body {
        Body::Alert(Alert {
            timestamp_ns: 1_000_000_000,
            rule: "hash_mismatch".into(),
            severity: sev,
            pid: Some(1),
            comm: Some("x".into()),
            summary: summary.into(),
            details: vec![("path".into(), "/p".into())],
        })
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("eyelid-notify-main-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn cli_defaults_and_options() {
        let Ok(Cli::Run(c)) = args(&[]) else { panic!() };
        assert_eq!(c.log, "/var/log/eyelid/current.elog");
        assert_eq!((c.config, c.min_severity, c.from_start), (None, Severity::Low, false));
        let Ok(Cli::Run(c)) =
            args(&["--log", "/l", "--config=/n.toml", "--min-severity", "high", "--from-start"])
        else {
            panic!()
        };
        assert_eq!(c.log, "/l");
        assert_eq!(c.config.as_deref(), Some("/n.toml"));
        assert_eq!((c.min_severity, c.from_start), (Severity::High, true));
        assert!(matches!(args(&["--check-config"]), Ok(Cli::CheckConfig(_))));
        assert_eq!(args(&["-V"]), Ok(Cli::Version));
        assert!(args(&["--hook", "/h"]).is_err());
        assert!(args(&["--min-severity", "bad"]).is_err());
        assert!(args(&["--log"]).is_err());
        assert!(args(&["--bogus"]).is_err());
    }

    #[test]
    fn missing_config_is_optional_only_at_the_default_path() {
        let d = tmp("cfg");
        let named = Config {
            log: String::new(),
            config: Some(d.join("absent.toml").display().to_string()),
            min_severity: Severity::Low,
            from_start: false,
        };
        assert!(load_adapters(&named).unwrap_err().contains("cannot read"));
        let good = d.join("notify.toml");
        std::fs::write(&good, "[adapter.a]\ncommand = \"/bin/true\"\n").unwrap();
        let named = Config { config: Some(good.display().to_string()), ..named };
        assert_eq!(load_adapters(&named).unwrap().len(), 1);
        let bad = d.join("bad.toml");
        std::fs::write(&bad, "[adapter.a]\n").unwrap();
        let named = Config { config: Some(bad.display().to_string()), ..named };
        assert!(load_adapters(&named).unwrap_err().contains("has no command"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn deliver_fans_out_by_severity_and_survives_a_failing_adapter() {
        let d = tmp("fanout");
        let write = |name: &str, body: &str| {
            let p = d.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            p
        };
        let all = d.join("all.out");
        let high = d.join("high.out");
        let adapters = vec![
            Adapter {
                name: "broken".into(),
                command: write("broken.sh", "exit 1"),
                min_severity: Severity::Low,
                timeout: Duration::from_secs(10),
                pass_env: Vec::new(),
            },
            Adapter {
                name: "all".into(),
                command: write("all.sh", &format!("cat >> {}", all.display())),
                min_severity: Severity::Low,
                timeout: Duration::from_secs(10),
                pass_env: Vec::new(),
            },
            Adapter {
                name: "high".into(),
                command: write("high.sh", &format!("cat >> {}", high.display())),
                min_severity: Severity::High,
                timeout: Duration::from_secs(10),
                pass_env: Vec::new(),
            },
        ];
        let n = |sev, summary: &str| match notification_for(
            Item::Frame(eyelid_logfmt::decoder::Frame {
                offset: 0,
                seq: 1,
                body: alert(sev, summary),
                link: [0; 16],
                seal: eyelid_logfmt::decoder::SealCheck::NotApplicable,
            }),
            "s",
            0,
            Severity::Low,
        ) {
            Some(n) => n,
            None => panic!("alert must map"),
        };
        deliver(&n(Severity::Low, "low one"), "h", &adapters);
        deliver(&n(Severity::Critical, "crit one"), "h", &adapters);
        let all = std::fs::read_to_string(&all).unwrap();
        assert_eq!(all.lines().count(), 2, "{all}");
        assert!(all.contains("\"summary\":\"low one\"") && all.contains("\"summary\":\"crit one\""));
        let high = std::fs::read_to_string(&high).unwrap();
        assert_eq!(high.lines().count(), 1, "{high}");
        assert!(high.contains("\"summary\":\"crit one\""));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn severity_filter_and_mapping() {
        let item = |b: Body| Item::Frame(eyelid_logfmt::decoder::Frame {
            offset: 0,
            seq: 1,
            body: b,
            link: [0; 16],
            seal: eyelid_logfmt::decoder::SealCheck::NotApplicable,
        });
        let hb = Body::Heartbeat(Heartbeat { timestamp_ns: 1, beat: 1 });
        assert!(notification_for(item(hb), "s", 0, Severity::Low).is_none());
        let low = alert(Severity::Low, "l");
        assert!(notification_for(item(low.clone()), "s", 0, Severity::Medium).is_none());
        assert!(notification_for(item(low), "s", 0, Severity::Low).is_some());
        let crit = alert(Severity::Critical, "c");
        assert!(notification_for(item(crit), "s", 0, Severity::Critical).is_some());
        // Notices are medium: kept at medium, dropped at high.
        let note = Body::Notice(Notice { timestamp_ns: 1, level: NoticeLevel::Warning, message: "m".into() });
        assert!(notification_for(item(note.clone()), "s", 0, Severity::Medium).is_some());
        assert!(notification_for(item(note), "s", 0, Severity::High).is_none());
    }

    #[test]
    fn follows_log_and_emits_notifications() {
        let d = tmp("e2e");
        let path = d.join("seg.elog");
        let mut enc = FrameEncoder::new(None);
        let mut bytes = Vec::new();
        for b in [
            Body::SegmentStart(SegmentStart { timestamp_ns: 1, segment: 1, prev: None, prev_unreadable: false }),
            Body::Heartbeat(Heartbeat { timestamp_ns: 2, beat: 1 }),
            alert(Severity::Low, "quiet"),
            alert(Severity::Critical, "loud \"quote\""),
        ] {
            bytes.extend_from_slice(enc.encode(&b));
        }
        std::fs::write(&path, &bytes).unwrap();

        let mut src = LogSource::open_file(&path, u64::MAX).unwrap();
        let mut got = Vec::new();
        pump(&mut src, Severity::Medium, &mut |n| got.push(n)).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].summary, "loud \"quote\"");
        assert!(got[0].to_json("h").contains("\"summary\":\"loud \\\"quote\\\"\""));

        // Frames appended later are picked up by the next poll.
        let more = enc.encode(&alert(Severity::High, "later")).to_vec();
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        io::Write::write_all(&mut f, &more).unwrap();
        pump(&mut src, Severity::Medium, &mut |n| got.push(n)).unwrap();
        assert_eq!(got.iter().map(|n| n.summary.as_str()).collect::<Vec<_>>(), ["loud \"quote\"", "later"]);

        // Starting at EOF replays nothing.
        let mut tail = LogSource::open_file(&path, 0).unwrap();
        let mut none = Vec::new();
        pump(&mut tail, Severity::Low, &mut |n| none.push(n)).unwrap();
        assert!(none.is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn corrupt_data_raises_anomaly_notification() {
        let d = tmp("anom");
        let path = d.join("seg.elog");
        let mut enc = FrameEncoder::new(None);
        let mut bytes = enc
            .encode(&Body::SegmentStart(SegmentStart { timestamp_ns: 1, segment: 1, prev: None, prev_unreadable: false }))
            .to_vec();
        let mut bad = enc.encode(&Body::Heartbeat(Heartbeat { timestamp_ns: 2, beat: 1 })).to_vec();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xFF;
        bytes.extend_from_slice(&bad);
        for beat in 2..5 {
            bytes.extend_from_slice(enc.encode(&Body::Heartbeat(Heartbeat { timestamp_ns: 3, beat })));
        }
        std::fs::write(&path, &bytes).unwrap();
        let mut src = LogSource::open_file(&path, u64::MAX).unwrap();
        let mut got = Vec::new();
        pump(&mut src, Severity::Low, &mut |n| got.push(n)).unwrap();
        assert!(got.iter().any(|n| n.rule == "log_integrity" && n.severity == Severity::High), "{got:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
