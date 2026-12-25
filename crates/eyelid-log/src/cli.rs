//! Command-line parsing for `eyelid-log`.

use std::path::PathBuf;

use eyelid_common::{DeviceClass, EventType};
use eyelid_log::filter::Filter;
use eyelid_log::hardware::Select;
use eyelid_log::report::{DEFAULT_DEPTH, MAX_DEPTH};
use eyelid_log::time::parse_time;
use eyelid_log::timeline::Selector;
use eyelid_logfmt::kind::{FrameKind, KindMask};
use eyelid_logfmt::{DEFAULT_LOG_DIR, DEFAULT_SEAL_KEY_PATH};

pub const USAGE: &str = "\
Usage: eyelid-log <filter|summary|timeline|hardware|verify|setup-keys> [OPTIONS] [PATH...]
  PATH                 eyelid log(s) or directories of segments, read in order (default /var/log/eyelid); - = stdin
Filtering (all subcommands except hardware, verify and setup-keys):
  --type T             process_exec|process_exit|socket_state|dns_query|encrypted_dns (repeatable)
                       device_event|hw_inventory|device (both) select the hardware frames; `filter`
                       prints those only when selected, then no process records unless also named
  --pid N              record pid / client_pid (process_exec also matches ppid)
  --comm NAME          exact process name (joined via preceding exec for exit/socket records)
  --domain NAME        domain or any subdomain (dns_query, socket remote_domain, encrypted_dns)
  --exe-hash PREFIX    BLAKE3 hex prefix of the executable
  --since T, --until T epoch seconds, 30m/2h/1d ago, or YYYY-MM-DD[THH:MM[:SS]] (UTC)
filter:   --color (ANSI badges), --limit N
summary:  --top N (default 10)
          includes a Devices section: device events, USB devices seen, inventory digest per run
hardware: [--run N | --at T] [--class C]... [PATH...]
          the hardware inventory reassembled from its parts: the newest daemon run by default,
          run N (1 = first start marker in the input), or the newest inventory at or before T
          --class usb|pci|dmi|block|net|cpu (repeatable; default all)
          warns (and exits 1) on a missing part, a digest mismatch or a class without inventory
timeline: --exe SUBSTR (plus --pid/--comm/--exe-hash as selectors; at least one required)
          --pid N --at T [--window 5m] [--depth N]   point-in-time report: process, ancestry, children, siblings, sockets, events, device events near T
verify:   [--key-file PATH|-]... [--strict] [PATH...]
          check chains, seals and segment history; one line per run; exit 1 on any anomaly
          the 64-hex seed is read from a file or stdin (never argv); without it seals are not checked
          --key-file may repeat for a log spanning re-keys: each run is checked with the seed matching
          its fingerprint, and a run none of them matches fails (stdin `-` only once, not with a `-` PATH)
          --strict also fails on unsealed runs and unclean stops
setup-keys: [--path P] [--epoch 15m] [--force]   (as root)
          create the seal state file (default /var/lib/eyelid/seal.key) and print the seed once; --epoch is 1m..1d
  -h, --help / -V, --version";

const DEFAULT_TOP: usize = 10;
const DEFAULT_WINDOW_NS: u64 = 300 * 1_000_000_000;
const DEFAULT_EPOCH_S: u32 = 900;
const MIN_EPOCH_S: u64 = 60;
const MAX_EPOCH_S: u64 = 86_400;

#[derive(Debug)]
pub enum Command {
    Filter {
        color: bool,
        limit: Option<usize>,
    },
    Summary {
        top: usize,
    },
    Timeline {
        selector: Selector,
    },
    Hardware {
        select: Select,
        classes: Vec<DeviceClass>,
    },
    Report {
        pid: u32,
        at_ns: u64,
        window_ns: u64,
        depth: usize,
    },
    Verify {
        key_files: Vec<String>,
        strict: bool,
    },
    SetupKeys {
        path: PathBuf,
        epoch_len_s: u32,
        force: bool,
    },
}

#[derive(Debug)]
pub struct Run {
    pub command: Command,
    pub filter: Filter,
    pub paths: Vec<String>,
}

#[derive(Debug)]
pub enum Cli {
    Run(Box<Run>),
    Help,
    Version,
}

/// A usage problem; the message may be empty (bare usage text).
#[derive(Debug, PartialEq, Eq)]
pub struct UsageError(pub String);

fn usage(msg: impl Into<String>) -> UsageError {
    UsageError(msg.into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sub {
    Filter,
    Summary,
    Timeline,
    Hardware,
    Verify,
    SetupKeys,
}

impl Sub {
    fn name(self) -> &'static str {
        match self {
            Sub::Filter => "filter",
            Sub::Summary => "summary",
            Sub::Timeline => "timeline",
            Sub::Hardware => "hardware",
            Sub::Verify => "verify",
            Sub::SetupKeys => "setup-keys",
        }
    }
}

/// What `--type` names: a telemetry record type or hardware frame kinds.
enum TypeSel {
    Record(EventType),
    Devices(&'static [FrameKind]),
}

fn parse_type(s: &str) -> Result<TypeSel, UsageError> {
    match s {
        "device_event" => return Ok(TypeSel::Devices(&[FrameKind::DeviceEvent])),
        "hw_inventory" => return Ok(TypeSel::Devices(&[FrameKind::HwInventory])),
        "device" => {
            return Ok(TypeSel::Devices(&[
                FrameKind::DeviceEvent,
                FrameKind::HwInventory,
            ]))
        }
        _ => {}
    }
    [
        EventType::ProcessExec,
        EventType::ProcessExit,
        EventType::SocketState,
        EventType::DnsQuery,
        EventType::EncryptedDns,
    ]
    .into_iter()
    .find(|t| t.as_str() == s)
    .map(TypeSel::Record)
    .ok_or_else(|| usage(format!("unknown --type value '{s}'")))
}

fn parse_num<T: std::str::FromStr>(name: &str, val: &str) -> Result<T, UsageError> {
    val.parse::<T>()
        .map_err(|_| usage(format!("invalid value '{val}' for {name}")))
}

fn parse_at(val: &str, now_ns: u64) -> Result<u64, UsageError> {
    parse_time(val, now_ns).map_err(usage)
}

/// A relative `<n>{s,m,h,d}` duration in nanoseconds (`now - parse_time`).
fn parse_duration_ns(val: &str, now_ns: u64) -> Option<u64> {
    let digits = val.get(..val.len().saturating_sub(1)).unwrap_or("");
    let relative = matches!(val.as_bytes().last(), Some(b's' | b'm' | b'h' | b'd'))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit());
    if !relative {
        return None;
    }
    parse_time(val, now_ns).ok().map(|t| now_ns - t)
}

/// `--window` takes only the relative `<n>{s,m,h,d}` form.
fn parse_window(val: &str, now_ns: u64) -> Result<u64, UsageError> {
    parse_duration_ns(val, now_ns).ok_or_else(|| {
        usage(format!(
            "invalid --window '{val}' (use <n>s, <n>m, <n>h or <n>d)"
        ))
    })
}

/// `--epoch`: a relative duration of 1 minute to 1 day, in seconds.
fn parse_epoch(val: &str, now_ns: u64) -> Result<u32, UsageError> {
    let ns = parse_duration_ns(val, now_ns).ok_or_else(|| {
        usage(format!(
            "invalid --epoch '{val}' (use <n>s, <n>m, <n>h or <n>d)"
        ))
    })?;
    let secs = ns / 1_000_000_000;
    if (MIN_EPOCH_S..=MAX_EPOCH_S).contains(&secs) {
        Ok(secs as u32)
    } else {
        Err(usage(format!("--epoch '{val}' is out of range (1m..1d)")))
    }
}

fn parse_depth(val: &str) -> Result<usize, UsageError> {
    let d: usize = parse_num("--depth", val)?;
    if (1..=MAX_DEPTH).contains(&d) {
        Ok(d)
    } else {
        Err(usage(format!(
            "invalid value '{val}' for --depth (1..={MAX_DEPTH})"
        )))
    }
}

/// Options that take a value (`--name value` or `--name=value`).
const VALUE_OPTS: [&str; 18] = [
    "--type",
    "--pid",
    "--comm",
    "--domain",
    "--exe-hash",
    "--since",
    "--until",
    "--limit",
    "--top",
    "--exe",
    "--at",
    "--window",
    "--depth",
    "--key-file",
    "--path",
    "--epoch",
    "--run",
    "--class",
];

/// Everything the option loop collects, before subcommand-specific validation.
#[derive(Default)]
struct Opts {
    paths: Vec<String>,
    filter: Filter,
    color: bool,
    strict: bool,
    force: bool,
    limit: Option<usize>,
    top: Option<usize>,
    exe: Option<String>,
    at_ns: Option<u64>,
    window_ns: Option<u64>,
    depth: Option<usize>,
    key_files: Vec<String>,
    path: Option<String>,
    epoch_len_s: Option<u32>,
    run: Option<u32>,
    classes: Vec<DeviceClass>,
}

impl Opts {
    fn set_value(&mut self, name: &str, val: String, now_ns: u64) -> Result<(), UsageError> {
        let f = &mut self.filter;
        match name {
            "--type" => match parse_type(&val)? {
                TypeSel::Record(t) => f.types.push(t),
                TypeSel::Devices(kinds) => kinds.iter().for_each(|k| f.devices.insert(*k)),
            },
            "--pid" => f.pid = Some(parse_num(name, &val)?),
            "--comm" => f.comm = Some(val),
            "--domain" => f.domain = Some(val),
            "--exe-hash" => f.exe_hash = Some(val),
            "--since" => f.since_ns = Some(parse_at(&val, now_ns)?),
            "--until" => f.until_ns = Some(parse_at(&val, now_ns)?),
            "--limit" => self.limit = Some(parse_num(name, &val)?),
            "--top" => self.top = Some(parse_num(name, &val)?),
            "--at" => self.at_ns = Some(parse_at(&val, now_ns)?),
            "--window" => self.window_ns = Some(parse_window(&val, now_ns)?),
            "--depth" => self.depth = Some(parse_depth(&val)?),
            "--exe" => self.exe = Some(val),
            "--key-file" => self.key_files.push(val),
            "--path" => self.path = Some(val),
            "--epoch" => self.epoch_len_s = Some(parse_epoch(&val, now_ns)?),
            "--run" => {
                let n: u32 = parse_num(name, &val)?;
                if n == 0 {
                    return Err(usage("invalid value '0' for --run (runs count from 1)"));
                }
                self.run = Some(n);
            }
            "--class" => {
                let class = DeviceClass::parse(&val)
                    .ok_or_else(|| usage(format!("unknown --class value '{val}'")))?;
                if !self.classes.contains(&class) {
                    self.classes.push(class);
                }
            }
            _ => return Err(usage(format!("unknown option '{name}'"))),
        }
        Ok(())
    }

    /// The first filtering option that was given, if any.
    fn filter_option(&self) -> Option<&'static str> {
        let f = &self.filter;
        [
            (
                !f.types.is_empty() || f.devices != KindMask::empty(),
                "--type",
            ),
            (f.pid.is_some(), "--pid"),
            (f.comm.is_some(), "--comm"),
            (f.domain.is_some(), "--domain"),
            (f.exe_hash.is_some(), "--exe-hash"),
            (f.since_ns.is_some(), "--since"),
            (f.until_ns.is_some(), "--until"),
        ]
        .into_iter()
        .find_map(|(present, name)| present.then_some(name))
    }
}

/// Parses the option loop; `Err(Cli)` carries an early `-h`/`-V` exit.
fn parse_opts(
    iter: &mut impl Iterator<Item = String>,
    now_ns: u64,
) -> Result<Result<Opts, Cli>, UsageError> {
    let mut o = Opts::default();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Err(Cli::Help)),
            "-V" | "--version" => return Ok(Err(Cli::Version)),
            "-" => o.paths.push(arg),
            a if a.starts_with("--") => {
                let (name, inline) = match a.split_once('=') {
                    Some((n, v)) => (n, Some(v)),
                    None => (a, None),
                };
                let flag = match name {
                    "--color" => Some(&mut o.color),
                    "--strict" => Some(&mut o.strict),
                    "--force" => Some(&mut o.force),
                    _ => None,
                };
                if let Some(flag) = flag {
                    if inline.is_some() {
                        return Err(usage(format!("{name} takes no value")));
                    }
                    *flag = true;
                } else if VALUE_OPTS.contains(&name) {
                    let val = match inline {
                        Some(v) => v.to_owned(),
                        None => iter
                            .next()
                            .ok_or_else(|| usage(format!("{name} needs a value")))?,
                    };
                    o.set_value(name, val, now_ns)?;
                } else {
                    return Err(usage(format!("unknown option '{name}'")));
                }
            }
            a if a.starts_with('-') => return Err(usage(format!("unknown option '{a}'"))),
            _ => o.paths.push(arg),
        }
    }
    Ok(Ok(o))
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I, now_ns: u64) -> Result<Cli, UsageError> {
    let mut iter = args.into_iter();
    let first = iter.next().ok_or_else(|| usage(""))?;
    let sub = match first.as_str() {
        "-h" | "--help" => return Ok(Cli::Help),
        "-V" | "--version" => return Ok(Cli::Version),
        "filter" => Sub::Filter,
        "summary" => Sub::Summary,
        "timeline" => Sub::Timeline,
        "hardware" => Sub::Hardware,
        "verify" => Sub::Verify,
        "setup-keys" => Sub::SetupKeys,
        other => return Err(usage(format!("unknown subcommand '{other}'"))),
    };
    let mut opts = match parse_opts(&mut iter, now_ns)? {
        Ok(o) => o,
        Err(early) => return Ok(early),
    };
    let command = build_command(sub, &mut opts)?;
    let Opts {
        mut paths, filter, ..
    } = opts;
    if paths.is_empty() && sub != Sub::SetupKeys {
        paths.push(DEFAULT_LOG_DIR.to_string());
    }
    Ok(Cli::Run(Box::new(Run {
        command,
        filter,
        paths,
    })))
}

/// Validates the option combination for `sub`. For a selector-based timeline the selector
/// fields are moved out of `o.filter`.
fn build_command(sub: Sub, o: &mut Opts) -> Result<Command, UsageError> {
    let reject = |present: bool, opt: &str| -> Result<(), UsageError> {
        if present {
            Err(usage(format!("{opt} is not valid for {}", sub.name())))
        } else {
            Ok(())
        }
    };
    // Options that only make sense for `timeline --at`.
    let reject_report_opts = |o: &Opts| -> Result<(), UsageError> {
        reject(o.at_ns.is_some(), "--at")?;
        reject(o.window_ns.is_some(), "--window")?;
        reject(o.depth.is_some(), "--depth")
    };
    // Options of `verify` and `setup-keys` only.
    let reject_verify_opts = |o: &Opts| -> Result<(), UsageError> {
        reject(!o.key_files.is_empty(), "--key-file")?;
        reject(o.strict, "--strict")?;
        reject(o.path.is_some(), "--path")?;
        reject(o.epoch_len_s.is_some(), "--epoch")?;
        reject(o.force, "--force")
    };
    // Options of `hardware` only.
    let reject_hardware_opts = |o: &Opts| -> Result<(), UsageError> {
        reject(o.run.is_some(), "--run")?;
        reject(!o.classes.is_empty(), "--class")
    };
    // Options of the record-reading subcommands only.
    let reject_read_opts = |o: &Opts| -> Result<(), UsageError> {
        if let Some(opt) = o.filter_option() {
            reject(true, opt)?;
        }
        reject_report_opts(o)?;
        reject(o.color, "--color")?;
        reject(o.limit.is_some(), "--limit")?;
        reject(o.top.is_some(), "--top")?;
        reject(o.exe.is_some(), "--exe")?;
        reject_hardware_opts(o)
    };

    match sub {
        Sub::Filter => {
            reject_report_opts(o)?;
            reject_verify_opts(o)?;
            reject_hardware_opts(o)?;
            reject(o.top.is_some(), "--top")?;
            reject(o.exe.is_some(), "--exe")?;
            Ok(Command::Filter {
                color: o.color,
                limit: o.limit,
            })
        }
        Sub::Summary => {
            reject_report_opts(o)?;
            reject_verify_opts(o)?;
            reject_hardware_opts(o)?;
            reject(o.color, "--color")?;
            reject(o.limit.is_some(), "--limit")?;
            reject(o.exe.is_some(), "--exe")?;
            Ok(Command::Summary {
                top: o.top.unwrap_or(DEFAULT_TOP),
            })
        }
        Sub::Timeline => {
            reject_verify_opts(o)?;
            reject_hardware_opts(o)?;
            if o.filter.devices != KindMask::empty() {
                return Err(usage(
                    "--type device_event/hw_inventory/device is not valid for timeline",
                ));
            }
            reject(o.color, "--color")?;
            reject(o.limit.is_some(), "--limit")?;
            reject(o.top.is_some(), "--top")?;
            let Some(at_ns) = o.at_ns else {
                if o.window_ns.is_some() {
                    return Err(usage("--window needs --at"));
                }
                if o.depth.is_some() {
                    return Err(usage("--depth needs --at"));
                }
                let selector = Selector {
                    pid: o.filter.pid.take(),
                    comm: o.filter.comm.take(),
                    exe: o.exe.take(),
                    exe_hash: o.filter.exe_hash.take(),
                };
                if selector.is_empty() {
                    return Err(usage("timeline needs --pid, --comm, --exe or --exe-hash"));
                }
                return Ok(Command::Timeline { selector });
            };
            let f = &o.filter;
            let Some(pid) = f.pid else {
                return Err(usage("--at needs --pid"));
            };
            let combined = [
                (f.comm.is_some(), "--comm"),
                (o.exe.is_some(), "--exe"),
                (f.exe_hash.is_some(), "--exe-hash"),
                (
                    !f.types.is_empty() || f.devices != KindMask::empty(),
                    "--type",
                ),
                (f.domain.is_some(), "--domain"),
                (f.since_ns.is_some(), "--since"),
                (f.until_ns.is_some(), "--until"),
            ];
            if let Some((_, opt)) = combined.iter().find(|(present, _)| *present) {
                return Err(usage(format!("--at cannot be combined with {opt}")));
            }
            Ok(Command::Report {
                pid,
                at_ns,
                window_ns: o.window_ns.unwrap_or(DEFAULT_WINDOW_NS),
                depth: o.depth.unwrap_or(DEFAULT_DEPTH),
            })
        }
        Sub::Hardware => {
            if let Some(opt) = o.filter_option() {
                reject(true, opt)?;
            }
            reject(o.window_ns.is_some(), "--window")?;
            reject(o.depth.is_some(), "--depth")?;
            reject(o.color, "--color")?;
            reject(o.limit.is_some(), "--limit")?;
            reject(o.top.is_some(), "--top")?;
            reject(o.exe.is_some(), "--exe")?;
            reject_verify_opts(o)?;
            let select = match (o.run, o.at_ns) {
                (Some(_), Some(_)) => return Err(usage("--run and --at cannot be combined")),
                (Some(n), None) => Select::Run(n),
                (None, Some(t)) => Select::At(t),
                (None, None) => Select::Latest,
            };
            Ok(Command::Hardware {
                select,
                classes: std::mem::take(&mut o.classes),
            })
        }
        Sub::Verify => {
            reject_read_opts(o)?;
            reject(o.path.is_some(), "--path")?;
            reject(o.epoch_len_s.is_some(), "--epoch")?;
            reject(o.force, "--force")?;
            let stdin_keys = o.key_files.iter().filter(|k| *k == "-").count();
            if stdin_keys > 1 {
                return Err(usage("--key-file - can be given only once"));
            }
            if stdin_keys == 1 && o.paths.iter().any(|p| p == "-") {
                return Err(usage(
                    "--key-file - reads the seed from stdin; it cannot be combined with - as a log path",
                ));
            }
            Ok(Command::Verify {
                key_files: std::mem::take(&mut o.key_files),
                strict: o.strict,
            })
        }
        Sub::SetupKeys => {
            reject_read_opts(o)?;
            reject(!o.key_files.is_empty(), "--key-file")?;
            reject(o.strict, "--strict")?;
            if !o.paths.is_empty() {
                return Err(usage(
                    "setup-keys takes no PATH (use --path for the seal state file)",
                ));
            }
            Ok(Command::SetupKeys {
                path: PathBuf::from(
                    o.path
                        .take()
                        .unwrap_or_else(|| DEFAULT_SEAL_KEY_PATH.to_string()),
                ),
                epoch_len_s: o.epoch_len_s.unwrap_or(DEFAULT_EPOCH_S),
                force: o.force,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000 * 1_000_000_000;

    fn parse(args: &[&str]) -> Result<Cli, UsageError> {
        parse_args(args.iter().map(|s| s.to_string()), NOW)
    }

    fn run(args: &[&str]) -> Run {
        match parse(args) {
            Ok(Cli::Run(r)) => *r,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    fn err(args: &[&str]) -> String {
        parse(args).unwrap_err().0
    }

    #[test]
    fn default_path_is_the_log_directory() {
        assert_eq!(run(&["summary"]).paths, vec![DEFAULT_LOG_DIR.to_string()]);
        assert_eq!(run(&["verify"]).paths, vec![DEFAULT_LOG_DIR.to_string()]);
        assert_eq!(run(&["filter", "a.elog", "-"]).paths, vec!["a.elog", "-"]);
    }

    #[test]
    fn removed_flags_are_rejected() {
        assert!(err(&["filter", "--ndjson"]).contains("unknown option '--ndjson'"));
        assert!(err(&["summary", "--json"]).contains("unknown option '--json'"));
        assert!(err(&["timeline", "--pid", "1", "--json"]).contains("unknown option '--json'"));
    }

    #[test]
    fn key_on_argv_is_not_accepted() {
        assert!(err(&["verify", "--key", "00"]).contains("unknown option '--key'"));
        assert!(err(&["verify", "--key=00"]).contains("unknown option '--key'"));
    }

    #[test]
    fn filter_options() {
        let r = run(&["filter", "--color", "--limit", "5", "--type", "dns_query"]);
        assert!(matches!(
            r.command,
            Command::Filter {
                color: true,
                limit: Some(5)
            }
        ));
        assert_eq!(r.filter.types, vec![EventType::DnsQuery]);
        let r = run(&["filter"]);
        assert!(matches!(
            r.command,
            Command::Filter {
                color: false,
                limit: None
            }
        ));
        assert!(err(&["filter", "--top", "3"]).contains("--top is not valid for filter"));
        assert!(err(&["filter", "--strict"]).contains("--strict is not valid for filter"));
    }

    #[test]
    fn verify_parsing() {
        let r = run(&["verify", "--key-file", "k", "--strict", "dir"]);
        match r.command {
            Command::Verify { key_files, strict } => {
                assert_eq!(key_files, vec!["k"]);
                assert!(strict);
            }
            c => panic!("{c:?}"),
        }
        assert_eq!(r.paths, vec!["dir"]);
        let r = run(&["verify", "--key-file=-"]);
        assert!(
            matches!(r.command, Command::Verify { ref key_files, strict: false } if key_files == &["-"])
        );
        let r = run(&["verify", "--key-file", "a", "--key-file=b", "dir"]);
        assert!(
            matches!(r.command, Command::Verify { ref key_files, .. } if key_files == &["a", "b"])
        );
        let msg = err(&["verify", "--key-file", "-", "-"]);
        assert!(
            msg.contains("cannot be combined with - as a log path"),
            "{msg}"
        );
        assert!(err(&["verify", "--key-file", "-", "--key-file", "-"]).contains("only once"));
        // A seed on stdin with a real log path is fine.
        run(&["verify", "--key-file", "-", "log.elog"]);
        assert!(err(&["verify", "--pid", "1"]).contains("--pid is not valid for verify"));
        assert!(err(&["verify", "--force"]).contains("--force is not valid for verify"));
        assert!(err(&["verify", "--key-file"]).contains("needs a value"));
    }

    #[test]
    fn setup_keys_parsing() {
        let r = run(&["setup-keys"]);
        match r.command {
            Command::SetupKeys {
                path,
                epoch_len_s,
                force,
            } => {
                assert_eq!(path, PathBuf::from(DEFAULT_SEAL_KEY_PATH));
                assert_eq!(epoch_len_s, 900);
                assert!(!force);
            }
            c => panic!("{c:?}"),
        }
        assert!(r.paths.is_empty());
        let r = run(&["setup-keys", "--path", "/tmp/k", "--epoch", "1h", "--force"]);
        match r.command {
            Command::SetupKeys {
                path,
                epoch_len_s,
                force,
            } => {
                assert_eq!(path, PathBuf::from("/tmp/k"));
                assert_eq!(epoch_len_s, 3600);
                assert!(force);
            }
            c => panic!("{c:?}"),
        }
        assert!(err(&["setup-keys", "--epoch", "30s"]).contains("out of range"));
        assert!(err(&["setup-keys", "--epoch", "2d"]).contains("out of range"));
        assert!(err(&["setup-keys", "--epoch", "soon"]).contains("invalid --epoch"));
        assert_eq!(
            run(&["setup-keys", "--epoch", "1m"]).command.epoch(),
            Some(60)
        );
        assert!(err(&["setup-keys", "x"]).contains("takes no PATH"));
        assert!(err(&["setup-keys", "--key-file", "k"]).contains("not valid for setup-keys"));
        assert!(err(&["summary", "--epoch", "1h"]).contains("--epoch is not valid for summary"));
    }

    impl Command {
        fn epoch(&self) -> Option<u32> {
            match self {
                Command::SetupKeys { epoch_len_s, .. } => Some(*epoch_len_s),
                _ => None,
            }
        }
    }

    #[test]
    fn timeline_and_report_still_parse() {
        let r = run(&["timeline", "--exe", "curl"]);
        assert!(matches!(r.command, Command::Timeline { .. }));
        let r = run(&["timeline", "--pid", "7", "--at", "1h", "--window", "10m"]);
        assert!(matches!(
            r.command,
            Command::Report { pid: 7, at_ns, window_ns, .. }
                if window_ns == 600_000_000_000 && at_ns == NOW - 3_600_000_000_000
        ));
        assert!(err(&["timeline"]).contains("timeline needs"));
    }

    #[test]
    fn hardware_frame_types_are_selectable_with_type() {
        let r = run(&["filter", "--type", "device_event"]);
        assert!(r.filter.devices.contains(FrameKind::DeviceEvent));
        assert!(!r.filter.devices.contains(FrameKind::HwInventory));
        assert!(r.filter.types.is_empty());
        let r = run(&["filter", "--type", "hw_inventory"]);
        assert!(r.filter.devices.contains(FrameKind::HwInventory));
        assert!(!r.filter.devices.contains(FrameKind::DeviceEvent));
        let r = run(&["filter", "--type=device", "--type", "dns_query"]);
        assert!(r.filter.devices.contains(FrameKind::DeviceEvent));
        assert!(r.filter.devices.contains(FrameKind::HwInventory));
        assert_eq!(r.filter.types, vec![EventType::DnsQuery]);
        assert!(err(&["filter", "--type", "devices"]).contains("unknown --type value"));
        run(&["summary", "--type", "device"]);
        assert!(
            err(&["timeline", "--pid", "1", "--type", "device"]).contains("not valid for timeline")
        );
        assert!(
            err(&["timeline", "--pid", "1", "--at", "1h", "--type", "device"])
                .contains("not valid for timeline")
        );
        assert!(err(&["hardware", "--type", "device"]).contains("--type is not valid for hardware"));
        assert!(err(&["verify", "--type", "device"]).contains("--type is not valid for verify"));
    }

    #[test]
    fn hardware_parsing() {
        let r = run(&["hardware"]);
        assert!(matches!(
            r.command,
            Command::Hardware { select: Select::Latest, ref classes } if classes.is_empty()
        ));
        assert_eq!(r.paths, vec![DEFAULT_LOG_DIR.to_string()]);
        let r = run(&[
            "hardware",
            "--run",
            "2",
            "--class",
            "usb",
            "--class=pci",
            "--class",
            "usb",
            "x.elog",
        ]);
        assert!(matches!(
            r.command,
            Command::Hardware { select: Select::Run(2), ref classes }
                if classes == &[DeviceClass::Usb, DeviceClass::Pci]
        ));
        assert_eq!(r.paths, vec!["x.elog"]);
        let r = run(&["hardware", "--at", "1h"]);
        assert!(matches!(
            r.command,
            Command::Hardware { select: Select::At(t), .. } if t == NOW - 3_600_000_000_000
        ));
        assert!(err(&["hardware", "--run", "1", "--at", "1h"]).contains("cannot be combined"));
        assert!(err(&["hardware", "--run", "0"]).contains("runs count from 1"));
        assert!(err(&["hardware", "--run", "x"]).contains("invalid value 'x' for --run"));
        assert!(err(&["hardware", "--class", "gpu"]).contains("unknown --class value 'gpu'"));
        assert!(err(&["hardware", "--pid", "1"]).contains("--pid is not valid for hardware"));
        assert!(err(&["hardware", "--since", "1h"]).contains("--since is not valid for hardware"));
        assert!(err(&["hardware", "--window", "5m"]).contains("--window is not valid for hardware"));
        assert!(err(&["hardware", "--limit", "5"]).contains("--limit is not valid for hardware"));
        assert!(err(&["hardware", "--key-file", "k"]).contains("not valid for hardware"));
        for sub in ["filter", "summary", "timeline", "verify", "setup-keys"] {
            assert!(
                err(&[sub, "--run", "1"]).contains("--run is not valid for"),
                "{sub}"
            );
            assert!(
                err(&[sub, "--class", "usb"]).contains("--class is not valid for"),
                "{sub}"
            );
        }
    }

    #[test]
    fn usage_documents_the_hardware_surface() {
        for needle in [
            "hardware",
            "device_event|hw_inventory|device",
            "--class usb|pci|dmi|block|net|cpu",
            "--run N",
            "Devices section",
        ] {
            assert!(USAGE.contains(needle), "{needle}");
        }
    }
}
