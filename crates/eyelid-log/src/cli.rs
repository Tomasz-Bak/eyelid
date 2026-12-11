//! Command-line parsing for `eyelid-log`.

use eyelid_common::EventType;
use eyelid_log::filter::Filter;
use eyelid_log::reader::DEFAULT_LOG_PATH;
use eyelid_log::report::{DEFAULT_DEPTH, MAX_DEPTH};
use eyelid_log::time::parse_time;
use eyelid_log::timeline::Selector;

pub const USAGE: &str = "\
Usage: eyelid-log <filter|summary|timeline> [OPTIONS] [PATH...]
  PATH                 NDJSON log(s), read in order (default /var/log/eyelid/eyelidd.ndjson); - = stdin
Filtering (all subcommands):
  --type T             process_exec|process_exit|socket_state|dns_query|encrypted_dns (repeatable)
  --pid N              record pid / client_pid (process_exec also matches ppid)
  --comm NAME          exact process name (joined via preceding exec for exit/socket records)
  --domain NAME        domain or any subdomain (dns_query, socket remote_domain, encrypted_dns)
  --exe-hash PREFIX    BLAKE3 hex prefix of the executable
  --since T, --until T epoch seconds, 30m/2h/1d ago, or YYYY-MM-DD[THH:MM[:SS]] (UTC)
filter:   --ndjson (raw records) | --color (ANSI badges), --limit N
summary:  --top N (default 10), --json
timeline: --exe SUBSTR (plus --pid/--comm/--exe-hash as selectors; at least one required), --json
          --pid N --at T [--window 5m] [--depth N]   point-in-time report: process, ancestry, children, siblings, sockets, events
  -h, --help / -V, --version";

const DEFAULT_TOP: usize = 10;
const DEFAULT_WINDOW_NS: u64 = 300 * 1_000_000_000;

/// Output format for `filter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Plain,
    Ansi,
    Ndjson,
}

#[derive(Debug)]
pub enum Command {
    Filter { format: Format, limit: Option<usize> },
    Summary { top: usize, json: bool },
    Timeline { selector: Selector, json: bool },
    Report { pid: u32, at_ns: u64, window_ns: u64, depth: usize, json: bool },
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
}

impl Sub {
    fn name(self) -> &'static str {
        match self {
            Sub::Filter => "filter",
            Sub::Summary => "summary",
            Sub::Timeline => "timeline",
        }
    }
}

fn parse_event_type(s: &str) -> Result<EventType, UsageError> {
    [
        EventType::ProcessExec,
        EventType::ProcessExit,
        EventType::SocketState,
        EventType::DnsQuery,
        EventType::EncryptedDns,
    ]
    .into_iter()
    .find(|t| t.as_str() == s)
    .ok_or_else(|| usage(format!("unknown --type value '{s}'")))
}

fn parse_num<T: std::str::FromStr>(name: &str, val: &str) -> Result<T, UsageError> {
    val.parse::<T>()
        .map_err(|_| usage(format!("invalid value '{val}' for {name}")))
}

fn parse_at(val: &str, now_ns: u64) -> Result<u64, UsageError> {
    parse_time(val, now_ns).map_err(usage)
}

/// `--window` takes only the relative `<n>{s,m,h,d}` form; its length is `now - parse_time`.
fn parse_window(val: &str, now_ns: u64) -> Result<u64, UsageError> {
    let digits = val.get(..val.len().saturating_sub(1)).unwrap_or("");
    let relative = matches!(val.as_bytes().last(), Some(b's' | b'm' | b'h' | b'd'))
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit());
    if !relative {
        return Err(usage(format!(
            "invalid --window '{val}' (use <n>s, <n>m, <n>h or <n>d)"
        )));
    }
    Ok(now_ns - parse_at(val, now_ns)?)
}

fn parse_depth(val: &str) -> Result<usize, UsageError> {
    let d: usize = parse_num("--depth", val)?;
    if (1..=MAX_DEPTH).contains(&d) {
        Ok(d)
    } else {
        Err(usage(format!("invalid value '{val}' for --depth (1..={MAX_DEPTH})")))
    }
}

/// Options that take a value (`--name value` or `--name=value`).
const VALUE_OPTS: [&str; 13] = [
    "--type", "--pid", "--comm", "--domain", "--exe-hash", "--since", "--until", "--limit",
    "--top", "--exe", "--at", "--window", "--depth",
];

/// Everything the option loop collects, before subcommand-specific validation.
#[derive(Default)]
struct Opts {
    paths: Vec<String>,
    filter: Filter,
    ndjson: bool,
    color: bool,
    json: bool,
    limit: Option<usize>,
    top: Option<usize>,
    exe: Option<String>,
    at_ns: Option<u64>,
    window_ns: Option<u64>,
    depth: Option<usize>,
}

impl Opts {
    fn set_value(&mut self, name: &str, val: String, now_ns: u64) -> Result<(), UsageError> {
        let f = &mut self.filter;
        match name {
            "--type" => f.types.push(parse_event_type(&val)?),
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
            _ => return Err(usage(format!("unknown option '{name}'"))),
        }
        Ok(())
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
                    "--ndjson" => Some(&mut o.ndjson),
                    "--color" => Some(&mut o.color),
                    "--json" => Some(&mut o.json),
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
        other => return Err(usage(format!("unknown subcommand '{other}'"))),
    };
    let mut opts = match parse_opts(&mut iter, now_ns)? {
        Ok(o) => o,
        Err(early) => return Ok(early),
    };
    let command = build_command(sub, &mut opts)?;
    let Opts { mut paths, filter, .. } = opts;
    if paths.is_empty() {
        paths.push(DEFAULT_LOG_PATH.to_string());
    }
    Ok(Cli::Run(Box::new(Run { command, filter, paths })))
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

    match sub {
        Sub::Filter => {
            reject_report_opts(o)?;
            reject(o.top.is_some(), "--top")?;
            reject(o.json, "--json")?;
            reject(o.exe.is_some(), "--exe")?;
            if o.color && o.ndjson {
                return Err(usage("--color and --ndjson cannot be combined"));
            }
            let format = if o.ndjson {
                Format::Ndjson
            } else if o.color {
                Format::Ansi
            } else {
                Format::Plain
            };
            Ok(Command::Filter { format, limit: o.limit })
        }
        Sub::Summary => {
            reject_report_opts(o)?;
            reject(o.ndjson, "--ndjson")?;
            reject(o.color, "--color")?;
            reject(o.limit.is_some(), "--limit")?;
            reject(o.exe.is_some(), "--exe")?;
            Ok(Command::Summary { top: o.top.unwrap_or(DEFAULT_TOP), json: o.json })
        }
        Sub::Timeline => {
            reject(o.ndjson, "--ndjson")?;
            reject(o.color, "--color")?;
            reject(o.limit.is_some(), "--limit")?;
            reject(o.top.is_some(), "--top")?;
            let json = o.json;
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
                return Ok(Command::Timeline { selector, json });
            };
            let f = &o.filter;
            let Some(pid) = f.pid else {
                return Err(usage("--at needs --pid"));
            };
            let combined = [
                (f.comm.is_some(), "--comm"),
                (o.exe.is_some(), "--exe"),
                (f.exe_hash.is_some(), "--exe-hash"),
                (!f.types.is_empty(), "--type"),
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
                json,
            })
        }
    }
}
