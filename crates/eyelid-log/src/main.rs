use std::io::{self, BufWriter, Write};

use eyelid_common::EventType;
use eyelid_log::filter::{Filter, ProcIndex};
use eyelid_log::reader::{self, DEFAULT_LOG_PATH, Line, LogReader};
use eyelid_log::summary::SummaryBuilder;
use eyelid_log::time::parse_time;
use eyelid_log::report::{DEFAULT_DEPTH, MAX_DEPTH, ReportBuilder};
use eyelid_log::timeline::{self, Selector, TimelineBuilder};

const USAGE: &str = "\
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
enum Format {
    Plain,
    Ansi,
    Ndjson,
}

#[derive(Debug)]
enum Command {
    Filter { format: Format, limit: Option<usize> },
    Summary { top: usize, json: bool },
    Timeline { selector: Selector, json: bool },
    Report { pid: u32, at_ns: u64, window_ns: u64, depth: usize, json: bool },
}

#[derive(Debug)]
struct Run {
    command: Command,
    filter: Filter,
    paths: Vec<String>,
}

#[derive(Debug)]
enum Cli {
    Run(Box<Run>),
    Help,
    Version,
}

/// A usage problem; the message may be empty (bare usage text).
#[derive(Debug, PartialEq, Eq)]
struct UsageError(String);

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
    Ok(now_ns - parse_time(val, now_ns).map_err(usage)?)
}

fn parse_args<I: IntoIterator<Item = String>>(args: I, now_ns: u64) -> Result<Cli, UsageError> {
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

    let mut paths: Vec<String> = Vec::new();
    let mut filter = Filter::default();
    let mut ndjson = false;
    let mut color = false;
    let mut json = false;
    let mut limit: Option<usize> = None;
    let mut top: Option<usize> = None;
    let mut exe: Option<String> = None;
    let mut at_ns: Option<u64> = None;
    let mut window_ns: Option<u64> = None;
    let mut depth: Option<usize> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "-" => paths.push("-".to_string()),
            a if a.starts_with("--") => {
                let (name, inline) = match a.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (a, None),
                };
                match name {
                    "--ndjson" | "--color" | "--json" => {
                        if inline.is_some() {
                            return Err(usage(format!("{name} takes no value")));
                        }
                        match name {
                            "--ndjson" => ndjson = true,
                            "--color" => color = true,
                            _ => json = true,
                        }
                    }
                    "--type" | "--pid" | "--comm" | "--domain" | "--exe-hash" | "--since"
                    | "--until" | "--limit" | "--top" | "--exe" | "--at" | "--window"
                    | "--depth" => {
                        let val = match inline {
                            Some(v) => v,
                            None => iter
                                .next()
                                .ok_or_else(|| usage(format!("{name} needs a value")))?,
                        };
                        match name {
                            "--type" => filter.types.push(parse_event_type(&val)?),
                            "--pid" => filter.pid = Some(parse_num(name, &val)?),
                            "--comm" => filter.comm = Some(val),
                            "--domain" => filter.domain = Some(val),
                            "--exe-hash" => filter.exe_hash = Some(val),
                            "--since" => {
                                filter.since_ns = Some(parse_time(&val, now_ns).map_err(usage)?)
                            }
                            "--until" => {
                                filter.until_ns = Some(parse_time(&val, now_ns).map_err(usage)?)
                            }
                            "--limit" => limit = Some(parse_num(name, &val)?),
                            "--top" => top = Some(parse_num(name, &val)?),
                            "--at" => at_ns = Some(parse_time(&val, now_ns).map_err(usage)?),
                            "--window" => window_ns = Some(parse_window(&val, now_ns)?),
                            "--depth" => {
                                let d: usize = parse_num(name, &val)?;
                                if !(1..=MAX_DEPTH).contains(&d) {
                                    return Err(usage(format!(
                                        "invalid value '{val}' for --depth (1..={MAX_DEPTH})"
                                    )));
                                }
                                depth = Some(d);
                            }
                            _ => exe = Some(val),
                        }
                    }
                    _ => return Err(usage(format!("unknown option '{name}'"))),
                }
            }
            a if a.starts_with('-') => return Err(usage(format!("unknown option '{a}'"))),
            other => paths.push(other.to_string()),
        }
    }

    let reject = |present: bool, opt: &str| -> Result<(), UsageError> {
        if present {
            Err(usage(format!("{opt} is not valid for {}", sub.name())))
        } else {
            Ok(())
        }
    };

    let command = match sub {
        Sub::Filter => {
            reject(at_ns.is_some(), "--at")?;
            reject(window_ns.is_some(), "--window")?;
            reject(depth.is_some(), "--depth")?;
            reject(top.is_some(), "--top")?;
            reject(json, "--json")?;
            reject(exe.is_some(), "--exe")?;
            if color && ndjson {
                return Err(usage("--color and --ndjson cannot be combined"));
            }
            let format = if ndjson {
                Format::Ndjson
            } else if color {
                Format::Ansi
            } else {
                Format::Plain
            };
            Command::Filter { format, limit }
        }
        Sub::Summary => {
            reject(at_ns.is_some(), "--at")?;
            reject(window_ns.is_some(), "--window")?;
            reject(depth.is_some(), "--depth")?;
            reject(ndjson, "--ndjson")?;
            reject(color, "--color")?;
            reject(limit.is_some(), "--limit")?;
            reject(exe.is_some(), "--exe")?;
            Command::Summary {
                top: top.unwrap_or(DEFAULT_TOP),
                json,
            }
        }
        Sub::Timeline => {
            reject(ndjson, "--ndjson")?;
            reject(color, "--color")?;
            reject(limit.is_some(), "--limit")?;
            reject(top.is_some(), "--top")?;
            if window_ns.is_some() && at_ns.is_none() {
                return Err(usage("--window needs --at"));
            }
            if depth.is_some() && at_ns.is_none() {
                return Err(usage("--depth needs --at"));
            }
            if let Some(at_ns) = at_ns {
                let Some(pid) = filter.pid else {
                    return Err(usage("--at needs --pid"));
                };
                let combined = [
                    (filter.comm.is_some(), "--comm"),
                    (exe.is_some(), "--exe"),
                    (filter.exe_hash.is_some(), "--exe-hash"),
                    (!filter.types.is_empty(), "--type"),
                    (filter.domain.is_some(), "--domain"),
                    (filter.since_ns.is_some(), "--since"),
                    (filter.until_ns.is_some(), "--until"),
                ];
                if let Some((_, opt)) = combined.iter().find(|(present, _)| *present) {
                    return Err(usage(format!("--at cannot be combined with {opt}")));
                }
                Command::Report {
                    pid,
                    at_ns,
                    window_ns: window_ns.unwrap_or(DEFAULT_WINDOW_NS),
                    depth: depth.unwrap_or(DEFAULT_DEPTH),
                    json,
                }
            } else {
                let selector = Selector {
                    pid: filter.pid.take(),
                    comm: filter.comm.take(),
                    exe,
                    exe_hash: filter.exe_hash.take(),
                };
                if selector.is_empty() {
                    return Err(usage("timeline needs --pid, --comm, --exe or --exe-hash"));
                }
                Command::Timeline { selector, json }
            }
        }
    };

    if paths.is_empty() {
        paths.push(DEFAULT_LOG_PATH.to_string());
    }
    Ok(Cli::Run(Box::new(Run {
        command,
        filter,
        paths,
    })))
}

/// Why a run ended early.
enum Fail {
    /// Reader of our stdout went away; exit 0 silently.
    BrokenPipe,
    Exit(i32, String),
}

impl From<io::Error> for Fail {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::BrokenPipe {
            Fail::BrokenPipe
        } else {
            Fail::Exit(1, format!("eyelid-log: {err}"))
        }
    }
}

impl From<serde_json::Error> for Fail {
    fn from(err: serde_json::Error) -> Self {
        Fail::from(io::Error::from(err))
    }
}

enum Flow {
    Continue,
    Stop,
}

/// Counts and first locations of lines that could not become records.
#[derive(Default)]
struct Skips {
    malformed: u64,
    first_malformed: Option<(String, u64, EventType, String)>,
    unparsed: u64,
    first_unparsed: Option<(String, u64, String)>,
}

impl Skips {
    fn report(&self) {
        if let Some((path, line, event_type, error)) = &self.first_malformed {
            eprintln!(
                "eyelid-log: skipped {} malformed records (first at {path}:{line}: {event_type}: {error})",
                self.malformed
            );
        }
        if let Some((path, line, error)) = &self.first_unparsed {
            eprintln!(
                "eyelid-log: skipped {} unparseable lines (first at {path}:{line}: {error})",
                self.unparsed
            );
        }
    }
}

fn open_failure(path: &str, err: &io::Error) -> Fail {
    let msg = match err.kind() {
        io::ErrorKind::PermissionDenied => format!(
            "eyelid-log: cannot read {path}: {err}\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-log"
        ),
        io::ErrorKind::NotFound => format!("eyelid-log: {path} does not exist"),
        _ => format!("eyelid-log: {path}: {err}"),
    };
    Fail::Exit(1, msg)
}

/// Reads every path in order. For each `Line::Record` the process index observes the record
/// before `on_line` sees it. Malformed and unparsed lines are tallied in `skips` and then
/// still handed to `on_line`.
fn scan<F>(paths: &[String], skips: &mut Skips, mut on_line: F) -> Result<(), Fail>
where
    F: FnMut(&str, u64, &Line, &ProcIndex) -> Result<Flow, Fail>,
{
    let mut procs = ProcIndex::default();
    for path in paths {
        if path == "-" && unsafe { libc::isatty(0) } == 1 {
            return Err(Fail::Exit(
                2,
                "eyelid-log: stdin is a terminal; pipe NDJSON into it or pass a log path"
                    .to_string(),
            ));
        }
        let input = reader::open_input(path).map_err(|e| open_failure(path, &e))?;
        for item in LogReader::new(input) {
            let (line_no, line) =
                item.map_err(|e| Fail::Exit(1, format!("eyelid-log: {path}: {e}")))?;
            match &line {
                Line::Record(rec) => procs.observe(rec),
                Line::Malformed { event_type, error } => {
                    skips.malformed += 1;
                    if skips.first_malformed.is_none() {
                        skips.first_malformed =
                            Some((path.clone(), line_no, *event_type, error.clone()));
                    }
                }
                Line::Unparsed { error } => {
                    skips.unparsed += 1;
                    if skips.first_unparsed.is_none() {
                        skips.first_unparsed = Some((path.clone(), line_no, error.clone()));
                    }
                }
                Line::Notice { .. }
                | Line::Reload
                | Line::Boot(_)
                | Line::Shutdown(_)
                | Line::Heartbeat(_)
                | Line::LogTamper(_) => {}
            }
            if let Flow::Stop = on_line(path, line_no, &line, &procs)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn run(run: Run) -> Result<(), Fail> {
    let Run {
        command,
        filter,
        paths,
    } = run;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut skips = Skips::default();

    match command {
        Command::Filter { format, limit } => {
            let mut printed = 0usize;
            if limit != Some(0) {
                scan(&paths, &mut skips, |_, _, line, procs| {
                    let Line::Record(rec) = line else {
                        return Ok(Flow::Continue);
                    };
                    if !filter.matches(rec, procs) {
                        return Ok(Flow::Continue);
                    }
                    match format {
                        Format::Plain => writeln!(out, "{}", rec.format_plain())?,
                        Format::Ansi => writeln!(out, "{}", rec.format_ansi())?,
                        Format::Ndjson => {
                            serde_json::to_writer(&mut out, rec)?;
                            out.write_all(b"\n")?;
                        }
                    }
                    printed += 1;
                    Ok(if limit == Some(printed) {
                        Flow::Stop
                    } else {
                        Flow::Continue
                    })
                })?;
            }
        }
        Command::Summary { top, json } => {
            let mut builder = SummaryBuilder::new(top);
            // Skip counts are part of the summary itself; the stderr report is not wanted here.
            scan(&paths, &mut skips, |path, line_no, line, procs| {
                builder.add_line(line);
                match line {
                    Line::Record(rec) => {
                        if filter.matches(rec, procs) {
                            builder.add_record(rec, procs);
                        }
                    }
                    Line::Unparsed { error } => {
                        builder.add_unparsed_location(path, line_no, error);
                    }
                    Line::Malformed { event_type, error } => {
                        builder.add_malformed_location(path, line_no, *event_type, error);
                    }
                    // Boot/shutdown/heartbeat/log_tamper markers are counted by `add_line` above.
                    Line::Notice { .. }
                    | Line::Reload
                    | Line::Boot(_)
                    | Line::Shutdown(_)
                    | Line::Heartbeat(_)
                    | Line::LogTamper(_) => {}
                }
                Ok(Flow::Continue)
            })?;
            let summary = builder.finish();
            if json {
                serde_json::to_writer_pretty(&mut out, &summary)?;
                out.write_all(b"\n")?;
            } else {
                let text = summary.to_string();
                out.write_all(text.as_bytes())?;
                if !text.ends_with('\n') {
                    out.write_all(b"\n")?;
                }
            }
            out.flush()?;
            return Ok(());
        }
        Command::Report { pid, at_ns, window_ns, depth, json } => {
            let mut builder = ReportBuilder::new(pid, at_ns, window_ns).with_depth(depth);
            scan(&paths, &mut skips, |_, _, line, _| {
                match line {
                    Line::Record(rec) => builder.add(rec),
                    Line::Boot(b) => builder.add_boot(b),
                    Line::Shutdown(s) => builder.add_shutdown(s),
                    Line::Heartbeat(h) => builder.add_heartbeat(h),
                    _ => {}
                }
                Ok(Flow::Continue)
            })?;
            let report = builder.finish();
            if report.target.is_none() {
                drop(out);
                skips.report();
                return Err(Fail::Exit(1, format!("eyelid-log: no instance of pid {pid} found")));
            }
            if json {
                serde_json::to_writer_pretty(&mut out, &report)?;
                out.write_all(b"\n")?;
            } else {
                report.render_text(&mut out)?;
            }
        }
        Command::Timeline { selector, json } => {
            let event_filter = Filter {
                types: filter.types,
                domain: filter.domain,
                since_ns: filter.since_ns,
                until_ns: filter.until_ns,
                ..Filter::default()
            };
            let mut builder = TimelineBuilder::new(selector, event_filter);
            scan(&paths, &mut skips, |_, _, line, _| {
                if let Line::Record(rec) = line {
                    builder.add(rec);
                }
                Ok(Flow::Continue)
            })?;
            let instances = builder.finish();
            if json {
                serde_json::to_writer_pretty(&mut out, &instances)?;
                out.write_all(b"\n")?;
            } else {
                timeline::render_text(&instances, &mut out)?;
            }
        }
    }

    out.flush()?;
    drop(out);
    skips.report();
    Ok(())
}

fn main() {
    let now_ns = eyelid_common::util::now_epoch_ns();
    let cli = match parse_args(std::env::args().skip(1), now_ns) {
        Ok(Cli::Run(r)) => *r,
        Ok(Cli::Help) => {
            println!("{USAGE}");
            std::process::exit(0);
        }
        Ok(Cli::Version) => {
            println!("eyelid-log {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Err(UsageError(msg)) => {
            if msg.is_empty() {
                eprintln!("{USAGE}");
            } else {
                eprintln!("eyelid-log: {msg}\n{USAGE}");
            }
            std::process::exit(2);
        }
    };

    match run(cli) {
        Ok(()) | Err(Fail::BrokenPipe) => {}
        Err(Fail::Exit(code, msg)) => {
            eprintln!("{msg}");
            std::process::exit(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_795_107_715_000_000_000;

    fn parse(args: &[&str]) -> Result<Cli, UsageError> {
        parse_args(args.iter().map(|s| s.to_string()), NOW)
    }

    fn run_of(args: &[&str]) -> Run {
        match parse(args).expect("args should parse") {
            Cli::Run(r) => *r,
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn subcommand_required() {
        assert!(parse(&[]).is_err());
        assert!(parse(&["--pid", "1"]).is_err());
        assert!(parse(&["bogus"]).is_err());
        assert!(matches!(parse(&["-h"]), Ok(Cli::Help)));
        assert!(matches!(parse(&["--version"]), Ok(Cli::Version)));
        assert!(matches!(parse(&["filter", "--help"]), Ok(Cli::Help)));
    }

    #[test]
    fn repeated_type_and_equals_form() {
        let r = run_of(&[
            "filter",
            "--type=dns_query",
            "--type",
            "socket_state",
            "--pid=42",
            "--domain",
            "example.com",
        ]);
        assert_eq!(
            r.filter.types,
            vec![EventType::DnsQuery, EventType::SocketState]
        );
        assert_eq!(r.filter.pid, Some(42));
        assert_eq!(r.filter.domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn bad_type_names_the_value() {
        let err = parse(&["filter", "--type", "nope"]).unwrap_err();
        assert!(err.0.contains("nope"), "{}", err.0);
    }

    #[test]
    fn limit_must_be_numeric() {
        assert!(parse(&["filter", "--limit", "abc"]).is_err());
        assert!(parse(&["filter", "--limit=abc"]).is_err());
        let r = run_of(&["filter", "--limit", "5"]);
        assert!(matches!(
            r.command,
            Command::Filter {
                limit: Some(5),
                ..
            }
        ));
    }

    #[test]
    fn color_and_ndjson_conflict() {
        assert!(parse(&["filter", "--color", "--ndjson"]).is_err());
        let r = run_of(&["filter", "--ndjson"]);
        assert!(matches!(
            r.command,
            Command::Filter {
                format: Format::Ndjson,
                ..
            }
        ));
    }

    #[test]
    fn timeline_needs_selector() {
        let err = parse(&["timeline"]).unwrap_err();
        assert!(err.0.contains("timeline needs"), "{}", err.0);
        assert!(parse(&["timeline", "--type", "process_exec"]).is_err());
        let r = run_of(&["timeline", "--comm", "grep", "--type", "process_exit"]);
        let Command::Timeline { selector, .. } = r.command else {
            panic!("expected timeline");
        };
        assert_eq!(selector.comm.as_deref(), Some("grep"));
        assert_eq!(r.filter.types, vec![EventType::ProcessExit]);
        assert!(r.filter.comm.is_none());
    }

    #[test]
    fn at_report_options() {
        let min = 60 * 1_000_000_000u64;
        let r = run_of(&["timeline", "--pid", "42", "--at", "2026-11-19T17:00:00"]);
        let Command::Report { pid, at_ns, window_ns, json, .. } = r.command else {
            panic!("expected report");
        };
        assert_eq!((pid, json), (42, false));
        assert_eq!(at_ns, 1_795_107_600_000_000_000);
        assert_eq!(window_ns, 5 * min);

        let r = run_of(&["timeline", "--pid=42", "--at=30m", "--window=90s", "--json"]);
        let Command::Report { at_ns, window_ns, json, .. } = r.command else {
            panic!("expected report");
        };
        assert_eq!(at_ns, NOW - 30 * min);
        assert_eq!(window_ns, 90 * 1_000_000_000);
        assert!(json);
    }

    #[test]
    fn at_requires_pid_and_window_requires_at() {
        let err = parse(&["timeline", "--at", "30m"]).unwrap_err();
        assert_eq!(err.0, "--at needs --pid");
        let err = parse(&["timeline", "--pid", "1", "--window", "5m"]).unwrap_err();
        assert_eq!(err.0, "--window needs --at");
        assert!(parse(&["timeline", "--comm", "x", "--window", "5m"]).is_err());
    }

    #[test]
    fn at_cannot_be_combined_with_selectors_or_filters() {
        for (opt, val) in [
            ("--comm", "x"),
            ("--exe", "x"),
            ("--exe-hash", "ab"),
            ("--type", "dns_query"),
            ("--domain", "x.com"),
            ("--since", "1h"),
            ("--until", "1h"),
        ] {
            let err = parse(&["timeline", "--pid", "1", "--at", "30m", opt, val]).unwrap_err();
            assert_eq!(err.0, format!("--at cannot be combined with {opt}"));
        }
    }

    #[test]
    fn window_syntax_and_subcommand_scope() {
        for bad in ["5", "m", "5x", "1.5m", "2026-01-01", "-5m", ""] {
            assert!(
                parse(&["timeline", "--pid", "1", "--at", "30m", "--window", bad]).is_err(),
                "{bad}"
            );
        }
        assert!(parse(&["filter", "--at", "30m"]).is_err());
        assert!(parse(&["summary", "--window", "5m"]).is_err());
        // Without --at, timeline is unchanged.
        assert!(matches!(
            run_of(&["timeline", "--pid", "1"]).command,
            Command::Timeline { .. }
        ));
    }

    #[test]
    fn depth_option() {
        let r = run_of(&["timeline", "--pid", "42", "--at", "30m"]);
        let Command::Report { depth, .. } = r.command else {
            panic!("expected report");
        };
        assert_eq!(depth, DEFAULT_DEPTH);
        assert_eq!(DEFAULT_DEPTH, 5);

        let r = run_of(&["timeline", "--pid=42", "--at=30m", "--depth", "12"]);
        let Command::Report { depth, .. } = r.command else {
            panic!("expected report");
        };
        assert_eq!(depth, 12);
        assert!(parse(&["timeline", "--pid", "42", "--at", "30m", "--depth=64"]).is_ok());

        for bad in ["0", "65", "x", "-1", ""] {
            assert!(
                parse(&["timeline", "--pid", "42", "--at", "30m", "--depth", bad]).is_err(),
                "{bad}"
            );
        }
        let err = parse(&["timeline", "--pid", "42", "--depth", "3"]).unwrap_err();
        assert_eq!(err.0, "--depth needs --at");
        assert!(parse(&["filter", "--depth", "3"]).is_err());
        assert!(parse(&["summary", "--depth", "3"]).is_err());
    }

    #[test]
    fn default_path_applied() {
        assert_eq!(run_of(&["summary"]).paths, vec![DEFAULT_LOG_PATH]);
        assert_eq!(
            run_of(&["summary", "a.ndjson", "-"]).paths,
            vec!["a.ndjson", "-"]
        );
    }

    #[test]
    fn summary_top_and_wrong_subcommand_options() {
        let r = run_of(&["summary", "--top=3", "--json"]);
        assert!(matches!(
            r.command,
            Command::Summary {
                top: 3,
                json: true
            }
        ));
        assert!(matches!(
            run_of(&["summary"]).command,
            Command::Summary {
                top: DEFAULT_TOP,
                ..
            }
        ));
        assert!(parse(&["summary", "--limit", "1"]).is_err());
        assert!(parse(&["filter", "--top", "1"]).is_err());
    }

    #[test]
    fn time_options_parse_and_reject() {
        let r = run_of(&["filter", "--since", "30m", "--until=1795107715"]);
        assert_eq!(r.filter.since_ns, Some(NOW - 1800 * 1_000_000_000));
        assert_eq!(r.filter.until_ns, Some(1_795_107_715_000_000_000));
        let err = parse(&["summary", "--since", "2026-13-01"]).unwrap_err();
        assert!(err.0.contains("invalid time"), "{}", err.0);
    }

    #[test]
    fn unknown_option_and_missing_value() {
        assert!(parse(&["filter", "--nope"]).is_err());
        assert!(parse(&["filter", "-x"]).is_err());
        assert!(parse(&["filter", "--pid"]).is_err());
        assert!(parse(&["filter", "--ndjson=1"]).is_err());
    }
}
