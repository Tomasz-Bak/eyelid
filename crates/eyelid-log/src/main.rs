mod cli;

use std::io::{self, BufWriter, Write};

use eyelid_common::EventType;
use eyelid_log::filter::{Filter, ProcIndex};
use eyelid_log::reader::{self, Line, LogReader};
use eyelid_log::summary::SummaryBuilder;
use eyelid_log::report::ReportBuilder;
use eyelid_log::timeline::{self, TimelineBuilder};

use cli::{Cli, Command, Format, Run, USAGE, UsageError, parse_args};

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
                _ => {}
            }
            if let Flow::Stop = on_line(path, line_no, &line, &procs)? {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn write_json_pretty(out: &mut impl Write, value: &impl serde::Serialize) -> Result<(), Fail> {
    serde_json::to_writer_pretty(&mut *out, value)?;
    out.write_all(b"\n")?;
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
                    _ => {}
                }
                Ok(Flow::Continue)
            })?;
            let summary = builder.finish();
            if json {
                write_json_pretty(&mut out, &summary)?;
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
                write_json_pretty(&mut out, &report)?;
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
                write_json_pretty(&mut out, &instances)?;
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
