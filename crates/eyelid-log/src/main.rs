mod cli;

use std::io::{self, BufRead, BufWriter, Write};

use eyelid_log::device;
use eyelid_log::export::{self, ExportFile, ExportWriter};
use eyelid_log::filter::{Filter, ProcIndex};
use eyelid_log::hardware::HardwareBuilder;
use eyelid_log::input::{self, Event, Flow, Source};
use eyelid_log::keys;
use eyelid_log::report::ReportBuilder;
use eyelid_log::summary::SummaryBuilder;
use eyelid_log::timeline::{self, TimelineBuilder};
use eyelid_log::verify;
use eyelid_log::verify_json;
use eyelid_logfmt::body::Body;
use eyelid_logfmt::notification::{Kind, Notification};
use eyelid_logfmt::reader::{Item, SegmentTracker};

use cli::{parse_args, AlertsOpts, Cli, Command, Run, UsageError, USAGE};

/// Why a run ended early.
enum Fail {
    /// Reader of our stdout went away; exit 0 silently.
    BrokenPipe,
    Exit(i32, String),
}

impl From<io::Error> for Fail {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::BrokenPipe => Fail::BrokenPipe,
            // Usage-class problems: stdin is a terminal, a bad argument.
            io::ErrorKind::InvalidInput => Fail::Exit(2, format!("eyelid-log: {err}")),
            _ => Fail::Exit(1, format!("eyelid-log: {err}")),
        }
    }
}

/// Count and first location of stream anomalies met while scanning.
#[derive(Default)]
struct Integrity {
    count: u64,
    first: Option<String>,
}

impl Integrity {
    fn note(&mut self, source: &Source, anomaly: &eyelid_logfmt::decoder::Anomaly) {
        self.count += 1;
        if self.first.is_none() {
            self.first = Some(format!(
                "{}:{}: {anomaly}",
                input::label(source),
                anomaly.offset()
            ));
        }
    }

    fn report(&self) {
        if let Some(first) = &self.first {
            eprintln!(
                "eyelid-log: {} integrity anomalies (first at {first}); run eyelid-log verify",
                self.count
            );
        }
    }
}

/// Reads every source in order. Records update the process index before `on` sees the item;
/// anomalies are tallied in `integrity` and still handed to `on`.
fn scan<F>(sources: &[Source], integrity: &mut Integrity, mut on: F) -> io::Result<()>
where
    F: FnMut(&Source, &Item, &ProcIndex) -> io::Result<Flow>,
{
    let mut procs = ProcIndex::default();
    input::scan(sources, None, &mut |source, item| {
        match item {
            Item::Frame(f) => {
                if let Body::Record(rec) = &f.body {
                    procs.observe(rec);
                }
            }
            Item::Anomaly(a) => integrity.note(source, a),
        }
        on(source, item, &procs)
    })
}

/// Whether `n` passes the `alerts` selection.
fn alert_selected(n: &Notification, opts: &AlertsOpts, filter: &Filter) -> bool {
    opts.kinds.contains(&n.kind)
        && opts.min_severity.is_none_or(|min| n.severity >= min)
        && (opts.rules.is_empty() || opts.rules.contains(&n.rule))
        && filter.since_ns.is_none_or(|t| n.timestamp_ns >= t)
        && filter.until_ns.is_none_or(|t| n.timestamp_ns <= t)
}

/// Exports the selected notifications of `sources` to stdout or a file; returns how many.
fn export_alerts(
    sources: &[Source],
    opts: &AlertsOpts,
    filter: &Filter,
    integrity: &mut Integrity,
    out: &mut dyn Write,
) -> Result<u64, Fail> {
    let host = opts.host.clone().unwrap_or_else(export::host_name);
    let now_ns = eyelid_common::util::now_epoch_ns();
    // Only stdout can be a terminal; files and pipes keep the exact JSON.
    let to_terminal = opts.output.is_none() && unsafe { libc::isatty(1) } == 1;
    let want_anomalies = opts.kinds.contains(&Kind::Anomaly);
    let mut write_all = |sink: &mut dyn Write| -> Result<u64, Fail> {
        let mut writer = ExportWriter::new(sink, opts.format, &host)?.terminal_safe(to_terminal);
        // The segment a frame was read from: each source starts at its own file's segment
        // and `SegmentStart` frames take over.
        let mut segments = SegmentTracker::new(None);
        input::scan_events(sources, &[], &mut |source, event| {
            let item = match event {
                Event::Begin => {
                    segments = SegmentTracker::new(source.segment());
                    return Ok(Flow::Continue);
                }
                Event::Item(item) => item,
                Event::End | Event::Vanished => return Ok(Flow::Continue),
            };
            if let Item::Anomaly(a) = item {
                integrity.note(source, a);
            }
            segments.observe(item);
            let n = match item {
                Item::Frame(f) => Notification::from_frame(f, segments.current()),
                Item::Anomaly(a) if want_anomalies => {
                    Some(Notification::from_anomaly(a, &input::label(source), now_ns))
                }
                Item::Anomaly(_) => None,
            };
            if let Some(n) = n.filter(|n| alert_selected(n, opts, filter)) {
                writer.write(&n)?;
            }
            Ok(Flow::Continue)
        })?;
        let count = writer.count();
        writer.finish()?;
        Ok(count)
    };
    match &opts.output {
        None => write_all(out),
        Some(path) => {
            let mut file = ExportFile::create(path, opts.force)
                .map_err(|e| Fail::Exit(1, format!("eyelid-log: {}: {e}", path.display())))?;
            let count = write_all(&mut file)?;
            file.commit()
                .map_err(|e| Fail::Exit(1, format!("eyelid-log: {}: {e}", path.display())))?;
            eprintln!(
                "eyelid-log: exported {count} notifications to {}",
                path.display()
            );
            Ok(count)
        }
    }
}

/// Runs the subcommand; the value is the process exit code.
fn run(run: Run) -> Result<i32, Fail> {
    let Run {
        command,
        filter,
        paths,
    } = run;
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());
    let mut integrity = Integrity::default();

    match command {
        Command::SetupKeys {
            path,
            epoch_len_s,
            force,
        } => {
            keys::setup_keys(&path, epoch_len_s, force, &mut out)?;
            out.flush()?;
            return Ok(0);
        }
        Command::Verify { key_files, strict } => {
            let seeds = key_files
                .iter()
                .map(|k| verify::read_seed(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| Fail::Exit(2, format!("eyelid-log: {e}")))?;
            let sources = input::expand(&paths)?;
            let code = verify::run(&sources, &seeds, strict, &mut out)?;
            out.flush()?;
            return Ok(code);
        }
        Command::VerifyJson {
            json,
            key_files,
            strict,
        } => {
            let seeds = key_files
                .iter()
                .map(|k| verify::read_seed(k))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| Fail::Exit(2, format!("eyelid-log: {e}")))?;
            let mut lines: Box<dyn BufRead> = if json == "-" {
                if unsafe { libc::isatty(0) } == 1 {
                    return Err(Fail::Exit(
                        2,
                        "eyelid-log: stdin is a terminal; pipe the JSON lines into it or pass a file to --json"
                            .to_owned(),
                    ));
                }
                Box::new(io::stdin().lock())
            } else {
                let file = std::fs::File::open(&json)
                    .map_err(|e| Fail::Exit(1, format!("eyelid-log: cannot read {json}: {e}")))?;
                Box::new(io::BufReader::new(file))
            };
            let sources = input::expand(&paths)?;
            let code = verify_json::run(&mut *lines, &sources, &seeds, strict, &mut out)?;
            out.flush()?;
            return Ok(code);
        }
        _ => {}
    }

    let sources = input::expand(&paths)?;
    match command {
        Command::Filter { color, limit } => {
            let mut printed = 0usize;
            if limit != Some(0) {
                scan(&sources, &mut integrity, |_, item, procs| {
                    let Item::Frame(f) = item else {
                        return Ok(Flow::Continue);
                    };
                    let line = match &f.body {
                        Body::Record(rec) if filter.matches(rec, procs) => {
                            if color {
                                rec.format_ansi()
                            } else {
                                rec.format_plain()
                            }
                        }
                        Body::DeviceEvent(ev) if filter.matches_device_event(ev) => {
                            device::event_line(ev, color)
                        }
                        Body::HwInventory(inv) if filter.matches_hw_inventory(inv) => {
                            device::inventory_line(inv, color)
                        }
                        _ => return Ok(Flow::Continue),
                    };
                    writeln!(out, "{line}")?;
                    printed += 1;
                    Ok(if limit == Some(printed) {
                        Flow::Stop
                    } else {
                        Flow::Continue
                    })
                })?;
            }
        }
        Command::Summary { top } => {
            let mut builder = SummaryBuilder::new(top);
            scan(&sources, &mut integrity, |source, item, procs| {
                match item {
                    Item::Frame(f) => {
                        builder.add_body(&f.body);
                        if let Body::Record(rec) = &f.body {
                            if filter.matches(rec, procs) {
                                builder.add_record(rec, procs);
                            }
                        }
                    }
                    Item::Anomaly(a) => builder.add_anomaly(&input::label(source), a),
                }
                Ok(Flow::Continue)
            })?;
            let text = builder.finish().to_string();
            out.write_all(text.as_bytes())?;
            if !text.ends_with('\n') {
                out.write_all(b"\n")?;
            }
            out.flush()?;
            return Ok(0);
        }
        Command::Report {
            pid,
            at_ns,
            window_ns,
            depth,
        } => {
            let mut builder = ReportBuilder::new(pid, at_ns, window_ns).with_depth(depth);
            scan(&sources, &mut integrity, |_, item, _| {
                if let Item::Frame(f) = item {
                    match &f.body {
                        Body::Record(rec) => builder.add(rec),
                        Body::Boot(b) => builder.add_boot(b),
                        Body::Shutdown(s) => builder.add_shutdown(s),
                        Body::Heartbeat(h) => builder.add_heartbeat(h),
                        Body::DeviceEvent(ev) => builder.add_device_event(ev),
                        _ => {}
                    }
                }
                Ok(Flow::Continue)
            })?;
            let report = builder.finish();
            if report.target.is_none() {
                drop(out);
                integrity.report();
                return Err(Fail::Exit(
                    1,
                    format!("eyelid-log: no instance of pid {pid} found"),
                ));
            }
            report.render_text(&mut out)?;
        }
        Command::Timeline { selector } => {
            let event_filter = Filter {
                types: filter.types,
                domain: filter.domain,
                since_ns: filter.since_ns,
                until_ns: filter.until_ns,
                ..Filter::default()
            };
            let mut builder = TimelineBuilder::new(selector, event_filter);
            scan(&sources, &mut integrity, |_, item, _| {
                if let Item::Frame(f) = item {
                    if let Body::Record(rec) = &f.body {
                        builder.add(rec);
                    }
                }
                Ok(Flow::Continue)
            })?;
            let instances = builder.finish();
            timeline::render_text(&instances, &mut out)?;
        }
        Command::Hardware { select, classes } => {
            let mut builder = HardwareBuilder::new(select, classes);
            scan(&sources, &mut integrity, |_, item, _| {
                if let Item::Frame(f) = item {
                    match &f.body {
                        Body::Boot(b) => builder.add_boot(b),
                        Body::HwInventory(inv) => builder.add_inventory(inv),
                        _ => {}
                    }
                }
                Ok(Flow::Continue)
            })?;
            let report = builder.finish();
            if report.classes.is_empty() {
                drop(out);
                integrity.report();
                return Err(Fail::Exit(
                    1,
                    "eyelid-log: no hardware inventory found in the selected run".to_owned(),
                ));
            }
            report.render_text(&mut out)?;
            if report.warning_count() > 0 {
                out.flush()?;
                drop(out);
                integrity.report();
                eprintln!(
                    "eyelid-log: {} hardware inventory warning(s)",
                    report.warning_count()
                );
                return Ok(1);
            }
        }
        Command::Alerts(opts) => {
            export_alerts(&sources, &opts, &filter, &mut integrity, &mut out)?;
        }
        Command::Verify { .. } | Command::VerifyJson { .. } | Command::SetupKeys { .. } => {
            unreachable!("handled above")
        }
    }

    out.flush()?;
    drop(out);
    integrity.report();
    Ok(0)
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
        Ok(0) | Err(Fail::BrokenPipe) => {}
        Ok(code) => std::process::exit(code),
        Err(Fail::Exit(code, msg)) => {
            eprintln!("{msg}");
            std::process::exit(code);
        }
    }
}
