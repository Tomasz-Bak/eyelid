//! Command line parsing.

use crate::tabs::TabId;
use eyelid_log::export::Format;
use eyelid_logfmt::follow;

pub const USAGE: &str = "\
Usage: eyelid-top [--replay-mb N] [--history-mb N] [--no-history] [--baseline PATH]
                  [--snapshot COLSxROWS[:TAB]]
                  [--export-alerts FILE [--format jsonl|csv] [--force]] [PATH|-]
  PATH                 binary eyelid log to follow (default /var/log/eyelid/current.elog)
  -                    read a binary eyelid log from stdin (no history backfill)
  --replay-mb N        replay at most N MiB of existing log at startup (default 16, 0 = start at end)
  --history-mb N       read at most N MiB of the current system boot (every daemon run since
                       the machine started) before the replay window to fill the tabs (default 256)
  --no-history         do not read the older part of the system boot
  --baseline PATH      hardware baseline to compare devices with (default /etc/eyelid/hardware.toml)
  --snapshot COLSxROWS[:TAB]
                       print one screen as plain text and exit; TAB is alerts, hardware,
                       processes, connections, dns or events (default alerts)
  --export-alerts FILE write every alert (and log tamper event) of the current system boot to
                       FILE and exit
  --format jsonl|csv   export format (default: csv for *.csv, else jsonl)
  --force              replace an existing export file
  -h, --help           show this help
  -V, --version        show version";

/// What a run does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    Interactive,
    Snapshot {
        cols: u16,
        rows: u16,
        tab: TabId,
    },
    Export {
        file: String,
        format: Option<Format>,
        force: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub path: String,
    pub replay_mb: u64,
    pub history_mb: u64,
    pub history: bool,
    pub baseline: String,
    pub mode: Mode,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Cli {
    Run(Options),
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
pub struct UsageError;

/// Largest screen `--snapshot` renders, per dimension.
const MAX_SNAPSHOT_DIM: u16 = 1000;

fn parse_snapshot(spec: &str) -> Result<Mode, UsageError> {
    let (size, tab) = match spec.split_once(':') {
        Some((size, tab)) => (size, TabId::parse(tab).ok_or(UsageError)?),
        None => (spec, TabId::Alerts),
    };
    let (cols, rows) = size.split_once('x').ok_or(UsageError)?;
    let dim = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|n| (1..=MAX_SNAPSHOT_DIM).contains(n))
            .ok_or(UsageError)
    };
    Ok(Mode::Snapshot {
        cols: dim(cols)?,
        rows: dim(rows)?,
        tab,
    })
}

/// A value-taking option: `--name VALUE` or `--name=VALUE`.
fn value<I: Iterator<Item = String>>(
    arg: &str,
    name: &str,
    iter: &mut I,
) -> Result<Option<String>, UsageError> {
    if arg == name {
        return iter.next().map(Some).ok_or(UsageError);
    }
    Ok(arg
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
        .map(str::to_string))
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Cli, UsageError> {
    let mut path_arg: Option<String> = None;
    let mut replay_mb: u64 = 16;
    let mut history_mb: u64 = 256;
    let mut history = true;
    let mut baseline: Option<String> = None;
    let mut snapshot: Option<Mode> = None;
    let mut export_file: Option<String> = None;
    let mut format: Option<Format> = None;
    let mut force = false;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "--no-history" => history = false,
            "--force" => force = true,
            a if a.starts_with("--") => {
                let num = |v: String| v.parse::<u64>().map_err(|_| UsageError);
                if let Some(v) = value(a, "--replay-mb", &mut iter)? {
                    replay_mb = num(v)?;
                } else if let Some(v) = value(a, "--history-mb", &mut iter)? {
                    history_mb = num(v)?;
                } else if let Some(v) = value(a, "--baseline", &mut iter)? {
                    baseline = Some(v);
                } else if let Some(v) = value(a, "--snapshot", &mut iter)? {
                    snapshot = Some(parse_snapshot(&v)?);
                } else if let Some(v) = value(a, "--export-alerts", &mut iter)? {
                    export_file = Some(v);
                } else if let Some(v) = value(a, "--format", &mut iter)? {
                    format = Some(Format::parse(&v).ok_or(UsageError)?);
                } else {
                    return Err(UsageError);
                }
            }
            a if a.starts_with('-') && a != "-" => return Err(UsageError),
            path => {
                if path_arg.replace(path.to_string()).is_some() {
                    return Err(UsageError);
                }
            }
        }
    }

    let mode = match (snapshot, export_file) {
        (Some(_), Some(_)) => return Err(UsageError),
        (Some(snap), None) => snap,
        (None, Some(file)) => Mode::Export {
            file,
            format,
            force,
        },
        (None, None) => Mode::Interactive,
    };
    // `--format` and `--force` only make sense for an export.
    if !matches!(mode, Mode::Export { .. }) && (format.is_some() || force) {
        return Err(UsageError);
    }

    Ok(Cli::Run(Options {
        path: path_arg.unwrap_or_else(follow::default_log_path),
        replay_mb,
        history_mb,
        history,
        baseline: baseline.unwrap_or_else(|| crate::model::DEFAULT_BASELINE_PATH.to_string()),
        mode,
    }))
}

#[cfg(test)]
mod tests;
