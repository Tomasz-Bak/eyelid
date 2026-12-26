//! Alert export: the interactive prompt flow and the file writer shared with `--export-alerts`.

use eyelid_log::export::{host_name, ExportFile, ExportWriter, Format};
use eyelid_logfmt::notification::Notification;
use eyelid_tui::keys::Key;
use eyelid_tui::widgets::line_edit::LineEdit;
use std::io;
use std::path::Path;

/// The format a file name asks for: `.csv` is CSV, anything else JSON lines.
pub fn format_of(path: &str) -> Format {
    if path.to_ascii_lowercase().ends_with(".csv") {
        Format::Csv
    } else {
        Format::Jsonl
    }
}

/// `YYYYMMDDTHHMMSSZ` of an epoch time.
pub fn compact_utc(ns: u64) -> String {
    // `YYYY-MM-DDTHH:MM:SS.mmmZ`
    let full = eyelid_common::util::format_utc(ns);
    full.chars()
        .take(19)
        .filter(|c| *c != '-' && *c != ':')
        .chain(std::iter::once('Z'))
        .collect()
}

/// The prompt's initial file name.
pub fn default_path(now_ns: u64) -> String {
    format!("./eyelid-alerts-{}.jsonl", compact_utc(now_ns))
}

/// Writes `alerts` to `path` atomically (see [`ExportFile`]); returns how many.
pub fn write_alerts(
    path: &str,
    format: Format,
    force: bool,
    alerts: &[Notification],
) -> io::Result<u64> {
    let file = ExportFile::create(Path::new(path), force)?;
    let mut w = ExportWriter::new(file, format, &host_name())?;
    for n in alerts {
        w.write(n)?;
    }
    let count = w.count();
    w.finish()?.commit()?;
    Ok(count)
}

enum Stage {
    Path(LineEdit),
    /// The file exists: waiting for `y`.
    Confirm(String),
}

/// What the app does after an export key.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Pending,
    Cancelled,
    /// `Ok(message)` or `Err(message)` for the status line.
    Done(Result<String, String>),
}

/// The export prompt: file name, then an overwrite confirmation when needed.
pub struct ExportFlow {
    stage: Stage,
    /// Oldest first.
    alerts: Vec<Notification>,
}

impl ExportFlow {
    pub fn new(alerts: Vec<Notification>, default: &str) -> Self {
        Self {
            stage: Stage::Path(LineEdit::new(default)),
            alerts,
        }
    }

    pub fn count(&self) -> usize {
        self.alerts.len()
    }

    pub fn edit(&self) -> Option<&LineEdit> {
        match &self.stage {
            Stage::Path(e) => Some(e),
            Stage::Confirm(_) => None,
        }
    }

    /// The file awaiting an overwrite confirmation.
    pub fn confirming(&self) -> Option<&str> {
        match &self.stage {
            Stage::Confirm(p) => Some(p),
            Stage::Path(_) => None,
        }
    }

    fn write(&self, path: &str, force: bool) -> Step {
        Step::Done(
            match write_alerts(path, format_of(path), force, &self.alerts) {
                Ok(n) => Ok(format!("exported {n} alerts to {path}")),
                Err(e) => Err(format!("export to {path} failed: {e}")),
            },
        )
    }

    pub fn handle_key(&mut self, key: Key) -> Step {
        match &mut self.stage {
            Stage::Path(edit) => match key {
                Key::Esc => Step::Cancelled,
                Key::Enter => {
                    let path = edit.text();
                    if path.is_empty() {
                        return Step::Cancelled;
                    }
                    if std::fs::symlink_metadata(&path).is_ok() {
                        self.stage = Stage::Confirm(path);
                        Step::Pending
                    } else {
                        self.write(&path, false)
                    }
                }
                k => {
                    edit.handle_key(k);
                    Step::Pending
                }
            },
            Stage::Confirm(path) => match key {
                Key::Char('y' | 'Y') => {
                    let path = path.clone();
                    self.write(&path, true)
                }
                _ => Step::Cancelled,
            },
        }
    }
}

#[cfg(test)]
mod tests;
