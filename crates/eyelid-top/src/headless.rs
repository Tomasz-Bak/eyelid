//! The modes that print and exit: `--snapshot` and `--export-alerts`.

use crate::app::Top;
use crate::export::{format_of, write_alerts};
use crate::load::Fail;
use crate::tabs::TabId;
use eyelid_log::export::Format;
use eyelid_tui::app::render_once;

/// The screen as plain text, one line per row without trailing blanks.
pub fn snapshot(top: &mut Top, cols: u16, rows: u16, tab: TabId) -> Vec<String> {
    top.set_active(tab);
    render_once(top, cols, rows)
        .to_plain_lines()
        .into_iter()
        .map(|l| l.trim_end().to_string())
        .collect()
}

/// Writes every alert of the current system boot to `file`; returns the message for stderr.
pub fn export_alerts(
    top: &Top,
    file: &str,
    format: Option<Format>,
    force: bool,
) -> Result<String, Fail> {
    if let Some(e) = top.history_error() {
        return Err(Fail {
            code: 1,
            msg: format!("history: {e}"),
        });
    }
    let alerts = top.alerts();
    let format = format.unwrap_or_else(|| format_of(file));
    match write_alerts(file, format, force, &alerts) {
        Ok(n) => {
            let notes = top.export_notes();
            let note = if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join("; "))
            };
            Ok(format!("exported {n} alerts to {file}{note}"))
        }
        Err(e) => Err(Fail {
            code: 1,
            msg: format!("{file}: {e}"),
        }),
    }
}
