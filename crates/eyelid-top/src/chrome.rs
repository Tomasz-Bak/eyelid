//! Header, counters, tab bar and footer.

use crate::model::Model;
use crate::tabs::{severity_style, TabId};
use eyelid_common::DeviceClass;
use eyelid_common::Severity;
use eyelid_tui::buffer::{Buffer, Rect};
use eyelid_tui::style::{Color, Style};
use eyelid_tui::widgets::status::{Span, StatusLine};
use eyelid_tui::widgets::tabbar::TabBar;

/// Progress of the history backfill.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HistoryState {
    /// Nothing was (or is being) loaded.
    #[default]
    Off,
    Running {
        percent: u64,
    },
    /// Finished; nothing to report.
    Done,
    Truncated,
    Approximate,
    TruncatedApproximate,
    Failed(String),
}

impl HistoryState {
    pub fn label(&self) -> Option<String> {
        Some(match self {
            Self::Off | Self::Done => return None,
            Self::Running { percent } => format!("history {percent}%"),
            Self::Truncated => "history truncated".into(),
            Self::Approximate => "history approximate".into(),
            Self::TruncatedApproximate => "history truncated, approximate".into(),
            Self::Failed(e) => format!("history: {e}"),
        })
    }

    pub fn finished(truncated: bool, approximate: bool) -> Self {
        match (truncated, approximate) {
            (false, false) => Self::Done,
            (true, false) => Self::Truncated,
            (false, true) => Self::Approximate,
            (true, true) => Self::TruncatedApproximate,
        }
    }
}

pub struct Header<'a> {
    pub label: &'a str,
    pub status: &'a str,
    pub rate: f64,
    pub notice: Option<&'a str>,
    pub unseen: [u64; 4],
    pub history: &'a HistoryState,
}

/// Bold white on red: the header while the daemon has an operator notice outstanding.
const WARN_BAR: Style = Style::new().fg(Color::White).bg(Color::Red).bold();

fn badge_spans(unseen: [u64; 4], plain: bool) -> Vec<Span> {
    let mut spans = Vec::new();
    for (i, letter) in ["L", "M", "H", "C"].iter().enumerate().rev() {
        if unseen[i] == 0 {
            continue;
        }
        let style = if plain {
            Style::new()
        } else {
            let sev = Severity::ALL[i];
            Style::new()
                .fg(Color::Black)
                .bg(severity_style(sev).fg)
                .bold()
        };
        spans.push(Span::new(format!(" {}{} ", unseen[i], letter), style));
    }
    spans
}

pub fn render_header(buf: &mut Buffer, area: Rect, h: &Header) {
    let base = if h.notice.is_some() {
        WARN_BAR
    } else {
        Style::new().reverse()
    };
    let mut line = StatusLine::new(base);
    line.left.push(Span::plain(format!(
        " eyelid-top │ {} │ {} │ {:.1} ev/s",
        h.label, h.status, h.rate
    )));
    if h.unseen.iter().any(|n| *n > 0) {
        line.left.push(Span::plain(" │ unseen"));
        line.left.extend(badge_spans(h.unseen, h.notice.is_some()));
    }
    if let Some(label) = h.history.label() {
        line.left
            .push(Span::new(format!(" │ {label}"), Style::new().bold()));
    }
    // Last, so a long notice is what gets cut off at a narrow width.
    if let Some(msg) = h.notice {
        line.left.push(Span::plain(format!(" │ WARN: {msg}")));
    }
    line.render(buf, area);
}

pub fn render_counters(buf: &mut Buffer, area: Rect, model: &Model) {
    let devices: usize = DeviceClass::ALL
        .iter()
        .map(|c| model.hardware.class(*c).present_count())
        .sum();
    let c = &model.counters;
    let text = format!(
        "exec {} exit {} sock {} dns {} enc-dns {} procs {} conns {} reloads {} anomalies {} alerts {} devices {}",
        c.exec,
        c.exit,
        c.socket,
        c.dns,
        c.encrypted_dns,
        model.procs.len(),
        model.conns.len(),
        c.reloads,
        c.anomalies,
        model.alerts.len(),
        devices
    );
    buf.put_in(area, 0, &text, Style::new());
}

pub fn render_tabs(buf: &mut Buffer, area: Rect, active: TabId, unseen: [u64; 4]) {
    let titles: Vec<&str> = TabId::ALL.iter().map(|t| t.title()).collect();
    let mut bar = TabBar::new(&titles);
    bar.select(active.index());
    let total: u64 = unseen.iter().sum();
    if total > 0 {
        let top = (0..4).rev().find(|i| unseen[*i] > 0).unwrap_or(0);
        bar.set_badge(
            TabId::Alerts.index(),
            Some(format!("({total})")),
            severity_style(Severity::ALL[top]),
        );
    }
    bar.render(buf, area);
}

pub struct Footer<'a> {
    pub hint: &'a str,
    pub filter: &'a str,
    pub message: Option<(&'a str, bool)>,
}

pub fn render_footer(buf: &mut Buffer, area: Rect, f: &Footer) {
    let mut line = StatusLine::new(Style::new().dim());
    match f.message {
        Some((text, error)) => {
            let style = if error {
                Style::new().fg(Color::Red).bold()
            } else {
                Style::new().fg(Color::Green).bold()
            };
            line.left.push(Span::new(format!(" {text}"), style));
        }
        None => {
            let mut text = " q quit  1-6/Tab tabs  ↑↓ PgUp PgDn Home End  / filter  p pause  S summary  ? help".to_string();
            if !f.hint.is_empty() {
                text.push_str("  ");
                text.push_str(f.hint);
            }
            line.left.push(Span::plain(text));
        }
    }
    if !f.filter.is_empty() {
        line.right.push(Span::new(
            format!(" [filter: {}] ", f.filter),
            Style::new().bold(),
        ));
    }
    line.render(buf, area);
}

#[cfg(test)]
mod tests;
