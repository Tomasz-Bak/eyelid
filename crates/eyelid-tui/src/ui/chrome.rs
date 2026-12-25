use super::format::{fit, fit_line, SGR_BOLD_REVERSE, SGR_RESET, SGR_REVERSE};
use super::{Frame, Tab, View};
use crate::model::Model;

/// Bold white on red: the header while the daemon has an operator notice outstanding.
const SGR_WARN_BAR: &str = "\x1b[1;37;41m";

pub fn render_header(frame: &Frame, notice: Option<&str>) -> String {
    let cols = frame.cols as usize;
    let (style, text) = match notice {
        // The notice sits right after the title so narrow terminals truncate the tail first.
        Some(msg) => (
            SGR_WARN_BAR,
            format!(
                " eyelid-top │ WARN: {msg} │ {} │ {} │ {:.1} ev/s",
                frame.label, frame.status, frame.rate
            ),
        ),
        None => (
            SGR_REVERSE,
            format!(
                " eyelid-top │ {} │ {} │ {:.1} ev/s",
                frame.label, frame.status, frame.rate
            ),
        ),
    };
    format!("{style}{}{SGR_RESET}", fit(&text, cols))
}

pub fn render_counters(model: &Model, cols: usize) -> String {
    fit(
        &format!(
            "exec {} exit {} sock {} dns {} enc-dns {} procs {} conns {} reloads {} anomalies {} usb {}",
            model.counters.exec,
            model.counters.exit,
            model.counters.socket,
            model.counters.dns,
            model.counters.encrypted_dns,
            model.procs.len(),
            model.conns.len(),
            model.counters.reloads,
            model.counters.anomalies,
            model.usb_devices.len()
        ),
        cols,
    )
}

pub fn render_tab_bar(active_tab: Tab, cols: usize) -> String {
    let tab_defs = [
        (Tab::Processes, " 1 Processes "),
        (Tab::Connections, " 2 Connections "),
        (Tab::Dns, " 3 DNS "),
        (Tab::Events, " 4 Events "),
        (Tab::Devices, " 5 Devices "),
    ];
    let mut tab_bar = String::new();
    for (i, (tab, label)) in tab_defs.iter().enumerate() {
        if i > 0 {
            tab_bar.push(' ');
        }
        if active_tab == *tab {
            tab_bar.push_str(SGR_BOLD_REVERSE);
            tab_bar.push_str(label);
            tab_bar.push_str(SGR_RESET);
        } else {
            tab_bar.push_str(label);
        }
    }
    fit_line(&tab_bar, cols)
}

pub fn render_footer(view: &View, cols: usize) -> String {
    if view.editing_filter {
        fit(
            &format!("filter: {}█  (Enter apply, Esc clear)", view.filter),
            cols,
        )
    } else {
        fit(
            &format!(
                "q quit  1-5/Tab views  ↑↓ PgUp PgDn Home End scroll  / filter  p pause{}",
                if view.filter.is_empty() {
                    String::new()
                } else {
                    format!("  [filter: {}]", view.filter)
                }
            ),
            cols,
        )
    }
}
