use eyelid_common::{format_time, DnsAction};

use crate::model::Model;
use crate::ui::format::{dns_action_color, FG_RED, FG_YELLOW};
use crate::ui::table::{Align, Column, Table, TableCell, TableRow};
use crate::ui::{Frame, Tab, View};

/// Numerator for domain pane fractional height.
const DOMAIN_PANE_NUM: usize = 2;
/// Denominator for domain pane fractional height.
const DOMAIN_PANE_DEN: usize = 5;

pub fn render(
    model: &Model,
    view: &View,
    _frame: &Frame,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let lower_h = body_h * DOMAIN_PANE_NUM / DOMAIN_PANE_DEN;
    let upper_h = body_h - lower_h;

    let upper_data_h = upper_h.saturating_sub(1);
    let lower_data_h = lower_h.saturating_sub(1);

    // Upper table: recent queries
    let mut upper_table = Table::new(vec![
        Column::fixed("TIME UTC", 12, Align::Left),
        Column::fixed("ACTION", 9, Align::Left),
        Column::fixed("RCODE", 11, Align::Left),
        Column::fixed("PID", 7, Align::Right),
        Column::fixed("COMM", 16, Align::Left),
        Column::fixed("SERVER", 21, Align::Left),
        Column::fixed("TYPE", 5, Align::Left),
        Column::fixed("LAT", 8, Align::Right),
        Column::flex("DOMAIN", Align::Left),
    ]);

    for d in model.dns_recent.iter().rev() {
        let ts_str = format_time(d.timestamp_ns);
        let action_str = match d.action {
            DnsAction::Observed => "SEEN",
            DnsAction::Listed => "LISTED",
            DnsAction::Malformed => "MALFORMED",
        };
        let action_code = dns_action_color(d.action);
        let pid_str = match d.client_pid {
            Some(0) | None => "-".to_string(),
            Some(p) => p.to_string(),
        };
        let comm_str = d
            .client_comm
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                d.client_pid
                    .and_then(|pid| model.procs.get(&pid).map(|p| p.comm.as_str()))
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("-");
        let type_str = d.qtype_name();
        let lat_str = if d.rcode.is_none() || d.unsolicited { "-".to_string() } else { format!("{}us", d.latency_us) };
        let server_str = match d.server_addr {
            Some(a) => a.to_string(),
            None => "-".to_string(),
        };
        // A missing response is the interesting case (blocked upstream, dead resolver): flag it.
        let rcode_text = if d.truncated {
            format!("{}+TC", d.rcode_name())
        } else {
            d.rcode_name().to_string()
        };
        let rcode_cell = match (d.action, d.rcode) {
            (DnsAction::Malformed, _) => TableCell::plain("-"),
            (_, None) => TableCell::styled(rcode_text, FG_YELLOW),
            (_, Some(_)) => TableCell::plain(rcode_text),
        };

        upper_table.add_row(TableRow::new(vec![
            TableCell::plain(ts_str),
            TableCell::styled(action_str, action_code),
            rcode_cell,
            TableCell::plain(pid_str),
            TableCell::plain(comm_str),
            TableCell::plain(server_str),
            TableCell::plain(type_str),
            TableCell::plain(lat_str),
            TableCell::plain(&d.domain),
        ]));
    }

    let (upper_lines, upper_max_scroll) = upper_table.render(
        cols as u16,
        upper_data_h,
        view.scroll[Tab::Dns.index()],
        &view.filter,
    );

    // Lower table: top domains
    let mut lower_table = Table::new(vec![
        Column::fixed("QUERIES", 8, Align::Right),
        Column::fixed("LISTED", 8, Align::Right),
        Column::fixed("LAST UTC", 12, Align::Left),
        Column::flex("DOMAIN", Align::Left),
    ]);

    let mut domains: Vec<&crate::model::DomainStat> = model.domains.values().collect();
    domains.sort_by(|a, b| {
        b.queries
            .cmp(&a.queries)
            .then_with(|| a.domain.cmp(&b.domain))
    });

    for stat in domains {
        let queries_str = stat.queries.to_string();
        let listed_str = stat.listed.to_string();
        let last_utc_str = format_time(stat.last_ns);
        let listed_cell = if stat.listed > 0 {
            TableCell::styled(listed_str, FG_RED)
        } else {
            TableCell::plain(listed_str)
        };

        lower_table.add_row(TableRow::new(vec![
            TableCell::plain(queries_str),
            listed_cell,
            TableCell::plain(last_utc_str),
            TableCell::plain(&stat.domain),
        ]));
    }

    let (lower_lines, _lower_max_scroll) =
        lower_table.render(cols as u16, lower_data_h, 0, &view.filter);

    let mut lines = upper_lines;
    lines.extend(lower_lines);

    (lines, upper_max_scroll)
}
