pub mod chrome;
pub mod format;
pub mod table;
pub mod views;

#[allow(unused_imports)]
pub use format::format_age;

use std::fmt::Write as _;

use crate::ui::table::Table;

/// Minimum terminal column width required to render the full UI.
pub const MIN_COLS: usize = 40;
/// Minimum terminal row height required to render the full UI.
pub const MIN_ROWS: usize = 8;
/// Total number of header and footer chrome rows (header, counters, tab bar, footer).
pub const CHROME_ROWS: usize = 4;
use crate::model::Model;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Processes,
    Connections,
    Dns,
    Events,
}

impl Tab {
    pub fn index(self) -> usize {
        match self {
            Self::Processes => 0,
            Self::Connections => 1,
            Self::Dns => 2,
            Self::Events => 3,
        }
    }

    pub fn next(self) -> Tab {
        match self {
            Self::Processes => Self::Connections,
            Self::Connections => Self::Dns,
            Self::Dns => Self::Events,
            Self::Events => Self::Processes,
        }
    }

    pub fn prev(self) -> Tab {
        match self {
            Self::Processes => Self::Events,
            Self::Connections => Self::Processes,
            Self::Dns => Self::Connections,
            Self::Events => Self::Dns,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub tab: Tab,
    pub scroll: [usize; 4],
    pub filter: String,
    pub editing_filter: bool,
    pub paused: bool,
}

impl Default for View {
    fn default() -> Self {
        Self {
            tab: Tab::Processes,
            scroll: [0; 4],
            filter: String::new(),
            editing_filter: false,
            paused: false,
        }
    }
}

pub struct Frame<'a> {
    pub label: &'a str,
    pub status: &'a str,
    pub rate: f64,
    pub now_ns: u64,
    pub cols: u16,
    pub rows: u16,
}

pub struct Rendered {
    pub lines: Vec<String>,
    pub max_scroll: usize,
}

pub fn render(model: &Model, view: &View, frame: &Frame) -> Rendered {
    let cols = frame.cols as usize;
    let rows = frame.rows as usize;

    if cols < MIN_COLS || rows < MIN_ROWS {
        let mut lines = Vec::with_capacity(rows);
        if rows > 0 {
            lines.push(format::fit(&format!("terminal too small (need {MIN_COLS}x{MIN_ROWS})"), cols));
            for _ in 1..rows {
                lines.push(format::fit("", cols));
            }
        }
        return Rendered {
            lines,
            max_scroll: 0,
        };
    }

    let line1 = chrome::render_header(frame, model.notice.as_deref());
    let line2 = chrome::render_counters(model, cols);
    let line3 = chrome::render_tab_bar(view.tab, cols);
    let line_r = chrome::render_footer(view, cols);

    let body_h = rows - CHROME_ROWS;

    let (body_lines, max_scroll) = match view.tab {
        Tab::Processes => views::processes::render(model, view, frame, body_h, cols),
        Tab::Connections => views::connections::render(model, view, frame, body_h, cols),
        Tab::Dns => views::dns::render(model, view, frame, body_h, cols),
        Tab::Events => views::events::render(model, view, frame, body_h, cols),
    };

    let mut lines = Vec::with_capacity(rows);
    lines.push(line1);
    lines.push(line2);
    lines.push(line3);
    lines.extend(body_lines);
    lines.push(line_r);

    Rendered { lines, max_scroll }
}

pub fn compose(lines: &[String]) -> String {
    let mut out = String::with_capacity(lines.len() * 128);
    out.push_str("\x1b[H");
    for (i, line) in lines.iter().enumerate() {
        let _ = write!(out, "\x1b[{};1H{}{}\x1b[K", i + 1, line, format::SGR_RESET);
    }
    out
}

/// Renders a table view with scrolling and filtering for the given tab.
pub fn render_table(
    table: &Table,
    view: &View,
    tab: Tab,
    body_h: usize,
    cols: usize,
) -> (Vec<String>, usize) {
    let data_h = body_h.saturating_sub(1);
    let scroll = view.scroll[tab.index()];
    table.render(cols as u16, data_h, scroll, &view.filter)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, SocketAddr};
    use eyelid_common::{
        DnsAction, DnsEvent, ProcessEvent, SocketEvent, TelemetryRecord,
    };
    use super::format::strip_ansi;

    #[test]
    fn test_render_fills_exact_terminal_size() {
        let mut model = Model::new();

        // 3 processes
        let p1 = ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "proc1".to_string(),
            filename: "/bin/proc1".to_string(),
            exe_hash: Some("1234567890abcdef".to_string()),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        };
        let p2 = ProcessEvent {
            pid: 101,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "proc2".to_string(),
            filename: "/bin/proc2".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 2_000_000_000,
        };
        let p3 = ProcessEvent {
            pid: 102,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "proc3".to_string(),
            filename: "/bin/proc3".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 3_000_000_000,
        };
        model.apply(TelemetryRecord::ProcessExec(p1));
        model.apply(TelemetryRecord::ProcessExec(p2));
        model.apply(TelemetryRecord::ProcessExec(p3));

        // 2 connections
        let s1 = SocketEvent {
            pid: 100,
            protocol: 6,
            family: 2,
            saddr: IpAddr::from([127, 0, 0, 1]),
            daddr: IpAddr::from([127, 0, 0, 1]),
            sport: 10000,
            dport: 80,
            old_state: 2,
            new_state: 1,
            timestamp_ns: 4_000_000_000,
            remote_domain: None,
        };
        let s2 = SocketEvent {
            pid: 101,
            protocol: 6,
            family: 2,
            saddr: IpAddr::from([127, 0, 0, 1]),
            daddr: IpAddr::from([127, 0, 0, 1]),
            sport: 10001,
            dport: 443,
            old_state: 2,
            new_state: 1,
            timestamp_ns: 5_000_000_000,
            remote_domain: None,
        };
        model.apply(TelemetryRecord::SocketState(s1));
        model.apply(TelemetryRecord::SocketState(s2));

        // 3 DNS events, including one on the blocklist
        let d1 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53000)),
            server_addr: None,
            client_pid: Some(100),
            client_comm: Some("proc1".to_string()),
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 100,
            timestamp_ns: 6_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        let d2 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53001)),
            server_addr: None,
            client_pid: Some(101),
            client_comm: Some("proc2".to_string()),
            domain: "blocked.com".to_string(),
            qtype: 1,
            action: DnsAction::Listed,
            rcode: Some(0),
            latency_us: 50,
            timestamp_ns: 7_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        let d3 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53002)),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "other.com".to_string(),
            qtype: 28,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 200,
            timestamp_ns: 8_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        model.apply(TelemetryRecord::DnsQuery(d1));
        model.apply(TelemetryRecord::DnsQuery(d2));
        model.apply(TelemetryRecord::DnsQuery(d3));

        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 1.5,
            now_ns: 10_000_000_000,
            cols: 100,
            rows: 20,
        };

        let tabs = [
            Tab::Processes,
            Tab::Connections,
            Tab::Dns,
            Tab::Events,
        ];

        for tab in tabs {
            let view = View {
                tab,
                ..Default::default()
            };
            let rendered = render(&model, &view, &frame);
            assert_eq!(
                rendered.lines.len(),
                20,
                "tab {:?} line count != 20",
                tab
            );
            for (i, line) in rendered.lines.iter().enumerate() {
                let stripped = strip_ansi(line);
                assert_eq!(
                    stripped.chars().count(),
                    100,
                    "tab {:?} line {} stripped len != 100: {:?}",
                    tab,
                    i,
                    stripped
                );
            }
        }
    }

    #[test]
    fn test_render_sanitizes_control_chars() {
        let mut model = Model::new();
        let p = ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "ev\x1b[2Jil".to_string(),
            filename: "/bin/evil".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        };
        model.apply(TelemetryRecord::ProcessExec(p));

        let view = View {
            tab: Tab::Processes,
            ..Default::default()
        };
        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 0.0,
            now_ns: 2_000_000_000,
            cols: 100,
            rows: 20,
        };

        let r = render(&model, &view, &frame);
        for line in &r.lines {
            assert!(
                !line.contains("\x1b[2J"),
                "raw line contains control sequence: {:?}",
                line
            );
        }
        let joined = r
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("ev?[2Jil"),
            "stripped output should contain sanitized comm: {:?}",
            joined
        );
    }

    #[test]
    fn test_filter_limits_rows() {
        let mut model = Model::new();
        let p1 = ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "curl".to_string(),
            filename: "/bin/curl".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        };
        let p2 = ProcessEvent {
            pid: 101,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "bash".to_string(),
            filename: "/bin/bash".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 2_000_000_000,
        };
        model.apply(TelemetryRecord::ProcessExec(p1));
        model.apply(TelemetryRecord::ProcessExec(p2));

        let view = View {
            tab: Tab::Processes,
            filter: "CURL".to_string(),
            ..Default::default()
        };
        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 0.0,
            now_ns: 3_000_000_000,
            cols: 100,
            rows: 20,
        };

        let r = render(&model, &view, &frame);
        let joined = r
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("curl"), "expected curl in filtered output");
        assert!(!joined.contains("bash"), "expected bash NOT in filtered output");
    }

    #[test]
    fn test_render_too_small() {
        let model = Model::new();
        let view = View::default();

        let cases = [
            (MIN_COLS - 1, MIN_ROWS + 2), // cols too small, rows ok
            (MIN_COLS + 10, MIN_ROWS - 1), // cols ok, rows too small
            (MIN_COLS - 5, MIN_ROWS - 2), // both too small
        ];

        for (cols, rows) in cases {
            let frame = Frame {
                label: "test",
                status: "LIVE",
                rate: 0.0,
                now_ns: 0,
                cols: cols as u16,
                rows: rows as u16,
            };

            let r = render(&model, &view, &frame);
            assert_eq!(r.lines.len(), rows);
            assert_eq!(r.max_scroll, 0);
            assert!(
                r.lines[0].contains("terminal too small"),
                "first line must contain terminal too small notice"
            );
            for (idx, line) in r.lines.iter().enumerate().skip(1) {
                assert_eq!(
                    line.trim(),
                    "",
                    "line {idx} must be blank when terminal too small"
                );
            }
        }
    }


    #[test]
    fn test_connections_show_resolved_domain() {
        let mut model = Model::new();

        let s1 = SocketEvent {
            pid: 100,
            protocol: 6,
            family: 2,
            saddr: IpAddr::from([10, 0, 0, 5]),
            daddr: IpAddr::from([93, 184, 215, 14]),
            sport: 40001,
            dport: 443,
            old_state: 2,
            new_state: 1,
            timestamp_ns: 1_000_000_000,
            remote_domain: Some("example.com".to_string()),
        };
        let s2 = SocketEvent {
            pid: 101,
            protocol: 6,
            family: 2,
            saddr: IpAddr::from([10, 0, 0, 5]),
            daddr: IpAddr::from([10, 0, 0, 9]),
            sport: 40002,
            dport: 80,
            old_state: 2,
            new_state: 1,
            timestamp_ns: 2_000_000_000,
            remote_domain: None,
        };
        model.apply(TelemetryRecord::SocketState(s1));
        model.apply(TelemetryRecord::SocketState(s2));

        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 0.0,
            now_ns: 3_000_000_000,
            cols: 120,
            rows: 20,
        };

        let view = View {
            tab: Tab::Connections,
            ..Default::default()
        };
        let r = render(&model, &view, &frame);
        let joined = r
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        let example_line = joined
            .lines()
            .find(|l| l.contains("example.com"))
            .expect("expected line containing example.com");
        assert!(example_line.contains("93.184.215.14"));
        assert!(example_line.contains("443"));
        assert!(joined.contains("10.0.0.9:80"));

        let view_filtered_ip = View {
            tab: Tab::Connections,
            filter: "93.184".to_string(),
            ..Default::default()
        };
        let r_filtered_ip = render(&model, &view_filtered_ip, &frame);
        let joined_filtered_ip = r_filtered_ip
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined_filtered_ip.contains("example.com"));
        assert!(!joined_filtered_ip.contains("10.0.0.9"));

        let view_filtered_domain = View {
            tab: Tab::Connections,
            filter: "EXAMPLE".to_string(),
            ..Default::default()
        };
        let r_filtered_domain = render(&model, &view_filtered_domain, &frame);
        let joined_filtered_domain = r_filtered_domain
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined_filtered_domain.contains("93.184.215.14"));
    }

    #[test]
    fn test_connections_show_parent_of_generic_comm() {
        let exec = |pid: u32, ppid: u32, comm: &str, ts: u64| {
            TelemetryRecord::ProcessExec(eyelid_common::ProcessEvent {
                pid,
                ppid,
                uid: 1000,
                gid: 1000,
                comm: comm.to_string(),
                filename: "/proc/self/exe".to_string(),
                exe_hash: None,
                exe_path: None,
                snapshot: false,
                timestamp_ns: ts,
            })
        };
        let sock = |pid: u32, sport: u16, ts: u64| {
            TelemetryRecord::SocketState(SocketEvent {
                pid,
                protocol: 6,
                family: 2,
                saddr: IpAddr::from([10, 0, 0, 5]),
                daddr: IpAddr::from([10, 0, 0, 9]),
                sport,
                dport: 80,
                old_state: 2,
                new_state: 1,
                timestamp_ns: ts,
                remote_domain: None,
            })
        };
        let mut model = Model::new();
        model.apply(exec(50, 1, "runc", 1));
        model.apply(exec(100, 50, "exe", 2)); // parent observed
        model.apply(exec(101, 7, "exe", 3)); // parent exec not observed
        model.apply(sock(100, 40001, 10));
        model.apply(sock(101, 40002, 11));
        model.apply(sock(102, 40003, 12)); // process never observed

        let frame = Frame { label: "test", status: "LIVE", rate: 0.0, now_ns: 20, cols: 120, rows: 20 };
        let view = View { tab: Tab::Connections, ..Default::default() };
        let r = render(&model, &view, &frame);
        let joined = r.lines.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        let line = |needle: &str| {
            joined.lines().find(|l| l.contains(needle)).unwrap_or_else(|| panic!("no line with {needle}")).to_string()
        };
        let known = line(":40001");
        assert!(known.contains("exe") && known.contains("runc"));
        assert!(line(":40002").contains("[7]"));
        assert!(!line(":40003").contains("runc"));
    }

    #[test]
    fn test_dns_view_renders_client_pid_and_comm_with_procs_fallback() {
        let mut model = Model::new();

        // Register a process in model.procs for pid 7777
        let proc_rec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 7777,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "fallbackproc".to_string(),
            filename: "/bin/fallbackproc".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        });
        model.apply(proc_rec);

        // 1. Direct pid and comm
        let d1 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53001)),
            server_addr: None,
            client_pid: Some(4242),
            client_comm: Some("curl".to_string()),
            domain: "direct.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 100,
            timestamp_ns: 2_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        // 2. Direct pid with missing comm -> fallback to model.procs
        let d2 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53002)),
            server_addr: None,
            client_pid: Some(7777),
            client_comm: None,
            domain: "fallback.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 150,
            timestamp_ns: 3_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        // 3. No pid, no comm
        let d3 = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53003)),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "unknown.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 200,
            timestamp_ns: 4_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        model.apply(TelemetryRecord::DnsQuery(d1));
        model.apply(TelemetryRecord::DnsQuery(d2));
        model.apply(TelemetryRecord::DnsQuery(d3));

        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 1.0,
            now_ns: 5_000_000_000,
            cols: 140,
            rows: 25,
        };
        let view = View {
            tab: Tab::Dns,
            ..Default::default()
        };

        let r = render(&model, &view, &frame);
        let joined = r
            .lines
            .iter()
            .map(|l| strip_ansi(l))
            .collect::<Vec<_>>()
            .join("\n");

        assert!(joined.contains("4242"), "output should show pid 4242: {joined}");
        assert!(joined.contains("curl"), "output should show comm curl: {joined}");
        assert!(joined.contains("7777"), "output should show pid 7777: {joined}");
        assert!(joined.contains("fallbackproc"), "output should show comm fallbackproc: {joined}");
        let unknown_line = joined
            .lines()
            .find(|l| l.contains("unknown.com"))
            .expect("expected line containing unknown.com");
        assert!(!unknown_line.contains("4242"));
        assert!(!unknown_line.contains("7777"));
        assert!(
            unknown_line.split_whitespace().any(|t| t == "-"),
            "expected '-' placeholder in unknown.com line: {unknown_line}"
        );
    }

    fn make_test_proc(pid: u32, comm: &str, ts: u64) -> ProcessEvent {
        ProcessEvent {
            pid,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: comm.to_string(),
            filename: format!("/bin/{comm}"),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: ts,
        }
    }

    #[test]
    fn test_processes_sorted_newest_first_pid_tiebreak() {
        let mut model = Model::new();
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(10, "alpha", 1_000)));
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(20, "bravo", 2_000)));
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(30, "charlie", 2_000)));
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(5, "delta", 500)));

        let view = View {
            tab: Tab::Processes,
            ..Default::default()
        };
        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 0.0,
            now_ns: 10_000,
            cols: 100,
            rows: 20,
        };

        let rendered = render(&model, &view, &frame);
        let stripped_lines: Vec<String> = rendered.lines.iter().map(|l| strip_ansi(l)).collect();
        let find_row = |name: &str| -> usize {
            stripped_lines
                .iter()
                .position(|l| l.contains(name))
                .unwrap_or_else(|| panic!("could not find {name} in rendered lines: {stripped_lines:?}"))
        };

        let idx_bravo = find_row("bravo");
        let idx_charlie = find_row("charlie");
        let idx_alpha = find_row("alpha");
        let idx_delta = find_row("delta");

        assert!(
            idx_bravo < idx_charlie,
            "expected bravo ({idx_bravo}) < charlie ({idx_charlie})"
        );
        assert!(
            idx_charlie < idx_alpha,
            "expected charlie ({idx_charlie}) < alpha ({idx_alpha})"
        );
        assert!(
            idx_alpha < idx_delta,
            "expected alpha ({idx_alpha}) < delta ({idx_delta})"
        );
    }

    #[test]
    fn test_events_newest_first() {
        let mut model = Model::new();
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(10, "alpha", 1_000)));
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(20, "bravo", 2_000)));
        model.apply(TelemetryRecord::ProcessExec(make_test_proc(30, "charlie", 3_000)));

        let view = View {
            tab: Tab::Events,
            ..Default::default()
        };
        let frame = Frame {
            label: "test",
            status: "LIVE",
            rate: 0.0,
            now_ns: 10_000,
            cols: 100,
            rows: 20,
        };

        let rendered = render(&model, &view, &frame);
        let stripped_lines: Vec<String> = rendered.lines.iter().map(|l| strip_ansi(l)).collect();
        let find_row = |name: &str| -> usize {
            stripped_lines
                .iter()
                .position(|l| l.contains(name))
                .unwrap_or_else(|| panic!("could not find {name} in rendered lines: {stripped_lines:?}"))
        };

        let idx_charlie = find_row("charlie");
        let idx_bravo = find_row("bravo");
        let idx_alpha = find_row("alpha");

        assert!(
            idx_charlie < idx_bravo,
            "expected charlie ({idx_charlie}) < bravo ({idx_bravo})"
        );
        assert!(
            idx_bravo < idx_alpha,
            "expected bravo ({idx_bravo}) < alpha ({idx_alpha})"
        );
    }

    #[test]
    fn test_dns_view_both_panes_present() {
        let mut model = Model::new();
        let query = DnsEvent {
            client_addr: SocketAddr::from(([127, 0, 0, 1], 53000)),
            server_addr: None,
            client_pid: Some(100),
            client_comm: Some("probe".to_string()),
            domain: "example.org".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 100,
            timestamp_ns: 1_000_000_000,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        };
        model.apply(TelemetryRecord::DnsQuery(query));

        let view = View {
            tab: Tab::Dns,
            ..Default::default()
        };

        for rows in [MIN_ROWS as u16, 20, 41] {
            let frame = Frame {
                label: "test",
                status: "LIVE",
                rate: 0.0,
                now_ns: 2_000_000_000,
                cols: 100,
                rows,
            };
            let rendered = render(&model, &view, &frame);
            assert_eq!(rendered.lines.len(), rows as usize);

            let stripped: Vec<String> = rendered.lines.iter().map(|l| strip_ansi(l)).collect();
            let time_utc_matches: Vec<usize> = stripped
                .iter()
                .enumerate()
                .filter(|(_, l)| l.contains("TIME UTC"))
                .map(|(i, _)| i)
                .collect();
            let queries_matches: Vec<usize> = stripped
                .iter()
                .enumerate()
                .filter(|(_, l)| l.contains("QUERIES"))
                .map(|(i, _)| i)
                .collect();

            assert_eq!(
                time_utc_matches.len(),
                1,
                "expected exactly one 'TIME UTC' line at rows={rows}"
            );
            assert_eq!(
                queries_matches.len(),
                1,
                "expected exactly one 'QUERIES' line at rows={rows}"
            );
            assert!(
                time_utc_matches[0] < queries_matches[0],
                "expected TIME UTC pane before QUERIES pane at rows={rows}"
            );
        }
    }

    #[test]
    fn test_header_shows_daemon_notice_and_processes_show_exe_path() {
        let mut model = Model::new();
        let frame = Frame { label: "test", status: "LIVE", rate: 0.0, now_ns: 10, cols: 120, rows: 20 };
        let view = View::default();

        let calm = render(&model, &view, &frame);
        assert!(!strip_ansi(&calm.lines[0]).contains("WARN"));

        model.ingest_line(r#"{"event_type":"notice","level":"warning","message":"exe helper lost"}"#);
        let warned = render(&model, &view, &frame);
        assert!(strip_ansi(&warned.lines[0]).contains("WARN: exe helper lost"));
        assert_ne!(warned.lines[0], calm.lines[0], "warning must change the header styling");

        model.apply(TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 5,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: "daemon".to_string(),
            filename: "./daemon".to_string(),
            exe_hash: None,
            exe_path: Some("/opt/app/daemon".to_string()),
            snapshot: false,
            timestamp_ns: 1,
        }));
        let r = render(&model, &view, &frame);
        let joined = r.lines.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        assert!(joined.contains("/opt/app/daemon"));
        assert!(!joined.contains("./daemon"));
    }

    #[test]
    fn test_dns_view_shows_server_rcode_and_unanswered_queries() {
        let mut model = Model::new();
        for (action, rcode, domain, truncated, unsolicited) in [
            (DnsAction::Observed, Some(0), "seen.example", false, false),
            (DnsAction::Listed, Some(3), "list.example", false, false),
            (DnsAction::Observed, None, "silent.example", false, false),
            (DnsAction::Observed, Some(0), "forged.example", true, true),
        ] {
            model.apply(TelemetryRecord::DnsQuery(DnsEvent {
                client_addr: SocketAddr::from(([127, 0, 0, 1], 53001)),
                server_addr: Some(SocketAddr::from(([192, 168, 1, 1], 53))),
                client_pid: None,
                client_comm: None,
                domain: domain.to_string(),
                qtype: 1,
                action,
                rcode,
                latency_us: 5,
                timestamp_ns: 1_000_000_000,
                answers: Vec::new(),
                truncated,
                unsolicited,
            }));
        }
        assert_eq!(model.counters.dns, 4);
        assert_eq!(model.counters.dns_listed, 1);

        let frame = Frame { label: "test", status: "LIVE", rate: 0.0, now_ns: 2_000_000_000, cols: 140, rows: 20 };
        let view = View { tab: Tab::Dns, ..Default::default() };
        let r = render(&model, &view, &frame);
        let joined = r.lines.iter().map(|l| strip_ansi(l)).collect::<Vec<_>>().join("\n");
        let row = |name: &str| joined.lines().find(|l| l.contains(name) && l.contains("192.168.1.1")).unwrap_or_else(|| panic!("row for {name}")).to_string();
        let seen = row("seen.example");
        assert!(seen.contains("SEEN") && seen.contains("NOERROR") && seen.contains("192.168.1.1:53") && seen.contains("5us"), "{seen}");
        let listed = row("list.example");
        assert!(listed.contains("LISTED") && listed.contains("NXDOMAIN"), "{listed}");
        let silent = row("silent.example");
        assert!(silent.contains("NO-RESPONSE") && !silent.contains("5us"), "{silent}");
        let forged = row("forged.example");
        assert!(forged.contains("NOERROR+TC") && !forged.contains("us"), "{forged}");
    }
}
