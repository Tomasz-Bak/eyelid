use std::net::IpAddr;

use eyelid_common::proto::TCP_ESTABLISHED;
use eyelid_common::{
    DnsAction, DnsEvent, ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord,
};

use super::format::{FG_CYAN, FG_YELLOW, SGR_BOLD_REVERSE, SGR_RESET, SGR_REVERSE};
use super::*;

const SEC: u64 = 1_000_000_000;

/// Removes CSI escape sequences so rendered lines can be compared as plain text.
fn strip(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            it.next();
            for d in it.by_ref() {
                if ('@'..='~').contains(&d) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn plain(lines: &[String]) -> Vec<String> {
    lines.iter().map(|l| strip(l)).collect()
}

fn frame(cols: u16, rows: u16) -> Frame<'static> {
    Frame {
        label: "host",
        status: "following",
        rate: 12.34,
        now_ns: 1000 * SEC,
        cols,
        rows,
    }
}

fn exec(pid: u32, ppid: u32, comm: &str, started_s: u64) -> TelemetryRecord {
    TelemetryRecord::ProcessExec(ProcessEvent {
        pid,
        ppid,
        uid: 1000,
        gid: 1000,
        comm: comm.into(),
        filename: format!("/bin/{comm}"),
        exe_hash: None,
        exe_path: None,
        snapshot: false,
        timestamp_ns: started_s * SEC,
    })
}

fn established(
    pid: u32,
    sport: u16,
    daddr: &str,
    domain: Option<&str>,
    since_s: u64,
) -> TelemetryRecord {
    TelemetryRecord::SocketState(SocketEvent {
        pid,
        protocol: 6,
        family: 2,
        saddr: "10.0.0.1".parse::<IpAddr>().unwrap(),
        daddr: daddr.parse::<IpAddr>().unwrap(),
        sport,
        dport: 443,
        old_state: 2,
        new_state: TCP_ESTABLISHED,
        timestamp_ns: since_s * SEC,
        remote_domain: domain.map(str::to_string),
    })
}

fn dns(
    domain: &str,
    pid: Option<u32>,
    comm: Option<&str>,
    rcode: Option<u8>,
    ts_s: u64,
) -> DnsEvent {
    DnsEvent {
        client_addr: "10.0.0.1:5353".parse().unwrap(),
        server_addr: "10.0.0.53:53".parse().unwrap(),
        client_pid: pid,
        client_comm: comm.map(str::to_string),
        domain: domain.into(),
        qtype: 28,
        action: DnsAction::Observed,
        rcode,
        latency_us: 250,
        timestamp_ns: ts_s * SEC,
        answers: Vec::new(),
        truncated: false,
        unsolicited: false,
    }
}

fn body(r: &Rendered) -> Vec<String> {
    plain(&r.lines[3..r.lines.len() - 1])
}

#[test]
fn tab_cycles_in_both_directions_through_all_tabs() {
    let mut t = Tab::Processes;
    let mut seen = Vec::new();
    for _ in 0..5 {
        seen.push(t.index());
        t = t.next();
    }
    assert_eq!(seen, [0, 1, 2, 3, 4]);
    assert_eq!(t, Tab::Processes);
    for tab in [
        Tab::Processes,
        Tab::Connections,
        Tab::Dns,
        Tab::Events,
        Tab::Devices,
    ] {
        assert_eq!(tab.next().prev(), tab);
        assert_eq!(tab.prev().next(), tab);
    }
    assert_eq!(Tab::Processes.prev(), Tab::Devices);
}

#[test]
fn too_small_terminal_shows_message_and_blank_rows() {
    let m = Model::new();
    let r = render(&m, &View::default(), &frame(39, 20));
    assert_eq!(r.max_scroll, 0);
    assert_eq!(r.lines.len(), 20);
    assert_eq!(r.lines[0].chars().count(), 39);
    assert!(r.lines[0].starts_with("terminal too small (need 40x8)"));
    assert!(r.lines[1..]
        .iter()
        .all(|l| l.trim().is_empty() && l.chars().count() == 39));

    let r = render(&m, &View::default(), &frame(80, MIN_ROWS as u16 - 1));
    assert_eq!(r.lines.len(), MIN_ROWS - 1);
    assert!(r.lines[0].starts_with("terminal too small"));
}

#[test]
fn extremely_narrow_or_empty_terminal_does_not_misrender() {
    let m = Model::new();
    let r = render(&m, &View::default(), &frame(10, 3));
    assert_eq!(r.lines.len(), 3);
    assert_eq!(r.lines[0], "terminal …");
    assert!(render(&m, &View::default(), &frame(0, 0)).lines.is_empty());
    let r = render(&m, &View::default(), &frame(0, 4));
    assert_eq!(r.lines, vec![String::new(); 4]);
}

#[test]
fn minimum_size_renders_full_chrome() {
    let m = Model::new();
    let r = render(
        &m,
        &View::default(),
        &frame(MIN_COLS as u16, MIN_ROWS as u16),
    );
    assert_eq!(r.lines.len(), MIN_ROWS);
    let p = plain(&r.lines);
    assert!(p[0].starts_with(" eyelid-top │ host │ following │") && p[0].ends_with('…'));
    assert!(p[1].starts_with("exec 0 exit 0"));
    assert!(p[2].starts_with(" 1 Processes "));
    assert!(p[MIN_ROWS - 1].starts_with("q quit"));
    for l in &p {
        assert_eq!(l.chars().count(), MIN_COLS);
    }
    // Empty model: header row of the table, blank rows below.
    assert!(p[3].starts_with("    PID"));
    assert!(p[4..MIN_ROWS - 1].iter().all(|l| l.trim().is_empty()));
}

#[test]
fn render_dispatches_on_tab_and_reports_scroll_limit() {
    let mut m = Model::new();
    for i in 0..30 {
        m.apply(exec(100 + i, 1, "w", 10 + u64::from(i)));
    }
    let mut v = View::default();
    let r = render(&m, &v, &frame(100, 14));
    // 14 rows - 4 chrome = 10 body rows, 9 data rows under the header.
    assert_eq!(r.max_scroll, 21);
    assert_eq!(r.lines.len(), 14);
    v.tab = Tab::Events;
    let r = render(&m, &v, &frame(100, 14));
    assert!(body(&r)[0].starts_with("EVENT"));
    v.tab = Tab::Dns;
    let r = render(&m, &v, &frame(100, 14));
    assert!(body(&r)[0].starts_with("TIME UTC"));
}

#[test]
fn scroll_beyond_max_is_clamped_in_render() {
    let mut m = Model::new();
    for i in 0..30 {
        m.apply(exec(100 + i, 1, "w", 10 + u64::from(i)));
    }
    let v = View {
        scroll: [usize::MAX, 0, 0, 0, 0],
        ..View::default()
    };
    let r = render(&m, &v, &frame(100, 14));
    // Newest-first sorting: the oldest process (pid 100) is the last row shown.
    assert!(body(&r)[9].trim_start().starts_with("100"));
}

#[test]
fn compose_positions_every_line() {
    let out = compose(&["ab".to_string(), "cd".to_string()]);
    assert_eq!(
        out,
        "\x1b[H\x1b[1;1Hab\x1b[0m\x1b[K\x1b[2;1Hcd\x1b[0m\x1b[K"
    );
    assert_eq!(compose(&[]), "\x1b[H");
}

#[test]
fn render_table_uses_the_tabs_own_scroll_and_reserves_header_row() {
    let mut t = Table::new(vec![table::Column::flex("X", table::Align::Left)]);
    for i in 0..10 {
        t.add_row(table::TableRow::new(vec![table::TableCell::plain(
            format!("r{i}"),
        )]));
    }
    let mut v = View::default();
    v.scroll[Tab::Dns.index()] = 2;
    let (lines, max) = render_table(&t, &v, Tab::Dns, 4, 6);
    assert_eq!(lines.len(), 4);
    assert_eq!(max, 7);
    assert_eq!(strip(&lines[1]), "r2    ");
    let (lines, _) = render_table(&t, &v, Tab::Events, 4, 6);
    assert_eq!(strip(&lines[1]), "r0    ");
    // body_h of 0 must not underflow.
    let (lines, _) = render_table(&t, &v, Tab::Events, 0, 6);
    assert_eq!(lines.len(), 1);
}

#[test]
fn header_with_and_without_notice() {
    let f = frame(60, 20);
    let h = chrome::render_header(&f, None);
    assert!(h.starts_with(SGR_REVERSE) && h.ends_with(SGR_RESET));
    assert_eq!(
        strip(&h),
        format!("{:<60}", " eyelid-top │ host │ following │ 12.3 ev/s")
    );
    let h = chrome::render_header(&f, Some("exe helper lost"));
    assert!(h.starts_with("\x1b[1;37;41m"));
    assert!(strip(&h).starts_with(" eyelid-top │ WARN: exe helper lost │ host"));
}

#[test]
fn header_truncates_tail_first_and_sanitizes_notice() {
    let f = frame(30, 20);
    let h = strip(&chrome::render_header(
        &f,
        Some("bad\x1b[2J\u{202e}notice that is long"),
    ));
    assert_eq!(h.chars().count(), 30);
    assert!(h.ends_with('…'));
    assert!(h.starts_with(" eyelid-top │ WARN: bad?[2J?"));
    assert!(!h.contains('\x1b'));
}

#[test]
fn counters_line_reflects_model_and_truncates() {
    let mut m = Model::new();
    m.apply(exec(1, 0, "a", 1));
    m.apply(exec(2, 1, "b", 2));
    m.apply(established(2, 1, "1.1.1.1", None, 3));
    m.counters.anomalies = 4;
    let line = chrome::render_counters(&m, 120);
    assert!(line.starts_with(
        "exec 2 exit 0 sock 1 dns 0 enc-dns 0 procs 2 conns 1 reloads 0 anomalies 4 usb 0"
    ));
    assert_eq!(line.chars().count(), 120);
    let short = chrome::render_counters(&m, 12);
    assert_eq!(short, "exec 2 exit…");
}

#[test]
fn tab_bar_highlights_only_active_tab() {
    for (tab, label) in [
        (Tab::Processes, " 1 Processes "),
        (Tab::Connections, " 2 Connections "),
        (Tab::Dns, " 3 DNS "),
        (Tab::Events, " 4 Events "),
        (Tab::Devices, " 5 Devices "),
    ] {
        let bar = chrome::render_tab_bar(tab, 80);
        assert_eq!(bar.matches(SGR_BOLD_REVERSE).count(), 1);
        assert!(bar.contains(&format!("{SGR_BOLD_REVERSE}{label}{SGR_RESET}")));
        assert_eq!(strip(&bar).chars().count(), 80);
    }
    // Narrow: visible text is cut, escapes of the active tab are preserved intact.
    let bar = chrome::render_tab_bar(Tab::Processes, 6);
    assert_eq!(strip(&bar), " 1 Pro");
}

#[test]
fn footer_modes() {
    let mut v = View::default();
    let f = strip(&chrome::render_footer(&v, 100));
    assert!(f.starts_with("q quit  1-5/Tab views"));
    assert!(!f.contains("[filter:"));
    v.filter = "ssh".into();
    assert!(strip(&chrome::render_footer(&v, 140)).contains("p pause  [filter: ssh]"));
    v.editing_filter = true;
    assert_eq!(
        chrome::render_footer(&v, 45),
        "filter: ssh█  (Enter apply, Esc clear)       "
    );
    assert_eq!(chrome::render_footer(&v, 12), "filter: ssh…");
}

#[test]
fn processes_sorted_newest_first_with_fallbacks() {
    let mut m = Model::new();
    m.apply(exec(30, 1, "old", 100));
    m.apply(exec(10, 1, "tie_b", 500));
    m.apply(exec(5, 1, "tie_a", 500));
    let mut e = match exec(40, 1, "hashed", 900) {
        TelemetryRecord::ProcessExec(e) => e,
        _ => unreachable!(),
    };
    e.exe_hash = Some([0xab; 32]);
    e.exe_path = Some("/real/path".into());
    m.apply(TelemetryRecord::ProcessExec(e));
    let r = render(&m, &View::default(), &frame(100, 12));
    let b = body(&r);
    assert!(b[0].starts_with("    PID    PPID"));
    let cols: Vec<Vec<&str>> = b[1..5]
        .iter()
        .map(|l| l.split_whitespace().collect())
        .collect();
    // pid, ppid, uid, age, comm, hash, path
    assert_eq!(
        cols[0],
        ["40", "1", "1000", "1m", "hashed", "abababab", "/real/path"]
    );
    assert_eq!(
        cols[1],
        ["5", "1", "1000", "8m", "tie_a", "-", "/bin/tie_a"]
    );
    assert_eq!(cols[2][0], "10");
    assert_eq!(cols[3][0], "30");
    assert_eq!(cols[3][3], "15m");
}

#[test]
fn processes_filter_matches_path_and_scroll_is_per_tab() {
    let mut m = Model::new();
    for i in 0..5 {
        m.apply(exec(
            100 + i,
            1,
            if i == 3 { "needle" } else { "hay" },
            10 + u64::from(i),
        ));
    }
    let v = View {
        filter: "NEEDLE".into(),
        scroll: [3, 0, 0, 0, 0],
        ..View::default()
    };
    let r = render(&m, &v, &frame(100, 12));
    let b = body(&r);
    assert_eq!(r.max_scroll, 0);
    assert!(b[1].contains("needle") && b[1].trim_start().starts_with("103"));
    assert!(b[2].trim().is_empty());
}

#[test]
fn connections_view_resolves_names_and_remote_domain() {
    let mut m = Model::new();
    m.apply(exec(1, 0, "init", 1));
    m.apply(exec(20, 1, "curl", 2));
    m.apply(exec(30, 77, "orphan", 3));
    m.apply(established(
        20,
        40000,
        "93.184.216.34",
        Some("example.com"),
        900,
    ));
    m.apply(established(30, 40001, "2001:db8::1", None, 990));
    m.apply(established(99, 40002, "8.8.8.8", None, 100));
    let r = render(
        &m,
        &View {
            tab: Tab::Connections,
            ..View::default()
        },
        &frame(200, 12),
    );
    let b = body(&r);
    assert!(b[0].starts_with("    PID COMM"));
    // Newest connection first.
    let c1: Vec<&str> = b[1].split_whitespace().collect();
    assert_eq!(
        &c1[..7],
        [
            "30",
            "orphan",
            "[77]",
            "TCP",
            "10s",
            "10.0.0.1:40001",
            "[2001:db8::1]:443"
        ]
    );
    let c2: Vec<&str> = b[2].split_whitespace().collect();
    assert_eq!(c2[..5], ["20", "curl", "init", "TCP", "1m"]);
    assert_eq!(&c2[6..], ["example.com:443", "(93.184.216.34)"]);
    // Unknown owner: no names, not "-" pid because pid is nonzero.
    let c3: Vec<&str> = b[3].split_whitespace().collect();
    assert_eq!(&c3[..5], ["99", "-", "-", "TCP", "15m"]);
}

#[test]
fn connection_age_never_underflows_when_clock_is_behind() {
    let mut m = Model::new();
    m.apply(established(0, 1, "1.1.1.1", None, 5000));
    let r = render(
        &m,
        &View {
            tab: Tab::Connections,
            ..View::default()
        },
        &frame(120, 12),
    );
    let row: Vec<String> = body(&r)[1].split_whitespace().map(str::to_string).collect();
    assert_eq!(&row[..4], ["-", "-", "-", "TCP"]);
    assert_eq!(row[4], "0s");
}

#[test]
fn events_view_is_newest_first_and_filterable() {
    let mut m = Model::new();
    m.apply(exec(1, 0, "first", 1));
    m.apply(TelemetryRecord::ProcessExit(ProcessExitEvent::new(
        1,
        3,
        2 * SEC,
    )));
    let r = render(
        &m,
        &View {
            tab: Tab::Events,
            ..View::default()
        },
        &frame(120, 12),
    );
    let b = body(&r);
    assert!(b[1].contains("[EXIT]") && b[1].contains("EXIT_CODE: 3"));
    assert!(b[2].contains("[EXEC]") && b[2].contains("first"));
    let r = render(
        &m,
        &View {
            tab: Tab::Events,
            filter: "exec".into(),
            ..View::default()
        },
        &frame(120, 12),
    );
    let b = body(&r);
    assert!(b[1].contains("[EXEC]"));
    assert!(b[2].trim().is_empty());
}

#[test]
fn events_colour_by_record_kind() {
    let mut m = Model::new();
    m.apply(exec(1, 0, "p", 1));
    let r = render(
        &m,
        &View {
            tab: Tab::Events,
            ..View::default()
        },
        &frame(120, 12),
    );
    assert!(r.lines[4].starts_with(FG_CYAN));
}

fn dns_view_lines(m: &Model, rows: u16) -> (Rendered, Vec<String>) {
    let r = render(
        m,
        &View {
            tab: Tab::Dns,
            ..View::default()
        },
        &frame(160, rows),
    );
    let b = body(&r);
    (r, b)
}

#[test]
fn dns_view_splits_into_recent_and_top_domains() {
    let mut m = Model::new();
    m.apply(exec(7, 1, "resolver_client", 1));
    for _ in 0..3 {
        m.apply(TelemetryRecord::DnsQuery(dns(
            "busy.test",
            Some(7),
            None,
            Some(0),
            100,
        )));
    }
    m.apply(TelemetryRecord::DnsQuery(dns(
        "rare.test",
        Some(7),
        Some("explicit"),
        Some(3),
        200,
    )));
    let (r, b) = dns_view_lines(&m, 14);
    // body_h = 10: lower pane 4 rows, upper pane 6 rows.
    assert_eq!(b.len(), 10);
    assert_eq!(r.max_scroll, 0);
    assert!(b[0].starts_with("TIME UTC"));
    // Newest query first; explicit comm wins, NXDOMAIN shown, AAAA type, latency.
    let first: Vec<&str> = b[1].split_whitespace().collect();
    assert_eq!(
        &first[1..],
        [
            "SEEN",
            "NXDOMAIN",
            "7",
            "explicit",
            "10.0.0.53:53",
            "AAAA",
            "250us",
            "rare.test"
        ]
    );
    // Missing comm falls back to the process table.
    assert!(b[2].contains("resolver_client"));
    assert!(b[6].trim_start().starts_with("QUERIES"));
    // Top domains: most queried first.
    assert!(b[7].trim_start().starts_with('3') && b[7].contains("busy.test"));
    assert!(b[8].trim_start().starts_with('1') && b[8].contains("rare.test"));
}

#[test]
fn dns_view_flags_missing_response_truncation_and_malformed() {
    let mut m = Model::new();
    m.apply(TelemetryRecord::DnsQuery(dns(
        "noresp.test",
        None,
        None,
        None,
        10,
    )));
    let mut tc = dns("tc.test", Some(0), None, Some(0), 20);
    tc.truncated = true;
    m.apply(TelemetryRecord::DnsQuery(tc));
    let mut bad = dns("bad.test", Some(99), None, Some(2), 30);
    bad.action = DnsAction::Malformed;
    m.apply(TelemetryRecord::DnsQuery(bad));
    let mut unsol = dns("unsol.test", None, None, Some(0), 40);
    unsol.unsolicited = true;
    m.apply(TelemetryRecord::DnsQuery(unsol));
    let r = render(
        &m,
        &View {
            tab: Tab::Dns,
            ..View::default()
        },
        &frame(160, 20),
    );
    let raw: Vec<String> = r.lines[3..].to_vec();
    let b = plain(&raw);
    // newest first: unsol, bad, tc, noresp
    assert!(b[1].contains("unsol.test") && !b[1].contains("250us"));
    assert!(b[2].contains("MALFORMED") && b[2].contains(" - ") && !b[2].contains("SERVFAIL"));
    assert!(b[2].contains("99"));
    assert!(b[3].contains("NOERROR+TC"));
    assert!(b[4].contains("NO-RESPONSE") && b[4].contains("noresp.test"));
    // Missing response is highlighted in yellow.
    assert!(raw[4].contains(&format!("{FG_YELLOW}NO-RESPONSE")));
    // Pid of zero or None is a dash.
    let cols: Vec<&str> = b[3].split_whitespace().collect();
    assert_eq!(cols[3], "-");
}

#[test]
fn dns_filter_applies_to_both_panes_but_only_upper_scrolls() {
    let mut m = Model::new();
    for i in 0..30 {
        m.apply(TelemetryRecord::DnsQuery(dns(
            &format!("host{i}.test"),
            None,
            None,
            Some(0),
            10 + i,
        )));
    }
    let v = View {
        tab: Tab::Dns,
        scroll: [0, 0, 100, 0, 0],
        ..View::default()
    };
    let r = render(&m, &v, &frame(160, 14));
    // 5 data rows in the upper pane of 30 queries.
    assert_eq!(r.max_scroll, 25);
    let b = body(&r);
    assert!(b[5].contains("host0.test"));
    // Lower pane ignores scroll and starts at the top of the (alphabetical) tie order.
    assert!(b[7].contains("host0.test"));
    let v = View {
        tab: Tab::Dns,
        filter: "host29".into(),
        ..View::default()
    };
    let b = body(&render(&m, &v, &frame(160, 14)));
    assert!(b[1].contains("host29.test"));
    assert!(b[2].trim().is_empty());
    assert!(b[7].contains("host29.test") && b[8].trim().is_empty());
}

#[test]
fn dns_view_in_minimum_body_height_keeps_frame_height() {
    let m = Model::new();
    let (r, b) = dns_view_lines(&m, MIN_ROWS as u16);
    assert_eq!(r.lines.len(), MIN_ROWS);
    assert_eq!(b.len(), MIN_ROWS - CHROME_ROWS);
}

#[test]
fn devices_view_lists_events_and_current_usb_devices_with_hostile_text_neutralized() {
    use eyelid_common::device::attr;
    use eyelid_common::{DeviceAction, DeviceClass, DeviceEvent, DeviceItem};
    use eyelid_logfmt::body::Body;
    use eyelid_logfmt::decoder::{Frame as LogFrame, SealCheck};
    use eyelid_logfmt::reader::Item;

    let mut m = Model::new();
    let item = DeviceItem::new(
        DeviceClass::Usb,
        "046d:c52b:X",
        vec![
            (attr::MANUFACTURER.to_string(), "Evil\x1b[2J".to_string()),
            (attr::PRODUCT.to_string(), "Rx\u{202e}".to_string()),
        ],
    );
    m.ingest(Item::Frame(LogFrame {
        offset: 0,
        seq: 1,
        body: Body::DeviceEvent(DeviceEvent {
            timestamp_ns: 5 * SEC,
            action: DeviceAction::Add,
            class: DeviceClass::Usb,
            devpath: "/devices/usb1/1-2".into(),
            item: Some(item),
        }),
        link: [0; 16],
        seal: SealCheck::NotApplicable,
    }));
    let r = render(
        &m,
        &View {
            tab: Tab::Devices,
            ..View::default()
        },
        &frame(120, 16),
    );
    let all = r.lines.join("\n");
    assert!(!all.contains('\u{202e}'));
    assert!(!all.contains("\x1b[2J"));
    let b = body(&r);
    assert!(b[0].starts_with("TIME UTC"));
    assert!(b[1].contains("add") && b[1].contains("usb") && b[1].contains("046d:c52b:X"));
    assert!(b[1].contains("Evil?[2J Rx?"), "{}", b[1]);
    assert!(b.iter().any(|l| l.starts_with("SINCE UTC")));
    assert!(b.iter().filter(|l| l.contains("046d:c52b:X")).count() == 2);
    assert!(chrome::render_counters(&m, 120).contains("usb 1"));
    let bar = strip(&chrome::render_tab_bar(Tab::Devices, 100));
    assert!(bar.contains(" 5 Devices "));
}
