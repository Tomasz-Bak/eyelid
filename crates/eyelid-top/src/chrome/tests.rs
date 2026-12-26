use super::*;

fn header(h: &Header) -> String {
    let mut buf = Buffer::new(100, 1);
    let area = buf.area();
    render_header(&mut buf, area, h);
    buf.to_plain_lines().remove(0)
}

fn base<'a>(history: &'a HistoryState) -> Header<'a> {
    Header {
        label: "host.elog",
        status: "LIVE",
        rate: 1.25,
        notice: None,
        unseen: [0; 4],
        history,
    }
}

#[test]
fn history_labels() {
    assert_eq!(
        HistoryState::Running { percent: 37 }.label().unwrap(),
        "history 37%"
    );
    assert_eq!(HistoryState::finished(false, false).label(), None);
    assert_eq!(
        HistoryState::finished(true, false).label().unwrap(),
        "history truncated"
    );
    assert_eq!(
        HistoryState::finished(false, true).label().unwrap(),
        "history approximate"
    );
    assert_eq!(
        HistoryState::finished(true, true).label().unwrap(),
        "history truncated, approximate"
    );
    assert_eq!(
        HistoryState::Failed("boom".into()).label().unwrap(),
        "history: boom"
    );
    assert_eq!(HistoryState::Off.label(), None);
}

#[test]
fn header_shows_state_rate_badges_and_history() {
    let h = HistoryState::Running { percent: 5 };
    let mut hd = base(&h);
    hd.unseen = [3, 0, 2, 1];
    hd.rate = 1.5;
    let line = header(&hd);
    assert!(
        line.starts_with(" eyelid-top │ host.elog │ LIVE │ 1.5 ev/s │ unseen"),
        "{line}"
    );
    let (c, hi, l) = (
        line.find("1C").unwrap(),
        line.find("2H").unwrap(),
        line.find("3L").unwrap(),
    );
    assert!(c < hi && hi < l);
    assert!(!line.contains("0M"));
    assert!(line.contains("history 5%"), "{line}");
}

#[test]
fn notice_turns_the_bar_red_and_comes_last() {
    let h = HistoryState::Done;
    let mut hd = base(&h);
    hd.notice = Some("exe helper lost");
    let mut buf = Buffer::new(100, 1);
    let area = buf.area();
    render_header(&mut buf, area, &hd);
    let line = buf.to_plain_lines().remove(0);
    assert!(line.find("WARN: exe helper lost").unwrap() > line.find("LIVE").unwrap());
    assert_eq!(buf.cell(0, 0).unwrap().style.bg, Color::Red);
}

#[test]
fn footer_prefers_the_message() {
    let mut buf = Buffer::new(120, 1);
    let area = buf.area();
    render_footer(
        &mut buf,
        area,
        &Footer {
            hint: "Enter details",
            filter: "ab",
            message: None,
        },
    );
    let line = buf.to_plain_lines().remove(0);
    assert!(
        line.contains("q quit") && line.contains("Enter details") && line.contains("[filter: ab]")
    );
    render_footer(
        &mut buf,
        area,
        &Footer {
            hint: "x",
            filter: "",
            message: Some(("done", false)),
        },
    );
    let line = buf.to_plain_lines().remove(0);
    assert!(line.contains("done") && !line.contains("q quit"));
}

#[test]
fn a_long_notice_never_hides_status_badge_or_history() {
    let h = HistoryState::Running { percent: 37 };
    let mut hd = base(&h);
    hd.unseen = [0, 0, 0, 2];
    let long = "log sealing disabled: no seal key at /etc/eyelid/seal.key (run eyelid-log setup-keys) and more text to overflow";
    hd.notice = Some(long);
    let line = header(&hd);
    for want in ["LIVE", "ev/s", "2C", "history 37%", "WARN: log sealing"] {
        assert!(line.contains(want), "{want}: {line}");
    }
    assert!(
        !line.contains("and more text to overflow"),
        "cut off at the edge: {line}"
    );
}
