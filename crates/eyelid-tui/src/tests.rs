use super::*;
use crate::keys::Key;
use crate::ui::{Tab, View};

fn args(a: &[&str]) -> Result<Cli, UsageError> {
    parse_args(a.iter().map(|s| s.to_string()))
}

fn run(path: &str, replay_mb: u64) -> Result<Cli, UsageError> {
    Ok(Cli::Run {
        path: path.into(),
        replay_mb,
    })
}

#[test]
fn parse_args_path_and_replay() {
    assert_eq!(args(&["/x.elog"]), run("/x.elog", 16));
    assert_eq!(args(&["-"]), run("-", 16));
    assert_eq!(args(&["--replay-mb", "0", "/x"]), run("/x", 0));
    assert_eq!(args(&["/x", "--replay-mb=5"]), run("/x", 5));
    assert_eq!(
        args(&["--replay-mb=1", "--replay-mb", "2", "/x"]),
        run("/x", 2)
    );
}

#[test]
fn parse_args_help_version_win_immediately() {
    assert_eq!(args(&["-h"]), Ok(Cli::Help));
    assert_eq!(args(&["--version"]), Ok(Cli::Version));
    assert_eq!(args(&["/x", "-V", "--bogus"]), Ok(Cli::Version));
}

#[test]
fn parse_args_rejects_bad_input() {
    for bad in [
        &["--replay-mb"][..],
        &["--replay-mb", "abc"],
        &["--replay-mb", "-1"],
        &["--replay-mb="],
        &["--replay-mb=1.5"],
        &["--replay-mb=99999999999999999999999"],
        &["--bogus"],
        &["-x"],
        &["/a", "/b"],
    ] {
        assert_eq!(args(bad), Err(UsageError), "{bad:?}");
    }
}

fn press(v: &mut View, keys: &[Key]) -> bool {
    keys.iter().any(|k| handle_key(v, *k, 10))
}

#[test]
fn quit_keys() {
    assert!(handle_key(&mut View::default(), Key::Char('q'), 5));
    assert!(handle_key(&mut View::default(), Key::CtrlC, 5));
    assert!(!handle_key(&mut View::default(), Key::Char('x'), 5));
}

#[test]
fn tab_switching_keys() {
    let mut v = View::default();
    for (k, t) in [
        ('2', Tab::Connections),
        ('3', Tab::Dns),
        ('4', Tab::Events),
        ('5', Tab::Devices),
        ('1', Tab::Processes),
    ] {
        handle_key(&mut v, Key::Char(k), 5);
        assert_eq!(v.tab, t);
    }
    handle_key(&mut v, Key::BackTab, 5);
    assert_eq!(v.tab, Tab::Devices);
    handle_key(&mut v, Key::Tab, 5);
    assert_eq!(v.tab, Tab::Processes);
}

#[test]
fn scrolling_is_per_tab_and_never_negative() {
    let mut v = View::default();
    press(&mut v, &[Key::Up, Key::Char('k'), Key::PageUp]);
    assert_eq!(v.scroll, [0; 5]);
    press(&mut v, &[Key::Down, Key::Char('j'), Key::Down]);
    assert_eq!(v.scroll[0], 3);
    handle_key(&mut v, Key::PageDown, 10);
    assert_eq!(v.scroll[0], 13);
    handle_key(&mut v, Key::PageUp, 100);
    assert_eq!(v.scroll[0], 0);
    handle_key(&mut v, Key::Char('2'), 10);
    handle_key(&mut v, Key::Down, 10);
    assert_eq!((v.scroll[0], v.scroll[1]), (0, 1));
}

#[test]
fn end_then_down_saturates_and_home_resets() {
    let mut v = View::default();
    handle_key(&mut v, Key::End, 10);
    assert_eq!(v.scroll[0], usize::MAX);
    handle_key(&mut v, Key::Down, 10);
    handle_key(&mut v, Key::PageDown, 10);
    assert_eq!(v.scroll[0], usize::MAX);
    handle_key(&mut v, Key::Char('g'), 10);
    assert_eq!(v.scroll[0], 0);
    handle_key(&mut v, Key::Char('G'), 10);
    assert_eq!(v.scroll[0], usize::MAX);
    handle_key(&mut v, Key::Home, 10);
    assert_eq!(v.scroll[0], 0);
}

#[test]
fn pause_toggles() {
    let mut v = View::default();
    handle_key(&mut v, Key::Char('p'), 5);
    assert!(v.paused);
    handle_key(&mut v, Key::Char('p'), 5);
    assert!(!v.paused);
}

#[test]
fn filter_editing_lifecycle() {
    let mut v = View::default();
    v.scroll[0] = 9;
    handle_key(&mut v, Key::Char('/'), 5);
    assert!(v.editing_filter);
    // While editing, view keys are literal text and do not switch tabs or quit.
    assert!(!press(
        &mut v,
        &[
            Key::Char('q'),
            Key::Char('2'),
            Key::Char('p'),
            Key::Char('/')
        ]
    ));
    assert_eq!(v.filter, "q2p/");
    assert_eq!((v.tab, v.paused), (Tab::Processes, false));
    assert_eq!(v.scroll[0], 0);
    handle_key(&mut v, Key::Backspace, 5);
    assert_eq!(v.filter, "q2p");
    // Navigation keys are ignored in edit mode.
    press(
        &mut v,
        &[Key::Tab, Key::Up, Key::Down, Key::End, Key::PageDown],
    );
    assert_eq!((v.tab, v.scroll[0]), (Tab::Processes, 0));
    handle_key(&mut v, Key::Enter, 5);
    assert!(!v.editing_filter);
    assert_eq!(v.filter, "q2p");
}

#[test]
fn esc_in_edit_clears_filter_and_exits_edit() {
    let mut v = View::default();
    press(&mut v, &[Key::Char('/'), Key::Char('a'), Key::Esc]);
    assert!(v.filter.is_empty() && !v.editing_filter);
}

#[test]
fn esc_outside_edit_clears_active_filter_and_scroll_only() {
    let mut v = View {
        filter: "x".into(),
        ..View::default()
    };
    v.scroll[0] = 4;
    v.scroll[1] = 6;
    handle_key(&mut v, Key::Esc, 5);
    assert!(v.filter.is_empty());
    assert_eq!(v.scroll[0], 0);
    assert_eq!(v.scroll[1], 6);
    // Without a filter Esc leaves scroll alone.
    v.scroll[0] = 3;
    handle_key(&mut v, Key::Esc, 5);
    assert_eq!(v.scroll[0], 3);
}

#[test]
fn ctrl_c_quits_even_while_editing_and_backspace_on_empty_is_safe() {
    let mut v = View::default();
    handle_key(&mut v, Key::Char('/'), 5);
    handle_key(&mut v, Key::Backspace, 5);
    assert!(v.filter.is_empty());
    assert!(handle_key(&mut v, Key::CtrlC, 5));
}

#[test]
fn multibyte_filter_text_backspaces_one_character() {
    let mut v = View::default();
    press(&mut v, &[Key::Char('/'), Key::Char('日'), Key::Char('é')]);
    handle_key(&mut v, Key::Backspace, 5);
    assert_eq!(v.filter, "日");
}

#[test]
fn editing_filter_resets_only_current_tab_scroll() {
    let mut v = View::default();
    handle_key(&mut v, Key::Char('3'), 5);
    v.scroll = [5, 6, 7, 8, 9];
    press(&mut v, &[Key::Char('/'), Key::Char('a')]);
    assert_eq!(v.scroll, [5, 6, 0, 8, 9]);
}
