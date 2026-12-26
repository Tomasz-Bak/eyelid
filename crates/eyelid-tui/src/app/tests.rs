use super::*;
use crate::style::Style;

#[derive(Default)]
struct Counter {
    keys: Vec<Key>,
    renders: u32,
}

impl App for Counter {
    fn on_key(&mut self, key: Key) -> Control {
        self.keys.push(key);
        match key {
            Key::Char('q') => Control::Quit,
            Key::Char(_) => Control::Redraw,
            _ => Control::Continue,
        }
    }

    fn render(&mut self, buf: &mut Buffer) {
        self.renders += 1;
        let text = format!("keys={}", self.keys.len());
        buf.put_str(0, 0, &text, Style::new(), buf.width());
    }
}

#[test]
fn render_once_draws_into_a_blank_buffer_of_the_requested_size() {
    let mut app = Counter::default();
    app.keys.push(Key::Up);
    let b = render_once(&mut app, 8, 2);
    assert_eq!(b.to_plain_lines(), vec!["keys=1  ", "        "]);
    assert_eq!(app.renders, 1);
    assert_eq!(render_once(&mut app, 0, 0).width(), 0);
}

#[test]
fn dispatch_stops_after_quit_and_tracks_redraws() {
    let mut app = Counter::default();
    let (mut quit, mut dirty) = (false, false);
    dispatch_keys(&mut app, vec![Key::Up, Key::Down], &mut quit, &mut dirty);
    assert!(!quit && !dirty);
    dispatch_keys(
        &mut app,
        vec![Key::Char('a'), Key::Char('q'), Key::Char('z')],
        &mut quit,
        &mut dirty,
    );
    assert!(quit && dirty);
    assert_eq!(app.keys.len(), 4, "keys after Quit must not be delivered");
}

#[test]
fn poll_timeout_waits_for_the_tick_or_a_pending_esc() {
    let now = Instant::now();
    assert_eq!(
        poll_timeout_ms(now, now + Duration::from_millis(200), None),
        200
    );
    assert_eq!(
        poll_timeout_ms(now, now + Duration::from_micros(1500), None),
        2,
        "rounded up"
    );
    assert_eq!(poll_timeout_ms(now, now, None), 0);
    assert_eq!(
        poll_timeout_ms(now + Duration::from_secs(1), now, None),
        0,
        "overdue tick"
    );
    assert_eq!(
        poll_timeout_ms(
            now,
            now + Duration::from_millis(200),
            Some(Duration::from_millis(30))
        ),
        31
    );
    assert_eq!(
        poll_timeout_ms(
            now,
            now + Duration::from_millis(10),
            Some(Duration::from_millis(30))
        ),
        10
    );
}
