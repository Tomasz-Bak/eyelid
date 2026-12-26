//! The event loop: terminal setup, key/tick/wake dispatch, rendering with diff flushing.
#![forbid(unsafe_code)]

use crate::buffer::Buffer;
use crate::keys::{Key, KeyReader};
use crate::term::{self, Terminal};
use std::io;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

/// What the loop does after a callback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Nothing changed on screen.
    Continue,
    /// Re-render and flush.
    Redraw,
    /// Leave the loop and restore the terminal.
    Quit,
}

/// An application driven by [`run`].
pub trait App {
    fn on_key(&mut self, key: Key) -> Control;

    /// Called every [`tick`](App::tick) interval, and at least that often.
    fn on_tick(&mut self, _now: Instant) -> Control {
        Control::Continue
    }

    /// Descriptors polled for read-readiness (re-queried every loop iteration). A ready
    /// descriptor MUST be drained or closed in [`on_wake`](App::on_wake): polling is level
    /// triggered.
    fn wake_fds(&self) -> Vec<RawFd> {
        Vec::new()
    }

    fn on_wake(&mut self, _fd: RawFd) -> Control {
        Control::Continue
    }

    /// Draws the whole screen into `buf` (blank on entry, sized to the terminal).
    fn render(&mut self, buf: &mut Buffer);

    /// Interval between [`on_tick`](App::on_tick) calls.
    fn tick(&self) -> Duration {
        Duration::from_millis(200)
    }
}

/// Renders `app` once into a buffer of the given size without touching a terminal.
pub fn render_once(app: &mut impl App, cols: u16, rows: u16) -> Buffer {
    let mut buf = Buffer::new(cols, rows);
    app.render(&mut buf);
    buf
}

/// Folds a callback result into (quit, dirty).
fn apply(ctl: Control, quit: &mut bool, dirty: &mut bool) {
    match ctl {
        Control::Continue => {}
        Control::Redraw => *dirty = true,
        Control::Quit => *quit = true,
    }
}

/// Feeds `keys` to the app in order, stopping after the first `Quit`.
fn dispatch_keys(app: &mut impl App, keys: Vec<Key>, quit: &mut bool, dirty: &mut bool) {
    for key in keys {
        apply(app.on_key(key), quit, dirty);
        if *quit {
            return;
        }
    }
}

/// Milliseconds to wait: until `next_tick`, shortened to resolve a held-back ESC.
fn poll_timeout_ms(now: Instant, next_tick: Instant, esc_left: Option<Duration>) -> i32 {
    let mut left = next_tick.saturating_duration_since(now);
    if let Some(esc) = esc_left {
        left = left.min(esc + Duration::from_millis(1));
    }
    // Round up so a tick is never polled for early (a 0 ms spin).
    let ms = left.as_micros().div_ceil(1000);
    ms.min(i32::MAX as u128) as i32
}

/// Runs `app` on the controlling terminal until it quits or a termination signal arrives.
///
/// Opens `/dev/tty`, enters the alternate screen in raw mode, and restores the terminal on
/// every exit path: normal quit, SIGINT/SIGTERM/SIGHUP/SIGQUIT, an I/O error (returned) and
/// a panic (restored by the panic hook before the message is printed, and again by unwinding).
/// SIGWINCH triggers a full redraw. Ctrl-C arrives as [`Key::CtrlC`] (the tty is in raw mode);
/// the app decides what it means.
pub fn run(app: &mut impl App) -> io::Result<()> {
    let mut term = Terminal::open()?;
    let mut reader = KeyReader::default();
    let mut inbuf: Vec<u8> = Vec::new();
    let mut front: Option<Buffer> = None;
    let mut dirty = true;
    let mut quit = false;
    let mut next_tick = Instant::now() + app.tick();

    while !quit {
        if term::quit_requested() {
            break;
        }
        if term::take_resized() {
            front = None;
            dirty = true;
        }

        inbuf.clear();
        match term.read_input(&mut inbuf) {
            Ok(()) => {}
            // The terminal went away (hangup without SIGHUP): leave quietly.
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(err) => return Err(err),
        }
        let keys = reader.feed(&inbuf, Instant::now());
        dispatch_keys(app, keys, &mut quit, &mut dirty);
        if quit {
            break;
        }

        let now = Instant::now();
        if now >= next_tick {
            apply(app.on_tick(now), &mut quit, &mut dirty);
            next_tick = now + app.tick();
            if quit {
                break;
            }
        }

        if dirty {
            let (cols, rows) = term.size();
            let back = render_once(app, cols, rows);
            let out = back.diff(front.as_ref());
            if !out.is_empty() {
                term.write_frame(&out)?;
            }
            front = Some(back);
            dirty = false;
        }

        let fds = app.wake_fds();
        let now = Instant::now();
        let timeout = poll_timeout_ms(now, next_tick, reader.flush_in(now));
        let ready = term.wait(&fds, timeout)?;
        for (fd, _) in fds.iter().zip(&ready.extra).filter(|(_, r)| **r) {
            apply(app.on_wake(*fd), &mut quit, &mut dirty);
            if quit {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
