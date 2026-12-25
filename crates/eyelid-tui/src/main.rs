mod keys;
mod model;
mod term;
mod ui;

use eyelid_logfmt::follow;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// Number of bytes in one mebibyte (1 MiB).
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Timeout in milliseconds for event polling when idle.
const IDLE_POLL_MS: i32 = 200;
const USAGE: &str = "\
Usage: eyelid-top [--replay-mb N] [PATH|-]
  PATH            binary eyelid log to follow (default /var/log/eyelid/current.elog)
  -               read a binary eyelid log from stdin
  --replay-mb N   replay at most N MiB of existing log at startup (default 16, 0 = start at end)
  -h, --help      show this help
  -V, --version   show version";

#[derive(Debug, PartialEq, Eq)]
enum Cli {
    Run { path: String, replay_mb: u64 },
    Help,
    Version,
}

#[derive(Debug, PartialEq, Eq)]
struct UsageError;

fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Cli, UsageError> {
    let mut path_arg: Option<String> = None;
    let mut replay_mb: u64 = 16;
    let mut iter = args.into_iter();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Cli::Help),
            "-V" | "--version" => return Ok(Cli::Version),
            "--replay-mb" => {
                replay_mb = iter
                    .next()
                    .ok_or(UsageError)?
                    .parse()
                    .map_err(|_| UsageError)?;
            }
            arg if arg.starts_with("--replay-mb=") => {
                replay_mb = arg["--replay-mb=".len()..]
                    .parse()
                    .map_err(|_| UsageError)?;
            }
            arg if arg.starts_with('-') && arg != "-" => return Err(UsageError),
            path => {
                if path_arg.replace(path.to_string()).is_some() {
                    return Err(UsageError);
                }
            }
        }
    }

    let path = path_arg.unwrap_or_else(follow::default_log_path);
    Ok(Cli::Run { path, replay_mb })
}

/// Exits with status 1 after printing `eyelid-top: <msg>`.
fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("eyelid-top: {msg}");
    std::process::exit(1);
}

/// Like [`die`], but restores the terminal first (`exit` skips destructors).
fn die_in_ui(term: term::Terminal, msg: impl std::fmt::Display) -> ! {
    drop(term);
    die(msg)
}

fn open_source(path: &str, replay_mb: u64) -> follow::LogSource {
    if path == "-" {
        if unsafe { libc::isatty(0) } == 1 {
            eprintln!("eyelid-top: stdin is a terminal; pipe a binary eyelid log into it or pass a log path");
            std::process::exit(2);
        }
        return follow::LogSource::stdin().unwrap_or_else(|err| die(format_args!("stdin: {err}")));
    }
    let replay_bytes = replay_mb.saturating_mul(BYTES_PER_MIB);
    follow::LogSource::open_file(Path::new(path), replay_bytes).unwrap_or_else(|err| match err.kind() {
        io::ErrorKind::PermissionDenied => die(format_args!(
            "cannot read {path}: {err}\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-top"
        )),
        io::ErrorKind::NotFound => die(format_args!(
            "{path} does not exist (is the eyelidd service running?)"
        )),
        _ => die(format_args!("{path}: {err}")),
    })
}

/// Applies one key press to `view`; returns true when the user asked to quit.
fn handle_key(view: &mut ui::View, key: keys::Key, page: usize) -> bool {
    use keys::Key;
    let cur = view.tab.index();
    if view.editing_filter {
        match key {
            Key::Char(c) => {
                view.filter.push(c);
                view.scroll[cur] = 0;
            }
            Key::Backspace => {
                view.filter.pop();
                view.scroll[cur] = 0;
            }
            Key::Enter => view.editing_filter = false,
            Key::Esc => {
                view.filter.clear();
                view.editing_filter = false;
                view.scroll[cur] = 0;
            }
            Key::CtrlC => return true,
            _ => {}
        }
        return false;
    }
    match key {
        Key::Char('q') | Key::CtrlC => return true,
        Key::Esc => {
            if !view.filter.is_empty() {
                view.filter.clear();
                view.scroll[cur] = 0;
            }
        }
        Key::Char('/') => view.editing_filter = true,
        Key::Char('1') => view.tab = ui::Tab::Processes,
        Key::Char('2') => view.tab = ui::Tab::Connections,
        Key::Char('3') => view.tab = ui::Tab::Dns,
        Key::Char('4') => view.tab = ui::Tab::Events,
        Key::Char('5') => view.tab = ui::Tab::Devices,
        Key::Tab => view.tab = view.tab.next(),
        Key::BackTab => view.tab = view.tab.prev(),
        Key::Up | Key::Char('k') => view.scroll[cur] = view.scroll[cur].saturating_sub(1),
        Key::Down | Key::Char('j') => view.scroll[cur] = view.scroll[cur].saturating_add(1),
        Key::PageUp => view.scroll[cur] = view.scroll[cur].saturating_sub(page),
        Key::PageDown => view.scroll[cur] = view.scroll[cur].saturating_add(page),
        Key::Home | Key::Char('g') => view.scroll[cur] = 0,
        Key::End | Key::Char('G') => view.scroll[cur] = usize::MAX,
        Key::Char('p') => view.paused = !view.paused,
        _ => {}
    }
    false
}

fn main() {
    let (path, replay_mb) = match parse_args(std::env::args().skip(1)) {
        Ok(Cli::Run { path, replay_mb }) => (path, replay_mb),
        Ok(Cli::Help) => {
            println!("{USAGE}");
            std::process::exit(0);
        }
        Ok(Cli::Version) => {
            println!("eyelid-top {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Err(UsageError) => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };

    let mut source = open_source(&path, replay_mb);

    let mut model = model::Model::new();
    loop {
        let n = match source.read_items(follow::READ_CHUNK_MAX, &mut |item| model.ingest(item)) {
            Ok(n) => n,
            Err(err) => die(format_args!("{path}: {err}")),
        };
        if n < follow::READ_CHUNK_MAX {
            break;
        }
    }

    let mut term =
        term::Terminal::open().unwrap_or_else(|err| die(format_args!("no terminal: {err}")));

    let mut view = ui::View::default();
    let mut dirty = true;
    let mut quit = false;
    let mut inbuf: Vec<u8> = Vec::new();
    let mut reader = keys::KeyReader::default();
    let mut rate_at = Instant::now();
    let mut rate_total = model.total_events();
    let mut rate = 0.0;

    loop {
        // 1. Signal checks
        if term::quit_requested() {
            break;
        }
        if term::take_resized() {
            dirty = true;
        }

        // 2. Read terminal input; a trailing partial escape sequence stays buffered in `reader`
        inbuf.clear();
        if let Err(err) = term.read_input(&mut inbuf) {
            die_in_ui(term, format_args!("input error: {err}"));
        }
        let decoded_keys = reader.feed(&inbuf, Instant::now());

        let (_, rows) = term.size();
        let page = (rows.saturating_sub(5).max(1)) as usize;

        for key in decoded_keys {
            quit |= handle_key(&mut view, key, page);
            dirty = true;
        }

        // 3. Quit check
        if quit {
            break;
        }

        // 4. Ingest lines if not paused
        let last_read_was_max = if !view.paused {
            let n = match source.read_items(follow::READ_CHUNK_MAX, &mut |item| model.ingest(item))
            {
                Ok(n) => n,
                Err(err) => die_in_ui(term, format_args!("read error: {err}")),
            };
            if n > 0 {
                dirty = true;
            }
            n == follow::READ_CHUNK_MAX
        } else {
            false
        };

        // 5. Rate computation
        let elapsed = rate_at.elapsed();
        if elapsed >= Duration::from_secs(1) {
            let total = model.total_events();
            let elapsed_secs = elapsed.as_secs_f64();
            rate = total.saturating_sub(rate_total) as f64 / elapsed_secs;
            rate_at = Instant::now();
            rate_total = total;
            dirty = true;
        }

        // 6. Draw if dirty
        if dirty {
            let (cols, rows) = term.size();
            let status = if view.paused {
                "PAUSED"
            } else if source.is_ended() {
                "ENDED"
            } else {
                "LIVE"
            };
            let now_ns = eyelid_common::util::now_epoch_ns();
            let frame = ui::Frame {
                label: source.label(),
                status,
                rate,
                now_ns,
                cols,
                rows,
            };
            let r = ui::render(&model, &view, &frame);
            let cur_idx = view.tab.index();
            view.scroll[cur_idx] = view.scroll[cur_idx].min(r.max_scroll);
            let frame_str = ui::compose(&r.lines);
            if let Err(err) = term.write_frame(&frame_str) {
                die_in_ui(term, format_args!("write error: {err}"));
            }
            dirty = false;
        }

        // 7. Wait with libc::poll
        let mut poll_fds = [
            libc::pollfd {
                fd: term.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: -1,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let mut nfds = 1;
        if !view.paused {
            if let Some(s_fd) = source.poll_fd() {
                poll_fds[1].fd = s_fd;
                nfds = 2;
            }
        }
        let mut timeout = if last_read_was_max { 0 } else { IDLE_POLL_MS };
        if let Some(left) = reader.flush_in(Instant::now()) {
            // Wake in time to resolve a held-back ESC as a key press.
            timeout = timeout.min(left.as_millis() as i32 + 1);
        }
        let res = unsafe { libc::poll(poll_fds.as_mut_ptr(), nfds, timeout) };
        if res < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                die_in_ui(term, format_args!("poll error: {err}"));
            }
        }
    }

    drop(term);
    std::process::exit(0);
}

#[cfg(test)]
mod tests;
