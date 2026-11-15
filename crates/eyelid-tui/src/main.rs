mod keys;
mod model;
mod source;
mod term;
mod ui;

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// Number of bytes in one mebibyte (1 MiB).
const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Timeout in milliseconds for event polling when idle.
const IDLE_POLL_MS: i32 = 200;
const USAGE: &str = "\
Usage: eyelid-top [--replay-mb N] [PATH|-]
  PATH            NDJSON log to follow (default /var/log/eyelid/eyelidd.ndjson)
  -               read NDJSON from stdin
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
                let val_str = iter.next().ok_or(UsageError)?;
                replay_mb = val_str.parse::<u64>().map_err(|_| UsageError)?;
            }
            arg if arg.starts_with("--replay-mb=") => {
                let val_str = &arg["--replay-mb=".len()..];
                replay_mb = val_str.parse::<u64>().map_err(|_| UsageError)?;
            }
            "-" => {
                if path_arg.is_some() {
                    return Err(UsageError);
                }
                path_arg = Some("-".to_string());
            }
            arg if arg.starts_with('-') => {
                return Err(UsageError);
            }
            other => {
                if path_arg.is_some() {
                    return Err(UsageError);
                }
                path_arg = Some(other.to_string());
            }
        }
    }

    let path = path_arg.unwrap_or_else(|| source::DEFAULT_LOG_PATH.to_string());
    Ok(Cli::Run { path, replay_mb })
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

    let mut source = if path == "-" {
        if unsafe { libc::isatty(0) } == 1 {
            eprintln!("eyelid-top: stdin is a terminal; pipe NDJSON into it or pass a log path");
            std::process::exit(2);
        }
        match source::LogSource::stdin() {
            Ok(s) => s,
            Err(err) => {
                eprintln!("eyelid-top: stdin: {err}");
                std::process::exit(1);
            }
        }
    } else {
        let replay_bytes = replay_mb.saturating_mul(BYTES_PER_MIB);
        match source::LogSource::open_file(Path::new(&path), replay_bytes) {
            Ok(s) => s,
            Err(err) => {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    eprintln!(
                        "eyelid-top: cannot read {}: {}\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-top",
                        path, err
                    );
                } else if err.kind() == io::ErrorKind::NotFound {
                    eprintln!(
                        "eyelid-top: {} does not exist (is the eyelidd service running?)",
                        path
                    );
                } else {
                    eprintln!("eyelid-top: {}: {}", path, err);
                }
                std::process::exit(1);
            }
        }
    };

    let mut model = model::Model::new();
    loop {
        let n = match source.read_lines(source::READ_CHUNK_MAX, &mut |l| model.ingest_line(l)) {
            Ok(n) => n,
            Err(err) => {
                eprintln!("eyelid-top: {}: {}", path, err);
                std::process::exit(1);
            }
        };
        if n < source::READ_CHUNK_MAX {
            break;
        }
    }

    let mut term = match term::Terminal::open() {
        Ok(t) => t,
        Err(err) => {
            eprintln!("eyelid-top: no terminal: {err}");
            std::process::exit(1);
        }
    };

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
            drop(term);
            eprintln!("eyelid-top: input error: {err}");
            std::process::exit(1);
        }
        let decoded_keys = reader.feed(&inbuf, Instant::now());

        let (_, rows) = term.size();
        let page = (rows.saturating_sub(5).max(1)) as usize;

        for key in decoded_keys {
            let cur_idx = view.tab.index();

            if view.editing_filter {
                match key {
                    keys::Key::Char(c) => {
                        view.filter.push(c);
                        view.scroll[cur_idx] = 0;
                    }
                    keys::Key::Backspace => {
                        view.filter.pop();
                        view.scroll[cur_idx] = 0;
                    }
                    keys::Key::Enter => {
                        view.editing_filter = false;
                    }
                    keys::Key::Esc => {
                        view.filter.clear();
                        view.editing_filter = false;
                        view.scroll[cur_idx] = 0;
                    }
                    keys::Key::CtrlC => {
                        quit = true;
                    }
                    _ => {}
                }
            } else {
                match key {
                    keys::Key::Char('q') | keys::Key::CtrlC => {
                        quit = true;
                    }
                    keys::Key::Esc => {
                        if !view.filter.is_empty() {
                            view.filter.clear();
                            view.scroll[cur_idx] = 0;
                        }
                    }
                    keys::Key::Char('/') => {
                        view.editing_filter = true;
                    }
                    keys::Key::Char('1') => {
                        view.tab = ui::Tab::Processes;
                    }
                    keys::Key::Char('2') => {
                        view.tab = ui::Tab::Connections;
                    }
                    keys::Key::Char('3') => {
                        view.tab = ui::Tab::Dns;
                    }
                    keys::Key::Char('4') => {
                        view.tab = ui::Tab::Events;
                    }
                    keys::Key::Tab => {
                        view.tab = view.tab.next();
                    }
                    keys::Key::BackTab => {
                        view.tab = view.tab.prev();
                    }
                    keys::Key::Up | keys::Key::Char('k') => {
                        view.scroll[cur_idx] = view.scroll[cur_idx].saturating_sub(1);
                    }
                    keys::Key::Down | keys::Key::Char('j') => {
                        view.scroll[cur_idx] = view.scroll[cur_idx].saturating_add(1);
                    }
                    keys::Key::PageUp => {
                        view.scroll[cur_idx] = view.scroll[cur_idx].saturating_sub(page);
                    }
                    keys::Key::PageDown => {
                        view.scroll[cur_idx] = view.scroll[cur_idx].saturating_add(page);
                    }
                    keys::Key::Home | keys::Key::Char('g') => {
                        view.scroll[cur_idx] = 0;
                    }
                    keys::Key::End | keys::Key::Char('G') => {
                        view.scroll[cur_idx] = usize::MAX;
                    }
                    keys::Key::Char('p') => {
                        view.paused = !view.paused;
                    }
                    _ => {}
                }
            }
            dirty = true;
        }

        // 3. Quit check
        if quit {
            break;
        }

        // 4. Ingest lines if not paused
        let last_read_was_max = if !view.paused {
            let n = match source.read_lines(source::READ_CHUNK_MAX, &mut |l| model.ingest_line(l)) {
                Ok(n) => n,
                Err(err) => {
                    drop(term);
                    eprintln!("eyelid-top: read error: {err}");
                    std::process::exit(1);
                }
            };
            if n > 0 {
                dirty = true;
            }
            n == source::READ_CHUNK_MAX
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
                drop(term);
                eprintln!("eyelid-top: write error: {err}");
                std::process::exit(1);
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
                drop(term);
                eprintln!("eyelid-top: poll error: {err}");
                std::process::exit(1);
            }
        }
    }

    drop(term);
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_args_cases() {
        assert_eq!(
            parse_args(Vec::<String>::new()),
            Ok(Cli::Run {
                path: source::DEFAULT_LOG_PATH.to_string(),
                replay_mb: 16,
            })
        );
        assert_eq!(
            parse_args(vec!["-".to_string()]),
            Ok(Cli::Run {
                path: "-".to_string(),
                replay_mb: 16,
            })
        );
        assert_eq!(
            parse_args(vec![
                "/x.log".to_string(),
                "--replay-mb".to_string(),
                "0".to_string(),
            ]),
            Ok(Cli::Run {
                path: "/x.log".to_string(),
                replay_mb: 0,
            })
        );
        assert_eq!(
            parse_args(vec!["--replay-mb=5".to_string()]),
            Ok(Cli::Run {
                path: source::DEFAULT_LOG_PATH.to_string(),
                replay_mb: 5,
            })
        );
        assert_eq!(
            parse_args(vec!["--replay-mb".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["--replay-mb".to_string(), "x".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["a".to_string(), "b".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["-".to_string(), "-".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["--bogus".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["-h".to_string(), "--bogus".to_string()]),
            Ok(Cli::Help)
        );
        assert_eq!(
            parse_args(vec!["--bogus".to_string(), "-h".to_string()]),
            Err(UsageError)
        );
        assert_eq!(
            parse_args(vec!["-V".to_string()]),
            Ok(Cli::Version)
        );
    }
}
