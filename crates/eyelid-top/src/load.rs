//! Opening the log and building the initial application state.

use crate::app::{Init, Top};
use crate::cli::{Mode, Options};
use crate::ids::Ids;
use crate::jobs::MIB;
use crate::model::{BaselineView, Model};
use eyelid_logfmt::follow::{self, LogSource};
use eyelid_tui::term;
use std::io;
use std::path::Path;

/// Why the program stops: exit status and message.
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

fn fail(code: i32, msg: impl std::fmt::Display) -> Fail {
    Fail {
        code,
        msg: msg.to_string(),
    }
}

fn open_source(path: &str, replay_mb: u64) -> Result<LogSource, Fail> {
    if path == "-" {
        if term::isatty(0) {
            return Err(fail(
                2,
                "stdin is a terminal; pipe a binary eyelid log into it or pass a log path",
            ));
        }
        return LogSource::stdin().map_err(|err| fail(1, format_args!("stdin: {err}")));
    }
    let replay_bytes = replay_mb.saturating_mul(MIB);
    LogSource::open_file(Path::new(path), replay_bytes).map_err(|err| match err.kind() {
        io::ErrorKind::PermissionDenied => fail(
            1,
            format_args!(
                "cannot read {path}: {err}\nhint: add your user to group 'eyelid' (as root: gpasswd -a <user> eyelid), then log in again or run: sg eyelid -c eyelid-top"
            ),
        ),
        io::ErrorKind::NotFound => fail(
            1,
            format_args!("{path} does not exist (is the eyelidd service running?)"),
        ),
        _ => fail(1, format_args!("{path}: {err}")),
    })
}

/// Opens the log, replays the window into a model and builds the application. History
/// buffering starts before the replay so every hardware frame after the cutoff is kept.
pub fn open_top(opts: &Options) -> Result<Top, Fail> {
    let history = opts.history && opts.path != "-";
    let mut model = Model::new();
    if history {
        model.start_history();
    }
    let mut source = open_source(&opts.path, opts.replay_mb)?;
    loop {
        let n = source
            .read_items(follow::READ_CHUNK_MAX, &mut |item, segment| {
                model.ingest_in(item, segment)
            })
            .map_err(|err| fail(1, format_args!("{}: {err}", opts.path)))?;
        if n < follow::READ_CHUNK_MAX {
            break;
        }
    }
    // A pipe delivers in bursts: a headless run must see all of it, so block until EOF.
    if opts.mode != Mode::Interactive {
        while let Some(fd) = source.poll_fd() {
            term::wait_readable(&[fd], -1).map_err(|err| fail(1, format_args!("stdin: {err}")))?;
            source
                .read_items(follow::READ_CHUNK_MAX, &mut |item, segment| {
                    model.ingest_in(item, segment)
                })
                .map_err(|err| fail(1, format_args!("{}: {err}", opts.path)))?;
        }
    }
    Ok(Top::new(Init {
        model,
        source: Some(source),
        baseline: BaselineView::new(&opts.baseline),
        ids: Ids::load_system(),
        history_mb: opts.history_mb,
        history,
    }))
}
