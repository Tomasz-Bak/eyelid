//! Diagnostic lines on stderr with a journald priority when stderr is the journal.
//!
//! Under systemd, stderr of a service is a stream socket to journald, announced in
//! `JOURNAL_STREAM` as `<device>:<inode>`. Lines starting with `<N>` (syslog level) are then
//! stored with that priority, so `journalctl -p warning` works. Anywhere else (OpenRC piping
//! into `logger`, a terminal) the prefix would be noise, so lines are written unchanged.
//!
//! Use the [`error!`](crate::error), [`warn!`](crate::warn) and [`info!`](crate::info) macros
//! instead of `eprintln!` for daemon diagnostics.

use std::fmt;
use std::io::{self, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::LazyLock;

/// Priority of a diagnostic line (syslog levels).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// `LOG_CRIT` (2).
    Critical,
    /// `LOG_ERR` (3).
    Error,
    /// `LOG_WARNING` (4).
    Warning,
    /// `LOG_INFO` (6).
    Info,
}

impl Level {
    /// Syslog level number used in the `<N>` prefix.
    pub fn syslog(self) -> u8 {
        match self {
            Level::Critical => 2,
            Level::Error => 3,
            Level::Warning => 4,
            Level::Info => 6,
        }
    }
}

/// Whether stderr is the journal stream named by `JOURNAL_STREAM` (checked once per process).
static STDERR_IS_JOURNAL: LazyLock<bool> = LazyLock::new(|| {
    let Some(stream) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let Some((dev, ino)) = stream.to_str().and_then(parse_journal_stream) else {
        return false;
    };
    let Ok(fd) = io::stderr().as_fd().try_clone_to_owned() else {
        return false;
    };
    std::fs::File::from(fd)
        .metadata()
        .is_ok_and(|m| m.dev() == dev && m.ino() == ino)
});

/// Parses `JOURNAL_STREAM` (`<device>:<inode>`, both decimal).
fn parse_journal_stream(s: &str) -> Option<(u64, u64)> {
    let (dev, ino) = s.split_once(':')?;
    Some((dev.parse().ok()?, ino.parse().ok()?))
}

/// Renders `msg` for stderr: every line prefixed with `<N>` when `journal`, else unchanged.
/// Always ends with exactly one newline.
pub fn render(level: Level, journal: bool, msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 4);
    for line in msg.split('\n') {
        if journal {
            out.push('<');
            out.push(char::from(b'0' + level.syslog()));
            out.push('>');
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Writes one diagnostic message to stderr (see the module docs). Errors writing to stderr are
/// ignored, as with `eprintln!` failing being of no use to report.
pub fn emit(level: Level, args: fmt::Arguments<'_>) {
    let msg = fmt::format(args);
    let _ = io::stderr()
        .lock()
        .write_all(render(level, *STDERR_IS_JOURNAL, &msg).as_bytes());
}

/// Writes an error line to stderr (`<3>` under journald).
#[macro_export]
macro_rules! error {
    ($($arg:tt)*) => { $crate::journal::emit($crate::journal::Level::Error, format_args!($($arg)*)) };
}

/// Writes a warning line to stderr (`<4>` under journald).
#[macro_export]
macro_rules! warn {
    ($($arg:tt)*) => { $crate::journal::emit($crate::journal::Level::Warning, format_args!($($arg)*)) };
}

/// Writes an informational line to stderr (`<6>` under journald).
#[macro_export]
macro_rules! info {
    ($($arg:tt)*) => { $crate::journal::emit($crate::journal::Level::Info, format_args!($($arg)*)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_carry_the_priority_on_every_line() {
        assert_eq!(render(Level::Error, true, "a\nb"), "<3>a\n<3>b\n");
        assert_eq!(render(Level::Warning, true, "w"), "<4>w\n");
        assert_eq!(render(Level::Info, true, ""), "<6>\n");
        assert_eq!(render(Level::Critical, true, "c"), "<2>c\n");
    }

    #[test]
    fn non_journal_lines_are_unchanged() {
        assert_eq!(
            render(Level::Error, false, "Error: x\n  detail"),
            "Error: x\n  detail\n"
        );
    }

    #[test]
    fn journal_stream_parsing() {
        assert_eq!(parse_journal_stream("8:12345"), Some((8, 12345)));
        assert_eq!(parse_journal_stream("8:"), None);
        assert_eq!(parse_journal_stream("x:1"), None);
        assert_eq!(parse_journal_stream("812345"), None);
    }
}
