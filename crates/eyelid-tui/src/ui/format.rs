//! String formatting helpers and ANSI stripping for eyelid-tui.

use eyelid_common::DnsAction;
use eyelid_common::util::NANOS_PER_SEC;

/// ANSI Select Graphic Rendition (SGR) reset sequence.
pub const SGR_RESET: &str = "\x1b[0m";
/// ANSI SGR bold sequence.
pub const SGR_BOLD: &str = "\x1b[1m";
/// ANSI SGR reverse video sequence.
pub const SGR_REVERSE: &str = "\x1b[7m";
/// ANSI SGR bold reverse video sequence.
pub const SGR_BOLD_REVERSE: &str = "\x1b[1;7m";
/// ANSI foreground red sequence.
pub const FG_RED: &str = "\x1b[31m";
/// ANSI foreground green sequence.
pub const FG_GREEN: &str = "\x1b[32m";
/// ANSI foreground yellow sequence.
pub const FG_YELLOW: &str = "\x1b[33m";
/// ANSI foreground magenta sequence.
pub const FG_MAGENTA: &str = "\x1b[35m";
/// ANSI foreground cyan sequence.
pub const FG_CYAN: &str = "\x1b[36m";
/// ANSI foreground gray sequence.
pub const FG_GRAY: &str = "\x1b[90m";

/// Number of seconds in one minute.
const SECS_PER_MIN: u64 = 60;
/// Number of seconds in one hour.
const SECS_PER_HOUR: u64 = 3600;
/// Number of seconds in one day.
const SECS_PER_DAY: u64 = 86400;

/// Returns the ANSI foreground color sequence for a DNS action.
pub fn dns_action_color(a: DnsAction) -> &'static str {
    match a {
        DnsAction::Allowed => FG_GREEN,
        DnsAction::BlockedNxDomain => FG_RED,
        DnsAction::BlockedSinkhole => FG_YELLOW,
        DnsAction::Malformed => FG_MAGENTA,
        DnsAction::Overloaded => FG_RED,
    }
}

/// Glyphs the UI itself draws. All are single-column and carry no terminal meaning.
const UI_GLYPHS: [char; 5] = ['│', '█', '↑', '↓', '…'];

/// Makes untrusted text safe to print and exactly one terminal column per `char`.
///
/// Printable ASCII and the UI's own glyphs pass through. Everything else becomes '?':
/// ASCII and C1 control characters (U+0080..=U+009F, e.g. U+009B CSI), bidi overrides,
/// zero-width and combining marks, and wide (CJK, emoji) or otherwise non-ASCII characters.
/// That keeps column math (`chars().count()`) exact and blocks terminal-escape and
/// right-to-left spoofing through process names, paths and filters.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' || UI_GLYPHS.contains(&c) { c } else { '?' })
        .collect()
}

/// Truncates string to `width` with an ellipsis ('…') or pads trailing spaces to reach `width`.
pub fn fit(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let sanitized = sanitize(s);
    let count = sanitized.chars().count();
    if count > width {
        let mut out: String = sanitized.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        let mut out = sanitized;
        for _ in 0..(width - count) {
            out.push(' ');
        }
        out
    }
}

/// Right-aligns string in a field of `width` columns. Truncates with ('…') if too long,
/// or pads leading spaces to reach `width`.
pub fn fit_right(s: &str, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let sanitized = sanitize(s);
    let count = sanitized.chars().count();
    if count > width {
        let mut out: String = sanitized.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        let mut out = String::with_capacity(width);
        for _ in 0..(width - count) {
            out.push(' ');
        }
        out.push_str(&sanitized);
        out
    }
}

/// Formats a line to exact `cols` visible width, preserving ANSI escape sequences
/// without counting them towards visible length. Truncates visible characters past `cols`
/// and pads trailing spaces to reach `cols`.
pub fn fit_line(s: &str, cols: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut visible = 0;
    let mut chars = s.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\x1b' {
            out.push(c);
            if let Some(&'[') = chars.peek() {
                out.push(chars.next().unwrap());
                while let Some(&next_c) = chars.peek() {
                    out.push(chars.next().unwrap());
                    if (0x40..=0x7e).contains(&(next_c as u32)) {
                        break;
                    }
                }
            }
        } else if visible < cols {
            out.push(c);
            visible += 1;
        }
    }

    while visible < cols {
        out.push(' ');
        visible += 1;
    }

    out
}

/// Formats an elapsed duration in nanoseconds into human-friendly units:
/// `<60s` -> `"Xs"`, `<3600s` -> `"Xm"`, `<86400s` -> `"Xh"`, else `"Xd"`.
pub fn format_age(age_ns: u64) -> String {
    let s = age_ns / NANOS_PER_SEC;
    if s < SECS_PER_MIN {
        format!("{s}s")
    } else if s < SECS_PER_HOUR {
        format!("{}m", s / SECS_PER_MIN)
    } else if s < SECS_PER_DAY {
        format!("{}h", s / SECS_PER_HOUR)
    } else {
        format!("{}d", s / SECS_PER_DAY)
    }
}

/// Strips raw ANSI escape sequences (`\x1b[...`) from the input string.
#[cfg(test)]
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if let Some(&'[') = chars.peek() {
                chars.next();
                while let Some(&next_c) = chars.peek() {
                    chars.next();
                    if (0x40..=0x7e).contains(&(next_c as u32)) {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize() {
        assert_eq!(sanitize("hello\x00world\n\t"), "hello?world??");
        assert_eq!(sanitize("clean text 123"), "clean text 123");
        assert_eq!(sanitize("\x7fdelete"), "?delete");
    }

    #[test]
    fn test_sanitize_neutralizes_c1_bidi_wide_and_zero_width() {
        // C1 CSI would act as an escape introducer in some terminals.
        assert_eq!(sanitize("\u{9b}2J"), "?2J");
        assert_eq!(sanitize("a\u{202e}b"), "a?b"); // right-to-left override
        assert_eq!(sanitize("a\u{200b}b"), "a?b"); // zero-width space
        assert_eq!(sanitize("e\u{301}"), "e?"); // combining acute
        assert_eq!(sanitize("日本"), "??");
        assert_eq!(sanitize("🦀"), "?");
    }

    #[test]
    fn test_sanitize_keeps_ui_glyphs() {
        assert_eq!(sanitize("a │ b █ ↑↓ …"), "a │ b █ ↑↓ …");
    }

    #[test]
    fn test_fit_keeps_columns_exact_for_wide_input() {
        assert_eq!(fit("日本語", 6), "???   ");
        assert_eq!(fit_right("日本", 4), "  ??");
        assert_eq!(fit("🦀🦀🦀🦀", 3), "??…");
    }

    #[test]
    fn test_fit() {
        assert_eq!(fit("hello", 10), "hello     ");
        assert_eq!(fit("hello", 5), "hello");
        assert_eq!(fit("hello world", 5), "hell…");
        assert_eq!(fit("hello", 0), "");
    }

    #[test]
    fn test_fit_right() {
        assert_eq!(fit_right("42", 5), "   42");
        assert_eq!(fit_right("42", 2), "42");
        assert_eq!(fit_right("12345", 3), "12…");
        assert_eq!(fit_right("42", 0), "");
    }

    #[test]
    fn test_fit_line() {
        let styled = "\x1b[1mbold\x1b[0m";
        let fitted = fit_line(styled, 10);
        assert_eq!(strip_ansi(&fitted), "bold      ");
        assert_eq!(strip_ansi(&fitted).chars().count(), 10);
        assert!(fitted.contains("\x1b[1m"));
        assert!(fitted.contains("\x1b[0m"));

        let long = "1234567890abcdef";
        let truncated = fit_line(long, 5);
        assert_eq!(truncated, "12345");
    }

    #[test]
    fn test_format_age() {
        assert_eq!(format_age(0), "0s");
        assert_eq!(format_age(59 * 1_000_000_000), "59s");
        assert_eq!(format_age(60 * 1_000_000_000), "1m");
        assert_eq!(format_age(3599 * 1_000_000_000), "59m");
        assert_eq!(format_age(3600 * 1_000_000_000), "1h");
        assert_eq!(format_age(86_399 * 1_000_000_000), "23h");
        assert_eq!(format_age(86_400 * 1_000_000_000), "1d");
    }

    #[test]
    fn test_strip_ansi() {
        assert_eq!(
            strip_ansi("\x1b[1;32mSUCCESS\x1b[0m normal"),
            "SUCCESS normal"
        );
        assert_eq!(strip_ansi("no escape codes"), "no escape codes");
    }
}
