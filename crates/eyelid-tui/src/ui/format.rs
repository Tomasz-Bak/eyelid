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
        DnsAction::Observed => FG_GREEN,
        DnsAction::Listed => FG_RED,
        DnsAction::Malformed => FG_MAGENTA,
    }
}

/// Glyphs the UI itself draws, plus the micro sign of the `µs` latencies in event lines.
/// All are single-column and carry no terminal meaning.
const UI_GLYPHS: [char; 6] = ['│', '█', '↑', '↓', '…', 'µ'];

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

/// Sanitizes `s` and cuts it to `width` columns with a trailing '…'; returns the text and
/// the number of padding columns still needed (0 when it was cut). `None` for zero width.
fn truncated(s: &str, width: usize) -> Option<(String, usize)> {
    if width == 0 {
        return None;
    }
    let mut out = sanitize(s);
    let count = out.chars().count();
    if count > width {
        out = out.chars().take(width - 1).collect();
        out.push('…');
        Some((out, 0))
    } else {
        Some((out, width - count))
    }
}

/// Truncates string to `width` with an ellipsis ('…') or pads trailing spaces to reach `width`.
pub fn fit(s: &str, width: usize) -> String {
    let Some((mut out, pad)) = truncated(s, width) else {
        return String::new();
    };
    out.extend(std::iter::repeat_n(' ', pad));
    out
}

/// Right-aligns string in a field of `width` columns. Truncates with ('…') if too long,
/// or pads leading spaces to reach `width`.
pub fn fit_right(s: &str, width: usize) -> String {
    let Some((text, pad)) = truncated(s, width) else {
        return String::new();
    };
    let mut out = String::with_capacity(pad + text.len());
    out.extend(std::iter::repeat_n(' ', pad));
    out.push_str(&text);
    out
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
