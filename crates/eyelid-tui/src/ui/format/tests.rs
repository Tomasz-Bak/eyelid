use super::*;

#[test]
fn sanitize_passes_printable_ascii_and_ui_glyphs() {
    let s = "Hello, World! ~ │█↑↓…µ";
    assert_eq!(sanitize(s), s);
}

#[test]
fn sanitize_neutralises_hostile_characters() {
    // ESC, CSI (C1), NUL, DEL, newline, tab.
    assert_eq!(sanitize("a\x1b[31mb"), "a?[31mb");
    assert_eq!(sanitize("\u{9b}31m"), "?31m");
    assert_eq!(sanitize("\0\x7f\n\t"), "????");
    // Bidi override, zero-width space, combining acute, CJK, emoji.
    assert_eq!(sanitize("\u{202e}x\u{200b}e\u{301}"), "?x?e?");
    assert_eq!(sanitize("日本🙂"), "???");
    // One output char per input char, always.
    let hostile = "é\u{200d}\u{feff}a";
    assert_eq!(sanitize(hostile).chars().count(), hostile.chars().count());
}

#[test]
fn fit_pads_exact_and_truncates_with_ellipsis() {
    assert_eq!(fit("abc", 5), "abc  ");
    assert_eq!(fit("abc", 3), "abc");
    assert_eq!(fit("abcd", 3), "ab…");
    assert_eq!(fit("abcd", 1), "…");
    assert_eq!(fit("abc", 0), "");
    assert_eq!(fit("", 3), "   ");
}

#[test]
fn fit_counts_columns_after_sanitizing() {
    assert_eq!(fit("日本語", 4), "???" .to_string() + " ");
    assert_eq!(fit("日本語日", 3), "??…");
    assert_eq!(fit("a\x1bb", 3), "a?b");
    // Already-full width ending in the ellipsis glyph is not double-cut.
    assert_eq!(fit("ab…", 3), "ab…");
}

#[test]
fn fit_right_aligns_and_truncates() {
    assert_eq!(fit_right("42", 5), "   42");
    assert_eq!(fit_right("12345", 5), "12345");
    assert_eq!(fit_right("123456", 5), "1234…");
    assert_eq!(fit_right("x", 0), "");
    assert_eq!(fit_right("", 2), "  ");
    assert_eq!(fit_right("日", 3), "  ?");
}

fn visible_len(s: &str) -> usize {
    let mut n = 0;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            for d in it.by_ref() {
                if ('@'..='~').contains(&d) && d != '[' {
                    break;
                }
            }
        } else {
            n += 1;
        }
    }
    n
}

#[test]
fn fit_line_ignores_escapes_when_measuring() {
    let s = format!("{FG_GREEN}ab{SGR_RESET}");
    let out = fit_line(&s, 5);
    assert_eq!(out, format!("{FG_GREEN}ab{SGR_RESET}   "));
    assert_eq!(visible_len(&out), 5);
}

#[test]
fn fit_line_truncates_visible_text_but_keeps_trailing_resets() {
    let s = format!("{SGR_BOLD}abcdef{SGR_RESET}");
    let out = fit_line(&s, 3);
    assert_eq!(out, format!("{SGR_BOLD}abc{SGR_RESET}"));
    assert_eq!(fit_line("abc", 0), "");
    assert_eq!(fit_line("", 2), "  ");
}

#[test]
fn fit_line_handles_bare_and_unterminated_escapes() {
    // A lone ESC not followed by '[' is copied and does not count as a column.
    assert_eq!(fit_line("a\x1bb", 4), "a\x1bb  ");
    // An unterminated CSI swallows the rest without panicking.
    assert_eq!(fit_line("a\x1b[12", 3), "a\x1b[12  ");
}

#[test]
fn format_age_unit_boundaries() {
    let s = NANOS_PER_SEC;
    assert_eq!(format_age(0), "0s");
    assert_eq!(format_age(999_999_999), "0s");
    assert_eq!(format_age(59 * s), "59s");
    assert_eq!(format_age(60 * s), "1m");
    assert_eq!(format_age(3599 * s), "59m");
    assert_eq!(format_age(3600 * s), "1h");
    assert_eq!(format_age(86_399 * s), "23h");
    assert_eq!(format_age(86_400 * s), "1d");
    assert_eq!(format_age(10 * 86_400 * s + 5), "10d");
    assert_eq!(format_age(u64::MAX), format!("{}d", u64::MAX / s / 86_400));
}

#[test]
fn dns_action_colors_differ() {
    assert_eq!(dns_action_color(DnsAction::Observed), FG_GREEN);
    assert_eq!(dns_action_color(DnsAction::Malformed), FG_MAGENTA);
}
