//! Line helpers for the flat TOML subset Eyelid's configuration files use (`key = value` under
//! `[section]` headers): shared by `eyelid.toml`, `rules.toml` and `notify.toml`.

/// Cuts a `#` comment off `s`, ignoring `#` inside single- or double-quoted strings.
pub fn strip_inline_comment(s: &str) -> &str {
    let mut in_quote = false;
    let mut quote_char = ' ';
    for (i, c) in s.char_indices() {
        if c == '"' || c == '\'' {
            if !in_quote {
                in_quote = true;
                quote_char = c;
            } else if c == quote_char {
                in_quote = false;
            }
        } else if c == '#' && !in_quote {
            return &s[..i];
        }
    }
    s
}

/// Trims `s` and removes one pair of matching surrounding quotes.
pub fn unquote(s: &str) -> &str {
    let s = s.trim();
    if ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
        && s.len() >= 2
    {
        return &s[1..s.len() - 1];
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_outside_quotes_are_cut_and_quotes_removed() {
        assert_eq!(strip_inline_comment("a = \"x # y\" # z"), "a = \"x # y\" ");
        assert_eq!(strip_inline_comment("# all"), "");
        assert_eq!(unquote(" \"v\" "), "v");
        assert_eq!(unquote("'v'"), "v");
        assert_eq!(unquote("\""), "\"");
        assert_eq!(unquote("bare"), "bare");
    }
}
