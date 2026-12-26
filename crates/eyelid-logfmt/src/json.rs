//! Strict RFC 8259 JSON parser (no dependencies) used to check the notification JSON the
//! eyelid tools emit. Stricter than the RFC requires in two ways: duplicate object keys and
//! nesting deeper than [`MAX_DEPTH`] are errors.

use std::collections::HashSet;
use std::fmt;

/// Objects with more members than this check duplicate keys through a hash set.
const LINEAR_KEY_CHECK: usize = 16;

/// Maximum nesting depth of arrays and objects.
pub const MAX_DEPTH: usize = 64;

/// A parsed JSON value. Objects keep their key order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    /// The validated number literal, as written.
    Number(String),
    String(String),
    Array(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    /// The member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The text of a string value.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The value of a non-negative integer literal that fits in `u64` (no fraction/exponent).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(n) if n.bytes().all(|b| b.is_ascii_digit()) => n.parse().ok(),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// A syntax error and the byte offset where it was detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.message, self.offset)
    }
}

impl std::error::Error for JsonError {}

/// Parses exactly one JSON value surrounded by optional whitespace.
pub fn parse(input: &str) -> Result<Value, JsonError> {
    let mut p = Parser {
        s: input.as_bytes(),
        pos: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.s.len() {
        return Err(p.err("trailing data after the value"));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn err(&self, message: &str) -> JsonError {
        JsonError {
            offset: self.pos,
            message: message.to_owned(),
        }
    }

    fn ws(&mut self) {
        while matches!(self.s.get(self.pos), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn literal(&mut self, word: &str, v: Value) -> Result<Value, JsonError> {
        if self.s[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        match self.peek() {
            None => Err(self.err("unexpected end of input")),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'"') => self.string().map(Value::String),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth >= MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.ws();
            items.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth >= MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        self.pos += 1;
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected a string key"));
            }
            let key_at = self.pos;
            let key = self.string()?;
            let duplicate = if members.len() < LINEAR_KEY_CHECK {
                members.iter().any(|(k, _)| *k == key)
            } else {
                if seen.is_empty() {
                    seen.extend(members.iter().map(|(k, _)| k.clone()));
                }
                !seen.insert(key.clone())
            };
            if duplicate {
                return Err(JsonError {
                    offset: key_at,
                    message: format!("duplicate object key {key:?}"),
                });
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.pos += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            members.push((key, v));
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(members));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.err("expected a digit")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return Err(self.err("expected digits after '.'"));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return Err(self.err("expected digits in exponent"));
            }
        }
        // The input is a &str and the literal is ASCII, so this slice is valid UTF-8.
        let lit = std::str::from_utf8(&self.s[start..self.pos]).unwrap_or_default();
        Ok(Value::Number(lit.to_owned()))
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let mut v = 0u32;
        for _ in 0..4 {
            let d = match self.peek() {
                Some(b @ b'0'..=b'9') => b - b'0',
                Some(b @ b'a'..=b'f') => b - b'a' + 10,
                Some(b @ b'A'..=b'F') => b - b'A' + 10,
                _ => return Err(self.err("expected four hex digits")),
            };
            v = v * 16 + u32::from(d);
            self.pos += 1;
        }
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            // Copy the run of plain bytes in one go; the input is valid UTF-8 and the run
            // ends at an ASCII byte, so it lies on char boundaries.
            let run = self.pos;
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[run..self.pos]).unwrap_or_default());
            match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = match self.peek() {
                        Some(b'"') => '"',
                        Some(b'\\') => '\\',
                        Some(b'/') => '/',
                        Some(b'b') => '\u{8}',
                        Some(b'f') => '\u{c}',
                        Some(b'n') => '\n',
                        Some(b'r') => '\r',
                        Some(b't') => '\t',
                        Some(b'u') => {
                            self.pos += 1;
                            let c = self.unicode_escape()?;
                            out.push(c);
                            continue;
                        }
                        _ => return Err(self.err("invalid escape")),
                    };
                    self.pos += 1;
                    out.push(c);
                }
                Some(_) => return Err(self.err("control character in string")),
            }
        }
    }

    /// After `\u`: one escape, combining a surrogate pair.
    fn unicode_escape(&mut self) -> Result<char, JsonError> {
        let at = self.pos;
        let hi = self.hex4()?;
        match hi {
            0xD800..=0xDBFF => {
                if !self.s[self.pos..].starts_with(b"\\u") {
                    return Err(JsonError {
                        offset: at,
                        message: "lone high surrogate".to_owned(),
                    });
                }
                self.pos += 2;
                let lo = self.hex4()?;
                if !(0xDC00..=0xDFFF).contains(&lo) {
                    return Err(JsonError {
                        offset: at,
                        message: "high surrogate not followed by a low surrogate".to_owned(),
                    });
                }
                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                    .ok_or_else(|| self.err("invalid code point"))
            }
            0xDC00..=0xDFFF => Err(JsonError {
                offset: at,
                message: "lone low surrogate".to_owned(),
            }),
            _ => char::from_u32(hi).ok_or_else(|| self.err("invalid code point")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Value {
        parse(s).unwrap_or_else(|e| panic!("{s:?} should parse: {e}"))
    }

    /// Parses `s`, which must fail with exactly the message `want`.
    fn bad(s: &str, want: &str) -> JsonError {
        match parse(s) {
            Ok(v) => panic!("{s:?} should be rejected, got {v:?}"),
            Err(e) => {
                assert_eq!(e.message, want, "{s:?}");
                e
            }
        }
    }

    #[test]
    fn scalars_and_whitespace() {
        assert_eq!(ok(" null\n"), Value::Null);
        assert_eq!(ok("\t true "), Value::Bool(true));
        assert_eq!(ok("false"), Value::Bool(false));
        assert_eq!(ok("\"a\""), Value::String("a".into()));
        assert!(ok("null").is_null());
        for (s, want) in [
            ("", "unexpected end of input"),
            ("   ", "unexpected end of input"),
            ("nul", "invalid literal"),
            ("True", "unexpected character"),
            ("nulll", "trailing data after the value"),
            ("'a'", "unexpected character"),
            ("\u{a0}null", "unexpected character"),
        ] {
            bad(s, want);
        }
    }

    #[test]
    fn exactly_one_value() {
        for s in ["1 2", "{} {}", "null,", "[1]]"] {
            bad(s, "trailing data after the value");
        }
    }

    #[test]
    fn numbers() {
        for s in [
            "0",
            "-0",
            "7",
            "-12",
            "10",
            "0.5",
            "-0.0",
            "1e5",
            "1E+5",
            "1e-5",
            "1.25e10",
            "18446744073709551615",
        ] {
            assert_eq!(ok(s), Value::Number(s.into()), "{s}");
        }
        for (s, want) in [
            ("01", "leading zero in number"),
            ("-01", "leading zero in number"),
            ("+1", "unexpected character"),
            (".5", "unexpected character"),
            ("5.", "expected digits after '.'"),
            ("1.e3", "expected digits after '.'"),
            ("1e", "expected digits in exponent"),
            ("1e+", "expected digits in exponent"),
            ("-", "expected a digit"),
            ("--1", "expected a digit"),
            ("NaN", "unexpected character"),
            ("Infinity", "unexpected character"),
            ("-Infinity", "expected a digit"),
            ("0x10", "trailing data after the value"),
            ("1_0", "trailing data after the value"),
            ("00", "leading zero in number"),
        ] {
            bad(s, want);
        }
    }

    #[test]
    fn as_u64_accepts_only_non_negative_integers_that_fit() {
        assert_eq!(ok("0").as_u64(), Some(0));
        assert_eq!(ok("18446744073709551615").as_u64(), Some(u64::MAX));
        assert_eq!(ok("18446744073709551616").as_u64(), None);
        assert_eq!(ok("-1").as_u64(), None);
        assert_eq!(ok("-0").as_u64(), None);
        assert_eq!(ok("1.0").as_u64(), None);
        assert_eq!(ok("1e2").as_u64(), None);
        assert_eq!(ok("\"1\"").as_u64(), None);
    }

    #[test]
    fn string_escapes() {
        assert_eq!(
            ok(r#""\" \\ \/ \b \f \n \r \t""#),
            Value::String("\" \\ / \u{8} \u{c} \n \r \t".into())
        );
        assert_eq!(ok(r#""\u0041\u00e9\u20AC""#), Value::String("Aé€".into()));
        assert_eq!(ok(r#""\ud83d\ude00""#), Value::String("😀".into()));
        assert_eq!(ok(r#""\udbff\udfff""#), Value::String("\u{10FFFF}".into()));
        assert_eq!(
            ok("\"héllo ✓ 😀\u{7f}\""),
            Value::String("héllo ✓ 😀\u{7f}".into())
        );
        assert_eq!(ok(r#""\u0000""#), Value::String("\0".into()));
    }

    #[test]
    fn bad_strings() {
        let low = "high surrogate not followed by a low surrogate";
        for (s, want) in [
            ("\"abc", "unterminated string"),
            ("\"a\nb\"", "control character in string"),
            ("\"a\tb\"", "control character in string"),
            ("\"a\u{1}b\"", "control character in string"),
            ("\"a\u{1f}\"", "control character in string"),
            (r#""\x""#, "invalid escape"),
            (r#""\'""#, "invalid escape"),
            (r#""\u12""#, "expected four hex digits"),
            (r#""\u12g4""#, "expected four hex digits"),
            (r#""\ud83d""#, "lone high surrogate"),
            (r#""\ud83dx""#, "lone high surrogate"),
            (r#""\ud83d\u0041""#, low),
            (r#""\ud83d\ud83d""#, low),
            (r#""\ude00""#, "lone low surrogate"),
            (r#""\ude00\ud83d""#, "lone low surrogate"),
            ("\"\\", "invalid escape"),
        ] {
            bad(s, want);
        }
    }

    #[test]
    fn arrays_and_objects() {
        assert_eq!(ok("[]"), Value::Array(vec![]));
        assert_eq!(ok("{}"), Value::Object(vec![]));
        let v = ok(r#" { "b" : [1, "x", null, true] , "a" : {"k":"v"} } "#);
        assert_eq!(
            v.get("b"),
            Some(&Value::Array(vec![
                Value::Number("1".into()),
                Value::String("x".into()),
                Value::Null,
                Value::Bool(true)
            ]))
        );
        assert_eq!(
            v.get("a").and_then(|a| a.get("k")).and_then(Value::as_str),
            Some("v")
        );
        assert_eq!(v.get("zz"), None);
        let Value::Object(m) = &v else { panic!() };
        assert_eq!(m[0].0, "b", "order is kept");
        for (s, want) in [
            ("[1,]", "unexpected character"),
            ("[,1]", "unexpected character"),
            ("[1 2]", "expected ',' or ']'"),
            ("[", "unexpected end of input"),
            ("{\"a\":1,}", "expected a string key"),
            ("{,}", "expected a string key"),
            ("{\"a\"}", "expected ':'"),
            ("{\"a\":}", "unexpected character"),
            ("{a:1}", "expected a string key"),
            ("{'a':1}", "expected a string key"),
            ("{\"a\" 1}", "expected ':'"),
            ("{\"a\":1 \"b\":2}", "expected ',' or '}'"),
            ("{1:2}", "expected a string key"),
            ("{", "expected a string key"),
        ] {
            bad(s, want);
        }
    }

    #[test]
    fn duplicate_keys_are_errors() {
        let e = bad(r#"{"a":1,"a":2}"#, r#"duplicate object key "a""#);
        assert_eq!(e.offset, 7);
        bad(r#"{"a":{"b":1,"b":1}}"#, r#"duplicate object key "b""#);
        // Equal after unescaping.
        bad(r#"{"a":1,"\u0061":2}"#, r#"duplicate object key "a""#);
        // Same key at different levels is fine.
        ok(r#"{"a":{"a":1}}"#);
    }

    #[test]
    fn duplicate_keys_in_large_objects_are_errors_and_scale() {
        let obj = |n: usize, extra: Option<&str>| {
            let mut s = String::from("{");
            for i in 0..n {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&format!("\"k{i}\":1"));
            }
            if let Some(k) = extra {
                s.push_str(&format!(",\"{k}\":2"));
            }
            s.push('}');
            s
        };
        assert!(matches!(ok(&obj(40, None)), Value::Object(m) if m.len() == 40));
        // Duplicate of an early member, of a member at the switch-over, and of the last one.
        for dup in ["k0", "k15", "k16", "k39"] {
            bad(
                &obj(40, Some(dup)),
                &format!("duplicate object key {dup:?}"),
            );
        }
        // Many members parse quickly (quadratic comparison would take minutes).
        let big = obj(60_000, None);
        assert!(matches!(ok(&big), Value::Object(m) if m.len() == 60_000));
        bad(
            &obj(60_000, Some("k59999")),
            r#"duplicate object key "k59999""#,
        );
    }

    #[test]
    fn depth_limit() {
        let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        ok(&nest(MAX_DEPTH));
        bad(&nest(MAX_DEPTH + 1), "nesting too deep");
        let obj = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
        ok(&obj(MAX_DEPTH));
        bad(&obj(MAX_DEPTH + 1), "nesting too deep");
        // No stack overflow on absurd input.
        bad(&"[".repeat(100_000), "nesting too deep");
    }

    #[test]
    fn error_display_has_offset() {
        let e = bad("[1,]", "unexpected character");
        assert_eq!(e.offset, 3);
        assert!(e.to_string().ends_with("at byte 3"), "{e}");
    }
}
