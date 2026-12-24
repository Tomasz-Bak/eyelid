//! Time parsing (UTC, epoch nanoseconds); formatting is `eyelid_common::util::format_utc`.

const NS_PER_SEC: u64 = 1_000_000_000;

fn invalid(s: &str) -> String {
    format!("invalid time '{s}' (use epoch seconds, 30m/2h/1d, or YYYY-MM-DD[THH:MM[:SS]])")
}

/// Parses a user-supplied time into epoch nanoseconds (UTC).
///
/// Accepted forms, tried in order: relative `<n>{s,m,h,d}` (ago, relative to `now_ns`),
/// epoch seconds with optional fraction, and `YYYY-MM-DD[(T| )HH:MM[:SS]][Z]`.
pub fn parse_time(s: &str, now_ns: u64) -> Result<u64, String> {
    let t = s.trim();
    parse_relative(t, now_ns)
        .or_else(|| parse_epoch(t))
        .or_else(|| parse_civil(t))
        .ok_or_else(|| invalid(s))
}

fn parse_relative(t: &str, now_ns: u64) -> Option<u64> {
    let unit = match t.as_bytes().last()? {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        _ => return None,
    };
    let digits = &t[..t.len() - 1];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = digits.parse().ok()?;
    let delta = n.saturating_mul(unit).saturating_mul(NS_PER_SEC);
    Some(now_ns.saturating_sub(delta))
}

fn parse_epoch(t: &str) -> Option<u64> {
    let (whole, frac) = match t.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (t, None),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs: u64 = whole.parse().ok()?;
    let mut ns = secs.checked_mul(NS_PER_SEC)?;
    if let Some(f) = frac {
        if f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u64 = f.parse().ok()?;
        ns = ns.checked_add(v * 10u64.pow(9 - f.len() as u32))?;
    }
    Some(ns)
}

fn parse_civil(t: &str) -> Option<u64> {
    let t = t.strip_suffix('Z').unwrap_or(t);
    let (date, time) = match t.find(['T', ' ']) {
        Some(i) => (&t[..i], Some(&t[i + 1..])),
        None => (t, None),
    };
    let mut d = date.split('-');
    let (y, m, day) = (d.next()?, d.next()?, d.next()?);
    if d.next().is_some() || y.len() != 4 || m.len() != 2 || day.len() != 2 {
        return None;
    }
    let y: i64 = num(y)?;
    let m: i64 = num(m)?;
    let day: i64 = num(day)?;
    if !(1..=12).contains(&m) || day < 1 || day > days_in_month(y, m) {
        return None;
    }
    let (mut hh, mut mm, mut ss) = (0i64, 0i64, 0i64);
    if let Some(time) = time {
        let mut p = time.split(':');
        let (h, mi) = (p.next()?, p.next()?);
        let s = p.next();
        if p.next().is_some() || h.len() != 2 || mi.len() != 2 || s.is_some_and(|s| s.len() != 2) {
            return None;
        }
        hh = num(h)?;
        mm = num(mi)?;
        if let Some(s) = s {
            ss = num(s)?;
        }
        if hh >= 24 || mm >= 60 || ss >= 60 {
            return None;
        }
    }
    let secs = days_from_civil(y, m, day) * 86_400 + hh * 3_600 + mm * 60 + ss;
    u64::try_from(secs).ok()?.checked_mul(NS_PER_SEC)
}

fn num(s: &str) -> Option<i64> {
    if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().ok()
    } else {
        None
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 10_000 * NS_PER_SEC;

    fn ok(s: &str) -> u64 {
        parse_time(s, NOW).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn bad(s: &str) {
        let err = parse_time(s, NOW).expect_err(s);
        assert!(err.contains(&format!("'{s}'")), "{err}");
    }

    #[test]
    fn relative_units_subtract_from_now() {
        assert_eq!(ok("0s"), NOW);
        assert_eq!(ok("45s"), NOW - 45 * NS_PER_SEC);
        assert_eq!(ok("30m"), NOW - 1_800 * NS_PER_SEC);
        assert_eq!(ok("2h"), NOW - 7_200 * NS_PER_SEC);
        assert_eq!(ok("0d"), NOW);
        assert_eq!(
            parse_time("1d", 100_000 * NS_PER_SEC),
            Ok(13_600 * NS_PER_SEC)
        );
    }

    #[test]
    fn relative_saturates_instead_of_wrapping() {
        assert_eq!(ok("1d"), 0, "older than now clamps to the epoch");
        assert_eq!(
            ok("18446744073709551615d"),
            0,
            "multiplication overflow saturates"
        );
        assert_eq!(parse_time("1s", 0), Ok(0));
    }

    #[test]
    fn relative_rejects_malformed_input() {
        for s in [
            "m",
            "s",
            "-5m",
            "+5m",
            "5x",
            "1.5h",
            "5 m",
            "5mm",
            "99999999999999999999999s",
        ] {
            bad(s);
        }
    }

    #[test]
    fn bare_digits_are_epoch_seconds_not_relative() {
        assert_eq!(ok("0"), 0);
        assert_eq!(ok("30"), 30 * NS_PER_SEC);
        assert_eq!(ok("1700000000"), 1_700_000_000 * NS_PER_SEC);
        assert_eq!(ok("18446744073"), 18_446_744_073 * NS_PER_SEC);
    }

    #[test]
    fn epoch_fraction_scales_to_nanoseconds() {
        assert_eq!(ok("1.5"), 1_500_000_000);
        assert_eq!(ok("1.05"), 1_050_000_000);
        assert_eq!(ok("1.000000001"), 1_000_000_001);
        assert_eq!(ok("0.123456789"), 123_456_789);
        assert_eq!(ok("2.0"), 2_000_000_000);
    }

    #[test]
    fn epoch_rejects_overflow_and_bad_fractions() {
        for s in [
            "18446744074",
            "99999999999999999999",
            ".5",
            "1.",
            "1.1234567890",
            "1.5.5",
            "1.-5",
            "1.x",
            "-1",
        ] {
            bad(s);
        }
        // Seconds fit but the fraction pushes past u64::MAX nanoseconds.
        bad("18446744073.999999999");
    }

    #[test]
    fn civil_dates_are_utc_midnight_by_default() {
        assert_eq!(ok("1970-01-01"), 0);
        assert_eq!(ok("1970-01-02"), 86_400 * NS_PER_SEC);
        assert_eq!(ok("2000-01-01"), 946_684_800 * NS_PER_SEC);
        assert_eq!(ok("2024-01-02"), 1_704_153_600 * NS_PER_SEC);
    }

    #[test]
    fn civil_upper_bound_is_the_last_representable_second() {
        assert_eq!(ok("2554-07-21T23:34:33"), 18_446_744_073 * NS_PER_SEC);
        bad("2554-07-21T23:34:34");
        bad("9999-12-31");
    }

    #[test]
    fn civil_time_of_day_forms() {
        let day = 1_704_153_600;
        assert_eq!(
            ok("2024-01-02T03:04"),
            (day + 3 * 3600 + 4 * 60) * NS_PER_SEC
        );
        assert_eq!(ok("2024-01-02T03:04:05"), (day + 11_045) * NS_PER_SEC);
        assert_eq!(ok("2024-01-02 03:04:05"), (day + 11_045) * NS_PER_SEC);
        assert_eq!(ok("2024-01-02T23:59:59"), (day + 86_399) * NS_PER_SEC);
        assert_eq!(ok("2024-01-02T00:00"), day * NS_PER_SEC);
    }

    #[test]
    fn zulu_suffix_is_accepted_and_changes_nothing() {
        assert_eq!(ok("2024-01-02T03:04:05Z"), ok("2024-01-02T03:04:05"));
        assert_eq!(ok("2024-01-02Z"), ok("2024-01-02"));
        // Numeric offsets are not supported: everything is UTC.
        bad("2024-01-02T03:04:05+02:00");
        bad("2024-01-02T03:04:05.5Z");
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_but_reported_verbatim() {
        assert_eq!(ok("  30m "), NOW - 1_800 * NS_PER_SEC);
        assert_eq!(ok("\t2024-01-02\n"), ok("2024-01-02"));
        let err = parse_time(" nope ", NOW).unwrap_err();
        assert!(err.starts_with("invalid time ' nope '"), "{err}");
        bad("");
        bad("   ");
    }

    #[test]
    fn leap_years_follow_the_gregorian_rule() {
        assert_eq!(ok("2000-02-29"), 951_782_400 * NS_PER_SEC);
        assert_eq!(ok("2024-02-29"), 1_709_164_800 * NS_PER_SEC);
        assert_eq!(ok("2024-03-01"), 1_709_251_200 * NS_PER_SEC);
        assert_eq!(ok("2023-03-01"), ok("2023-02-28") + 86_400 * NS_PER_SEC);
        bad("2023-02-29");
        bad("2100-02-29");
        bad("2024-02-30");
    }

    #[test]
    fn civil_rejects_out_of_range_and_misshapen_fields() {
        for s in [
            "2024-13-01",
            "2024-00-10",
            "2024-01-00",
            "2024-01-32",
            "2024-04-31",
            "2024-1-02",
            "2024-01-2",
            "24-01-02",
            "20240-01-02",
            "2024-01-02-03",
            "2024/01/02",
            "2024-01",
            "2024-01-02T",
            "2024-01-02T10",
            "2024-01-02T1:00",
            "2024-01-02T10:0",
            "2024-01-02T10:00:0",
            "2024-01-02T10:00:00:00",
            "2024-01-02T24:00",
            "2024-01-02T23:60",
            "2024-01-02T23:59:60",
            "2024-01-02Tab:cd",
            "2024-0a-02",
            "+024-01-02",
            "abc",
        ] {
            bad(s);
        }
    }

    #[test]
    fn dates_before_the_epoch_are_rejected() {
        bad("1969-12-31");
        bad("1969-12-31T23:59:59");
        bad("0000-01-01");
        assert_eq!(ok("1970-01-01T00:00:00Z"), 0);
    }

    #[test]
    fn error_message_lists_the_accepted_forms() {
        let err = parse_time("garbage", NOW).unwrap_err();
        assert!(err.starts_with("invalid time 'garbage'"));
        assert!(
            err.contains("epoch seconds")
                && err.contains("30m/2h/1d")
                && err.contains("YYYY-MM-DD")
        );
    }
}
