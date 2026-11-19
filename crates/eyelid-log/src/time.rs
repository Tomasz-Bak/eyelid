//! Time parsing and formatting (UTC, epoch nanoseconds).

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

/// Inverse of `days_from_civil`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Formats epoch nanoseconds as `YYYY-MM-DDTHH:MM:SS.mmmZ` (UTC).
pub fn format_utc(ns: u64) -> String {
    let secs = ns / NS_PER_SEC;
    let ms = (ns % NS_PER_SEC) / 1_000_000;
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_forms() {
        assert_eq!(parse_time("2026-11-19T00:00:00Z", 0), Ok(1795046400_000_000_000));
        assert_eq!(parse_time("2026-11-19", 0), Ok(1795046400_000_000_000));
        assert_eq!(parse_time("2026-11-19T12:34", 0), Ok(1795046400_000_000_000 + 45_240 * NS_PER_SEC));
        assert_eq!(parse_time("2026-11-19 12:34:56", 0), Ok(1795091696_000_000_000));
        assert_eq!(parse_time("2000-02-29", 0), Ok(951782400_000_000_000));
    }

    #[test]
    fn epoch_forms() {
        assert_eq!(parse_time("1795107715.5", 0), Ok(1795107715_500_000_000));
        assert_eq!(parse_time("1795107715", 0), Ok(1795107715_000_000_000));
        assert_eq!(parse_time("1.000000001", 0), Ok(1_000_000_001));
    }

    #[test]
    fn relative_forms() {
        let now = 3600 * NS_PER_SEC;
        assert_eq!(parse_time("30m", now), Ok(1800 * NS_PER_SEC));
        assert_eq!(parse_time("1h", now), Ok(0));
        assert_eq!(parse_time("2d", now), Ok(0));
        assert_eq!(parse_time("10s", now), Ok(3590 * NS_PER_SEC));
    }

    #[test]
    fn invalid_forms() {
        let err = parse_time("2026-13-01", 0).unwrap_err();
        assert_eq!(
            err,
            "invalid time '2026-13-01' (use epoch seconds, 30m/2h/1d, or YYYY-MM-DD[THH:MM[:SS]])"
        );
        for bad in ["", "abc", "2026-02-30", "2026-11-19T24:00", "2026-11-19T12:60", "2026-11-19T12", "1.", "m", "1.1234567890"] {
            assert!(parse_time(bad, 0).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn format_roundtrip() {
        assert_eq!(format_utc(1795107715_248_111_855), "2026-11-19T17:01:55.248Z");
        assert_eq!(format_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_utc(951782400_000_000_000), "2000-02-29T00:00:00.000Z");
        let ns = parse_time("2024-12-31T23:59:59", 0).unwrap();
        assert_eq!(format_utc(ns), "2024-12-31T23:59:59.000Z");
    }
}
