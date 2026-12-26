//! Property test: whatever text a notification carries, `to_json` is well-formed schema-v1
//! JSON that decodes back to the notification.

use eyelid_common::util::format_utc;
use eyelid_common::Severity;
use eyelid_logfmt::json::{self, Value};
use eyelid_logfmt::notification::{
    hex, unique_detail_keys, Kind, Notification, Provenance, SCHEMA_VERSION,
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

fn range(lo: u32, hi: u32) -> Vec<char> {
    (lo..=hi).filter_map(char::from_u32).collect()
}

fn pools() -> Vec<Vec<char>> {
    vec![
        range(0x20, 0x7e),
        range(0x00, 0x1f),
        vec!['\u{7f}'],
        range(0x80, 0x9f),
        range(0x202a, 0x202e)
            .into_iter()
            .chain(range(0x2066, 0x2069))
            .collect(),
        range(0x200b, 0x200f)
            .into_iter()
            .chain(['\u{feff}'])
            .collect(),
        vec!['\u{2028}', '\u{2029}', 'a', ' '],
        vec!['"', '\\', '/', '"', '\\'],
        Vec::new(), // random BMP, filled in below
        vec!['\u{1F600}', '\u{10FFFF}', '\u{10000}', '\u{1F4A9}'],
    ]
}

fn text(r: &mut Rng, pools: &[Vec<char>], max: u64) -> String {
    let n = r.below(max + 1);
    (0..n)
        .map(|_| {
            let pool = r.pick(pools);
            if pool.is_empty() {
                loop {
                    // Random BMP scalar (surrogates are skipped).
                    if let Some(c) = char::from_u32(r.below(0x10000) as u32) {
                        return c;
                    }
                }
            }
            *r.pick(pool)
        })
        .collect()
}

fn random_notification(r: &mut Rng, pools: &[Vec<char>], keys: &[String]) -> Notification {
    let kind = *r.pick(&[Kind::Alert, Kind::LogTamper, Kind::Notice, Kind::Anomaly]);
    let details = (0..r.below(8))
        .map(|_| {
            let k = if r.below(2) == 0 {
                r.pick(keys).clone()
            } else {
                text(r, pools, 6)
            };
            (k, text(r, pools, 20))
        })
        .collect();
    let src = (kind != Kind::Anomaly || r.below(4) == 0).then(|| {
        let mut link = [0u8; 16];
        for b in &mut link {
            *b = r.next() as u8;
        }
        Provenance {
            segment: (r.below(2) == 0).then(|| r.next() >> r.below(64)),
            seq: r.next() >> r.below(64),
            link,
        }
    });
    Notification {
        kind,
        rule: text(r, pools, 12),
        severity: *r.pick(&Severity::ALL),
        timestamp_ns: r.next() >> r.below(64),
        pid: (r.below(2) == 0).then(|| r.next() as u32),
        comm: (r.below(2) == 0).then(|| text(r, pools, 16)),
        summary: text(r, pools, 60),
        details,
        src,
    }
}

/// Independent statement of the renaming rule: the n-th occurrence of a key (n >= 2), or a
/// key whose name an earlier entry already took, becomes `key#m` with the smallest
/// `m >= max(n, 2)` whose name is free.
fn oracle_names(details: &[(String, String)]) -> Vec<String> {
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for (k, _) in details {
        let count = seen.entry(k.as_str()).or_insert(0);
        *count += 1;
        let name = if *count == 1 && !used.contains(k) {
            k.clone()
        } else {
            let mut m = (*count).max(2);
            loop {
                let cand = format!("{k}#{m}");
                if !used.contains(&cand) {
                    break cand;
                }
                m += 1;
            }
        };
        used.insert(name.clone());
        out.push(name);
    }
    out
}

fn str_field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("string field {k}"))
}

fn u64_field(v: &Value, k: &str) -> u64 {
    v.get(k)
        .and_then(Value::as_u64)
        .unwrap_or_else(|| panic!("integer field {k}"))
}

#[test]
fn to_json_round_trips_through_the_strict_parser() {
    let pools = pools();
    // Includes keys that already look like renamed duplicates.
    let keys: Vec<String> = ["k", "k#2", "path", "a#3", "k#2#2"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut with_dups = 0;
    for case in 0..2000 {
        let n = random_notification(&mut r, &pools, &keys);
        let host = text(&mut r, &pools, 12);
        let line = n.to_json(&host);
        let ctx = format!("case {case}: {line:?}");
        assert!(!line.contains('\n') && !line.contains('\r'), "{ctx}");
        let v = json::parse(&line).unwrap_or_else(|e| panic!("{ctx}: {e}"));

        let Value::Object(members) = &v else {
            panic!("{ctx}: not an object")
        };
        let order: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            order,
            [
                "v",
                "type",
                "rule",
                "severity",
                "time",
                "timestamp_ns",
                "host",
                "pid",
                "comm",
                "summary",
                "details",
                "src"
            ],
            "{ctx}"
        );
        assert_eq!(u64_field(&v, "v"), u64::from(SCHEMA_VERSION), "{ctx}");
        assert_eq!(SCHEMA_VERSION, 1);
        assert_eq!(str_field(&v, "type"), n.kind.as_str(), "{ctx}");
        assert_eq!(str_field(&v, "rule"), n.rule, "{ctx}");
        assert_eq!(str_field(&v, "severity"), n.severity.as_str(), "{ctx}");
        assert_eq!(str_field(&v, "time"), format_utc(n.timestamp_ns), "{ctx}");
        assert_eq!(u64_field(&v, "timestamp_ns"), n.timestamp_ns, "{ctx}");
        assert_eq!(str_field(&v, "host"), host, "{ctx}");
        match n.pid {
            Some(p) => assert_eq!(u64_field(&v, "pid"), u64::from(p), "{ctx}"),
            None => assert!(v.get("pid").unwrap().is_null(), "{ctx}"),
        }
        match &n.comm {
            Some(c) => assert_eq!(str_field(&v, "comm"), c, "{ctx}"),
            None => assert!(v.get("comm").unwrap().is_null(), "{ctx}"),
        }
        assert_eq!(str_field(&v, "summary"), n.summary, "{ctx}");

        // Details: unique keys (the parser rejects duplicates), values in order.
        let Some(Value::Object(details)) = v.get("details") else {
            panic!("{ctx}: details")
        };
        assert_eq!(details.len(), n.details.len(), "{ctx}");
        let names = oracle_names(&n.details);
        for (i, ((k, val), (_, ov))) in details.iter().zip(&n.details).enumerate() {
            assert_eq!(*k, names[i], "{ctx}");
            assert_eq!(val.as_str(), Some(ov.as_str()), "{ctx}");
        }
        // The library's helper agrees with the oracle.
        let lib: Vec<String> = unique_detail_keys(&n.details)
            .into_iter()
            .map(|(k, _)| k.into_owned())
            .collect();
        assert_eq!(lib, names, "{ctx}");
        // A first occurrence whose name nobody emitted before keeps it, at its own index;
        // every other occurrence is renamed `key#m`.
        for (i, (k, _)) in n.details.iter().enumerate() {
            let first = n.details[..i].iter().all(|(p, _)| p != k);
            if first && names[..i].iter().all(|e| e != k) {
                assert_eq!(&names[i], k, "{ctx}: first occurrence renamed");
            } else {
                assert!(names[i].starts_with(&format!("{k}#")), "{ctx}: {i}");
                assert_ne!(&names[i], k, "{ctx}");
            }
        }
        if n.details
            .iter()
            .enumerate()
            .any(|(i, (k, _))| n.details[..i].iter().any(|(p, _)| p == k))
        {
            with_dups += 1;
        }

        match &n.src {
            Some(p) => {
                let src = v.get("src").unwrap();
                match p.segment {
                    Some(s) => assert_eq!(u64_field(src, "segment"), s, "{ctx}"),
                    None => assert!(src.get("segment").unwrap().is_null(), "{ctx}"),
                }
                let Value::Object(m) = src else {
                    panic!("{ctx}: src not an object")
                };
                let order: Vec<&str> = m.iter().map(|(k, _)| k.as_str()).collect();
                assert_eq!(order, ["segment", "seq", "link"], "{ctx}");
                assert_eq!(u64_field(src, "seq"), p.seq, "{ctx}");
                let link = str_field(src, "link");
                assert!(
                    link.len() == 32
                        && link
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                    "{ctx}: link {link:?}"
                );
                let bytes: Vec<u8> = (0..16)
                    .map(|i| u8::from_str_radix(&link[2 * i..2 * i + 2], 16).unwrap())
                    .collect();
                assert_eq!(bytes, p.link, "{ctx}");
                assert_eq!(link, hex(&p.link), "{ctx}");
            }
            None => assert!(v.get("src").unwrap().is_null(), "{ctx}"),
        }
    }
    assert!(
        with_dups > 200,
        "generator should exercise duplicate keys ({with_dups})"
    );
}
