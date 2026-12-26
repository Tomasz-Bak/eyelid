use super::*;
use eyelid_common::Severity;
use eyelid_logfmt::notification::Kind;
use std::os::unix::fs::{symlink, PermissionsExt};

fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-export-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn note(summary: &str) -> Notification {
    Notification {
        kind: Kind::Alert,
        rule: "hash_mismatch".into(),
        severity: Severity::High,
        timestamp_ns: 1_700_000_000_123_456_789,
        pid: Some(42),
        comm: Some("curl".into()),
        summary: summary.into(),
        details: vec![
            ("path".into(), "/usr/bin/x".into()),
            ("n".into(), "1".into()),
        ],
        src: None,
    }
}

fn render(format: Format, notes: &[Notification]) -> String {
    let mut w = ExportWriter::new(Vec::new(), format, "box").unwrap();
    for n in notes {
        w.write(n).unwrap();
    }
    assert_eq!(w.count(), notes.len() as u64);
    String::from_utf8(w.finish().unwrap()).unwrap()
}

#[test]
fn jsonl_lines_are_the_notification_json() {
    let notes = [note("a"), note("b \"quoted\"")];
    let out = render(Format::Jsonl, &notes);
    // Hand-checked against the fixture's fields (1_700_000_000.123456789 s is 2023-11-14 22:13:20.123 UTC).
    assert_eq!(
        out,
        concat!(
            r#"{"v":1,"type":"alert","rule":"hash_mismatch","severity":"high","time":"2023-11-14T22:13:20.123Z","timestamp_ns":1700000000123456789,"host":"box","pid":42,"comm":"curl","summary":"a","details":{"path":"/usr/bin/x","n":"1"},"src":null}"#,
            "\n",
            r#"{"v":1,"type":"alert","rule":"hash_mismatch","severity":"high","time":"2023-11-14T22:13:20.123Z","timestamp_ns":1700000000123456789,"host":"box","pid":42,"comm":"curl","summary":"b \"quoted\"","details":{"path":"/usr/bin/x","n":"1"},"src":null}"#,
            "\n"
        )
    );
}

#[test]
fn csv_has_header_and_quoted_fields() {
    let mut n = note("say \"hi\", ok");
    n.details.clear();
    let out = render(Format::Csv, &[n.clone()]);
    let mut lines = out.lines();
    assert_eq!(
        lines.next().unwrap(),
        "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link"
    );
    assert_eq!(
        lines.next().unwrap(),
        "\"2023-11-14T22:13:20.123Z\",\"1700000000123456789\",\"alert\",\"high\",\"hash_mismatch\",\"box\",\"42\",\"curl\",\"say \"\"hi\"\", ok\",\"\",\"\",\"\",\"\""
    );
    assert!(lines.next().is_none());

    // Details are `k=v` joined by `; `; absent pid and comm are empty fields.
    let mut n = note("s");
    n.pid = None;
    n.comm = None;
    let out = render(Format::Csv, &[n]);
    let row = out.lines().nth(1).unwrap();
    assert!(
        row.ends_with(",\"box\",\"\",\"\",\"s\",\"path=/usr/bin/x; n=1\",\"\",\"\",\"\""),
        "{row}"
    );
    // An empty export still carries the header.
    assert_eq!(render(Format::Csv, &[]).lines().count(), 1);
    assert_eq!(render(Format::Jsonl, &[]), "");
}

#[test]
fn csv_escapes_hostile_text() {
    let mut n = note("line1\nline2\x1b[31m \u{202e}gpj\u{200b}");
    n.comm = Some("a\rb".into());
    n.details = vec![("k\n".into(), "v\u{85}".into())];
    let out = render(Format::Csv, &[n]);
    assert_eq!(
        out.lines().count(),
        2,
        "no raw newline inside a record: {out:?}"
    );
    assert!(!out.contains('\x1b') && !out.contains('\u{202e}') && !out.contains('\u{200b}'));
    assert!(!out.contains('\r') && !out.contains('\u{85}'));
    assert!(
        out.contains("line1\\x0aline2\\x1b[31m \\u{202e}gpj\\u{200b}"),
        "{out}"
    );
    assert!(out.contains("k\\x0a=v\\x85"), "{out}");
}

#[test]
fn csv_guards_formula_injection() {
    for first in ["=", "+", "-", "@"] {
        let n = note(&format!("{first}HYPERLINK(\"x\")"));
        let out = render(Format::Csv, &[n]);
        assert!(
            out.contains(&format!(",\"'{first}HYPERLINK(\"\"x\"\")\",")),
            "{first}: {out}"
        );
    }
    // Tab and CR are escaped first, so they never reach a cell raw.
    let out = render(Format::Csv, &[note("\t=cmd"), note("\r+1")]);
    assert!(!out.contains('\t') && !out.contains('\r'));
    // Fields that merely contain the characters are untouched.
    let out = render(Format::Csv, &[note("a=b-c")]);
    assert!(out.contains(",\"a=b-c\","));
    // The guard covers every text field, e.g. a comm and the details.
    let mut n = note("s");
    n.comm = Some("-rf".into());
    n.details = vec![("=k".into(), "v".into())];
    let out = render(Format::Csv, &[n]);
    assert!(out.contains(",\"'-rf\","), "{out}");
    assert!(out.contains(",\"'=k=v\""), "{out}");
}

#[test]
fn export_file_refuses_existing_target_and_symlink_without_force() {
    let dir = tmp_dir("refuse");
    let target = dir.join("out.jsonl");
    std::fs::write(&target, "old").unwrap();
    let err = ExportFile::create(&target, false).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");

    let secret = dir.join("secret");
    std::fs::write(&secret, "keep").unwrap();
    let link = dir.join("link");
    symlink(&secret, &link).unwrap();
    assert_eq!(
        ExportFile::create(&link, false).err().unwrap().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "keep");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_file_commit_creates_a_private_file() {
    let dir = tmp_dir("commit");
    let target = dir.join("out.csv");
    let mut f = ExportFile::create(&target, false).unwrap();
    f.write_all(b"hello\n").unwrap();
    f.commit().unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "hello\n");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_file_force_replaces_atomically_and_never_follows_a_symlink() {
    let dir = tmp_dir("force");
    let target = dir.join("out.jsonl");
    std::fs::write(&target, "old").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut f = ExportFile::create(&target, true).unwrap();
    f.write_all(b"new").unwrap();
    // The old content stays in place until the commit.
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
    f.commit().unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
    assert_eq!(
        std::fs::metadata(&target).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

    // A symlink at the target is replaced, not written through.
    let secret = dir.join("secret");
    std::fs::write(&secret, "keep").unwrap();
    let link = dir.join("link");
    symlink(&secret, &link).unwrap();
    let mut f = ExportFile::create(&link, true).unwrap();
    f.write_all(b"data").unwrap();
    f.commit().unwrap();
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), "keep");
    assert!(!std::fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(std::fs::read_to_string(&link).unwrap(), "data");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dropping_an_uncommitted_export_file_leaves_nothing() {
    let dir = tmp_dir("drop");
    let target = dir.join("out.jsonl");
    let mut f = ExportFile::create(&target, false).unwrap();
    f.write_all(b"partial").unwrap();
    drop(f);
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

    std::fs::write(&target, "old").unwrap();
    let mut f = ExportFile::create(&target, true).unwrap();
    f.write_all(b"partial").unwrap();
    drop(f);
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "old");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn terminal_safe_json_escapes_c1_and_bidi_but_stays_equivalent() {
    let n = note("csi\u{9b}31m \u{202e}gpj\u{200b} é");
    let plain = n.to_json("box");
    assert!(plain.contains('\u{9b}'));
    let safe = json_terminal_safe(&plain);
    for c in ['\u{9b}', '\u{202e}', '\u{200b}'] {
        assert!(!safe.contains(c), "{c:?}");
    }
    assert!(safe.contains("csi\\u009b31m \\u202egpj\\u200b é"), "{safe}");
    assert!(matches!(
        json_terminal_safe("{\"a\":\"é\"}"),
        std::borrow::Cow::Borrowed(_)
    ));

    let mut w = ExportWriter::new(Vec::new(), Format::Jsonl, "box")
        .unwrap()
        .terminal_safe(true);
    w.write(&n).unwrap();
    assert_eq!(
        String::from_utf8(w.finish().unwrap()).unwrap(),
        format!("{safe}\n")
    );
}

#[test]
fn csv_carries_the_provenance_of_the_frame() {
    use eyelid_logfmt::notification::Provenance;
    let mut n = note("s");
    n.src = Some(Provenance {
        segment: Some(7),
        seq: 12,
        link: [0xab; 16],
    });
    let out = render(Format::Csv, &[n.clone()]);
    assert!(
        out.lines()
            .nth(1)
            .unwrap()
            .ends_with(&format!(",\"7\",\"12\",\"{}\"", "ab".repeat(16))),
        "{out}"
    );
    n.src.as_mut().unwrap().segment = None;
    let out = render(Format::Csv, &[n]);
    assert!(
        out.lines()
            .nth(1)
            .unwrap()
            .ends_with(&format!(",\"\",\"12\",\"{}\"", "ab".repeat(16))),
        "{out}"
    );
}

#[test]
fn csv_details_use_unique_keys() {
    let mut n = note("s");
    n.details = vec![
        ("k".into(), "1".into()),
        ("k".into(), "2".into()),
        ("k".into(), "3".into()),
    ];
    let out = render(Format::Csv, &[n]);
    assert!(out.contains("\"k=1; k#2=2; k#3=3\""), "{out}");
}

#[test]
fn terminal_safe_json_parses_to_the_same_value_for_every_text_class() {
    use eyelid_logfmt::json;
    use eyelid_logfmt::notification::Provenance;

    // A small deterministic generator (xorshift) over the classes terminals care about.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let pool: Vec<char> = ('\u{0}'..='\u{7f}')
        .chain('\u{80}'..='\u{9f}')
        .chain('\u{202a}'..='\u{202e}')
        .chain('\u{2066}'..='\u{2069}')
        .chain('\u{200b}'..='\u{200f}')
        .chain([
            '\u{feff}',
            '\u{2028}',
            '\u{2029}',
            '\u{ad}',
            'é',
            '✓',
            '😀',
            '\u{10ffff}',
        ])
        .collect();
    let mut text = |max: u64| -> String {
        let n = next() % (max + 1);
        (0..n)
            .map(|_| pool[(next() % pool.len() as u64) as usize])
            .collect()
    };
    for case in 0..500 {
        let mut n = note(&text(40));
        n.rule = text(8);
        n.comm = (case % 2 == 0).then(|| text(8));
        n.details = (0..case % 4)
            .map(|i| (format!("k{}", i % 2), text(10)))
            .collect();
        n.src = (case % 3 != 0).then(|| Provenance {
            segment: (case % 2 == 0).then_some(case as u64),
            seq: case as u64,
            link: [case as u8; 16],
        });
        let host = text(6);
        let plain = n.to_json(&host);
        let safe = json_terminal_safe(&plain);
        let a = json::parse(&plain).unwrap_or_else(|e| panic!("{e}: {plain:?}"));
        let b = json::parse(&safe).unwrap_or_else(|e| panic!("{e}: {safe:?}"));
        assert_eq!(a, b, "case {case}");
        assert!(
            !safe.chars().any(|c| matches!(
                c,
                '\u{80}'..='\u{9f}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{202a}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{2028}'
                    | '\u{2029}'
                    | '\u{feff}'
                    | '\u{ad}'
            )),
            "{safe:?}"
        );

        let mut w = ExportWriter::new(Vec::new(), Format::Jsonl, &host)
            .unwrap()
            .terminal_safe(true);
        w.write(&n).unwrap();
        let line = String::from_utf8(w.finish().unwrap()).unwrap();
        assert_eq!(
            json::parse(line.trim_end_matches('\n')).unwrap(),
            a,
            "case {case}"
        );
    }
}
