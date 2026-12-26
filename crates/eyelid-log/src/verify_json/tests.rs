use super::*;

fn parse(s: &str) -> Value {
    json::parse(s).unwrap()
}

fn diff(want: &str, got: &str) -> Option<String> {
    first_diff("", &parse(want), &parse(got))
}

#[test]
fn object_key_order_is_ignored() {
    assert_eq!(
        diff(
            r#"{"a":1,"b":{"c":2,"d":3}}"#,
            r#"{"b":{"d":3,"c":2},"a":1}"#
        ),
        None
    );
}

#[test]
fn numbers_compare_by_value() {
    assert_eq!(diff(r#"{"n":1000}"#, r#"{"n":1e3}"#), None);
    assert_eq!(diff(r#"{"n":5}"#, r#"{"n":5.0}"#), None);
    assert_eq!(diff(r#"{"n":0}"#, r#"{"n":-0.0e5}"#), None);
    assert_eq!(diff(r#"{"n":1}"#, r#"{"n":1.5}"#).as_deref(), Some("n"));
    assert_eq!(diff(r#"{"n":1}"#, r#"{"n":-1}"#).as_deref(), Some("n"));
    assert_eq!(diff(r#"{"n":1}"#, r#"{"n":"1"}"#).as_deref(), Some("n"));
}

#[test]
fn first_difference_is_reported_by_path() {
    assert_eq!(
        diff(
            r#"{"a":1,"details":{"k":"v","j":"w"}}"#,
            r#"{"a":1,"details":{"j":"w","k":"x"}}"#
        )
        .as_deref(),
        Some("details.k")
    );
    // A member only the line has, and one only the log has.
    assert_eq!(
        diff(r#"{"a":1}"#, r#"{"a":1,"extra":2}"#).as_deref(),
        Some("extra")
    );
    assert_eq!(diff(r#"{"a":1,"b":2}"#, r#"{"a":1}"#).as_deref(), Some("b"));
    assert_eq!(
        diff(r#"{"a":[1,2]}"#, r#"{"a":[1,3]}"#).as_deref(),
        Some("a[1]")
    );
    assert_eq!(
        diff(r#"{"a":[1,2]}"#, r#"{"a":[1]}"#).as_deref(),
        Some("a[1]")
    );
    assert_eq!(diff(r#"{"a":null}"#, r#"{"a":0}"#).as_deref(), Some("a"));
}

#[test]
fn integer_fields_accept_equal_valued_literals_only() {
    let int = |s: &str| as_u64(&parse(s));
    assert_eq!(int("12"), Some(12));
    assert_eq!(int("1.2e1"), Some(12));
    assert_eq!(int("0.0"), Some(0));
    assert_eq!(int("18446744073709551615"), Some(u64::MAX));
    assert_eq!(int("18446744073709551616"), None);
    assert_eq!(int("1.5"), None);
    assert_eq!(int("-1"), None);
    assert_eq!(int("1e30"), None);
    assert_eq!(int("\"1\""), None);
}

#[test]
fn lines_are_bounded_and_split_on_newlines() {
    let mut data = b"one\ntwo".to_vec();
    data.push(b'\n');
    data.extend(std::iter::repeat_n(b'x', MAX_LINE + 1));
    data.extend_from_slice(b"\nlast");
    let mut input = io::Cursor::new(data);
    let mut buf = Vec::new();
    let mut got = Vec::new();
    while let Some(line) = read_line(&mut input, &mut buf).unwrap() {
        got.push(line.map(|()| String::from_utf8(buf.clone()).unwrap()));
    }
    assert_eq!(
        got,
        [
            Ok("one".to_owned()),
            Ok("two".to_owned()),
            Err(()),
            Ok("last".to_owned())
        ]
    );
    // A line of exactly the limit is fine; an empty final line does not exist.
    let mut data = vec![b'y'; MAX_LINE];
    data.push(b'\n');
    let mut input = io::Cursor::new(data);
    assert!(read_line(&mut input, &mut buf).unwrap().unwrap().is_ok());
    assert!(read_line(&mut input, &mut buf).unwrap().is_none());
}

#[test]
fn schema_checks_name_the_problem() {
    let err = |s: &str| check_line(s.as_bytes()).err().unwrap();
    assert!(err("").contains("empty line"));
    assert!(err("  \t").contains("empty line"));
    assert!(err("{").contains("not valid JSON"));
    assert!(err("[]").contains("not a JSON object"));
    assert!(err(r#"{"v":1,"v":1}"#).contains("not valid JSON"));
    assert!(err(r#"{"v":2}"#).contains("unsupported schema version 2"));
    assert!(err(r#"{"v":"1"}"#).contains("field v is not a number"));
    assert!(err(r#"{"v":1}"#).contains("missing field type"));
    assert!(check_line(&[0xff, 0xfe]).err().unwrap().contains("UTF-8"));
}

#[test]
fn large_objects_are_compared_through_an_index() {
    let obj = |extra: &str| {
        let members: Vec<String> = (0..40).map(|i| format!("\"k{i}\":{i}")).collect();
        format!("{{{}{extra}}}", members.join(","))
    };
    let reversed = {
        let mut m: Vec<String> = (0..40).map(|i| format!("\"k{i}\":{i}")).collect();
        m.reverse();
        format!("{{{}}}", m.join(","))
    };
    assert_eq!(diff(&obj(""), &reversed), None);
    assert_eq!(diff(&obj(""), &obj(",\"zz\":1")).as_deref(), Some("zz"));
    assert_eq!(diff(&obj(",\"zz\":1"), &obj("")).as_deref(), Some("zz"));
    assert_eq!(
        diff(&obj(""), &reversed.replace("\"k7\":7", "\"k7\":8")).as_deref(),
        Some("k7")
    );
}
