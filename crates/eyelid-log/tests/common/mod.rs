//! Fixture helpers shared by the end-to-end tests.

use std::path::PathBuf;

use eyelid_common::{Alert, Severity};
use eyelid_logfmt::body::Body;

pub const SEC: u64 = 1_000_000_000;

/// A fresh, empty temporary directory.
pub fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("eyelid-log-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// An `Alert` body at `t` seconds.
pub fn alert(rule: &str, sev: Severity, t: u64, summary: &str) -> Body {
    Body::Alert(Alert {
        timestamp_ns: t * SEC,
        rule: rule.into(),
        severity: sev,
        pid: Some(7),
        comm: Some("sh".into()),
        summary: summary.into(),
        details: vec![("k".into(), "v".into())],
    })
}
