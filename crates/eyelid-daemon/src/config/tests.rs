use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn toml(body: &str) -> Result<DaemonConfig, ConfigError> {
    let mut config = DaemonConfig::default();
    config.apply_toml_str(body)?;
    Ok(config)
}

fn invalid_key(result: Result<DaemonConfig, ConfigError>) -> String {
    match result {
        Err(ConfigError::InvalidValue { key, .. }) => key,
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

#[test]
fn format_parses_ansi_and_binary_only() {
    assert_eq!("ansi".parse::<OutputFormat>().unwrap(), OutputFormat::Ansi);
    assert_eq!("Binary".parse::<OutputFormat>().unwrap(), OutputFormat::Binary);
    let err = "ndjson".parse::<OutputFormat>().unwrap_err().to_string();
    assert!(err.contains("'ansi' or 'binary'"), "{err}");
    assert!(DaemonConfig::help_text().contains("--format <ansi|binary>"));
}

#[test]
fn defaults_match_plan() {
    let config = DaemonConfig::default();
    assert_eq!(config.seal_key, PathBuf::from("/var/lib/eyelid/seal.key"));
    let log = config.log;
    assert_eq!(log.dir, Some(PathBuf::from("/var/log/eyelid")));
    assert_eq!(log.segment_max_bytes, 64 * 1024 * 1024);
    assert_eq!(log.segment_max_age, Duration::from_secs(86_400));
    assert_eq!(log.retain_bytes, 2 * 1024 * 1024 * 1024);
    assert_eq!(log.retain_age, None);
    assert_eq!(log.retain_min_age, Duration::from_secs(7 * 86_400));
    assert!(log.append_only);
    assert!(log.validate().is_ok());
}

#[test]
fn log_section_accepts_suffixed_and_bare_values() {
    let config = toml(
        "[log]\ndir = \"/srv/eyelid\"\nsegment_max_bytes = \"128MiB\"\nsegment_max_age = \"12h\"\n\
         retain_bytes = 4294967296\nretain_age = \"30d\"\nretain_min_age = 3600\nappend_only = false\n",
    )
    .unwrap();
    let log = config.log;
    assert_eq!(log.dir, Some(PathBuf::from("/srv/eyelid")));
    assert_eq!(log.segment_max_bytes, 128 * 1024 * 1024);
    assert_eq!(log.segment_max_age, Duration::from_secs(12 * 3600));
    assert_eq!(log.retain_bytes, 4 * 1024 * 1024 * 1024);
    assert_eq!(log.retain_age, Some(Duration::from_secs(30 * 86_400)));
    assert_eq!(log.retain_min_age, Duration::from_secs(3600));
    assert!(!log.append_only);

    let policy = log.policy();
    assert_eq!(policy.segment_max_bytes, 128 * 1024 * 1024);
    assert_eq!(policy.retain_age, Some(Duration::from_secs(30 * 86_400)));
    assert!(!policy.append_only);
}

#[test]
fn size_and_duration_units() {
    assert_eq!(parse_size("k", "7").unwrap(), 7);
    assert_eq!(parse_size("k", "3KiB").unwrap(), 3072);
    assert_eq!(parse_size("k", "2GiB").unwrap(), 2 << 30);
    assert!(parse_size("k", "2MB").is_err());
    assert!(parse_size("k", "MiB").is_err());
    assert!(parse_size("k", "-1").is_err());
    assert!(parse_size("k", "18446744073709551615GiB").is_err());
    assert_eq!(parse_duration("k", "90").unwrap(), Duration::from_secs(90));
    assert_eq!(parse_duration("k", "90s").unwrap(), Duration::from_secs(90));
    assert_eq!(parse_duration("k", "2m").unwrap(), Duration::from_secs(120));
    assert_eq!(parse_duration("k", "1h").unwrap(), Duration::from_secs(3600));
    assert_eq!(parse_duration("k", "1d").unwrap(), Duration::from_secs(86_400));
    assert!(parse_duration("k", "1w").is_err());
    assert!(parse_duration("k", "d").is_err());
}

#[test]
fn retain_age_zero_means_off() {
    for zero in ["retain_age = 0", "retain_age = \"0\"", "retain_age = \"0d\""] {
        let config = toml(&format!("[log]\n{zero}\n")).unwrap();
        assert_eq!(config.log.retain_age, None, "{zero}");
    }
}

#[test]
fn empty_log_dir_selects_stdout_mode() {
    assert_eq!(toml("[log]\ndir = \"\"\n").unwrap().log.dir, None);
    let raw = RawCli::parse(args(&["--log-dir", ""]).into_iter().peekable()).unwrap();
    let mut config = DaemonConfig::default();
    raw.apply_to(&mut config);
    assert_eq!(config.log.dir, None);

    let raw = RawCli::parse(args(&["--log-dir=/tmp/x", "--seal-key", "/tmp/k"]).into_iter().peekable()).unwrap();
    let mut config = DaemonConfig::default();
    raw.apply_to(&mut config);
    assert_eq!(config.log.dir, Some(PathBuf::from("/tmp/x")));
    assert_eq!(config.seal_key, PathBuf::from("/tmp/k"));
}

#[test]
fn cli_log_dir_overrides_toml() {
    let mut config = toml("[log]\ndir = \"/from/toml\"\n").unwrap();
    let raw = RawCli::parse(args(&["--log-dir", ""]).into_iter().peekable()).unwrap();
    raw.apply_to(&mut config);
    assert_eq!(config.log.dir, None);
}

#[test]
fn seal_key_from_toml() {
    assert_eq!(
        toml("[daemon]\nseal_key = \"/tmp/seal\"\n").unwrap().seal_key,
        PathBuf::from("/tmp/seal")
    );
    assert_eq!(invalid_key(toml("[daemon]\nseal_key = \"\"\n")), "daemon.seal_key");
}

#[test]
fn segment_max_bytes_bounds() {
    assert!(toml("[log]\nsegment_max_bytes = \"1MiB\"\nretain_bytes = \"2MiB\"\n").is_ok());
    assert!(toml("[log]\nsegment_max_bytes = \"1GiB\"\nretain_bytes = \"2GiB\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_bytes = \"1023KiB\"\n")),
        "log.segment_max_bytes"
    );
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_bytes = \"1025MiB\"\nretain_bytes = \"4GiB\"\n")),
        "log.segment_max_bytes"
    );
}

#[test]
fn segment_max_age_bounds() {
    assert!(toml("[log]\nsegment_max_age = \"60s\"\n").is_ok());
    assert!(toml("[log]\nsegment_max_age = \"30d\"\n").is_ok());
    assert_eq!(invalid_key(toml("[log]\nsegment_max_age = 59\n")), "log.segment_max_age");
    assert_eq!(invalid_key(toml("[log]\nsegment_max_age = \"31d\"\n")), "log.segment_max_age");
}

#[test]
fn retain_bytes_must_cover_two_segments() {
    assert!(toml("[log]\nsegment_max_bytes = \"64MiB\"\nretain_bytes = \"128MiB\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_bytes = \"64MiB\"\nretain_bytes = \"127MiB\"\n")),
        "log.retain_bytes"
    );
    // Key order in the file does not matter.
    assert!(toml("[log]\nretain_bytes = \"256MiB\"\nsegment_max_bytes = \"128MiB\"\n").is_ok());
}

#[test]
fn retain_age_must_cover_the_minimum_age() {
    // The default minimum age is 7d.
    assert_eq!(invalid_key(toml("[log]\nretain_age = \"1d\"\n")), "log.retain_age");
    assert!(toml("[log]\nretain_age = \"7d\"\n").is_ok());
    assert!(toml("[log]\nretain_age = \"1d\"\nretain_min_age = \"1d\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nretain_age = \"1h\"\nretain_min_age = \"2h\"\n")),
        "log.retain_age"
    );
}

#[test]
fn retain_min_age_bound() {
    assert!(toml("[log]\nretain_min_age = \"365d\"\n").is_ok());
    assert_eq!(invalid_key(toml("[log]\nretain_min_age = \"366d\"\n")), "log.retain_min_age");
}

#[test]
fn rules_key_and_flag() {
    assert_eq!(DaemonConfig::default().rules_path, None);
    let mut config = toml("[telemetry]\nrules = \"/etc/eyelid/rules.toml\"\n").unwrap();
    assert_eq!(config.rules_path, Some(PathBuf::from("/etc/eyelid/rules.toml")));
    let raw = RawCli::parse(args(&["--rules=/tmp/r.toml"]).into_iter().peekable()).unwrap();
    raw.apply_to(&mut config);
    assert_eq!(config.rules_path, Some(PathBuf::from("/tmp/r.toml")));
    assert!(DaemonConfig::help_text().contains("--rules <PATH>"));
}

#[test]
fn rules_file_parses_the_contract() {
    let rules = RulesConfig::parse(
        "# comment\n[hash_mismatch]\nenabled = false # off\nseverity = \"high\"\nmanifest = \"/tmp/m.b3\"\n",
    )
    .unwrap();
    assert_eq!(
        rules.hash_mismatch,
        Some(HashMismatchConfig {
            enabled: false,
            severity: Severity::High,
            manifest: PathBuf::from("/tmp/m.b3"),
        })
    );
    assert_eq!(RulesConfig::parse("").unwrap(), RulesConfig::default());
    let bare = RulesConfig::parse("[hash_mismatch]\n").unwrap().hash_mismatch.unwrap();
    assert_eq!(bare, HashMismatchConfig::default());
    assert!(bare.enabled);
    assert_eq!(bare.severity, Severity::Critical);
}

#[test]
fn rules_file_rejects_typos_and_bad_values() {
    let parse_err = |body: &str| match RulesConfig::parse(body) {
        Err(ConfigError::Parse(msg)) => msg,
        other => panic!("expected Parse error for {body:?}, got {other:?}"),
    };
    assert!(parse_err("[hash_mismach]\n").contains("unknown section [hash_mismach]"));
    assert!(parse_err("[hash_mismatch]\nsevarity = \"low\"\n").contains("unknown key 'sevarity'"));
    assert!(parse_err("enabled = true\n").contains("outside any section"));
    assert!(parse_err("[hash_mismatch]\njunk\n").contains("line 2"));
    for body in [
        "[hash_mismatch]\nseverity = \"urgent\"\n",
        "[hash_mismatch]\nenabled = maybe\n",
        "[hash_mismatch]\nmanifest = \"\"\n",
    ] {
        assert!(matches!(RulesConfig::parse(body), Err(ConfigError::InvalidValue { .. })), "{body}");
    }
}

#[test]
fn validate_sealing_checks_heartbeat_against_epoch() {
    let mut config = DaemonConfig::default();
    config.heartbeat_secs = 60;
    assert!(config.validate_sealing(900).is_ok());
    config.heartbeat_secs = 900;
    assert!(config.validate_sealing(900).is_ok());
    config.heartbeat_secs = 901;
    assert!(config.validate_sealing(900).is_err());
    config.heartbeat_secs = 0;
    assert!(config.validate_sealing(900).is_err());
}
