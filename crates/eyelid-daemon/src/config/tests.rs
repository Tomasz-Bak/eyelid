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
    assert_eq!(
        "Binary".parse::<OutputFormat>().unwrap(),
        OutputFormat::Binary
    );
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
}

#[test]
fn size_and_duration_success_units() {
    assert_eq!(parse_size("k", "7").unwrap(), 7);
    assert_eq!(parse_size("k", "3KiB").unwrap(), 3072);
    assert_eq!(parse_size("k", "2GiB").unwrap(), 2 << 30);
    assert_eq!(parse_duration("k", "90").unwrap(), Duration::from_secs(90));
    assert_eq!(parse_duration("k", "90s").unwrap(), Duration::from_secs(90));
    assert_eq!(parse_duration("k", "2m").unwrap(), Duration::from_secs(120));
    assert_eq!(
        parse_duration("k", "1h").unwrap(),
        Duration::from_secs(3600)
    );
    assert_eq!(
        parse_duration("k", "1d").unwrap(),
        Duration::from_secs(86_400)
    );
}

#[test]
fn retain_age_zero_means_off() {
    for zero in [
        "retain_age = 0",
        "retain_age = \"0\"",
        "retain_age = \"0d\"",
    ] {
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

    let raw = RawCli::parse(
        args(&["--log-dir=/tmp/x", "--seal-key", "/tmp/k"])
            .into_iter()
            .peekable(),
    )
    .unwrap();
    let mut config = DaemonConfig::default();
    raw.apply_to(&mut config);
    assert_eq!(config.log.dir, Some(PathBuf::from("/tmp/x")));
    assert_eq!(config.seal_key, PathBuf::from("/tmp/k"));
}

#[test]
fn retain_bytes_must_cover_two_segments() {
    assert!(toml("[log]\nsegment_max_bytes = \"64MiB\"\nretain_bytes = \"128MiB\"\n").is_ok());
    assert_eq!(
        invalid_key(toml(
            "[log]\nsegment_max_bytes = \"64MiB\"\nretain_bytes = \"127MiB\"\n"
        )),
        "log.retain_bytes"
    );
    // Key order in the file does not matter.
    assert!(toml("[log]\nretain_bytes = \"256MiB\"\nsegment_max_bytes = \"128MiB\"\n").is_ok());
}

#[test]
fn retain_age_must_cover_the_minimum_age() {
    // The default minimum age is 7d.
    assert_eq!(
        invalid_key(toml("[log]\nretain_age = \"1d\"\n")),
        "log.retain_age"
    );
    assert!(toml("[log]\nretain_age = \"7d\"\n").is_ok());
    assert!(toml("[log]\nretain_age = \"1d\"\nretain_min_age = \"1d\"\n").is_ok());
    assert_eq!(
        invalid_key(toml(
            "[log]\nretain_age = \"1h\"\nretain_min_age = \"2h\"\n"
        )),
        "log.retain_age"
    );
}

#[test]
fn retain_min_age_bound() {
    assert!(toml("[log]\nretain_min_age = \"365d\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nretain_min_age = \"366d\"\n")),
        "log.retain_min_age"
    );
}

#[test]
fn rules_key_and_flag() {
    assert_eq!(DaemonConfig::default().rules_path, None);
    let mut config = toml("[telemetry]\nrules = \"/etc/eyelid/rules.toml\"\n").unwrap();
    assert_eq!(
        config.rules_path,
        Some(PathBuf::from("/etc/eyelid/rules.toml"))
    );
    let raw = RawCli::parse(args(&["--rules=/tmp/r.toml"]).into_iter().peekable()).unwrap();
    raw.apply_to(&mut config);
    assert_eq!(config.rules_path, Some(PathBuf::from("/tmp/r.toml")));
    assert!(DaemonConfig::help_text().contains("--rules <PATH>"));
    assert!(DaemonConfig::help_text()
        .contains("eyelidd hardware <show|diff|accept|remove> [OPTIONS] [ID...]"));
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
    let bare = RulesConfig::parse("[hash_mismatch]\n")
        .unwrap()
        .hash_mismatch
        .unwrap();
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
        assert!(
            matches!(
                RulesConfig::parse(body),
                Err(ConfigError::InvalidValue { .. })
            ),
            "{body}"
        );
    }
}

#[test]
fn validate_sealing_checks_heartbeat_against_epoch() {
    let mut config = DaemonConfig {
        heartbeat_secs: 60,
        ..DaemonConfig::default()
    };
    assert!(config.validate_sealing(900).is_ok());
    config.heartbeat_secs = 900;
    assert!(config.validate_sealing(900).is_ok());
    config.heartbeat_secs = 901;
    assert!(config.validate_sealing(900).is_err());
    config.heartbeat_secs = 0;
    assert!(config.validate_sealing(900).is_err());
}

fn cli(list: &[&str]) -> Result<RawCli, ConfigError> {
    RawCli::parse(args(list).into_iter().peekable())
}

fn temp_config(name: &str, body: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("eyelid-config-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn error_messages_name_the_offender() {
    assert_eq!(
        ConfigError::InvalidValue {
            key: "k".into(),
            message: "m".into()
        }
        .to_string(),
        "Invalid value for 'k': m"
    );
    assert_eq!(
        ConfigError::MissingValue("--rules".into()).to_string(),
        "Missing value for argument '--rules'"
    );
    assert_eq!(
        ConfigError::UnknownArgument("--x".into()).to_string(),
        "Unknown argument '--x'"
    );
    assert_eq!(
        ConfigError::Parse("bad".into()).to_string(),
        "Parse error: bad"
    );
    let io = ConfigError::from(std::io::Error::from_raw_os_error(libc::ENOENT));
    assert!(io.to_string().starts_with("I/O error: "));
    assert!(std::error::Error::source(&io).is_some());
    assert!(std::error::Error::source(&ConfigError::Parse("x".into())).is_none());
}

#[test]
fn cli_values_by_space_and_by_equals() {
    let raw = cli(&[
        "eyelidd",
        "-c",
        "/c.toml",
        "--format=ansi",
        "-w",
        "/w",
        "--rules=/r",
        "--user",
        "alice",
        "--group=staff",
        "-p",
        "/p.pid",
        "--seal-key",
        "/k",
        "--log-dir=/logs",
        "--hash",
        "/a",
        "--hash=/b",
    ])
    .unwrap();
    let mut config = DaemonConfig::default();
    raw.apply_to(&mut config);
    assert_eq!(config.format, OutputFormat::Ansi);
    assert_eq!(config.whitelist_path, Some(PathBuf::from("/w")));
    assert_eq!(config.rules_path, Some(PathBuf::from("/r")));
    assert_eq!(
        (config.user.as_deref(), config.group.as_deref()),
        (Some("alice"), Some("staff"))
    );
    assert_eq!(config.pidfile, Some(PathBuf::from("/p.pid")));
    assert_eq!(config.seal_key, PathBuf::from("/k"));
    assert_eq!(config.log.dir, Some(PathBuf::from("/logs")));
    assert_eq!(
        config.hash_paths,
        [PathBuf::from("/a"), PathBuf::from("/b")]
    );
}

#[test]
fn cli_switches_apply_and_reject_values() {
    let raw = cli(&["--no-bpf", "--no-observe", "--check-caps", "-f", "-h", "-V"]).unwrap();
    let mut config = DaemonConfig::default();
    raw.apply_to(&mut config);
    assert!(!config.bpf && !config.observe);
    assert!(config.check_caps && config.foreground && config.show_help && config.show_version);
    for bad in ["--no-bpf=1", "--help=yes", "-f=no", "--check-caps=true"] {
        assert!(
            matches!(cli(&[bad]), Err(ConfigError::UnknownArgument(a)) if a == bad),
            "{bad}"
        );
    }
    // A value given with a switch's value-taking sibling still counts as a value.
    assert_eq!(cli(&["--user="]).unwrap().user.as_deref(), Some(""));
}

#[test]
fn cli_rejects_unknown_and_incomplete_arguments() {
    assert!(matches!(cli(&["--bogus"]), Err(ConfigError::UnknownArgument(a)) if a == "--bogus"));
    // The first non-option argument is the program name; a second positional is an error.
    assert!(cli(&["eyelidd"]).is_ok());
    assert!(
        matches!(cli(&["eyelidd", "stray"]), Err(ConfigError::UnknownArgument(a)) if a == "stray")
    );
    for flag in [
        "--rules",
        "-c",
        "--user",
        "--log-dir",
        "--hash",
        "--format",
        "-p",
    ] {
        assert!(
            matches!(cli(&[flag]), Err(ConfigError::MissingValue(f)) if f == flag),
            "{flag}"
        );
    }
    assert!(matches!(
        cli(&["--format", "xml"]),
        Err(ConfigError::InvalidValue { .. })
    ));
    // A value that itself starts with '=' keeps it; only the first '=' splits.
    assert_eq!(
        cli(&["--rules==x"]).unwrap().rules_path,
        Some(PathBuf::from("=x"))
    );
    assert_eq!(
        cli(&["-w=a=b"]).unwrap().whitelist_path,
        Some(PathBuf::from("a=b"))
    );
}

#[test]
fn cli_empty_log_dir_means_stdout_mode_and_untouched_options_keep_the_file_values() {
    let mut config = DaemonConfig::default();
    config
        .apply_toml_str("[daemon]\nuser = \"a\"\npidfile = \"/x.pid\"\n[telemetry]\nbpf = true\n[log]\ndir = \"/from/toml\"\n")
        .unwrap();
    assert_eq!(config.log.dir, Some(PathBuf::from("/from/toml")));
    cli(&["--log-dir="]).unwrap().apply_to(&mut config);
    assert_eq!(config.log.dir, None);
    assert_eq!(config.user.as_deref(), Some("a"));
    assert_eq!(config.pidfile, Some(PathBuf::from("/x.pid")));
    assert!(config.bpf);
}

#[test]
fn from_args_and_file_layers_cli_over_the_config_file() {
    let path = temp_config(
        "layers",
        "[daemon]\nformat = \"binary\"\nforeground = false\n[telemetry]\nrules = \"/from/file\"\nbpf = false\n[dns]\nobserve = false\n",
    );
    let config = DaemonConfig::from_args_and_file(args(&[
        "eyelidd",
        "-c",
        path.to_str().unwrap(),
        "--format",
        "ansi",
    ]))
    .unwrap();
    assert_eq!(config.format, OutputFormat::Ansi, "the command line wins");
    assert!(
        !config.foreground && !config.bpf && !config.observe,
        "the file applies where the CLI is silent"
    );
    assert_eq!(config.rules_path, Some(PathBuf::from("/from/file")));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn from_args_and_file_reports_unreadable_and_invalid_config_files() {
    let missing =
        std::env::temp_dir().join(format!("eyelid-config-missing-{}.toml", std::process::id()));
    let err =
        DaemonConfig::from_args_and_file(args(&["-c", missing.to_str().unwrap()])).unwrap_err();
    assert!(matches!(err, ConfigError::Io(_)), "{err}");
    let bad = temp_config("invalid", "[log]\nsegment_max_bytes = 1\n");
    let err = DaemonConfig::from_args_and_file(args(&["-c", bad.to_str().unwrap()])).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidValue { key, .. } if key == "log.segment_max_bytes"));
    // --help and --version never touch the file, so a broken one cannot hide them.
    let config =
        DaemonConfig::from_args_and_file(args(&["-c", missing.to_str().unwrap(), "--help"]))
            .unwrap();
    assert!(config.show_help);
    let config =
        DaemonConfig::from_args_and_file(args(&["-c", bad.to_str().unwrap(), "-V"])).unwrap();
    assert!(config.show_version);
    let _ = std::fs::remove_file(&bad);
}

#[test]
fn daemon_and_dns_keys_are_applied() {
    let config = toml(
        "[daemon]\nformat = \"ansi\"\npidfile = \"/run/e.pid\"\nuser = \"u\"\ngroup = \"g\"\nforeground = false\n\
         heartbeat_secs = 86400\nseal_key = \"/k\"\n[dns]\nobserve = false\nresponse_timeout_ms = 250\n\
         [telemetry]\nhash_cache_capacity = 8\nstale_socket_timeout_secs = 30\nwhitelist = \"/w\"\nbpf = false\n",
    )
    .unwrap();
    assert_eq!(config.format, OutputFormat::Ansi);
    assert_eq!(config.pidfile, Some(PathBuf::from("/run/e.pid")));
    assert_eq!(
        (config.user.as_deref(), config.group.as_deref()),
        (Some("u"), Some("g"))
    );
    assert!(!config.foreground && !config.observe && !config.bpf);
    assert_eq!(config.heartbeat_secs, MAX_HEARTBEAT_SECS);
    assert_eq!(config.seal_key, PathBuf::from("/k"));
    assert_eq!(config.response_timeout_ms, 250);
    assert_eq!(
        (config.hash_cache_capacity, config.stale_socket_timeout_secs),
        (8, 30)
    );
    assert_eq!(config.whitelist_path, Some(PathBuf::from("/w")));
}

#[test]
fn dns_resolver_change_parses_severities_and_writers() {
    let rules = RulesConfig::parse("[dns_resolver_change]\n").unwrap();
    assert_eq!(
        rules.dns_resolver_change,
        Some(DnsResolverChangeConfig::default())
    );
    let c = rules.dns_resolver_change.unwrap();
    assert_eq!(
        (c.severity, c.allowed_severity, c.writer_severity),
        (Severity::Medium, Severity::Low, Severity::High)
    );
    assert!(c.writers.is_empty());

    let c = RulesConfig::parse(
        "[dns_resolver_change]\nseverity = \"critical\"\nallowed_severity = \"medium\"\n\
         writer_severity = \"critical\"\nwriters = \"/usr/bin/perl  /usr/sbin/dhclient\"\n",
    )
    .unwrap()
    .dns_resolver_change
    .unwrap();
    assert_eq!(
        (c.severity, c.allowed_severity, c.writer_severity),
        (Severity::Critical, Severity::Medium, Severity::Critical)
    );
    assert_eq!(c.writers, ["/usr/bin/perl", "/usr/sbin/dhclient"]);

    let many = (0..257)
        .map(|i| format!("/srv/w{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    match RulesConfig::parse(&format!("[dns_resolver_change]\nwriters = \"{many}\"\n")) {
        Err(ConfigError::InvalidValue { key, message }) => {
            assert_eq!(key, "dns_resolver_change.writers");
            assert!(message.contains("256"), "{message}");
        }
        other => panic!("expected InvalidValue, got {other:?}"),
    }
}

#[test]
fn dns_security_rules_parse_their_settings() {
    let rules = RulesConfig::parse(
        "[dns_conflicting_response]\nseverity = \"high\"\n\
         [dns_unlisted_resolver]\nallow = \"100.64.0.0/10  192.168.1.1 fd00::/8\"\n\
         resolv_conf = \"/etc/resolv.conf\"\nignore_loopback = false\nseverity = \"medium\"\n\
         [dns_resolver_change]\nenabled = false\n",
    )
    .unwrap();
    let c = rules.dns_conflicting_response.unwrap();
    assert_eq!((c.enabled, c.severity), (true, Severity::High));
    let u = rules.dns_unlisted_resolver.unwrap();
    assert_eq!(
        u.allow.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["100.64.0.0/10", "192.168.1.1", "fd00::/8"]
    );
    assert_eq!(u.resolv_conf, [PathBuf::from("/etc/resolv.conf")]);
    assert!(!u.ignore_loopback);
    assert_eq!(u.severity, Severity::Medium);
    assert!(!rules.dns_resolver_change.unwrap().enabled);
    // Absent sections stay unconfigured.
    let none = RulesConfig::parse("[dns_blocklist]\n").unwrap();
    assert!(none.dns_conflicting_response.is_none() && none.dns_unlisted_resolver.is_none());
}

#[test]
fn late_window_is_configurable_and_bounded() {
    assert_eq!(
        DaemonConfig::default().late_window_ms,
        eyelid_dns::DEFAULT_LATE_WINDOW_MS
    );
    assert_eq!(
        toml("[dns]\nlate_window_ms = 0\n").unwrap().late_window_ms,
        0
    );
    assert_eq!(
        toml("[dns]\nlate_window_ms = 600000\n")
            .unwrap()
            .late_window_ms,
        MAX_LATE_WINDOW_MS
    );
    assert_eq!(
        invalid_key(toml("[dns]\nlate_window_ms = 600001\n")),
        "dns.late_window_ms"
    );
    assert_eq!(
        invalid_key(toml("[dns]\nlate_window_ms = soon\n")),
        "dns.late_window_ms"
    );
    let shipped = toml(include_str!("../../../../init/eyelid.toml")).unwrap();
    assert_eq!(shipped.late_window_ms, eyelid_dns::DEFAULT_LATE_WINDOW_MS);
}

#[test]
fn daemon_and_dns_values_are_validated() {
    assert_eq!(
        invalid_key(toml("[daemon]\nheartbeat_secs = 86401\n")),
        "daemon.heartbeat_secs"
    );
    assert_eq!(
        invalid_key(toml("[daemon]\nheartbeat_secs = -1\n")),
        "daemon.heartbeat_secs"
    );
    assert_eq!(
        toml("[daemon]\nheartbeat_secs = 0\n")
            .unwrap()
            .heartbeat_secs,
        0
    );
    assert_eq!(
        invalid_key(toml("[daemon]\nseal_key = \"\"\n")),
        "daemon.seal_key"
    );
    assert_eq!(
        invalid_key(toml("[dns]\nresponse_timeout_ms = 0\n")),
        "dns.response_timeout_ms"
    );
    assert_eq!(
        invalid_key(toml("[dns]\nresponse_timeout_ms = fast\n")),
        "dns.response_timeout_ms"
    );
    assert_eq!(
        invalid_key(toml("[daemon]\nforeground = yes\n")),
        "daemon.foreground"
    );
    assert_eq!(invalid_key(toml("[dns]\nobserve = 1\n")), "dns.observe");
    assert_eq!(
        invalid_key(toml("[telemetry]\nbpf = on\n")),
        "telemetry.bpf"
    );
    assert_eq!(
        invalid_key(toml("[log]\nappend_only = nope\n")),
        "log.append_only"
    );
    assert_eq!(
        invalid_key(toml("[telemetry]\nhash_cache_capacity = -4\n")),
        "telemetry.hash_cache_capacity"
    );
    assert_eq!(
        invalid_key(toml("[telemetry]\nstale_socket_timeout_secs = 1.5\n")),
        "telemetry.stale_socket_timeout_secs"
    );
    assert_eq!(invalid_key(toml("[daemon]\nformat = \"json\"\n")), "format");
}

#[test]
fn toml_syntax_errors_name_the_line_and_unknown_keys_are_ignored() {
    match toml("[daemon]\nuser = \"a\"\nthis is not a pair\n") {
        Err(ConfigError::Parse(msg)) => {
            assert!(msg.contains("line 3"), "{msg}");
            assert!(msg.contains("this is not a pair"), "{msg}");
        }
        other => panic!("expected Parse error, got {other:?}"),
    }
    // Forward-compatible: unknown keys and sections are skipped, known ones around them apply.
    let config = toml("[future]\nx = 1\n[daemon]\nunknown = 2\nuser = \"a\"\n").unwrap();
    assert_eq!(config.user.as_deref(), Some("a"));
    // Comments, blank lines and trailing comments do not disturb parsing.
    let config = toml("# top\n\n[daemon] # section\nuser = \"b\" # who\n").unwrap();
    assert_eq!(config.user.as_deref(), Some("b"));
    // Keys before any section match nothing.
    assert_eq!(toml("user = \"x\"\n").unwrap().user, None);
}

#[test]
fn size_and_duration_parsing_rejects_malformed_values() {
    let invalid =
        |key: &str, val: &str, parse: fn(&str, &str) -> Result<u64, ConfigError>| match parse(
            key, val,
        ) {
            Err(ConfigError::InvalidValue { key: k, message }) => {
                assert_eq!(k, key);
                message
            }
            other => panic!("{val:?} parsed as {other:?}"),
        };
    let size = |k: &str, v: &str| parse_size(k, v);
    let dur = |k: &str, v: &str| parse_duration(k, v).map(|d| d.as_secs());
    assert!(invalid("k", "10MB", size).contains("expected bytes or"));
    assert!(invalid("k", "10 MiB", size).contains("expected bytes or"));
    assert!(invalid("k", "MiB", size).contains("invalid number"));
    assert!(invalid("k", "", size).contains("invalid number"));
    assert!(invalid("k", "-1", size).contains("expected bytes or"));
    assert!(invalid("k", "99999999999999999999", size).contains("invalid number"));
    assert!(invalid("k", "18446744073709551615GiB", size).contains("too large"));
    assert!(invalid("k", "1w", dur).contains("expected seconds or"));
    assert!(invalid("k", "d", dur).contains("invalid number"));
    assert!(invalid("k", "18446744073709551615d", dur).contains("too large"));
    // Case matters for units, and surrounding whitespace does not.
    assert!(invalid("k", "1mib", size).contains("expected bytes or"));
    assert_eq!(parse_size("k", " 2KiB ").unwrap(), 2048);
    assert_eq!(
        parse_duration("k", "2h").unwrap(),
        Duration::from_secs(7200)
    );
    assert_eq!(parse_duration("k", "0").unwrap(), Duration::ZERO);
    assert_eq!(parse_size("k", "18446744073709551615").unwrap(), u64::MAX);
}

#[test]
fn log_bounds_are_inclusive_at_both_ends() {
    assert!(toml("[log]\nsegment_max_bytes = \"1MiB\"\nretain_bytes = \"2MiB\"\n").is_ok());
    assert_eq!(
        invalid_key(toml(
            "[log]\nsegment_max_bytes = \"1MiB\"\nretain_bytes = \"2097151\"\n"
        )),
        "log.retain_bytes"
    );
    assert!(toml("[log]\nsegment_max_bytes = \"1GiB\"\nretain_bytes = \"2GiB\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_bytes = \"1023KiB\"\n")),
        "log.segment_max_bytes"
    );
    assert_eq!(
        invalid_key(toml(
            "[log]\nsegment_max_bytes = \"1025MiB\"\nretain_bytes = \"4GiB\"\n"
        )),
        "log.segment_max_bytes"
    );
    assert!(toml("[log]\nsegment_max_age = \"1m\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_age = \"59\"\n")),
        "log.segment_max_age"
    );
    assert!(toml("[log]\nsegment_max_age = \"30d\"\n").is_ok());
    assert_eq!(
        invalid_key(toml("[log]\nsegment_max_age = \"31d\"\n")),
        "log.segment_max_age"
    );
    // retain_age equal to retain_min_age is the smallest allowed.
    assert!(toml("[log]\nretain_min_age = \"1d\"\nretain_age = \"1d\"\n").is_ok());
    assert_eq!(
        invalid_key(toml(
            "[log]\nretain_min_age = \"1d\"\nretain_age = \"86399\"\n"
        )),
        "log.retain_age"
    );
    // A huge segment size must not overflow the 2x check into a pass.
    assert_eq!(
        invalid_key(toml(
            "[log]\nsegment_max_bytes = \"18446744073709551615\"\n"
        )),
        "log.segment_max_bytes"
    );
}

#[test]
fn validate_sealing_messages_name_the_heartbeat_key() {
    let mut config = DaemonConfig {
        heartbeat_secs: 0,
        ..DaemonConfig::default()
    };
    let err = config.validate_sealing(900).unwrap_err();
    assert!(
        matches!(&err, ConfigError::InvalidValue { key, .. } if key == "daemon.heartbeat_secs")
    );
    assert!(err.to_string().contains("non-zero"), "{err}");
    config.heartbeat_secs = 1000;
    assert!(config
        .validate_sealing(900)
        .unwrap_err()
        .to_string()
        .contains("(900 s)"));
}

#[test]
fn rules_file_edge_cases() {
    // A repeated section keeps earlier keys; the last value of a repeated key wins.
    let rules = RulesConfig::parse("[hash_mismatch]\nseverity = \"low\"\n[hash_mismatch]\nseverity = \"medium\"\nenabled = false\n")
        .unwrap()
        .hash_mismatch
        .unwrap();
    assert_eq!(rules.severity, Severity::Medium);
    assert!(!rules.enabled);
    // Whitespace around the section name is tolerated; inline comments are stripped.
    assert!(RulesConfig::parse("[ hash_mismatch ] # x\n")
        .unwrap()
        .hash_mismatch
        .is_some());
    // Quoted and bare values are equivalent.
    let bare = RulesConfig::parse("[hash_mismatch]\nmanifest = /m.b3\n")
        .unwrap()
        .hash_mismatch
        .unwrap();
    assert_eq!(bare.manifest, PathBuf::from("/m.b3"));
    // An unknown section is rejected even if keys follow it.
    assert!(RulesConfig::parse("[other]\nenabled = true\n").is_err());
}

fn set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn new_rule_sections_default_to_enabled_with_contract_defaults() {
    let all = RulesConfig::parse(
        "[fileless_exec]\n[writable_dir_exec]\n[service_shell]\n[privilege_change]\n[shell_connect]\n[new_listener]\n[dns_blocklist]\n",
    )
    .unwrap();
    let fileless = all.fileless_exec.unwrap();
    assert!(fileless.enabled);
    assert_eq!(fileless.severity, Severity::Critical);

    let writable = all.writable_dir_exec.unwrap();
    assert!(writable.enabled);
    assert_eq!(writable.severity, Severity::High);
    assert_eq!(writable.dirs, ["/tmp", "/var/tmp", "/dev/shm"]);
    assert!(writable.allow_paths.is_empty() && writable.allow_parents.is_empty());

    let shell = all.service_shell.unwrap();
    assert_eq!(shell.severity, Severity::High);
    assert_eq!(
        shell.shells,
        set(&[
            "sh", "bash", "dash", "zsh", "ksh", "mksh", "csh", "tcsh", "fish", "busybox", "python",
            "python3", "perl", "ruby", "php", "lua", "nc", "ncat", "netcat", "socat"
        ])
    );
    assert_eq!(
        shell.services,
        set(&[
            "nginx",
            "apache2",
            "httpd",
            "lighttpd",
            "caddy",
            "php-fpm",
            "php-fpm8.2",
            "php-fpm8.3",
            "node",
            "java",
            "tomcat",
            "postgres",
            "mysqld",
            "mariadbd",
            "redis-server",
            "mongod",
            "named",
            "dnsmasq",
            "vsftpd",
            "proftpd",
            "smbd",
            "exim4",
            "postfix",
            "dovecot"
        ])
    );

    let privilege = all.privilege_change.unwrap();
    assert!(privilege.enabled);
    assert_eq!(
        privilege.allow_parents,
        set(&[
            "sudo", "sudo-rs", "su", "doas", "pkexec", "login", "sshd", "cron", "crond", "atd",
            "systemd", "polkitd"
        ])
    );

    let connect = all.shell_connect.unwrap();
    assert_eq!(connect.severity, Severity::High);
    assert_eq!(
        connect.comms,
        set(&[
            "sh", "bash", "dash", "zsh", "ksh", "mksh", "nc", "ncat", "netcat", "socat", "telnet"
        ])
    );
    assert!(connect.ports.is_empty());
    assert!(connect.ignore_loopback);

    let listener = all.new_listener.unwrap();
    assert_eq!(listener.severity, Severity::Medium);
    assert_eq!(listener.allow_ports, HashSet::from([22, 53, 80, 443]));
    assert_eq!(
        listener.allow_comms,
        set(&[
            "sshd",
            "systemd",
            "systemd-resolve",
            "dnsmasq",
            "named",
            "nginx",
            "apache2",
            "httpd",
            "cupsd"
        ])
    );
    assert!(listener.ignore_loopback);

    let dns = all.dns_blocklist.unwrap();
    assert_eq!(dns.severity, Severity::High);
    assert_eq!(dns.blocklist, PathBuf::from("/etc/eyelid/blocklist.txt"));
}

#[test]
fn stale_binary_section_defaults_to_low_and_takes_the_common_keys() {
    let d = RulesConfig::parse("[stale_binary]\n").unwrap();
    assert_eq!(
        d.stale_binary,
        Some(StaleBinaryConfig {
            enabled: true,
            severity: Severity::Low
        })
    );
    let r = RulesConfig::parse("[stale_binary]\nenabled = false\nseverity = \"medium\"\n").unwrap();
    assert_eq!(
        r.stale_binary,
        Some(StaleBinaryConfig {
            enabled: false,
            severity: Severity::Medium
        })
    );
    let err = RulesConfig::parse("[stale_binary]\nallow = \"x\"\n").unwrap_err();
    assert!(err
        .to_string()
        .contains("unknown key 'allow' in [stale_binary]"));
}

#[test]
fn new_rule_sections_accept_overrides() {
    let rules = RulesConfig::parse(
        r#"
[fileless_exec]
enabled = false
severity = "high"
[writable_dir_exec]
severity = "medium"
dirs = "/srv/upload/ /mnt"
allow_paths = "/tmp/ok"
allow_parents = "make cargo"
[service_shell]
shells = "sh"
services = "nginx redis-server"
[privilege_change]
enabled = false
allow_parents = ""
[shell_connect]
comms = "bash"
ports = "4444 31337"
ignore_loopback = false
[new_listener]
enabled = false
allow_ports = "22 8080"
allow_comms = ""
ignore_loopback = false
severity = "low"
[dns_blocklist]
blocklist = "/srv/bl.txt"
severity = "critical"
"#,
    )
    .unwrap();
    assert_eq!(
        rules.fileless_exec,
        Some(FilelessExecConfig {
            enabled: false,
            severity: Severity::High
        })
    );
    let writable = rules.writable_dir_exec.unwrap();
    assert_eq!(writable.severity, Severity::Medium);
    assert_eq!(
        writable.dirs,
        ["/srv/upload", "/mnt"],
        "trailing slash dropped"
    );
    assert_eq!(writable.allow_paths, ["/tmp/ok"]);
    assert_eq!(writable.allow_parents, set(&["make", "cargo"]));
    let shell = rules.service_shell.unwrap();
    assert_eq!(
        (shell.shells, shell.services),
        (set(&["sh"]), set(&["nginx", "redis-server"]))
    );
    let privilege = rules.privilege_change.unwrap();
    assert!(!privilege.enabled && privilege.allow_parents.is_empty());
    let connect = rules.shell_connect.unwrap();
    assert_eq!(connect.comms, set(&["bash"]));
    assert_eq!(connect.ports, HashSet::from([4444, 31337]));
    assert!(!connect.ignore_loopback);
    let listener = rules.new_listener.unwrap();
    assert!(!listener.enabled && !listener.ignore_loopback);
    assert_eq!(listener.severity, Severity::Low);
    assert_eq!(listener.allow_ports, HashSet::from([22, 8080]));
    assert!(listener.allow_comms.is_empty());
    let dns = rules.dns_blocklist.unwrap();
    assert_eq!(
        (dns.blocklist, dns.severity),
        (PathBuf::from("/srv/bl.txt"), Severity::Critical)
    );
}

#[test]
fn foreign_exec_sections_default_and_parse_their_keys() {
    let d = RulesConfig::parse("[foreign_exec]\n[foreign_exec_dropped]\n").unwrap();
    assert_eq!(
        d.foreign_exec,
        Some(ForeignExecConfig {
            enabled: true,
            severity: Severity::Medium,
            allow: vec![]
        })
    );
    assert_eq!(
        d.foreign_exec_dropped,
        Some(ForeignExecDroppedConfig {
            enabled: true,
            severity: Severity::High
        })
    );
    let r = RulesConfig::parse(
        "[foreign_exec]\nenabled = false\nseverity = \"low\"\nallow = \"docker-*.scope libpod-?.scope\"\n\
         [foreign_exec_dropped]\nseverity = \"critical\"\n",
    )
    .unwrap();
    assert_eq!(
        r.foreign_exec,
        Some(ForeignExecConfig {
            enabled: false,
            severity: Severity::Low,
            allow: vec!["docker-*.scope".into(), "libpod-?.scope".into()]
        })
    );
    assert_eq!(r.foreign_exec_dropped.unwrap().severity, Severity::Critical);
    // The dropped rule has no allow list.
    let err = RulesConfig::parse("[foreign_exec_dropped]\nallow = \"docker-*\"\n").unwrap_err();
    assert!(err
        .to_string()
        .contains("unknown key 'allow' in [foreign_exec_dropped]"));
    let err = RulesConfig::parse("[foreign_exec]\nallowed = \"x\"\n").unwrap_err();
    assert!(err
        .to_string()
        .contains("unknown key 'allowed' in [foreign_exec]"));
}

#[test]
fn image_mismatch_section_defaults_and_takes_its_directory() {
    let d = RulesConfig::parse("[image_mismatch]\n").unwrap();
    assert_eq!(
        d.image_mismatch,
        Some(ImageMismatchConfig {
            enabled: true,
            severity: Severity::Critical,
            image_manifests: PathBuf::from("/etc/eyelid/images"),
        })
    );
    let r = RulesConfig::parse(
        "[image_mismatch]\nseverity = \"high\"\nimage_manifests = \"/srv/images\"\n",
    )
    .unwrap();
    let r = r.image_mismatch.unwrap();
    assert_eq!(
        (r.severity, r.image_manifests),
        (Severity::High, PathBuf::from("/srv/images"))
    );
    let err = RulesConfig::parse("[image_mismatch]\nmanifest = \"/m\"\n").unwrap_err();
    assert!(err
        .to_string()
        .contains("unknown key 'manifest' in [image_mismatch]"));
    assert!(RulesConfig::parse("[image_mismatch]\nimage_manifests = \"\"\n").is_err());
}

#[test]
fn new_rule_bad_values_name_their_key() {
    for (body, key) in [
        (
            "[fileless_exec]\nseverity = \"urgent\"\n",
            "fileless_exec.severity",
        ),
        (
            "[fileless_exec]\nenabled = maybe\n",
            "fileless_exec.enabled",
        ),
        (
            "[writable_dir_exec]\ndirs = \"/tmp relative\"\n",
            "writable_dir_exec.dirs",
        ),
        (
            "[writable_dir_exec]\ndirs = \"/\"\n",
            "writable_dir_exec.dirs",
        ),
        (
            "[writable_dir_exec]\nallow_paths = \"bin/x\"\n",
            "writable_dir_exec.allow_paths",
        ),
        ("[service_shell]\nenabled = 2\n", "service_shell.enabled"),
        (
            "[privilege_change]\nseverity = \"\"\n",
            "privilege_change.severity",
        ),
        (
            "[shell_connect]\nports = \"80 65536\"\n",
            "shell_connect.ports",
        ),
        ("[shell_connect]\nports = \"http\"\n", "shell_connect.ports"),
        (
            "[shell_connect]\nignore_loopback = \"yes\"\n",
            "shell_connect.ignore_loopback",
        ),
        (
            "[new_listener]\nallow_ports = \"-1\"\n",
            "new_listener.allow_ports",
        ),
        (
            "[new_listener]\nignore_loopback = 1\n",
            "new_listener.ignore_loopback",
        ),
        (
            "[dns_blocklist]\nblocklist = \"\"\n",
            "dns_blocklist.blocklist",
        ),
        (
            "[dns_unlisted_resolver]\nallow = \"192.0.2.53 resolver\"\n",
            "dns_unlisted_resolver.allow",
        ),
        (
            "[dns_unlisted_resolver]\nallow = \"10.0.0.1/8\"\n",
            "dns_unlisted_resolver.allow",
        ),
        (
            "[dns_unlisted_resolver]\nresolv_conf = \"etc/resolv.conf\"\n",
            "dns_unlisted_resolver.resolv_conf",
        ),
        (
            "[dns_conflicting_response]\nseverity = \"loud\"\n",
            "dns_conflicting_response.severity",
        ),
        (
            "[dns_resolver_change]\nallowed_severity = \"loud\"\n",
            "dns_resolver_change.allowed_severity",
        ),
        (
            "[dns_resolver_change]\nwriter_severity = \"\"\n",
            "dns_resolver_change.writer_severity",
        ),
        (
            "[dns_resolver_change]\nwriters = \"/usr/bin/perl perl\"\n",
            "dns_resolver_change.writers",
        ),
        (
            "[dns_resolver_change]\nwriters = \"/\"\n",
            "dns_resolver_change.writers",
        ),
    ] {
        match RulesConfig::parse(body) {
            Err(ConfigError::InvalidValue { key: got, .. }) => assert_eq!(got, key, "{body}"),
            other => panic!("expected InvalidValue for {body:?}, got {other:?}"),
        }
    }
}

#[test]
fn new_rule_unknown_keys_are_rejected_per_section() {
    for (body, want) in [
        (
            "[fileless_exec]\ndirs = \"/tmp\"\n",
            "unknown key 'dirs' in [fileless_exec]",
        ),
        (
            "[writable_dir_exec]\nshells = \"sh\"\n",
            "unknown key 'shells' in [writable_dir_exec]",
        ),
        (
            "[service_shell]\nports = \"1\"\n",
            "unknown key 'ports' in [service_shell]",
        ),
        (
            "[privilege_change]\nallow_ports = \"1\"\n",
            "unknown key 'allow_ports' in [privilege_change]",
        ),
        (
            "[shell_connect]\nallow_ports = \"1\"\n",
            "unknown key 'allow_ports' in [shell_connect]",
        ),
        (
            "[new_listener]\nports = \"1\"\n",
            "unknown key 'ports' in [new_listener]",
        ),
        (
            "[dns_blocklist]\nmanifest = \"/m\"\n",
            "unknown key 'manifest' in [dns_blocklist]",
        ),
        (
            "[hash_mismatch]\nblocklist = \"/b\"\n",
            "unknown key 'blocklist' in [hash_mismatch]",
        ),
        (
            "[dns_conflicting_response]\nallow = \"1.1.1.1\"\n",
            "unknown key 'allow' in [dns_conflicting_response]",
        ),
        (
            "[dns_resolver_change]\nallow = \"1.1.1.1\"\n",
            "unknown key 'allow' in [dns_resolver_change]",
        ),
        (
            "[dns_unlisted_resolver]\nservers = \"1.1.1.1\"\n",
            "unknown key 'servers' in [dns_unlisted_resolver]",
        ),
    ] {
        match RulesConfig::parse(body) {
            Err(ConfigError::Parse(msg)) => assert!(msg.contains(want), "{msg}"),
            other => panic!("expected Parse error for {body:?}, got {other:?}"),
        }
    }
}

/// The shipped template must parse with every rule present: the low-noise rules on, the
/// noisy ones (`new_listener`, `privilege_change`) present but off.
#[test]
fn shipped_rules_template_parses_with_the_intended_defaults() {
    let cfg = RulesConfig::parse(include_str!("../../../../init/rules.toml")).unwrap();
    let state = |enabled: Option<bool>| enabled.expect("section missing from init/rules.toml");
    assert!(state(cfg.hash_mismatch.as_ref().map(|r| r.enabled)));
    assert!(state(cfg.fileless_exec.as_ref().map(|r| r.enabled)));
    assert_eq!(
        cfg.image_mismatch,
        Some(ImageMismatchConfig::default()),
        "shipped section states the defaults"
    );
    assert!(state(cfg.stale_binary.as_ref().map(|r| r.enabled)));
    assert!(state(cfg.writable_dir_exec.as_ref().map(|r| r.enabled)));
    assert!(state(cfg.service_shell.as_ref().map(|r| r.enabled)));
    assert!(state(cfg.shell_connect.as_ref().map(|r| r.enabled)));
    assert!(state(cfg.dns_blocklist.as_ref().map(|r| r.enabled)));
    // DNS security: on, with an empty allow list and the default resolver files.
    let conflicting = cfg.dns_conflicting_response.as_ref().expect("section");
    assert_eq!(
        (conflicting.enabled, conflicting.severity),
        (true, Severity::Critical)
    );
    let unlisted = cfg.dns_unlisted_resolver.as_ref().expect("section");
    assert_eq!(unlisted, &DnsUnlistedResolverConfig::default());
    let change = cfg.dns_resolver_change.as_ref().expect("section");
    assert_eq!(change, &DnsResolverChangeConfig::default());
    assert!(!state(cfg.new_listener.as_ref().map(|r| r.enabled)));
    assert!(!state(cfg.privilege_change.as_ref().map(|r| r.enabled)));
    // Hardware and USB: everything on but the noisy mass-storage rule.
    let hw = cfg.hardware_change.as_ref().expect("hardware_change");
    assert!(hw.enabled);
    assert_eq!(hw.severity, Severity::High);
    assert_eq!(
        hw.classes,
        [
            DeviceClass::Pci,
            DeviceClass::Dmi,
            DeviceClass::Block,
            DeviceClass::Net,
            DeviceClass::Cpu
        ]
    );
    assert_eq!(hw.baseline, PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH));
    for (rule, enabled, severity) in [
        (&cfg.usb_unknown_device, true, Severity::Medium),
        (&cfg.usb_new_hid, true, Severity::High),
        (&cfg.usb_identity_mismatch, true, Severity::Critical),
        (&cfg.usb_suspicious_composite, true, Severity::High),
        (&cfg.usb_mass_storage, false, Severity::Low),
    ] {
        let rule = rule
            .as_ref()
            .expect("usb section missing from init/rules.toml");
        assert_eq!(rule.enabled, enabled);
        assert_eq!(rule.severity, severity);
        assert!(rule.allow.is_empty());
    }
}

#[test]
fn shipped_eyelid_template_keeps_the_device_defaults() {
    let mut config = DaemonConfig::default();
    config
        .apply_toml_str(include_str!("../../../../init/eyelid.toml"))
        .unwrap();
    assert_eq!(config.devices, DevicesConfig::default());
    assert!(config.devices.monitor);
    assert_eq!(config.devices.rescan_secs, 600);
}

#[test]
fn devices_section_defaults_overrides_and_bounds() {
    let config = DaemonConfig::default();
    assert!(config.devices.monitor);
    assert_eq!(config.devices.rescan_secs, 600);

    let config = toml("[devices]\nmonitor = false\nrescan_secs = 3600\n").unwrap();
    assert!(!config.devices.monitor);
    assert_eq!(config.devices.rescan_secs, 3600);

    for ok in ["0", "60", "86400"] {
        assert!(
            toml(&format!("[devices]\nrescan_secs = {ok}\n")).is_ok(),
            "{ok}"
        );
    }
    for bad in ["1", "59", "86401"] {
        assert_eq!(
            invalid_key(toml(&format!("[devices]\nrescan_secs = {bad}\n"))),
            "devices.rescan_secs"
        );
    }
    assert_eq!(
        invalid_key(toml("[devices]\nrescan_secs = often\n")),
        "devices.rescan_secs"
    );
    assert_eq!(
        invalid_key(toml("[devices]\nmonitor = maybe\n")),
        "devices.monitor"
    );
    // A typo in the section is ignored like any unknown key in eyelid.toml.
    assert!(toml("[devices]\nmonitr = false\n").unwrap().devices.monitor);
}

#[test]
fn no_devices_flag_turns_monitoring_off_over_the_file() {
    let path = temp_config("nodev", "[devices]\nmonitor = true\n");
    let config =
        DaemonConfig::from_args_and_file(args(&["-c", path.to_str().unwrap(), "--no-devices"]))
            .unwrap();
    assert!(!config.devices.monitor);
    assert!(matches!(
        cli(&["eyelidd", "--no-devices=yes"]),
        Err(ConfigError::UnknownArgument(_))
    ));
    assert!(DaemonConfig::help_text().contains("--no-devices"));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn hardware_rule_sections_parse_with_their_defaults() {
    let rules = RulesConfig::parse("[hardware_change]\n[usb_unknown_device]\n[usb_new_hid]\n[usb_identity_mismatch]\n[usb_suspicious_composite]\n[usb_mass_storage]\n").unwrap();
    assert_eq!(rules.hardware_change, Some(HardwareChangeConfig::default()));
    let defaults = |r: &Option<UsbRuleConfig>| {
        let r = r.as_ref().unwrap();
        (r.enabled, r.severity, r.allow.len())
    };
    assert_eq!(
        defaults(&rules.usb_unknown_device),
        (true, Severity::Medium, 0)
    );
    assert_eq!(defaults(&rules.usb_new_hid), (true, Severity::High, 0));
    assert_eq!(
        defaults(&rules.usb_identity_mismatch),
        (true, Severity::Critical, 0)
    );
    assert_eq!(
        defaults(&rules.usb_suspicious_composite),
        (true, Severity::High, 0)
    );
    assert_eq!(defaults(&rules.usb_mass_storage), (true, Severity::Low, 0));
    // Absent sections: not configured, and the device rules built from them are all off.
    let none = RulesConfig::parse("").unwrap();
    assert_eq!(
        none.hardware_baseline(),
        PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH)
    );
    assert_eq!(
        none.device_rules(),
        eyelid_hw::rules::DeviceRules::default()
    );
}

#[test]
fn hardware_rule_sections_accept_overrides() {
    let rules = RulesConfig::parse(
        "[hardware_change]\nenabled = false\nseverity = \"critical\"\nclasses = \"dmi  pci dmi\"\nbaseline = \"/tmp/hw.toml\"\n\
         [usb_new_hid]\nseverity = \"low\"\nallow = \"046D:C52B 0951:1666:AB:CD\"\n\
         [usb_mass_storage]\nenabled = true\n",
    )
    .unwrap();
    let hw = rules.hardware_change.as_ref().unwrap();
    assert!(!hw.enabled);
    assert_eq!(hw.severity, Severity::Critical);
    assert_eq!(hw.classes, [DeviceClass::Dmi, DeviceClass::Pci]);
    assert_eq!(hw.baseline, PathBuf::from("/tmp/hw.toml"));
    let hid = rules.usb_new_hid.as_ref().unwrap();
    assert_eq!(hid.severity, Severity::Low);
    assert_eq!(
        hid.allow,
        [
            UsbMatch::parse("046d:c52b").unwrap(),
            UsbMatch::parse("0951:1666:AB:CD").unwrap()
        ]
    );
    assert_eq!(rules.hardware_baseline(), PathBuf::from("/tmp/hw.toml"));

    // The usb rules use the baseline of [hardware_change], and the built ruleset mirrors the file.
    let built = rules.device_rules();
    assert!(!built.hardware_change.enabled);
    assert_eq!(
        built.hardware_change.baseline,
        PathBuf::from("/tmp/hw.toml")
    );
    assert_eq!(built.usb_new_hid.allow.len(), 2);
    assert_eq!(built.usb_new_hid.severity, Severity::Low);
    assert!(built.usb_mass_storage.enabled);
    assert!(!built.usb_unknown_device.enabled);

    // Without [hardware_change] the default baseline path still reaches the built rules.
    let rules = RulesConfig::parse("[usb_unknown_device]\n").unwrap();
    assert_eq!(
        rules.device_rules().hardware_change.baseline,
        PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH)
    );
    assert!(rules.device_rules().usb_unknown_device.enabled);
}

#[test]
fn hardware_rule_typos_and_bad_values_are_rejected() {
    let key_of = |body: &str| match RulesConfig::parse(body) {
        Err(ConfigError::InvalidValue { key, .. }) => key,
        other => panic!("expected InvalidValue for {body:?}, got {other:?}"),
    };
    assert_eq!(
        key_of("[hardware_change]\nclasses = \"pci gpu\"\n"),
        "hardware_change.classes"
    );
    assert_eq!(
        key_of("[hardware_change]\nclasses = \"pci usb\"\n"),
        "hardware_change.classes"
    );
    assert_eq!(
        key_of("[hardware_change]\nbaseline = \"\"\n"),
        "hardware_change.baseline"
    );
    assert_eq!(
        key_of("[usb_new_hid]\nallow = \"046d:c52b nonsense\"\n"),
        "usb_new_hid.allow"
    );
    assert_eq!(
        key_of("[usb_unknown_device]\nallow = \"046d:zzzz\"\n"),
        "usb_unknown_device.allow"
    );
    assert_eq!(
        key_of("[usb_mass_storage]\nseverity = \"urgent\"\n"),
        "usb_mass_storage.severity"
    );
    let too_many = "046d:c52b ".repeat(MAX_USB_ALLOW + 1);
    assert_eq!(
        key_of(&format!("[usb_new_hid]\nallow = \"{too_many}\"\n")),
        "usb_new_hid.allow"
    );
    let parse_err = |body: &str| match RulesConfig::parse(body) {
        Err(ConfigError::Parse(msg)) => msg,
        other => panic!("expected Parse error for {body:?}, got {other:?}"),
    };
    assert!(parse_err("[hardware_change]\nclass = \"pci\"\n").contains("unknown key 'class'"));
    assert!(parse_err("[usb_new_hid]\nallows = \"\"\n").contains("unknown key 'allows'"));
    assert!(parse_err("[usb_new_hid]\nbaseline = \"x\"\n").contains("unknown key 'baseline'"));
    assert!(parse_err("[usb_new_hids]\n").contains("unknown section [usb_new_hids]"));
    assert!(parse_err("[hardware_baseline_change]\n").contains("unknown section"));
}

#[test]
fn notices_section_sets_categories_and_default_in_any_order() {
    let config =
        toml("[notices]\ntaps = \"low\"\ndefault = \"critical\"\nmanifest = \"high\"\n").unwrap();
    let p = config.notices;
    assert_eq!(p.severity(NoticeCategory::Taps), Severity::Low);
    assert_eq!(p.severity(NoticeCategory::Manifest), Severity::High);
    assert_eq!(p.severity(NoticeCategory::Rules), Severity::Critical);
}

#[test]
fn notices_default_to_built_in_severities() {
    let p = toml("[daemon]\nheartbeat_secs = 30\n").unwrap().notices;
    assert_eq!(p.severity(NoticeCategory::DnsResolvers), Severity::Low);
    assert_eq!(p.severity(NoticeCategory::ExeHelper), Severity::High);
    assert_eq!(p.severity(NoticeCategory::DnsObserver), Severity::Medium);
    assert_eq!(p.severity(NoticeCategory::Containers), Severity::Low);
}

#[test]
fn notices_section_accepts_the_containers_category() {
    let p = toml("[notices]\ncontainers = \"high\"\n").unwrap().notices;
    assert_eq!(p.severity(NoticeCategory::Containers), Severity::High);
}

#[test]
fn notices_reject_unknown_category_and_severity() {
    assert_eq!(
        invalid_key(toml("[notices]\ndns = \"low\"\n")),
        "notices.dns"
    );
    assert_eq!(
        invalid_key(toml("[notices]\ntaps = \"urgent\"\n")),
        "notices.taps"
    );
    assert_eq!(
        invalid_key(toml("[notices]\ndefault = \"\"\n")),
        "notices.default"
    );
}
