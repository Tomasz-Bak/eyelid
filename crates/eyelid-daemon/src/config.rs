//! Daemon configuration loading, CLI argument parsing, and TOML ingestion.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;


/// Telemetry and log output formatting style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Columnar ANSI-colored badge output for interactive terminals.
    Ansi,
    /// Single-line newline-delimited JSON objects for pipes, files, and daemons.
    Ndjson,
}

impl OutputFormat {
    /// Auto-detects appropriate format based on whether STDOUT is a terminal.
    pub fn detect() -> Self {
        if unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 {
            OutputFormat::Ansi
        } else {
            OutputFormat::Ndjson
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputFormat::Ansi => write!(f, "ansi"),
            OutputFormat::Ndjson => write!(f, "ndjson"),
        }
    }
}

impl FromStr for OutputFormat {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "ansi" => Ok(OutputFormat::Ansi),
            "ndjson" => Ok(OutputFormat::Ndjson),
            other => Err(ConfigError::InvalidValue {
                key: "format".to_string(),
                message: format!("unknown format '{}', expected 'ansi' or 'ndjson'", other),
            }),
        }
    }
}

/// Errors occurring during configuration loading or argument parsing.
#[derive(Debug)]
pub enum ConfigError {
    /// File I/O failure.
    Io(std::io::Error),
    /// Syntax parse failure in configuration file.
    Parse(String),
    /// An option value is invalid or malformed.
    InvalidValue { key: String, message: String },
    /// Expected option value was omitted.
    MissingValue(String),
    /// Unknown CLI flag or positional argument.
    UnknownArgument(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(err) => write!(f, "I/O error: {}", err),
            ConfigError::Parse(msg) => write!(f, "Parse error: {}", msg),
            ConfigError::InvalidValue { key, message } => {
                write!(f, "Invalid value for '{}': {}", key, message)
            }
            ConfigError::MissingValue(arg) => write!(f, "Missing value for argument '{}'", arg),
            ConfigError::UnknownArgument(arg) => write!(f, "Unknown argument '{}'", arg),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        ConfigError::Io(err)
    }
}

/// Complete runtime configuration for the Eyelid daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Output streaming format.
    pub format: OutputFormat,
    /// Optional path to domain blocklist or hosts file.
    pub blocklist_path: Option<PathBuf>,
    /// Optional path to trusted binary checksum whitelist.
    pub whitelist_path: Option<PathBuf>,
    /// Target unprivileged user for privilege dropping if started as root.
    pub user: Option<String>,
    /// Target unprivileged group for privilege dropping if started as root.
    pub group: Option<String>,
    /// Path to daemon PID lock file.
    pub pidfile: Option<PathBuf>,
    /// Observe plaintext DNS passively (default: true; needs `CAP_NET_RAW`).
    pub observe: bool,
    /// How long a query waits for its response before it is reported unanswered (default: 5000).
    pub response_timeout_ms: u64,
    /// Inode cache capacity for BLAKE3 hash cache (default: 4096).
    pub hash_cache_capacity: usize,
    /// Stale socket eviction timeout in seconds (default: 120).
    pub stale_socket_timeout_secs: u64,
    /// Load eBPF process/socket taps (requires starting as root).
    pub bpf: bool,
    /// Explicit foreground execution flag (default: true).
    pub foreground: bool,
    /// Seconds between `heartbeat` lines on the NDJSON stream; 0 disables them (default: 60).
    pub heartbeat_secs: u64,
    /// Path the operator expects stdout to be logging to (`[daemon] log_path`). Used to detect
    /// that stdout was redirected to a file that is no longer at this path (rotated away,
    /// deleted, replaced) and as the inode the log tamper tap marks with `fanotify`; the daemon
    /// never opens it for reading or writing.
    pub log_path: Option<PathBuf>,
    /// Flag indicating `--check-caps` was requested.
    pub check_caps: bool,
    /// Flag indicating `--help` was requested.
    pub show_help: bool,
    /// Flag indicating `--version` was requested.
    pub show_version: bool,
    /// Paths passed via --hash; when non-empty, eyelidd prints whitelist lines and exits.
    pub hash_paths: Vec<PathBuf>,
}

/// Default timeout in seconds before unrefreshed sockets are purged from tracking.
pub const DEFAULT_STALE_SOCKET_TIMEOUT_SECS: u64 = 120;

/// Default interval in seconds between `heartbeat` stream lines (0 disables them).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 60;

/// Largest accepted `[daemon] heartbeat_secs` (one day); keeps interval arithmetic far from
/// overflow and a heartbeat that rare would be useless as a liveness signal anyway.
pub const MAX_HEARTBEAT_SECS: u64 = 86_400;

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            format: OutputFormat::detect(),
            blocklist_path: None,
            whitelist_path: None,
            user: None,
            group: None,
            pidfile: None,
            response_timeout_ms: eyelid_dns::DEFAULT_RESPONSE_TIMEOUT_MS,
            observe: true,
            hash_cache_capacity: eyelid_telemetry::DEFAULT_HASH_CACHE_CAPACITY,
            stale_socket_timeout_secs: DEFAULT_STALE_SOCKET_TIMEOUT_SECS,
            bpf: true,
            foreground: true,
            check_caps: false,
            show_help: false,
            heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
            log_path: None,
            show_version: false,
            hash_paths: Vec::new(),
        }
    }
}

#[derive(Default)]
struct RawCli {
    config_path: Option<PathBuf>,
    format: Option<OutputFormat>,
    foreground: Option<bool>,
    blocklist_path: Option<PathBuf>,
    whitelist_path: Option<PathBuf>,
    user: Option<String>,
    group: Option<String>,
    pidfile: Option<PathBuf>,
    no_observe: bool,
    check_caps: bool,
    show_help: bool,
    show_version: bool,
    no_bpf: bool,
    hash_paths: Vec<PathBuf>,
}

impl DaemonConfig {
    /// Loads configuration by combining default values, optional TOML configuration file,
    /// and CLI arguments (which take precedence over config file values).
    pub fn from_args_and_file<I: IntoIterator<Item = String>>(args: I) -> Result<Self, ConfigError> {
        let mut raw_args = args.into_iter().peekable();

        // Skip binary invocation argument if present (any non-option first argument)
        if let Some(first) = raw_args.peek() {
            if !first.starts_with('-') {
                raw_args.next();
            }
        }

        let mut raw_cli = RawCli::default();

        while let Some(arg) = raw_args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with('-') => (f.to_string(), Some(v.to_string())),
                _ => (arg.clone(), None),
            };

            match flag.as_str() {
                "-h" | "--help" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.show_help = true;
                }
                "-V" | "--version" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.show_version = true;
                }
                "--check-caps" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.check_caps = true;
                }
                "--no-bpf" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.no_bpf = true;
                }
                "--no-observe" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.no_observe = true;
                }
                "-f" | "--foreground" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.foreground = Some(true);
                }
                "-c" | "--config" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.config_path = Some(PathBuf::from(val));
                }
                "--hash" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.hash_paths.push(PathBuf::from(val));
                }
                "-b" | "--blocklist" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.blocklist_path = Some(PathBuf::from(val));
                }
                "-w" | "--whitelist" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.whitelist_path = Some(PathBuf::from(val));
                }
                "--format" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.format = Some(val.parse()?);
                }
                "--user" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.user = Some(val);
                }
                "--group" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.group = Some(val);
                }
                "-p" | "--pidfile" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.pidfile = Some(PathBuf::from(val));
                }
                _ => return Err(ConfigError::UnknownArgument(arg)),
            }
        }

        let mut config = DaemonConfig::default();

        if !raw_cli.show_help && !raw_cli.show_version {
            let default_path = Path::new("/etc/eyelid/eyelid.toml");
            if let Some(explicit_path) = &raw_cli.config_path {
                let content = std::fs::read_to_string(explicit_path).map_err(ConfigError::Io)?;
                config.apply_toml_str(&content)?;
            } else if default_path.exists() {
                let content = std::fs::read_to_string(default_path).map_err(ConfigError::Io)?;
                config.apply_toml_str(&content)?;
            }
        }

        // Apply CLI overrides
        if let Some(format) = raw_cli.format {
            config.format = format;
        }
        if let Some(foreground) = raw_cli.foreground {
            config.foreground = foreground;
        }
        if let Some(blocklist) = raw_cli.blocklist_path {
            config.blocklist_path = Some(blocklist);
        }
        if let Some(whitelist) = raw_cli.whitelist_path {
            config.whitelist_path = Some(whitelist);
        }
        if let Some(user) = raw_cli.user {
            config.user = Some(user);
        }
        if let Some(group) = raw_cli.group {
            config.group = Some(group);
        }
        if let Some(pidfile) = raw_cli.pidfile {
            config.pidfile = Some(pidfile);
        }
        if raw_cli.no_bpf {
            config.bpf = false;
        }
        if raw_cli.no_observe {
            config.observe = false;
        }
        config.check_caps = raw_cli.check_caps;
        config.hash_paths = raw_cli.hash_paths;
        config.show_help = raw_cli.show_help;
        config.show_version = raw_cli.show_version;

        Ok(config)
    }

    /// Parses a TOML configuration string and applies settings to `self`.
    pub fn apply_toml_str(&mut self, content: &str) -> Result<(), ConfigError> {
        let mut current_section = "";

        for (line_idx, line) in content.lines().enumerate() {
            let trimmed = strip_inline_comment(line).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                current_section = trimmed[1..trimmed.len() - 1].trim();
                continue;
            }

            if let Some((raw_key, raw_val)) = trimmed.split_once('=') {
                let key = raw_key.trim();
                let val = unquote(raw_val.trim());

                match (current_section, key) {
                    ("daemon", "format") => {
                        self.format = val.parse()?;
                    }
                    ("daemon", "pidfile") => {
                        self.pidfile = Some(PathBuf::from(val));
                    }
                    ("daemon", "user") => {
                        self.user = Some(val.to_string());
                    }
                    ("daemon", "group") => {
                        self.group = Some(val.to_string());
                    }
                    ("daemon", "foreground") => {
                        self.foreground = parse_bool("daemon.foreground", val)?;
                    }
                    ("daemon", "heartbeat_secs") => {
                        let secs: u64 = parse_num("daemon.heartbeat_secs", val)?;
                        if secs > MAX_HEARTBEAT_SECS {
                            return Err(ConfigError::InvalidValue {
                                key: "daemon.heartbeat_secs".to_string(),
                                message: format!("must be at most {MAX_HEARTBEAT_SECS} (0 disables)"),
                            });
                        }
                        self.heartbeat_secs = secs;
                    }
                    ("daemon", "log_path") => {
                        if val.is_empty() {
                            return Err(ConfigError::InvalidValue {
                                key: "daemon.log_path".to_string(),
                                message: "must not be empty".to_string(),
                            });
                        }
                        self.log_path = Some(PathBuf::from(val));
                    }
                    ("dns", "observe") => {
                        self.observe = parse_bool("dns.observe", val)?;
                    }
                    ("dns", "blocklist") => {
                        self.blocklist_path = Some(PathBuf::from(val));
                    }
                    ("dns", "response_timeout_ms") => {
                        let timeout: u64 = parse_num("dns.response_timeout_ms", val)?;
                        if timeout == 0 {
                            return Err(ConfigError::InvalidValue {
                                key: "dns.response_timeout_ms".to_string(),
                                message: "must be greater than 0".to_string(),
                            });
                        }
                        self.response_timeout_ms = timeout;
                    }
                    ("telemetry", "hash_cache_capacity") => {
                        self.hash_cache_capacity =
                            parse_num("telemetry.hash_cache_capacity", val)?;
                    }
                    ("telemetry", "stale_socket_timeout_secs") => {
                        self.stale_socket_timeout_secs =
                            parse_num("telemetry.stale_socket_timeout_secs", val)?;
                    }
                    ("telemetry", "whitelist") => {
                        self.whitelist_path = Some(PathBuf::from(val));
                    }
                    ("telemetry", "bpf") => {
                        self.bpf = parse_bool("telemetry.bpf", val)?;
                    }
                    _ => {
                        // Forward-compatible: ignore unrecognized keys
                    }
                }
            } else {
                return Err(ConfigError::Parse(format!(
                    "syntax error on line {}: '{}'",
                    line_idx + 1,
                    line
                )));
            }
        }

        Ok(())
    }

    /// Formats standardized CLI usage and help text.
    pub fn help_text() -> &'static str {
        concat!(
            "Usage: eyelidd [OPTIONS]\n\n",
            "Options:\n",
            "  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]\n",
            "      --format <ansi|ndjson>    Telemetry output format [default: auto (ansi on TTY, ndjson on pipe)]\n",
            "  -f, --foreground              Run daemon in foreground [default: true in standalone]\n",
            "  -b, --blocklist <PATH>        Path to domain blocklist or /etc/hosts file\n",
            "  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist\n",
            "      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root\n",
            "      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root\n",
            "  -p, --pidfile <PATH>          Path to process lock and PID file\n",
            "      --check-caps              Inspect and display process capabilities, then exit\n",
            "      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)\n",
            "      --no-bpf                  Disable eBPF process/socket taps (DNS observer only; needs CAP_NET_RAW instead of root)\n",
            "      --no-observe              Disable the passive DNS observer (taps only)\n",
            "  -h, --help                    Print help information and exit\n",
            "  -V, --version                 Print version information and exit\n"
        )
    }
}

fn take_value(
    flag: &str,
    inline: Option<String>,
    rest: &mut impl Iterator<Item = String>,
) -> Result<String, ConfigError> {
    if let Some(val) = inline {
        Ok(val)
    } else {
        rest.next()
            .ok_or_else(|| ConfigError::MissingValue(flag.to_string()))
    }
}

fn parse_num<T: FromStr>(key: &str, val: &str) -> Result<T, ConfigError>
where
    T::Err: fmt::Display,
{
    val.parse().map_err(|e| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("invalid integer '{val}': {e}"),
    })
}

fn parse_bool(key: &str, val: &str) -> Result<bool, ConfigError> {
    val.parse().map_err(|e| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("invalid boolean '{val}': {e}"),
    })
}

fn strip_inline_comment(s: &str) -> &str {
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

fn unquote(s: &str) -> &str {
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
    fn test_format_parse_and_display() {
        assert_eq!("ansi".parse::<OutputFormat>().unwrap(), OutputFormat::Ansi);
        assert_eq!("ANSI".parse::<OutputFormat>().unwrap(), OutputFormat::Ansi);
        assert_eq!(
            "ndjson".parse::<OutputFormat>().unwrap(),
            OutputFormat::Ndjson
        );
        assert_eq!(
            "NDJSON".parse::<OutputFormat>().unwrap(),
            OutputFormat::Ndjson
        );
        assert!("invalid".parse::<OutputFormat>().is_err());

        assert_eq!(OutputFormat::Ansi.to_string(), "ansi");
        assert_eq!(OutputFormat::Ndjson.to_string(), "ndjson");
    }

    #[test]
    fn test_cli_argument_parsing() {
        let args = vec![
            "eyelidd".to_string(),
            "--format".to_string(),
            "ansi".to_string(),
            "--blocklist".to_string(),
            "/tmp/blocklist.txt".to_string(),
            "-w".to_string(),
            "/tmp/whitelist.txt".to_string(),
            "--user".to_string(),
            "eyelid".to_string(),
            "--group".to_string(),
            "eyelid".to_string(),
            "--pidfile".to_string(),
            "/run/eyelidd.pid".to_string(),
            "-f".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert_eq!(config.format, OutputFormat::Ansi);
        assert_eq!(
            config.blocklist_path,
            Some(PathBuf::from("/tmp/blocklist.txt"))
        );
        assert_eq!(
            config.whitelist_path,
            Some(PathBuf::from("/tmp/whitelist.txt"))
        );
        assert_eq!(config.user.as_deref(), Some("eyelid"));
        assert_eq!(config.group.as_deref(), Some("eyelid"));
        assert_eq!(config.pidfile, Some(PathBuf::from("/run/eyelidd.pid")));
        assert!(config.foreground);
        assert!(config.observe);
        assert!(!config.check_caps);
        assert!(!config.show_help);
        assert!(!config.show_version);
    }

    #[test]
    fn test_cli_flags_shortcuts_and_equals() {
        let args = vec![
            "-b".to_string(),
            "/etc/hosts".to_string(),
            "-p".to_string(),
            "/tmp/eyelid.pid".to_string(),
            "--check-caps".to_string(),
            "--help".to_string(),
            "--version".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert_eq!(config.blocklist_path, Some(PathBuf::from("/etc/hosts")));
        assert_eq!(config.pidfile, Some(PathBuf::from("/tmp/eyelid.pid")));
        assert!(config.check_caps);
        assert!(config.show_help);
        assert!(config.show_version);
    }

    #[test]
    fn test_toml_parsing_and_defaults() {
        let toml = r#"
# Sample test config
[daemon]
format = "ansi"
pidfile = "/run/test.pid"
user = "testuser"
group = "testgroup"

[dns]
observe = false
blocklist = "/etc/eyelid/blocklist.txt"
response_timeout_ms = 3500

[telemetry]
hash_cache_capacity = 8192
stale_socket_timeout_secs = 240
whitelist = "/etc/eyelid/whitelist.txt"
"#;

        let mut config = DaemonConfig::default();
        config.apply_toml_str(toml).unwrap();

        assert_eq!(config.format, OutputFormat::Ansi);
        assert_eq!(config.pidfile, Some(PathBuf::from("/run/test.pid")));
        assert_eq!(config.user.as_deref(), Some("testuser"));
        assert_eq!(config.group.as_deref(), Some("testgroup"));
        assert!(!config.observe);
        assert_eq!(
            config.blocklist_path,
            Some(PathBuf::from("/etc/eyelid/blocklist.txt"))
        );
        assert_eq!(config.response_timeout_ms, 3500);
        assert_eq!(config.whitelist_path, Some(PathBuf::from("/etc/eyelid/whitelist.txt")));
        assert_eq!(config.hash_cache_capacity, 8192);
        assert_eq!(config.stale_socket_timeout_secs, 240);
    }

    #[test]
    fn test_cli_overrides_toml() {
        let toml_content = r#"
[daemon]
format = "ndjson"

[dns]
observe = true
"#;
        let temp = crate::test_support::TempTestFile::new("config_test", toml_content.as_bytes());
        let args = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
            "--format".to_string(),
            "ansi".to_string(),
            "--no-observe".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        // Overrides should take precedence
        assert_eq!(config.format, OutputFormat::Ansi);
        assert!(!config.observe);
    }

    #[test]
    fn test_missing_and_unknown_arguments() {
        let args = vec!["--config".to_string()];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args),
            Err(ConfigError::MissingValue(_))
        ));

        let args = vec!["--unknown-flag".to_string()];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args),
            Err(ConfigError::UnknownArgument(_))
        ));
    }

    #[test]
    fn test_bpf_flag_defaults_toml_and_cli_precedence() {
        assert!(DaemonConfig::default().bpf);

        // In Phase R, toml parsing for bpf is not implemented yet, so this assertion will fail in red!
        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[telemetry]\nbpf = false\n").unwrap();
        assert!(!cfg.bpf);

        let temp = crate::test_support::TempTestFile::new("bpf_cfg", b"[telemetry]\nbpf = true\n");

        let args_with_no_bpf = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
            "--no-bpf".to_string(),
        ];
        let cfg_cli = DaemonConfig::from_args_and_file(args_with_no_bpf).unwrap();
        assert!(!cfg_cli.bpf);

        let args_without_no_bpf = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
        ];
        let cfg_default = DaemonConfig::from_args_and_file(args_without_no_bpf).unwrap();
        assert!(cfg_default.bpf);

    }

    #[test]
    fn test_hash_flag_collects_paths() {
        let temp = crate::test_support::TempTestFile::new("hash_cfg", b"");

        let args = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
            "--hash".to_string(),
            "/usr/bin/sleep".to_string(),
            "--hash=/usr/bin/date".to_string(),
        ];
        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert_eq!(
            config.hash_paths,
            vec![
                PathBuf::from("/usr/bin/sleep"),
                PathBuf::from("/usr/bin/date")
            ]
        );

        let args_missing = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
            "--hash".to_string(),
        ];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args_missing),
            Err(ConfigError::MissingValue(_))
        ));

    }

    #[test]
    fn test_toml_section_header_inline_comment() {
        let toml = "[dns] # observer configuration\nobserve = false\n";
        let mut config = DaemonConfig::default();
        config.apply_toml_str(toml).unwrap();
        assert!(!config.observe);
    }

    #[test]
    fn test_help_skips_config_file() {
        let args = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            "/nonexistent/file/path/that/does/not/exist.toml".to_string(),
            "--help".to_string(),
        ];
        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert!(config.show_help);
        assert!(!config.show_version);

        let args_version = vec![
            "eyelidd".to_string(),
            "-c".to_string(),
            "/nonexistent/file/path/that/does/not/exist.toml".to_string(),
            "-V".to_string(),
        ];
        let config_v = DaemonConfig::from_args_and_file(args_version).unwrap();
        assert!(config_v.show_version);
        assert!(!config_v.show_help);
    }

    #[test]
    fn test_response_timeout_default_toml_and_validation() {
        assert_eq!(DaemonConfig::default().response_timeout_ms, eyelid_dns::DEFAULT_RESPONSE_TIMEOUT_MS);

        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[dns]\nresponse_timeout_ms = 1500\n").unwrap();
        assert_eq!(cfg.response_timeout_ms, 1500);

        for (bad, message) in [("0", "must be greater than 0"), ("-1", "invalid integer '-1'"), ("soon", "invalid integer 'soon'")] {
            let mut cfg = DaemonConfig::default();
            let err = cfg.apply_toml_str(&format!("[dns]\nresponse_timeout_ms = {bad}\n")).unwrap_err();
            match err {
                ConfigError::InvalidValue { key, message: m } => {
                    assert_eq!(key, "dns.response_timeout_ms");
                    assert!(m.starts_with(message), "{bad}: {m}");
                }
                other => panic!("expected InvalidValue, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_observe_defaults_toml_and_cli_precedence() {
        assert!(DaemonConfig::default().observe);

        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[dns]\nobserve = false\n").unwrap();
        assert!(!cfg.observe);
        let err = cfg.apply_toml_str("[dns]\nobserve = maybe\n").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "dns.observe"), "{err:?}");

        let temp = crate::test_support::TempTestFile::new("observe_cfg", b"[dns]\nobserve = true\n");
        let path = temp.path.to_str().unwrap().to_string();
        let base = |extra: &[&str]| {
            let mut v = vec!["eyelidd".to_string(), "--config".to_string(), path.clone()];
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };
        assert!(DaemonConfig::from_args_and_file(base(&[])).unwrap().observe);
        assert!(!DaemonConfig::from_args_and_file(base(&["--no-observe"])).unwrap().observe);
        assert!(matches!(
            DaemonConfig::from_args_and_file(base(&["--no-observe=1"])),
            Err(ConfigError::UnknownArgument(_))
        ));
    }

    #[test]
    fn test_legacy_proxy_and_resolver_toml_keys_are_ignored() {
        let toml = "[dns]\nlisten = \"127.0.0.1:53\"\nupstream = \"1.1.1.1:53\"\naction = \"sinkhole\"\ntimeout_ms = 2000\nworkers = 4\n[resolver]\nguard = true\npath = \"/etc/resolv.conf\"\n";
        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str(toml).expect("an old config file must still load");
        assert_eq!(cfg, DaemonConfig { format: cfg.format, ..DaemonConfig::default() });
    }

    #[test]
    fn test_standalone_flags_reject_inline_values() {
        let args_bpf = vec!["eyelidd".to_string(), "--no-bpf=true".to_string()];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args_bpf),
            Err(ConfigError::UnknownArgument(_))
        ));

        let args_caps = vec!["eyelidd".to_string(), "--check-caps=1".to_string()];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args_caps),
            Err(ConfigError::UnknownArgument(_))
        ));
    }

    #[test]
    fn test_missing_explicit_config_file_is_io_error() {
        let args = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            "/nonexistent/eyelid.toml".to_string(),
        ];
        assert!(matches!(
            DaemonConfig::from_args_and_file(args),
            Err(ConfigError::Io(_))
        ));
    }

    #[test]
    fn test_removed_proxy_flags_are_rejected_not_ignored() {
        for flag in ["--listen=127.0.0.1:53", "-l", "--upstream=1.1.1.1:53", "-u", "--action=sinkhole", "-a", "--workers=4", "--guard-resolver"] {
            let err = DaemonConfig::from_args_and_file(vec!["eyelidd".into(), flag.into()]).unwrap_err();
            assert!(matches!(err, ConfigError::UnknownArgument(_)), "{flag}: {err:?}");
        }
    }

    #[test]
    fn test_toml_line_without_equals_is_parse_error() {
        let mut config = DaemonConfig::default();
        let res = config.apply_toml_str("[daemon]\nnot a key value\n");
        assert!(matches!(res, Err(ConfigError::Parse(_))));
    }

    #[test]
    fn test_toml_hash_inside_quotes_preserved() {
        let toml = r#"
[dns]
observe = false # c
blocklist = "/tmp/a#b.txt"
"#;
        let mut config = DaemonConfig::default();
        config.apply_toml_str(toml).unwrap();
        assert!(!config.observe);
        assert_eq!(
            config.blocklist_path,
            Some(PathBuf::from("/tmp/a#b.txt"))
        );
    }

    #[test]
    fn test_output_format_detect() {
        let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
        let expected = if is_tty {
            OutputFormat::Ansi
        } else {
            OutputFormat::Ndjson
        };
        assert_eq!(OutputFormat::detect(), expected);
    }

    #[test]
    fn test_config_error_source() {
        use std::error::Error;
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let err = ConfigError::Io(io_err);
        assert!(err.source().is_some());
        let source = err.source().unwrap();
        assert_eq!(source.to_string(), "file not found");

        let parse_err = ConfigError::Parse("bad syntax".into());
        assert!(parse_err.source().is_none());
    }

    #[test]
    fn test_toml_unclosed_section_header() {
        let mut config = DaemonConfig::default();
        assert!(matches!(
            config.apply_toml_str("[unclosed_section\nkey = \"val\""),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            config.apply_toml_str("unopened_section]\nkey = \"val\""),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn test_toml_daemon_foreground() {
        let mut config = DaemonConfig::default();
        assert!(config.foreground);
        config
            .apply_toml_str("[daemon]\nforeground = false\n")
            .unwrap();
        assert!(!config.foreground);
    }

    #[test]
    fn test_toml_unbalanced_quotes_preserved() {
        assert_eq!(unquote("\"unbalanced"), "\"unbalanced");
        assert_eq!(unquote("unbalanced\""), "unbalanced\"");
        assert_eq!(unquote("'unbalanced"), "'unbalanced");
        assert_eq!(unquote("unbalanced'"), "unbalanced'");
        assert_eq!(unquote("\"mixed'"), "\"mixed'");
        assert_eq!(unquote("'mixed\""), "'mixed\"");
    }

    #[test]
    fn test_heartbeat_and_log_path_defaults_toml_and_validation() {
        let cfg = DaemonConfig::default();
        assert_eq!(cfg.heartbeat_secs, DEFAULT_HEARTBEAT_SECS);
        assert_eq!(cfg.heartbeat_secs, 60);
        assert_eq!(cfg.log_path, None);

        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str(
            "[daemon]\nheartbeat_secs = 15\nlog_path = \"/var/log/eyelid/eyelidd.ndjson\"  # comment\n",
        )
        .unwrap();
        assert_eq!(cfg.heartbeat_secs, 15);
        assert_eq!(cfg.log_path, Some(PathBuf::from("/var/log/eyelid/eyelidd.ndjson")));

        // 0 disables the heartbeat.
        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[daemon]\nheartbeat_secs = 0\n").unwrap();
        assert_eq!(cfg.heartbeat_secs, 0);

        for bad in ["-1", "often", "1.5"] {
            let mut cfg = DaemonConfig::default();
            let err = cfg.apply_toml_str(&format!("[daemon]\nheartbeat_secs = {bad}\n")).unwrap_err();
            match err {
                ConfigError::InvalidValue { key, .. } => assert_eq!(key, "daemon.heartbeat_secs"),
                other => panic!("expected InvalidValue, got {other:?}"),
            }
        }

        let mut cfg = DaemonConfig::default();
        let err = cfg.apply_toml_str("[daemon]\nlog_path = \"\"\n").unwrap_err();
        match err {
            ConfigError::InvalidValue { key, .. } => assert_eq!(key, "daemon.log_path"),
            other => panic!("expected InvalidValue, got {other:?}"),
        }

        // Above the bound is rejected (the bound itself is fine), including values that would
        // overflow `Instant` arithmetic.
        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str(&format!("[daemon]\nheartbeat_secs = {MAX_HEARTBEAT_SECS}\n")).unwrap();
        assert_eq!(cfg.heartbeat_secs, MAX_HEARTBEAT_SECS);
        assert_eq!(MAX_HEARTBEAT_SECS, 86_400);
        for too_big in [MAX_HEARTBEAT_SECS + 1, 86_401, u64::MAX] {
            let mut cfg = DaemonConfig::default();
            let err = cfg.apply_toml_str(&format!("[daemon]\nheartbeat_secs = {too_big}\n")).unwrap_err();
            match err {
                ConfigError::InvalidValue { key, message } => {
                    assert_eq!(key, "daemon.heartbeat_secs");
                    assert!(message.contains("86400"), "{message}");
                }
                other => panic!("expected InvalidValue, got {other:?}"),
            }
            assert_eq!(cfg.heartbeat_secs, DEFAULT_HEARTBEAT_SECS, "a rejected value is not applied");
        }

        // The keys only apply in [daemon].
        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[dns]\nheartbeat_secs = 5\nlog_path = \"/x\"\n").unwrap();
        assert_eq!(cfg.heartbeat_secs, 60);
        assert_eq!(cfg.log_path, None);
    }
}
