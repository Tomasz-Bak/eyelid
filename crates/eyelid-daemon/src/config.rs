//! Daemon configuration loading, CLI argument parsing, and TOML ingestion.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use eyelid_common::conf::{strip_inline_comment, unquote};
use eyelid_common::Severity;

/// Telemetry and log output formatting style.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Columnar ANSI-colored badge output for interactive terminals.
    Ansi,
    /// Framed, hash-chained binary log for pipes, files, and daemons.
    Binary,
}

impl OutputFormat {
    /// Auto-detects appropriate format based on whether STDOUT is a terminal.
    pub fn detect() -> Self {
        if unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 {
            OutputFormat::Ansi
        } else {
            OutputFormat::Binary
        }
    }
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputFormat::Ansi => write!(f, "ansi"),
            OutputFormat::Binary => write!(f, "binary"),
        }
    }
}

impl FromStr for OutputFormat {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "ansi" => Ok(OutputFormat::Ansi),
            "binary" => Ok(OutputFormat::Binary),
            other => Err(ConfigError::InvalidValue {
                key: "format".to_string(),
                message: format!("unknown format '{}', expected 'ansi' or 'binary'", other),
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
    /// Optional path to trusted binary checksum whitelist.
    pub whitelist_path: Option<PathBuf>,
    /// Optional path to the detection ruleset (`[telemetry] rules`, `--rules`).
    pub rules_path: Option<PathBuf>,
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
    /// Seconds between `heartbeat` frames in the log; 0 disables them (default: 60).
    pub heartbeat_secs: u64,
    /// Forward-secure seal state file (`[daemon] seal_key`).
    pub seal_key: PathBuf,
    /// Log directory, rotation and retention (`[log]`).
    pub log: LogConfig,
    /// Flag indicating `--check-caps` was requested.
    pub check_caps: bool,
    /// Flag indicating `--help` was requested.
    pub show_help: bool,
    /// Flag indicating `--version` was requested.
    pub show_version: bool,
    /// Paths passed via --hash; when non-empty, eyelidd prints whitelist lines and exits.
    pub hash_paths: Vec<PathBuf>,
}

/// Log directory, rotation and retention settings (`[log]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Segment directory; `None` writes the binary log to stdout (no rotation, no keeper).
    pub dir: Option<PathBuf>,
    /// Rotate when the current segment reaches this many bytes.
    pub segment_max_bytes: u64,
    /// Rotate when the current segment is older than this.
    pub segment_max_age: Duration,
    /// Total size budget for all segments.
    pub retain_bytes: u64,
    /// Also retire segments whose last frame is older than this (`None` = off).
    pub retain_age: Option<Duration>,
    /// Never retire a segment younger than this, even over budget.
    pub retain_min_age: Duration,
    /// Set the append-only flag on segments.
    pub append_only: bool,
}

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;
const MINUTE: u64 = 60;
const DAY: u64 = 86_400;

/// Default segment directory.
pub const DEFAULT_LOG_DIR: &str = eyelid_logfmt::DEFAULT_LOG_DIR;

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            dir: Some(PathBuf::from(DEFAULT_LOG_DIR)),
            segment_max_bytes: 64 * MIB,
            segment_max_age: Duration::from_secs(DAY),
            retain_bytes: 2 * GIB,
            retain_age: None,
            retain_min_age: Duration::from_secs(7 * DAY),
            append_only: true,
        }
    }
}

impl LogConfig {
    /// Keeper policy with the same values.
    pub fn policy(&self) -> crate::log_keeper::Policy {
        crate::log_keeper::Policy {
            segment_max_bytes: self.segment_max_bytes,
            segment_max_age: self.segment_max_age,
            retain_bytes: self.retain_bytes,
            retain_age: self.retain_age,
            retain_min_age: self.retain_min_age,
            append_only: self.append_only,
        }
    }

    /// Checks the documented ranges; the keys are validated together because
    /// `retain_bytes` depends on `segment_max_bytes`.
    fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |key: &str, message: String| ConfigError::InvalidValue {
            key: format!("log.{key}"),
            message,
        };
        if !(MIB..=GIB).contains(&self.segment_max_bytes) {
            return Err(invalid(
                "segment_max_bytes",
                "must be between 1MiB and 1GiB".to_string(),
            ));
        }
        let age = self.segment_max_age.as_secs();
        if !(MINUTE..=30 * DAY).contains(&age) {
            return Err(invalid("segment_max_age", "must be between 1m and 30d".to_string()));
        }
        if self.retain_bytes < self.segment_max_bytes.saturating_mul(2) {
            return Err(invalid(
                "retain_bytes",
                format!(
                    "must be at least twice segment_max_bytes ({} bytes)",
                    self.segment_max_bytes.saturating_mul(2)
                ),
            ));
        }
        if self.retain_min_age.as_secs() > 365 * DAY {
            return Err(invalid("retain_min_age", "must be at most 365d".to_string()));
        }
        if self.retain_age.is_some_and(|age| age < self.retain_min_age) {
            return Err(invalid(
                "retain_age",
                "must be at least retain_min_age (nothing younger may be deleted)".to_string(),
            ));
        }
        Ok(())
    }
}

/// Parses a byte count: a bare integer, or `<n>KiB|MiB|GiB`.
fn parse_size(key: &str, val: &str) -> Result<u64, ConfigError> {
    let (digits, unit) = split_unit(val);
    let mult = match unit {
        "" => 1,
        "KiB" => KIB,
        "MiB" => MIB,
        "GiB" => GIB,
        _ => {
            return Err(ConfigError::InvalidValue {
                key: key.to_string(),
                message: format!("invalid size '{val}', expected bytes or <n>KiB|MiB|GiB"),
            })
        }
    };
    scaled(key, val, digits, mult)
}

/// Parses a duration: a bare integer (seconds), or `<n>s|m|h|d`.
fn parse_duration(key: &str, val: &str) -> Result<Duration, ConfigError> {
    let (digits, unit) = split_unit(val);
    let mult = match unit {
        "" | "s" => 1,
        "m" => MINUTE,
        "h" => 3600,
        "d" => DAY,
        _ => {
            return Err(ConfigError::InvalidValue {
                key: key.to_string(),
                message: format!("invalid duration '{val}', expected seconds or <n>s|m|h|d"),
            })
        }
    };
    scaled(key, val, digits, mult).map(Duration::from_secs)
}

fn split_unit(val: &str) -> (&str, &str) {
    let val = val.trim();
    let at = val.find(|c: char| !c.is_ascii_digit()).unwrap_or(val.len());
    (&val[..at], &val[at..])
}

fn scaled(key: &str, val: &str, digits: &str, mult: u64) -> Result<u64, ConfigError> {
    let n: u64 = digits.parse().map_err(|_| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("invalid number in '{val}'"),
    })?;
    n.checked_mul(mult).ok_or_else(|| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("'{val}' is too large"),
    })
}

/// Default timeout in seconds before unrefreshed sockets are purged from tracking.
pub const DEFAULT_STALE_SOCKET_TIMEOUT_SECS: u64 = 120;

/// Default interval in seconds between `heartbeat` frames (0 disables them).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 60;

/// Largest accepted `[daemon] heartbeat_secs` (one day); keeps interval arithmetic far from
/// overflow and a heartbeat that rare would be useless as a liveness signal anyway.
pub const MAX_HEARTBEAT_SECS: u64 = 86_400;

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            format: OutputFormat::detect(),
            whitelist_path: None,
            rules_path: None,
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
            seal_key: PathBuf::from(eyelid_logfmt::DEFAULT_SEAL_KEY_PATH),
            log: LogConfig::default(),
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
    whitelist_path: Option<PathBuf>,
    rules_path: Option<PathBuf>,
    user: Option<String>,
    group: Option<String>,
    pidfile: Option<PathBuf>,
    seal_key: Option<PathBuf>,
    /// `Some(None)` is `--log-dir ""` (stdout mode).
    log_dir: Option<Option<PathBuf>>,
    no_observe: bool,
    check_caps: bool,
    show_help: bool,
    show_version: bool,
    no_bpf: bool,
    hash_paths: Vec<PathBuf>,
}

impl RawCli {
    fn parse<I: Iterator<Item = String>>(mut args: std::iter::Peekable<I>) -> Result<Self, ConfigError> {
        // Skip binary invocation argument if present (any non-option first argument)
        if args.peek().is_some_and(|first| !first.starts_with('-')) {
            args.next();
        }

        let mut cli = RawCli::default();

        while let Some(arg) = args.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((f, v)) if f.starts_with('-') => (f.to_string(), Some(v.to_string())),
                _ => (arg.clone(), None),
            };

            match flag.as_str() {
                "-h" | "--help" => cli.show_help = switch(&inline, &arg)?,
                "-V" | "--version" => cli.show_version = switch(&inline, &arg)?,
                "--check-caps" => cli.check_caps = switch(&inline, &arg)?,
                "--no-bpf" => cli.no_bpf = switch(&inline, &arg)?,
                "--no-observe" => cli.no_observe = switch(&inline, &arg)?,
                "-f" | "--foreground" => cli.foreground = Some(switch(&inline, &arg)?),
                "-c" | "--config" => {
                    cli.config_path = Some(take_value(&flag, inline, &mut args)?.into());
                }
                "--hash" => cli.hash_paths.push(take_value(&flag, inline, &mut args)?.into()),
                "-w" | "--whitelist" => {
                    cli.whitelist_path = Some(take_value(&flag, inline, &mut args)?.into());
                }
                "--rules" => cli.rules_path = Some(take_value(&flag, inline, &mut args)?.into()),
                "--format" => cli.format = Some(take_value(&flag, inline, &mut args)?.parse()?),
                "--seal-key" => cli.seal_key = Some(take_value(&flag, inline, &mut args)?.into()),
                "--log-dir" => {
                    let dir = take_value(&flag, inline, &mut args)?;
                    cli.log_dir = Some((!dir.is_empty()).then(|| PathBuf::from(dir)));
                }
                "--user" => cli.user = Some(take_value(&flag, inline, &mut args)?),
                "--group" => cli.group = Some(take_value(&flag, inline, &mut args)?),
                "-p" | "--pidfile" => {
                    cli.pidfile = Some(take_value(&flag, inline, &mut args)?.into());
                }
                _ => return Err(ConfigError::UnknownArgument(arg)),
            }
        }
        Ok(cli)
    }

    /// Overlays the CLI values onto `config`; anything given on the command line wins.
    fn apply_to(self, config: &mut DaemonConfig) {
        if let Some(format) = self.format {
            config.format = format;
        }
        if let Some(foreground) = self.foreground {
            config.foreground = foreground;
        }
        if self.whitelist_path.is_some() {
            config.whitelist_path = self.whitelist_path;
        }
        if self.rules_path.is_some() {
            config.rules_path = self.rules_path;
        }
        if self.user.is_some() {
            config.user = self.user;
        }
        if self.group.is_some() {
            config.group = self.group;
        }
        if self.pidfile.is_some() {
            config.pidfile = self.pidfile;
        }
        if let Some(seal_key) = self.seal_key {
            config.seal_key = seal_key;
        }
        if let Some(dir) = self.log_dir {
            config.log.dir = dir;
        }
        if self.no_bpf {
            config.bpf = false;
        }
        if self.no_observe {
            config.observe = false;
        }
        config.check_caps = self.check_caps;
        config.hash_paths = self.hash_paths;
        config.show_help = self.show_help;
        config.show_version = self.show_version;
    }
}

impl DaemonConfig {
    /// Loads configuration by combining default values, optional TOML configuration file,
    /// and CLI arguments (which take precedence over config file values).
    pub fn from_args_and_file<I: IntoIterator<Item = String>>(args: I) -> Result<Self, ConfigError> {
        let cli = RawCli::parse(args.into_iter().peekable())?;
        let mut config = DaemonConfig::default();

        if !cli.show_help && !cli.show_version {
            let default_path = Path::new("/etc/eyelid/eyelid.toml");
            let path = match &cli.config_path {
                Some(explicit) => Some(explicit.as_path()),
                None => default_path.exists().then_some(default_path),
            };
            if let Some(path) = path {
                config.apply_toml_str(&std::fs::read_to_string(path)?)?;
            }
        }

        cli.apply_to(&mut config);
        Ok(config)
    }

    /// Parses a TOML configuration string and applies settings to `self`.
    pub fn apply_toml_str(&mut self, content: &str) -> Result<(), ConfigError> {
        self.apply_toml_lines(content)?;
        self.log.validate()
    }

    fn apply_toml_lines(&mut self, content: &str) -> Result<(), ConfigError> {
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
                    ("daemon", "format") => self.format = val.parse()?,
                    ("daemon", "pidfile") => self.pidfile = Some(PathBuf::from(val)),
                    ("daemon", "user") => self.user = Some(val.to_string()),
                    ("daemon", "group") => self.group = Some(val.to_string()),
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
                    ("daemon", "seal_key") => {
                        if val.is_empty() {
                            return Err(ConfigError::InvalidValue {
                                key: "daemon.seal_key".to_string(),
                                message: "must not be empty".to_string(),
                            });
                        }
                        self.seal_key = PathBuf::from(val);
                    }
                    ("log", "dir") => {
                        self.log.dir = (!val.is_empty()).then(|| PathBuf::from(val));
                    }
                    ("log", "segment_max_bytes") => {
                        self.log.segment_max_bytes = parse_size("log.segment_max_bytes", val)?;
                    }
                    ("log", "segment_max_age") => {
                        self.log.segment_max_age = parse_duration("log.segment_max_age", val)?;
                    }
                    ("log", "retain_bytes") => {
                        self.log.retain_bytes = parse_size("log.retain_bytes", val)?;
                    }
                    ("log", "retain_age") => {
                        let age = parse_duration("log.retain_age", val)?;
                        self.log.retain_age = (!age.is_zero()).then_some(age);
                    }
                    ("log", "retain_min_age") => {
                        self.log.retain_min_age = parse_duration("log.retain_min_age", val)?;
                    }
                    ("log", "append_only") => {
                        self.log.append_only = parse_bool("log.append_only", val)?;
                    }
                    ("dns", "observe") => self.observe = parse_bool("dns.observe", val)?,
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
                    ("telemetry", "whitelist") => self.whitelist_path = Some(PathBuf::from(val)),
                    ("telemetry", "rules") => self.rules_path = Some(PathBuf::from(val)),
                    ("telemetry", "bpf") => self.bpf = parse_bool("telemetry.bpf", val)?,
                    // Forward-compatible: ignore unrecognized keys
                    _ => {}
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

    /// Checks the heartbeat against the seal epoch once a seal key is loaded: without
    /// heartbeats nothing is ever sealed, and a slower heartbeat would keep each key past its epoch.
    pub fn validate_sealing(&self, epoch_len_s: u32) -> Result<(), ConfigError> {
        let invalid = |message: String| ConfigError::InvalidValue {
            key: "daemon.heartbeat_secs".to_string(),
            message,
        };
        if self.heartbeat_secs == 0 {
            return Err(invalid("must be non-zero while log sealing is enabled".to_string()));
        }
        if self.heartbeat_secs > u64::from(epoch_len_s) {
            return Err(invalid(format!(
                "must not exceed the seal epoch length ({epoch_len_s} s)"
            )));
        }
        Ok(())
    }

    /// Formats standardized CLI usage and help text.
    pub fn help_text() -> &'static str {
        concat!(
            "Usage: eyelidd [OPTIONS]\n\n",
            "Options:\n",
            "  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]\n",
            "      --format <ansi|binary>    Telemetry output format [default: auto (ansi on TTY, binary otherwise)]\n",
            "      --seal-key <PATH>         Forward-secure seal state file [default: /var/lib/eyelid/seal.key]\n",
            "      --log-dir <PATH>          Binary log segment directory; \"\" writes to stdout [default: /var/log/eyelid]\n",
            "  -f, --foreground              Run daemon in foreground [default: true in standalone]\n",
            "  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist\n",
            "      --rules <PATH>            Path to the detection ruleset (rules.toml) [default: none]\n",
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

/// Settings of the `[hash_mismatch]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashMismatchConfig {
    /// Whether the rule is evaluated (default: true once the section exists).
    pub enabled: bool,
    /// Severity of its alerts (default: critical).
    pub severity: Severity,
    /// Manifest of expected digests (default: `/etc/eyelid/manifest.b3`).
    pub manifest: PathBuf,
}

impl Default for HashMismatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Critical,
            manifest: PathBuf::from(DEFAULT_MANIFEST_PATH),
        }
    }
}

/// Default manifest location for the `hash_mismatch` rule.
pub const DEFAULT_MANIFEST_PATH: &str = "/etc/eyelid/manifest.b3";

/// Parsed `rules.toml`. A rule whose section is absent is not configured (disabled).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesConfig {
    /// The `[hash_mismatch]` section, if present.
    pub hash_mismatch: Option<HashMismatchConfig>,
}

impl RulesConfig {
    /// Parses `rules.toml`. Security configuration: unknown sections and keys, malformed
    /// lines and bad values are errors rather than being ignored.
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let mut rules = RulesConfig::default();
        let mut section: Option<&str> = None;
        for (line_idx, line) in content.lines().enumerate() {
            let lineno = line_idx + 1;
            let trimmed = strip_inline_comment(line).trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let name = trimmed[1..trimmed.len() - 1].trim();
                match name {
                    "hash_mismatch" => {
                        rules.hash_mismatch.get_or_insert_with(HashMismatchConfig::default);
                    }
                    other => {
                        return Err(ConfigError::Parse(format!("line {lineno}: unknown section [{other}]")));
                    }
                }
                section = Some(name);
                continue;
            }
            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(ConfigError::Parse(format!("syntax error on line {lineno}: '{line}'")));
            };
            let key = raw_key.trim();
            let val = unquote(raw_val.trim());
            match (section, rules.hash_mismatch.as_mut()) {
                (Some("hash_mismatch"), Some(rule)) => match key {
                    "enabled" => rule.enabled = parse_bool("hash_mismatch.enabled", val)?,
                    "severity" => {
                        rule.severity = val.parse().map_err(|_| ConfigError::InvalidValue {
                            key: "hash_mismatch.severity".to_string(),
                            message: format!("unknown severity '{val}', expected low, medium, high or critical"),
                        })?;
                    }
                    "manifest" => {
                        if val.is_empty() {
                            return Err(ConfigError::InvalidValue {
                                key: "hash_mismatch.manifest".to_string(),
                                message: "must not be empty".to_string(),
                            });
                        }
                        rule.manifest = PathBuf::from(val);
                    }
                    other => {
                        return Err(ConfigError::Parse(format!(
                            "line {lineno}: unknown key '{other}' in [hash_mismatch]"
                        )));
                    }
                },
                _ => {
                    return Err(ConfigError::Parse(format!("line {lineno}: key '{key}' outside any section")));
                }
            }
        }
        Ok(rules)
    }
}

/// Validates a value-less flag: `--flag=value` is rejected. Returns `true` for the flag being set.
fn switch(inline: &Option<String>, arg: &str) -> Result<bool, ConfigError> {
    if inline.is_some() {
        return Err(ConfigError::UnknownArgument(arg.to_string()));
    }
    Ok(true)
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

#[cfg(test)]
mod tests {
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
}
