//! Daemon configuration loading, CLI argument parsing, and TOML ingestion.

use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use eyelid_common::conf::{strip_inline_comment, unquote};
use eyelid_common::{DeviceClass, Severity};
use eyelid_hw::rules::UsbMatch;
use eyelid_logfmt::notice::{NoticeCategory, NoticePolicy};
use eyelid_telemetry::rules::{
    list_items, DEFAULT_BLOCKLIST_PATH, DEFAULT_CONNECT_COMMS, DEFAULT_LISTENER_COMMS,
    DEFAULT_LISTENER_PORTS, DEFAULT_PRIVILEGE_PARENTS, DEFAULT_RESOLV_CONF, DEFAULT_SERVICES,
    DEFAULT_SHELLS, DEFAULT_WRITABLE_DIRS,
};
use eyelid_telemetry::IpNet;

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
                message: format!("unknown format '{other}', expected 'ansi' or 'binary'"),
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
            ConfigError::Io(err) => write!(f, "I/O error: {err}"),
            ConfigError::Parse(msg) => write!(f, "Parse error: {msg}"),
            ConfigError::InvalidValue { key, message } => {
                write!(f, "Invalid value for '{key}': {message}")
            }
            ConfigError::MissingValue(arg) => write!(f, "Missing value for argument '{arg}'"),
            ConfigError::UnknownArgument(arg) => write!(f, "Unknown argument '{arg}'"),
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
    /// How long after its timeout an unanswered query still pairs with a late response
    /// (default: 30000; 0: never, a late response is unsolicited).
    pub late_window_ms: u64,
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
    /// Hardware inventory and USB monitoring (`[devices]`).
    pub devices: DevicesConfig,
    /// Forward-secure seal state file (`[daemon] seal_key`).
    pub seal_key: PathBuf,
    /// Log directory, rotation and retention (`[log]`).
    pub log: LogConfig,
    /// Severity of each notice category (`[notices]`); read at start, not on `SIGHUP`.
    pub notices: NoticePolicy,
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

/// Hardware inventory and device monitoring settings (`[devices]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicesConfig {
    /// Watch kernel device events and take the hardware inventory (default: true).
    pub monitor: bool,
    /// Seconds between full inventory rescans; 0 disables them (default: 600).
    pub rescan_secs: u64,
}

/// Default `[devices] rescan_secs`.
pub const DEFAULT_DEVICES_RESCAN_SECS: u64 = 600;
/// Smallest non-zero `[devices] rescan_secs`.
pub const MIN_DEVICES_RESCAN_SECS: u64 = 60;
/// Largest `[devices] rescan_secs` (one day).
pub const MAX_DEVICES_RESCAN_SECS: u64 = 86_400;

impl Default for DevicesConfig {
    fn default() -> Self {
        Self {
            monitor: true,
            rescan_secs: DEFAULT_DEVICES_RESCAN_SECS,
        }
    }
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
            return Err(invalid(
                "segment_max_age",
                "must be between 1m and 30d".to_string(),
            ));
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
            return Err(invalid(
                "retain_min_age",
                "must be at most 365d".to_string(),
            ));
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
    n.checked_mul(mult)
        .ok_or_else(|| ConfigError::InvalidValue {
            key: key.to_string(),
            message: format!("'{val}' is too large"),
        })
}

/// Largest accepted `[dns] late_window_ms` (ten minutes): no resolver answers later.
pub const MAX_LATE_WINDOW_MS: u64 = 600_000;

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
            late_window_ms: eyelid_dns::DEFAULT_LATE_WINDOW_MS,
            observe: true,
            hash_cache_capacity: eyelid_telemetry::DEFAULT_HASH_CACHE_CAPACITY,
            stale_socket_timeout_secs: DEFAULT_STALE_SOCKET_TIMEOUT_SECS,
            bpf: true,
            foreground: true,
            check_caps: false,
            show_help: false,
            heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
            devices: DevicesConfig::default(),
            seal_key: PathBuf::from(eyelid_logfmt::DEFAULT_SEAL_KEY_PATH),
            log: LogConfig::default(),
            notices: NoticePolicy::default(),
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
    no_devices: bool,
    check_caps: bool,
    show_help: bool,
    show_version: bool,
    no_bpf: bool,
    hash_paths: Vec<PathBuf>,
}

impl RawCli {
    fn parse<I: Iterator<Item = String>>(
        mut args: std::iter::Peekable<I>,
    ) -> Result<Self, ConfigError> {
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
                "--no-devices" => cli.no_devices = switch(&inline, &arg)?,
                "-f" | "--foreground" => cli.foreground = Some(switch(&inline, &arg)?),
                "-c" | "--config" => {
                    cli.config_path = Some(take_value(&flag, inline, &mut args)?.into());
                }
                "--hash" => cli
                    .hash_paths
                    .push(take_value(&flag, inline, &mut args)?.into()),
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
        if self.no_devices {
            config.devices.monitor = false;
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
    pub fn from_args_and_file<I: IntoIterator<Item = String>>(
        args: I,
    ) -> Result<Self, ConfigError> {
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
        self.log.validate()?;
        self.devices.validate()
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
                                message: format!(
                                    "must be at most {MAX_HEARTBEAT_SECS} (0 disables)"
                                ),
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
                    ("notices", name) => {
                        let key = format!("notices.{name}");
                        let severity: Severity =
                            val.parse().map_err(|message| invalid(&key, message))?;
                        if name == "default" {
                            self.notices.set_default(severity);
                        } else if let Some(category) = NoticeCategory::parse(name) {
                            self.notices.set(category, severity);
                        } else {
                            return Err(invalid(
                                &key,
                                format!(
                                    "unknown notice category (one of: {})",
                                    NoticeCategory::ALL.map(NoticeCategory::as_str).join(", ")
                                ),
                            ));
                        }
                    }
                    ("devices", "monitor") => {
                        self.devices.monitor = parse_bool("devices.monitor", val)?;
                    }
                    ("devices", "rescan_secs") => {
                        self.devices.rescan_secs = parse_num("devices.rescan_secs", val)?;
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
                    ("dns", "late_window_ms") => {
                        let window: u64 = parse_num("dns.late_window_ms", val)?;
                        if window > MAX_LATE_WINDOW_MS {
                            return Err(ConfigError::InvalidValue {
                                key: "dns.late_window_ms".to_string(),
                                message: format!("must be at most {MAX_LATE_WINDOW_MS}"),
                            });
                        }
                        self.late_window_ms = window;
                    }
                    ("telemetry", "hash_cache_capacity") => {
                        self.hash_cache_capacity = parse_num("telemetry.hash_cache_capacity", val)?;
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
            return Err(invalid(
                "must be non-zero while log sealing is enabled".to_string(),
            ));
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
            "Usage: eyelidd [OPTIONS]\n",
            "       eyelidd manifest <diff|refresh|add|remove> [OPTIONS] [PATH...]  (see eyelidd manifest --help)\n",
            "       eyelidd hardware <show|diff|accept|remove> [OPTIONS] [ID...]  (see eyelidd hardware --help)\n\n",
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
            "      --no-devices              Disable the hardware inventory and USB/device monitoring\n",
            "  -h, --help                    Print help information and exit\n",
            "  -V, --version                 Print version information and exit\n"
        )
    }
}

impl DevicesConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let secs = self.rescan_secs;
        if secs != 0 && !(MIN_DEVICES_RESCAN_SECS..=MAX_DEVICES_RESCAN_SECS).contains(&secs) {
            return Err(invalid(
                "devices.rescan_secs",
                format!(
                    "must be 0 (off) or between {MIN_DEVICES_RESCAN_SECS} and {MAX_DEVICES_RESCAN_SECS}"
                ),
            ));
        }
        Ok(())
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

/// Settings of the `[foreign_exec]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignExecConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Glob patterns (`*`, `?`) matched against the container's cgroup leaf.
    pub allow: Vec<String>,
}

impl Default for ForeignExecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Medium,
            allow: Vec::new(),
        }
    }
}

/// Settings of the `[foreign_exec_dropped]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignExecDroppedConfig {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for ForeignExecDroppedConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
        }
    }
}

/// Settings of the `[image_mismatch]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMismatchConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Directory of the audited layer manifests.
    pub image_manifests: PathBuf,
}

impl Default for ImageMismatchConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Critical,
            image_manifests: PathBuf::from(DEFAULT_IMAGES_DIR),
        }
    }
}

/// Default directory of the `image_mismatch` layer manifests.
pub const DEFAULT_IMAGES_DIR: &str = "/etc/eyelid/images";

/// Settings of the `[fileless_exec]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilelessExecConfig {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for FilelessExecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Critical,
        }
    }
}

/// Settings of the `[stale_binary]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleBinaryConfig {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for StaleBinaryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Low,
        }
    }
}

/// Settings of the `[writable_dir_exec]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritableDirExecConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Absolute directories whose binaries must not be executed.
    pub dirs: Vec<String>,
    /// Absolute path prefixes exempt from the rule.
    pub allow_paths: Vec<String>,
    /// Parent comms exempt from the rule.
    pub allow_parents: HashSet<String>,
}

impl Default for WritableDirExecConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            dirs: list_items(DEFAULT_WRITABLE_DIRS).collect(),
            allow_paths: Vec::new(),
            allow_parents: HashSet::new(),
        }
    }
}

/// Settings of the `[service_shell]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceShellConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub shells: HashSet<String>,
    pub services: HashSet<String>,
}

impl Default for ServiceShellConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            shells: list_items(DEFAULT_SHELLS).collect(),
            services: list_items(DEFAULT_SERVICES).collect(),
        }
    }
}

/// Settings of the `[privilege_change]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivilegeChangeConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub allow_parents: HashSet<String>,
}

impl Default for PrivilegeChangeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            allow_parents: list_items(DEFAULT_PRIVILEGE_PARENTS).collect(),
        }
    }
}

/// Settings of the `[shell_connect]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellConnectConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub comms: HashSet<String>,
    /// Remote ports that trigger the rule (empty: any).
    pub ports: HashSet<u16>,
    pub ignore_loopback: bool,
}

impl Default for ShellConnectConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            comms: list_items(DEFAULT_CONNECT_COMMS).collect(),
            ports: HashSet::new(),
            ignore_loopback: true,
        }
    }
}

/// Settings of the `[new_listener]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewListenerConfig {
    pub enabled: bool,
    pub severity: Severity,
    pub allow_ports: HashSet<u16>,
    pub allow_comms: HashSet<String>,
    pub ignore_loopback: bool,
}

impl Default for NewListenerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Medium,
            allow_ports: DEFAULT_LISTENER_PORTS
                .split_whitespace()
                .filter_map(|p| p.parse().ok())
                .collect(),
            allow_comms: list_items(DEFAULT_LISTENER_COMMS).collect(),
            ignore_loopback: true,
        }
    }
}

/// Settings of the `[dns_blocklist]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsBlocklistConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// File with one blocked domain per line.
    pub blocklist: PathBuf,
}

impl Default for DnsBlocklistConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            blocklist: PathBuf::from(DEFAULT_BLOCKLIST_PATH),
        }
    }
}

/// Settings of a rule section that has only `enabled` and `severity`
/// (`[dns_conflicting_response]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlainRuleConfig {
    pub enabled: bool,
    pub severity: Severity,
}

/// Settings of the `[dns_resolver_change]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResolverChangeConfig {
    pub enabled: bool,
    /// Severity of a change that adds a server outside `[dns_unlisted_resolver] allow`.
    pub severity: Severity,
    /// Severity of every other change.
    pub allowed_severity: Severity,
    /// Absolute executable paths allowed to write the resolver files; empty: not checked.
    pub writers: Vec<String>,
    /// Severity of a change a process outside `writers` (with all its ancestors) made.
    pub writer_severity: Severity,
}

impl Default for DnsResolverChangeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::Medium,
            allowed_severity: Severity::Low,
            writers: Vec::new(),
            writer_severity: Severity::High,
        }
    }
}

/// Most entries `[dns_resolver_change] writers` may hold.
const MAX_RESOLVER_WRITERS: usize = 256;

/// Settings of the `[dns_unlisted_resolver]` section of `rules.toml`; `resolv_conf` and
/// `allow` are also used by `[dns_resolver_change]` (defaults when this section is absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsUnlistedResolverConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Files whose `nameserver` lines are the configured resolvers.
    pub resolv_conf: Vec<PathBuf>,
    /// Servers always acceptable, addresses or networks.
    pub allow: Vec<IpNet>,
    pub ignore_loopback: bool,
}

impl Default for DnsUnlistedResolverConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            resolv_conf: DEFAULT_RESOLV_CONF
                .split_whitespace()
                .map(PathBuf::from)
                .collect(),
            allow: Vec::new(),
            ignore_loopback: true,
        }
    }
}

/// Most entries `[dns_unlisted_resolver] allow` may hold.
const MAX_RESOLVER_ALLOW: usize = 1024;

/// Default hardware baseline location for `hardware_change` and the `usb_*` rules.
pub const DEFAULT_HARDWARE_BASELINE_PATH: &str = "/etc/eyelid/hardware.toml";

/// Settings of the `[hardware_change]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareChangeConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Inventory classes compared against the baseline.
    pub classes: Vec<DeviceClass>,
    /// Baseline file (also used by the `usb_*` rules).
    pub baseline: PathBuf,
}

impl Default for HardwareChangeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            severity: Severity::High,
            classes: vec![
                DeviceClass::Pci,
                DeviceClass::Dmi,
                DeviceClass::Block,
                DeviceClass::Net,
                DeviceClass::Cpu,
            ],
            baseline: PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH),
        }
    }
}

/// Settings of one `[usb_*]` section of `rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbRuleConfig {
    pub enabled: bool,
    pub severity: Severity,
    /// Devices the rule never fires for (`vid:pid[:serial]`).
    pub allow: Vec<UsbMatch>,
}

impl UsbRuleConfig {
    /// An enabled rule of the given default severity with an empty allow-list.
    fn new(severity: Severity) -> Self {
        Self {
            enabled: true,
            severity,
            allow: Vec::new(),
        }
    }
}

/// Most entries one `allow` list may hold.
const MAX_USB_ALLOW: usize = 1024;

/// Parsed `rules.toml`. A rule whose section is absent is not configured (disabled).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RulesConfig {
    /// The `[hash_mismatch]` section, if present.
    pub hash_mismatch: Option<HashMismatchConfig>,
    /// The `[foreign_exec]` section, if present.
    pub foreign_exec: Option<ForeignExecConfig>,
    /// The `[foreign_exec_dropped]` section, if present.
    pub foreign_exec_dropped: Option<ForeignExecDroppedConfig>,
    /// The `[image_mismatch]` section, if present.
    pub image_mismatch: Option<ImageMismatchConfig>,
    /// The `[fileless_exec]` section, if present.
    pub fileless_exec: Option<FilelessExecConfig>,
    /// The `[stale_binary]` section, if present.
    pub stale_binary: Option<StaleBinaryConfig>,
    /// The `[writable_dir_exec]` section, if present.
    pub writable_dir_exec: Option<WritableDirExecConfig>,
    /// The `[service_shell]` section, if present.
    pub service_shell: Option<ServiceShellConfig>,
    /// The `[privilege_change]` section, if present.
    pub privilege_change: Option<PrivilegeChangeConfig>,
    /// The `[shell_connect]` section, if present.
    pub shell_connect: Option<ShellConnectConfig>,
    /// The `[new_listener]` section, if present.
    pub new_listener: Option<NewListenerConfig>,
    /// The `[dns_blocklist]` section, if present.
    pub dns_blocklist: Option<DnsBlocklistConfig>,
    /// The `[dns_conflicting_response]` section, if present.
    pub dns_conflicting_response: Option<PlainRuleConfig>,
    /// The `[dns_unlisted_resolver]` section, if present.
    pub dns_unlisted_resolver: Option<DnsUnlistedResolverConfig>,
    /// The `[dns_resolver_change]` section, if present.
    pub dns_resolver_change: Option<DnsResolverChangeConfig>,
    /// The `[hardware_change]` section, if present.
    pub hardware_change: Option<HardwareChangeConfig>,
    /// The `[usb_unknown_device]` section, if present.
    pub usb_unknown_device: Option<UsbRuleConfig>,
    /// The `[usb_new_hid]` section, if present.
    pub usb_new_hid: Option<UsbRuleConfig>,
    /// The `[usb_identity_mismatch]` section, if present.
    pub usb_identity_mismatch: Option<UsbRuleConfig>,
    /// The `[usb_suspicious_composite]` section, if present.
    pub usb_suspicious_composite: Option<UsbRuleConfig>,
    /// The `[usb_mass_storage]` section, if present.
    pub usb_mass_storage: Option<UsbRuleConfig>,
}

impl RulesConfig {
    /// The `usb_*` slot and default severity of a section name.
    fn usb_slot(&mut self, name: &str) -> Option<(&mut Option<UsbRuleConfig>, Severity)> {
        Some(match name {
            "usb_unknown_device" => (&mut self.usb_unknown_device, Severity::Medium),
            "usb_new_hid" => (&mut self.usb_new_hid, Severity::High),
            "usb_identity_mismatch" => (&mut self.usb_identity_mismatch, Severity::Critical),
            "usb_suspicious_composite" => (&mut self.usb_suspicious_composite, Severity::High),
            "usb_mass_storage" => (&mut self.usb_mass_storage, Severity::Low),
            _ => return None,
        })
    }

    /// The baseline file the device rules use: `[hardware_change] baseline`, else the default.
    pub fn hardware_baseline(&self) -> PathBuf {
        self.hardware_change.as_ref().map_or_else(
            || PathBuf::from(DEFAULT_HARDWARE_BASELINE_PATH),
            |rule| rule.baseline.clone(),
        )
    }

    /// The device rules of this file for `eyelid-hw`. Absent sections stay disabled.
    pub fn device_rules(&self) -> eyelid_hw::rules::DeviceRules {
        use eyelid_hw::rules::{DeviceRules, HardwareChangeRule, UsbRule};
        let usb = |cfg: &Option<UsbRuleConfig>, fallback: UsbRule| {
            cfg.as_ref().map_or(fallback, |c| UsbRule {
                enabled: c.enabled,
                severity: c.severity,
                allow: c.allow.clone(),
            })
        };
        let mut rules = DeviceRules::default();
        if let Some(c) = &self.hardware_change {
            rules.hardware_change = HardwareChangeRule {
                enabled: c.enabled,
                severity: c.severity,
                classes: c.classes.clone(),
                baseline: c.baseline.clone(),
            };
        } else {
            rules.hardware_change.baseline = self.hardware_baseline();
        }
        rules.usb_unknown_device = usb(&self.usb_unknown_device, rules.usb_unknown_device);
        rules.usb_new_hid = usb(&self.usb_new_hid, rules.usb_new_hid);
        rules.usb_identity_mismatch = usb(&self.usb_identity_mismatch, rules.usb_identity_mismatch);
        rules.usb_suspicious_composite = usb(
            &self.usb_suspicious_composite,
            rules.usb_suspicious_composite,
        );
        rules.usb_mass_storage = usb(&self.usb_mass_storage, rules.usb_mass_storage);
        rules
    }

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
                        rules.hash_mismatch.get_or_insert_with(Default::default);
                    }
                    "foreign_exec" => {
                        rules.foreign_exec.get_or_insert_with(Default::default);
                    }
                    "foreign_exec_dropped" => {
                        rules
                            .foreign_exec_dropped
                            .get_or_insert_with(Default::default);
                    }
                    "image_mismatch" => {
                        rules.image_mismatch.get_or_insert_with(Default::default);
                    }
                    "fileless_exec" => {
                        rules.fileless_exec.get_or_insert_with(Default::default);
                    }
                    "stale_binary" => {
                        rules.stale_binary.get_or_insert_with(Default::default);
                    }
                    "writable_dir_exec" => {
                        rules.writable_dir_exec.get_or_insert_with(Default::default);
                    }
                    "service_shell" => {
                        rules.service_shell.get_or_insert_with(Default::default);
                    }
                    "privilege_change" => {
                        rules.privilege_change.get_or_insert_with(Default::default);
                    }
                    "shell_connect" => {
                        rules.shell_connect.get_or_insert_with(Default::default);
                    }
                    "new_listener" => {
                        rules.new_listener.get_or_insert_with(Default::default);
                    }
                    "dns_blocklist" => {
                        rules.dns_blocklist.get_or_insert_with(Default::default);
                    }
                    "dns_conflicting_response" => {
                        rules
                            .dns_conflicting_response
                            .get_or_insert(PlainRuleConfig {
                                enabled: true,
                                severity: Severity::Critical,
                            });
                    }
                    "dns_unlisted_resolver" => {
                        rules
                            .dns_unlisted_resolver
                            .get_or_insert_with(Default::default);
                    }
                    "dns_resolver_change" => {
                        rules
                            .dns_resolver_change
                            .get_or_insert_with(Default::default);
                    }
                    "hardware_change" => {
                        rules.hardware_change.get_or_insert_with(Default::default);
                    }
                    other => match rules.usb_slot(other) {
                        Some((slot, severity)) => {
                            slot.get_or_insert_with(|| UsbRuleConfig::new(severity));
                        }
                        None => {
                            return Err(ConfigError::Parse(format!(
                                "line {lineno}: unknown section [{other}]"
                            )));
                        }
                    },
                }
                section = Some(name);
                continue;
            }
            let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
                return Err(ConfigError::Parse(format!(
                    "syntax error on line {lineno}: '{line}'"
                )));
            };
            let key = raw_key.trim();
            let val = unquote(raw_val.trim());
            let Some(name) = section else {
                return Err(ConfigError::Parse(format!(
                    "line {lineno}: key '{key}' outside any section"
                )));
            };
            let unknown =
                || ConfigError::Parse(format!("line {lineno}: unknown key '{key}' in [{name}]"));
            let qualified = format!("{name}.{key}");
            // The section header created the entry, so each `get_or_insert_with` below only reads it.
            match name {
                "hash_mismatch" => {
                    let rule = rules.hash_mismatch.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "manifest" {
                            return Err(unknown());
                        }
                        rule.manifest = non_empty_path(&qualified, val)?;
                    }
                }
                "foreign_exec" => {
                    let rule = rules.foreign_exec.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "allow" {
                            return Err(unknown());
                        }
                        rule.allow = list_items(val).collect();
                    }
                }
                "foreign_exec_dropped" => {
                    let rule = rules
                        .foreign_exec_dropped
                        .get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        return Err(unknown());
                    }
                }
                "image_mismatch" => {
                    let rule = rules.image_mismatch.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "image_manifests" {
                            return Err(unknown());
                        }
                        rule.image_manifests = non_empty_path(&qualified, val)?;
                    }
                }
                "fileless_exec" => {
                    let rule = rules.fileless_exec.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        return Err(unknown());
                    }
                }
                "stale_binary" => {
                    let rule = rules.stale_binary.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        return Err(unknown());
                    }
                }
                "writable_dir_exec" => {
                    let rule = rules.writable_dir_exec.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "dirs" => rule.dirs = parse_abs_paths(&qualified, val)?,
                            "allow_paths" => rule.allow_paths = parse_abs_paths(&qualified, val)?,
                            "allow_parents" => rule.allow_parents = list_items(val).collect(),
                            _ => return Err(unknown()),
                        }
                    }
                }
                "service_shell" => {
                    let rule = rules.service_shell.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "shells" => rule.shells = list_items(val).collect(),
                            "services" => rule.services = list_items(val).collect(),
                            _ => return Err(unknown()),
                        }
                    }
                }
                "privilege_change" => {
                    let rule = rules.privilege_change.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "allow_parents" {
                            return Err(unknown());
                        }
                        rule.allow_parents = list_items(val).collect();
                    }
                }
                "shell_connect" => {
                    let rule = rules.shell_connect.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "comms" => rule.comms = list_items(val).collect(),
                            "ports" => rule.ports = parse_ports(&qualified, val)?,
                            "ignore_loopback" => {
                                rule.ignore_loopback = parse_bool(&qualified, val)?
                            }
                            _ => return Err(unknown()),
                        }
                    }
                }
                "new_listener" => {
                    let rule = rules.new_listener.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "allow_ports" => rule.allow_ports = parse_ports(&qualified, val)?,
                            "allow_comms" => rule.allow_comms = list_items(val).collect(),
                            "ignore_loopback" => {
                                rule.ignore_loopback = parse_bool(&qualified, val)?
                            }
                            _ => return Err(unknown()),
                        }
                    }
                }
                "dns_blocklist" => {
                    let rule = rules.dns_blocklist.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "blocklist" {
                            return Err(unknown());
                        }
                        rule.blocklist = non_empty_path(&qualified, val)?;
                    }
                }
                "dns_conflicting_response" => {
                    let rule = rules
                        .dns_conflicting_response
                        .as_mut()
                        .expect("created at the section header");
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        return Err(unknown());
                    }
                }
                "dns_resolver_change" => {
                    let rule = rules
                        .dns_resolver_change
                        .as_mut()
                        .expect("created at the section header");
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "allowed_severity" => {
                                rule.allowed_severity = parse_severity(&qualified, val)?
                            }
                            "writer_severity" => {
                                rule.writer_severity = parse_severity(&qualified, val)?
                            }
                            "writers" => {
                                let writers = parse_abs_paths(&qualified, val)?;
                                if writers.len() > MAX_RESOLVER_WRITERS {
                                    return Err(invalid(
                                        &qualified,
                                        format!("at most {MAX_RESOLVER_WRITERS} entries"),
                                    ));
                                }
                                rule.writers = writers;
                            }
                            _ => return Err(unknown()),
                        }
                    }
                }
                "dns_unlisted_resolver" => {
                    let rule = rules
                        .dns_unlisted_resolver
                        .get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "resolv_conf" => {
                                rule.resolv_conf = parse_abs_paths(&qualified, val)?
                                    .into_iter()
                                    .map(PathBuf::from)
                                    .collect();
                            }
                            "allow" => rule.allow = parse_networks(&qualified, val)?,
                            "ignore_loopback" => {
                                rule.ignore_loopback = parse_bool(&qualified, val)?
                            }
                            _ => return Err(unknown()),
                        }
                    }
                }
                "hardware_change" => {
                    let rule = rules.hardware_change.get_or_insert_with(Default::default);
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        match key {
                            "classes" => rule.classes = parse_classes(&qualified, val)?,
                            "baseline" => rule.baseline = non_empty_path(&qualified, val)?,
                            _ => return Err(unknown()),
                        }
                    }
                }
                usb => {
                    let (slot, severity) = rules
                        .usb_slot(usb)
                        .expect("section names are validated at the header");
                    let rule = slot.get_or_insert_with(|| UsbRuleConfig::new(severity));
                    if !common_key(&qualified, key, val, &mut rule.enabled, &mut rule.severity)? {
                        if key != "allow" {
                            return Err(unknown());
                        }
                        rule.allow = parse_usb_allow(&qualified, val)?;
                    }
                }
            }
        }
        Ok(rules)
    }
}

fn invalid(key: &str, message: String) -> ConfigError {
    ConfigError::InvalidValue {
        key: key.to_string(),
        message,
    }
}

/// Handles the `enabled` and `severity` keys every rule section accepts. Returns false for
/// any other key.
fn common_key(
    qualified: &str,
    key: &str,
    val: &str,
    enabled: &mut bool,
    severity: &mut Severity,
) -> Result<bool, ConfigError> {
    match key {
        "enabled" => *enabled = parse_bool(qualified, val)?,
        "severity" => *severity = parse_severity(qualified, val)?,
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_severity(qualified: &str, val: &str) -> Result<Severity, ConfigError> {
    val.parse().map_err(|_| {
        invalid(
            qualified,
            format!("unknown severity '{val}', expected low, medium, high or critical"),
        )
    })
}

fn non_empty_path(key: &str, val: &str) -> Result<PathBuf, ConfigError> {
    if val.is_empty() {
        return Err(invalid(key, "must not be empty".to_string()));
    }
    Ok(PathBuf::from(val))
}

/// Parses a space-separated list of absolute paths, dropping trailing slashes.
fn parse_abs_paths(key: &str, val: &str) -> Result<Vec<String>, ConfigError> {
    list_items(val)
        .map(|item| {
            if !item.starts_with('/') {
                return Err(invalid(key, format!("'{item}' is not an absolute path")));
            }
            let trimmed = item.trim_end_matches('/');
            if trimmed.is_empty() {
                return Err(invalid(
                    key,
                    "the root directory '/' is not allowed".to_string(),
                ));
            }
            Ok(trimmed.to_string())
        })
        .collect()
}

/// Parses a space-separated list of inventory class names (`pci dmi block net cpu`; `usb` is
/// covered by the `usb_*` rules and refused here).
fn parse_classes(key: &str, val: &str) -> Result<Vec<DeviceClass>, ConfigError> {
    let mut classes = Vec::new();
    for item in val.split_whitespace() {
        let class = DeviceClass::parse(item).ok_or_else(|| {
            invalid(
                key,
                format!(
                    "unknown class '{}', expected pci, dmi, block, net or cpu",
                    eyelid_common::util::escape_untrusted(item)
                ),
            )
        })?;
        if class == DeviceClass::Usb {
            return Err(invalid(
                key,
                "usb is not a hardware_change class: USB devices are judged by the usb_* rules"
                    .to_string(),
            ));
        }
        if !classes.contains(&class) {
            classes.push(class);
        }
    }
    Ok(classes)
}

/// Parses a space-separated list of USB allow entries (`vid:pid[:serial]`).
fn parse_usb_allow(key: &str, val: &str) -> Result<Vec<UsbMatch>, ConfigError> {
    let mut allow = Vec::new();
    for item in val.split_whitespace() {
        if allow.len() >= MAX_USB_ALLOW {
            return Err(invalid(
                key,
                format!("at most {MAX_USB_ALLOW} entries are allowed"),
            ));
        }
        allow.push(UsbMatch::parse(item).map_err(|msg| invalid(key, msg))?);
    }
    Ok(allow)
}

/// A space-separated list of addresses and networks (`192.0.2.53 198.51.100.0/24 fd00::/8`).
fn parse_networks(key: &str, val: &str) -> Result<Vec<IpNet>, ConfigError> {
    let nets = list_items(val)
        .map(|s| s.parse::<IpNet>().map_err(|e| invalid(key, e)))
        .collect::<Result<Vec<_>, _>>()?;
    if nets.len() > MAX_RESOLVER_ALLOW {
        return Err(invalid(
            key,
            format!("at most {MAX_RESOLVER_ALLOW} entries"),
        ));
    }
    Ok(nets)
}

/// Parses a space-separated list of TCP ports.
fn parse_ports(key: &str, val: &str) -> Result<HashSet<u16>, ConfigError> {
    val.split_whitespace()
        .map(|item| {
            item.parse::<u16>()
                .map_err(|e| invalid(key, format!("invalid port '{item}': {e}")))
        })
        .collect()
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
mod tests;
