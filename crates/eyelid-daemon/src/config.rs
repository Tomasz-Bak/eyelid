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
                "-b" | "--blocklist" => {
                    cli.blocklist_path = Some(take_value(&flag, inline, &mut args)?.into());
                }
                "-w" | "--whitelist" => {
                    cli.whitelist_path = Some(take_value(&flag, inline, &mut args)?.into());
                }
                "--format" => cli.format = Some(take_value(&flag, inline, &mut args)?.parse()?),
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
        if self.blocklist_path.is_some() {
            config.blocklist_path = self.blocklist_path;
        }
        if self.whitelist_path.is_some() {
            config.whitelist_path = self.whitelist_path;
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
                    ("daemon", "log_path") => {
                        if val.is_empty() {
                            return Err(ConfigError::InvalidValue {
                                key: "daemon.log_path".to_string(),
                                message: "must not be empty".to_string(),
                            });
                        }
                        self.log_path = Some(PathBuf::from(val));
                    }
                    ("dns", "observe") => self.observe = parse_bool("dns.observe", val)?,
                    ("dns", "blocklist") => self.blocklist_path = Some(PathBuf::from(val)),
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
