//! Daemon configuration loading, CLI argument parsing, and TOML ingestion.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use eyelid_common::DnsAction;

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
    /// UDP listen address for DNS proxy listener (default: `127.0.0.1:53`).
    pub listen_addr: SocketAddr,
    /// Upstream DNS resolver socket address (default: `1.1.1.1:53`).
    pub upstream_addr: SocketAddr,
    /// Output streaming format.
    pub format: OutputFormat,
    /// Optional path to domain blocklist or hosts file.
    pub blocklist_path: Option<PathBuf>,
    /// Optional path to trusted binary checksum whitelist.
    pub whitelist_path: Option<PathBuf>,
    /// Policy action for blocked domains (default: NXDOMAIN).
    pub action: DnsAction,
    /// Target unprivileged user for privilege dropping if started as root.
    pub user: Option<String>,
    /// Target unprivileged group for privilege dropping if started as root.
    pub group: Option<String>,
    /// Path to daemon PID lock file.
    pub pidfile: Option<PathBuf>,
    /// Upstream query timeout in milliseconds (default: 2000).
    pub timeout_ms: u64,
    /// DNS forwarding worker threads (default: 4, range 1-64).
    pub workers: usize,
    /// Keep the resolver configuration pointing at this daemon (default: false).
    pub resolver_guard: bool,
    /// File the resolver guard maintains (default: `/etc/resolv.conf`).
    pub resolv_conf_path: PathBuf,
    /// Inode cache capacity for BLAKE3 hash cache (default: 4096).
    pub hash_cache_capacity: usize,
    /// Stale socket eviction timeout in seconds (default: 120).
    pub stale_socket_timeout_secs: u64,
    /// Load eBPF process/socket taps (requires starting as root).
    pub bpf: bool,
    /// Explicit foreground execution flag (default: true).
    pub foreground: bool,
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

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 53)),
            upstream_addr: SocketAddr::from(([1, 1, 1, 1], 53)),
            format: OutputFormat::detect(),
            blocklist_path: None,
            whitelist_path: None,
            action: DnsAction::BlockedNxDomain,
            user: None,
            group: None,
            pidfile: None,
            timeout_ms: eyelid_dns::proxy::DEFAULT_UPSTREAM_TIMEOUT_MS,
            workers: eyelid_dns::proxy::DEFAULT_WORKERS,
            resolver_guard: false,
            resolv_conf_path: PathBuf::from("/etc/resolv.conf"),
            hash_cache_capacity: eyelid_telemetry::DEFAULT_HASH_CACHE_CAPACITY,
            stale_socket_timeout_secs: DEFAULT_STALE_SOCKET_TIMEOUT_SECS,
            bpf: true,
            foreground: true,
            check_caps: false,
            show_help: false,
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
    listen_addr: Option<SocketAddr>,
    upstream_addr: Option<SocketAddr>,
    blocklist_path: Option<PathBuf>,
    whitelist_path: Option<PathBuf>,
    action: Option<DnsAction>,
    user: Option<String>,
    group: Option<String>,
    pidfile: Option<PathBuf>,
    workers: Option<usize>,
    guard_resolver: bool,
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
                "--guard-resolver" => {
                    if inline.is_some() {
                        return Err(ConfigError::UnknownArgument(arg));
                    }
                    raw_cli.guard_resolver = true;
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
                "-l" | "--listen" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.listen_addr = Some(parse_socket_addr("listen", &val)?);
                }
                "-u" | "--upstream" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.upstream_addr = Some(parse_socket_addr("upstream", &val)?);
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
                "-a" | "--action" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.action = Some(parse_dns_action(&val)?);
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
                "--workers" => {
                    let val = take_value(&flag, inline, &mut raw_args)?;
                    raw_cli.workers = Some(parse_workers("workers", &val)?);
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
        if let Some(listen) = raw_cli.listen_addr {
            config.listen_addr = listen;
        }
        if let Some(upstream) = raw_cli.upstream_addr {
            config.upstream_addr = upstream;
        }
        if let Some(blocklist) = raw_cli.blocklist_path {
            config.blocklist_path = Some(blocklist);
        }
        if let Some(whitelist) = raw_cli.whitelist_path {
            config.whitelist_path = Some(whitelist);
        }
        if let Some(action) = raw_cli.action {
            config.action = action;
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
        if let Some(workers) = raw_cli.workers {
            config.workers = workers;
        }
        if raw_cli.guard_resolver {
            config.resolver_guard = true;
        }
        if raw_cli.no_bpf {
            config.bpf = false;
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
                    ("dns", "listen") => {
                        self.listen_addr = parse_socket_addr("dns.listen", val)?;
                    }
                    ("dns", "upstream") => {
                        self.upstream_addr = parse_socket_addr("dns.upstream", val)?;
                    }
                    ("dns", "blocklist") => {
                        self.blocklist_path = Some(PathBuf::from(val));
                    }
                    ("dns", "action") => {
                        self.action = parse_dns_action(val)?;
                    }
                    ("dns", "timeout_ms") => {
                        let timeout: u64 = parse_num("dns.timeout_ms", val)?;
                        if timeout == 0 {
                            return Err(ConfigError::InvalidValue {
                                key: "dns.timeout_ms".to_string(),
                                message: "must be greater than 0".to_string(),
                            });
                        }
                        self.timeout_ms = timeout;
                    }
                    ("dns", "workers") => {
                        self.workers = parse_workers("dns.workers", val)?;
                    }
                    ("resolver", "guard") => {
                        self.resolver_guard = parse_bool("resolver.guard", val)?;
                    }
                    ("resolver", "path") => {
                        self.resolv_conf_path = PathBuf::from(val);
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
            "  -l, --listen <SOCKET_ADDR>    DNS proxy listen socket address [default: 127.0.0.1:53]\n",
            "  -u, --upstream <SOCKET_ADDR>  Upstream DNS resolver socket address [default: 1.1.1.1:53]\n",
            "  -b, --blocklist <PATH>        Path to domain blocklist or /etc/hosts file\n",
            "  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist\n",
            "  -a, --action <nxdomain|sinkhole>\n",
            "                                Enforcement policy action for blocked domains [default: nxdomain]\n",
            "      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root\n",
            "      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root\n",
            "  -p, --pidfile <PATH>          Path to process lock and PID file\n",
            "      --workers <N>             DNS forwarding worker threads, 1-64 [default: 4]\n",
            "      --guard-resolver          Keep /etc/resolv.conf pointing at this daemon; restore it on exit (needs root start and DNS on port 53)\n",
            "      --check-caps              Inspect and display process capabilities, then exit\n",
            "      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)\n",
            "      --no-bpf                  Disable eBPF process/socket taps (DNS proxy only; no root needed)\n",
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

fn parse_socket_addr(key: &str, val: &str) -> Result<SocketAddr, ConfigError> {
    val.parse().map_err(|e| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("invalid socket address '{val}': {e}"),
    })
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

/// Parses a forwarding worker count, which must be within `1..=MAX_WORKERS`.
fn parse_workers(key: &str, val: &str) -> Result<usize, ConfigError> {
    let n: usize = parse_num(key, val)?;
    if !(1..=eyelid_dns::proxy::MAX_WORKERS).contains(&n) {
        return Err(ConfigError::InvalidValue {
            key: key.to_string(),
            message: format!("must be between 1 and {}", eyelid_dns::proxy::MAX_WORKERS),
        });
    }
    Ok(n)
}

fn parse_bool(key: &str, val: &str) -> Result<bool, ConfigError> {
    val.parse().map_err(|e| ConfigError::InvalidValue {
        key: key.to_string(),
        message: format!("invalid boolean '{val}': {e}"),
    })
}

fn parse_dns_action(s: &str) -> Result<DnsAction, ConfigError> {
    match s.to_ascii_lowercase().as_str() {
        "nxdomain" | "blocked_nxdomain" => Ok(DnsAction::BlockedNxDomain),
        "sinkhole" | "blocked_sinkhole" => Ok(DnsAction::BlockedSinkhole),
        "allowed" => Ok(DnsAction::Allowed),
        other => Err(ConfigError::InvalidValue {
            key: "action".into(),
            message: format!(
                "unknown DNS action '{}', expected 'nxdomain' or 'sinkhole'",
                other
            ),
        }),
    }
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
            "--listen".to_string(),
            "127.0.0.1:5353".to_string(),
            "--upstream".to_string(),
            "9.9.9.9:53".to_string(),
            "--format".to_string(),
            "ansi".to_string(),
            "--blocklist".to_string(),
            "/tmp/blocklist.txt".to_string(),
            "-w".to_string(),
            "/tmp/whitelist.txt".to_string(),
            "--action".to_string(),
            "sinkhole".to_string(),
            "--user".to_string(),
            "eyelid".to_string(),
            "--group".to_string(),
            "eyelid".to_string(),
            "--pidfile".to_string(),
            "/run/eyelidd.pid".to_string(),
            "-f".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert_eq!(
            config.listen_addr,
            "127.0.0.1:5353".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.upstream_addr,
            "9.9.9.9:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.format, OutputFormat::Ansi);
        assert_eq!(
            config.blocklist_path,
            Some(PathBuf::from("/tmp/blocklist.txt"))
        );
        assert_eq!(
            config.whitelist_path,
            Some(PathBuf::from("/tmp/whitelist.txt"))
        );
        assert_eq!(config.action, DnsAction::BlockedSinkhole);
        assert_eq!(config.user.as_deref(), Some("eyelid"));
        assert_eq!(config.group.as_deref(), Some("eyelid"));
        assert_eq!(config.pidfile, Some(PathBuf::from("/run/eyelidd.pid")));
        assert!(config.foreground);
        assert!(!config.check_caps);
        assert!(!config.show_help);
        assert!(!config.show_version);
    }

    #[test]
    fn test_cli_flags_shortcuts_and_equals() {
        let args = vec![
            "-l=127.0.0.1:1053".to_string(), // wait, we support --listen= or -l
            "--listen=127.0.0.1:1053".to_string(),
            "-u".to_string(),
            "8.8.8.8:53".to_string(),
            "-b".to_string(),
            "/etc/hosts".to_string(),
            "-a".to_string(),
            "nxdomain".to_string(),
            "-p".to_string(),
            "/tmp/eyelid.pid".to_string(),
            "--check-caps".to_string(),
            "--help".to_string(),
            "--version".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        assert_eq!(
            config.listen_addr,
            "127.0.0.1:1053".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.upstream_addr,
            "8.8.8.8:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.blocklist_path, Some(PathBuf::from("/etc/hosts")));
        assert_eq!(config.action, DnsAction::BlockedNxDomain);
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
listen = "127.0.0.53:53"
upstream = "1.0.0.1:53"
blocklist = "/etc/eyelid/blocklist.txt"
action = "sinkhole"
timeout_ms = 3500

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
        assert_eq!(
            config.listen_addr,
            "127.0.0.53:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.upstream_addr,
            "1.0.0.1:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.blocklist_path,
            Some(PathBuf::from("/etc/eyelid/blocklist.txt"))
        );
        assert_eq!(config.action, DnsAction::BlockedSinkhole);
        assert_eq!(config.timeout_ms, 3500);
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
listen = "127.0.0.1:53"
action = "nxdomain"
"#;
        let temp = crate::test_support::TempTestFile::new("config_test", toml_content.as_bytes());
        let args = vec![
            "eyelidd".to_string(),
            "--config".to_string(),
            temp.path.to_str().unwrap().to_string(),
            "--format".to_string(),
            "ansi".to_string(),
            "--action".to_string(),
            "sinkhole".to_string(),
        ];

        let config = DaemonConfig::from_args_and_file(args).unwrap();
        // Overrides should take precedence
        assert_eq!(config.format, OutputFormat::Ansi);
        assert_eq!(config.action, DnsAction::BlockedSinkhole);
        assert_eq!(
            config.listen_addr,
            "127.0.0.1:53".parse::<SocketAddr>().unwrap()
        );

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
        let toml = "[dns] # resolver configuration\nlisten = \"127.0.0.1:5354\"\n";
        let mut config = DaemonConfig::default();
        config.apply_toml_str(toml).unwrap();
        assert_eq!(
            config.listen_addr,
            "127.0.0.1:5354".parse::<SocketAddr>().unwrap()
        );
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
    fn test_timeout_ms_zero_rejected() {
        let toml = "[dns]\ntimeout_ms = 0\n";
        let mut config = DaemonConfig::default();
        let err = config.apply_toml_str(toml).unwrap_err();
        match err {
            ConfigError::InvalidValue { key, message } => {
                assert_eq!(key, "dns.timeout_ms");
                assert_eq!(message, "must be greater than 0");
            }
            other => panic!("expected InvalidValue, got {:?}", other),
        }
    }

    #[test]
    fn test_workers_default_toml_cli_and_range() {
        assert_eq!(DaemonConfig::default().workers, eyelid_dns::proxy::DEFAULT_WORKERS);

        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[dns]\nworkers = 8\n").unwrap();
        assert_eq!(cfg.workers, 8);

        let temp = crate::test_support::TempTestFile::new("workers_cfg", b"[dns]\nworkers = 8\n");
        let args = |extra: &[&str]| {
            let mut v = vec!["eyelidd".to_string(), "--config".to_string(), temp.path.to_str().unwrap().to_string()];
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };
        assert_eq!(DaemonConfig::from_args_and_file(args(&[])).unwrap().workers, 8);
        assert_eq!(DaemonConfig::from_args_and_file(args(&["--workers", "2"])).unwrap().workers, 2);
        assert_eq!(DaemonConfig::from_args_and_file(args(&["--workers=16"])).unwrap().workers, 16);

        for bad in ["0", "65", "-1", "many"] {
            let mut cfg = DaemonConfig::default();
            let err = cfg.apply_toml_str(&format!("[dns]\nworkers = {bad}\n")).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "dns.workers"), "{bad}: {err:?}");
            let err = DaemonConfig::from_args_and_file(args(&["--workers", bad])).unwrap_err();
            assert!(matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "workers"), "{bad}: {err:?}");
        }
    }

    #[test]
    fn test_resolver_guard_defaults_toml_and_cli() {
        let d = DaemonConfig::default();
        assert!(!d.resolver_guard, "the guard is opt-in");
        assert_eq!(d.resolv_conf_path, PathBuf::from("/etc/resolv.conf"));

        let mut cfg = DaemonConfig::default();
        cfg.apply_toml_str("[resolver] # guard\nguard = true\npath = \"/run/test/resolv.conf\"\n").unwrap();
        assert!(cfg.resolver_guard);
        assert_eq!(cfg.resolv_conf_path, PathBuf::from("/run/test/resolv.conf"));

        let cli = DaemonConfig::from_args_and_file(vec!["eyelidd".into(), "--config".into(), "/dev/null".into(), "--guard-resolver".into()]).unwrap();
        assert!(cli.resolver_guard);

        let mut cfg = DaemonConfig::default();
        let err = cfg.apply_toml_str("[resolver]\nguard = maybe\n").unwrap_err();
        assert!(matches!(err, ConfigError::InvalidValue { ref key, .. } if key == "resolver.guard"), "{err:?}");

        assert!(matches!(
            DaemonConfig::from_args_and_file(vec!["eyelidd".into(), "--guard-resolver=yes".into()]),
            Err(ConfigError::UnknownArgument(_))
        ));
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
    fn test_invalid_listen_address_rejected() {
        let args = vec![
            "eyelidd".to_string(),
            "--listen".to_string(),
            "999.1.1.1:53".to_string(),
        ];
        let err = DaemonConfig::from_args_and_file(args).unwrap_err();
        match err {
            ConfigError::InvalidValue { key, .. } => assert_eq!(key, "listen"),
            other => panic!("expected InvalidValue, got {:?}", other),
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
upstream = "9.9.9.9:53" # c
blocklist = "/tmp/a#b.txt"
"#;
        let mut config = DaemonConfig::default();
        config.apply_toml_str(toml).unwrap();
        assert_eq!(
            config.upstream_addr,
            "9.9.9.9:53".parse::<SocketAddr>().unwrap()
        );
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
}
