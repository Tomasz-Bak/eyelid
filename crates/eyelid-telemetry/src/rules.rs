//! Detection ruleset evaluated by the tap processor and the DNS observer, swappable at runtime.
//!
//! The ruleset is built by the daemon from `rules.toml` and its manifest; this module only
//! holds the configuration and the shared, hot-swappable handle.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{RwLock, RwLockReadGuard};

use eyelid_common::Severity;

use crate::blocklist::Blocklist;
use crate::image_manifest::LayerManifest;
use crate::ipnet::IpNet;
use crate::manifest::Manifest;

/// Rule name of the manifest digest check, as it appears in alerts and `rules.toml`.
pub const RULE_HASH_MISMATCH: &str = "hash_mismatch";
/// Change of a manifest entry between two loads (part of `hash_mismatch`, not configurable).
pub const RULE_MANIFEST_CHANGE: &str = "manifest_change";
/// Exec of a container's own file that no manifest covers.
pub const RULE_FOREIGN_EXEC: &str = "foreign_exec";
/// Exec of a container file written or copied up after the container started.
pub const RULE_FOREIGN_EXEC_DROPPED: &str = "foreign_exec_dropped";
/// Exec of a container file that differs from, or is missing in, its audited image layer.
pub const RULE_IMAGE_MISMATCH: &str = "image_mismatch";
/// Exec of a `memfd:` or deleted binary.
pub const RULE_FILELESS_EXEC: &str = "fileless_exec";
/// Process still running a binary that an update replaced.
pub const RULE_STALE_BINARY: &str = "stale_binary";
/// Exec of a binary under a world-writable directory.
pub const RULE_WRITABLE_DIR_EXEC: &str = "writable_dir_exec";
/// Shell or interpreter started by a network service.
pub const RULE_SERVICE_SHELL: &str = "service_shell";
/// Exec as root whose parent ran as another user.
pub const RULE_PRIVILEGE_CHANGE: &str = "privilege_change";
/// Outbound TCP connection by a shell or netcat-like tool.
pub const RULE_SHELL_CONNECT: &str = "shell_connect";
/// TCP listener on a port outside the allowlist.
pub const RULE_NEW_LISTENER: &str = "new_listener";
/// DNS query for a blocklisted domain.
pub const RULE_DNS_BLOCKLIST: &str = "dns_blocklist";
/// Two different responses to one DNS exchange (spoofing race).
pub const RULE_DNS_CONFLICTING_RESPONSE: &str = "dns_conflicting_response";
/// DNS query to a server that is neither a configured resolver nor allowed.
pub const RULE_DNS_UNLISTED_RESOLVER: &str = "dns_unlisted_resolver";
/// The resolvers of the resolver files changed (severity by what was added and who wrote them).
pub const RULE_DNS_RESOLVER_CHANGE: &str = "dns_resolver_change";

/// Default resolver configuration files: the system one, and systemd-resolved's list of
/// upstream servers (its stub listens on loopback). Missing files list nothing.
pub const DEFAULT_RESOLV_CONF: &str = "/etc/resolv.conf /run/systemd/resolve/resolv.conf";

/// Default `writable_dir_exec.dirs`.
pub const DEFAULT_WRITABLE_DIRS: &str = "/tmp /var/tmp /dev/shm";
/// Default `service_shell.shells`.
pub const DEFAULT_SHELLS: &str =
    "sh bash dash zsh ksh mksh csh tcsh fish busybox python python3 perl ruby php lua nc ncat netcat socat";
/// Default `service_shell.services`.
pub const DEFAULT_SERVICES: &str = "nginx apache2 httpd lighttpd caddy php-fpm php-fpm8.2 php-fpm8.3 node java \
     tomcat postgres mysqld mariadbd redis-server mongod named dnsmasq vsftpd proftpd smbd exim4 postfix dovecot";
/// Default `privilege_change.allow_parents`.
pub const DEFAULT_PRIVILEGE_PARENTS: &str =
    "sudo sudo-rs su doas pkexec login sshd cron crond atd systemd polkitd";
/// Default `shell_connect.comms`.
pub const DEFAULT_CONNECT_COMMS: &str = "sh bash dash zsh ksh mksh nc ncat netcat socat telnet";
/// Default `new_listener.allow_ports`.
pub const DEFAULT_LISTENER_PORTS: &str = "22 53 80 443";
/// Default `new_listener.allow_comms`.
pub const DEFAULT_LISTENER_COMMS: &str =
    "sshd systemd systemd-resolve dnsmasq named nginx apache2 httpd cupsd";
/// Default `dns_blocklist.blocklist`.
pub const DEFAULT_BLOCKLIST_PATH: &str = "/etc/eyelid/blocklist.txt";

/// Splits a space-separated list setting into owned items (empty string: empty list).
pub fn list_items(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split_whitespace().map(str::to_owned)
}

/// Whether `text` matches `pattern`, where `*` stands for any run of characters (also none)
/// and `?` for exactly one; everything else matches itself.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) && p[pi] != '*' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// `foreign_exec`: exec of a file from a container's image (a file the host's path does not
/// name, not in an overlayfs writable layer), unless the container's cgroup leaf matches one
/// of the `allow` glob patterns.
#[derive(Debug, Clone)]
pub struct ForeignExecRule {
    pub enabled: bool,
    pub severity: Severity,
    pub allow: Vec<String>,
}

impl Default for ForeignExecRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Medium,
            allow: Vec::new(),
        }
    }
}

/// `foreign_exec_dropped`: exec of a container file that exists in the overlayfs upper layer.
/// No allow list.
#[derive(Debug, Clone)]
pub struct ForeignExecDroppedRule {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for ForeignExecDroppedRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
        }
    }
}

/// `image_mismatch`: exec of a container file from an audited overlayfs layer whose digest the
/// layer's manifest does not list for that path. Layers without a manifest are left to
/// `foreign_exec`; execs from audited layers that match raise nothing.
#[derive(Debug, Clone)]
pub struct ImageMismatchRule {
    pub enabled: bool,
    pub severity: Severity,
    /// Audited layers by canonical layer path.
    pub layers: HashMap<String, LayerManifest>,
}

impl Default for ImageMismatchRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Critical,
            layers: HashMap::new(),
        }
    }
}

/// `fileless_exec`: the exec'd path starts with `/memfd:` or `memfd:` or ends with ` (deleted)`.
#[derive(Debug, Clone)]
pub struct FilelessExecRule {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for FilelessExecRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Critical,
        }
    }
}

/// `stale_binary`: a deleted binary whose digest the current or the previous manifest lists for
/// its original path. Takes such execs out of `fileless_exec`; needs the exe helper's digest.
#[derive(Debug, Clone)]
pub struct StaleBinaryRule {
    pub enabled: bool,
    pub severity: Severity,
    /// Entries of `<manifest>.prev`; empty when absent or untrusted.
    pub previous: Manifest,
}

impl Default for StaleBinaryRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Low,
            previous: Manifest::default(),
        }
    }
}

/// `writable_dir_exec`: exec of a path under one of `dirs`, unless under `allow_paths` or the
/// parent comm is in `allow_parents`. Entries are absolute paths without a trailing slash.
#[derive(Debug, Clone)]
pub struct WritableDirExecRule {
    pub enabled: bool,
    pub severity: Severity,
    pub dirs: Vec<String>,
    pub allow_paths: Vec<String>,
    pub allow_parents: HashSet<String>,
}

impl Default for WritableDirExecRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            dirs: list_items(DEFAULT_WRITABLE_DIRS).collect(),
            allow_paths: Vec::new(),
            allow_parents: HashSet::new(),
        }
    }
}

/// `service_shell`: exec with comm in `shells` whose parent comm is in `services`.
#[derive(Debug, Clone)]
pub struct ServiceShellRule {
    pub enabled: bool,
    pub severity: Severity,
    pub shells: HashSet<String>,
    pub services: HashSet<String>,
}

impl Default for ServiceShellRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            shells: list_items(DEFAULT_SHELLS).collect(),
            services: list_items(DEFAULT_SERVICES).collect(),
        }
    }
}

/// `privilege_change`: exec with (real) uid 0 whose parent's last known uid is non-zero and
/// whose parent comm is not in `allow_parents`.
#[derive(Debug, Clone)]
pub struct PrivilegeChangeRule {
    pub enabled: bool,
    pub severity: Severity,
    pub allow_parents: HashSet<String>,
}

impl Default for PrivilegeChangeRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            allow_parents: list_items(DEFAULT_PRIVILEGE_PARENTS).collect(),
        }
    }
}

/// `shell_connect`: active TCP connect (SYN_SENT -> ESTABLISHED) by a comm in `comms`, to a
/// remote port in `ports` (empty: any), skipping loopback remotes when `ignore_loopback`.
#[derive(Debug, Clone)]
pub struct ShellConnectRule {
    pub enabled: bool,
    pub severity: Severity,
    pub comms: HashSet<String>,
    pub ports: HashSet<u16>,
    pub ignore_loopback: bool,
}

impl Default for ShellConnectRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            comms: list_items(DEFAULT_CONNECT_COMMS).collect(),
            ports: HashSet::new(),
            ignore_loopback: true,
        }
    }
}

/// `new_listener`: TCP transition to LISTEN on a port outside `allow_ports` by a comm outside
/// `allow_comms`, skipping loopback binds when `ignore_loopback`.
#[derive(Debug, Clone)]
pub struct NewListenerRule {
    pub enabled: bool,
    pub severity: Severity,
    pub allow_ports: HashSet<u16>,
    pub allow_comms: HashSet<String>,
    pub ignore_loopback: bool,
}

impl Default for NewListenerRule {
    fn default() -> Self {
        Self {
            enabled: false,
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

/// `dns_blocklist`: DNS query for a listed domain or one of its subdomains.
#[derive(Debug, Clone)]
pub struct DnsBlocklistRule {
    pub enabled: bool,
    pub severity: Severity,
    pub blocklist: Blocklist,
}

impl Default for DnsBlocklistRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            blocklist: Blocklist::default(),
        }
    }
}

/// `dns_conflicting_response`: a second response to a completed exchange (same client,
/// server, id and question) whose answers or response code differ from the first.
#[derive(Debug, Clone)]
pub struct DnsConflictingResponseRule {
    pub enabled: bool,
    pub severity: Severity,
}

impl Default for DnsConflictingResponseRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Critical,
        }
    }
}

/// `dns_unlisted_resolver`: a query to a server that is neither a resolver of the
/// resolver files (now, or before a change within the grace period) nor in `allow`; loopback
/// servers are skipped when `ignore_loopback`.
#[derive(Debug, Clone)]
pub struct DnsUnlistedResolverRule {
    pub enabled: bool,
    pub severity: Severity,
    pub ignore_loopback: bool,
}

impl Default for DnsUnlistedResolverRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::High,
            ignore_loopback: true,
        }
    }
}

/// `dns_resolver_change`: the resolver files changed. Every change is an alert: `severity` when
/// it adds a server outside `allow`, `allowed_severity` otherwise, `writer_severity` when
/// `writers` is set and a process that wrote the files has no ancestor (or itself) running one of them;
/// the highest applies.
#[derive(Debug, Clone)]
pub struct DnsResolverChangeRule {
    pub enabled: bool,
    pub severity: Severity,
    pub allowed_severity: Severity,
    /// Absolute executable paths allowed to write the resolver files; empty: not checked.
    pub writers: Vec<String>,
    pub writer_severity: Severity,
}

impl Default for DnsResolverChangeRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Medium,
            allowed_severity: Severity::Low,
            writers: Vec::new(),
            writer_severity: Severity::High,
        }
    }
}

/// Resolver settings shared by `dns_unlisted_resolver` and `dns_resolver_change`.
#[derive(Debug, Clone)]
pub struct DnsResolvers {
    /// Files whose `nameserver` lines are the configured resolvers.
    pub resolv_conf: Vec<PathBuf>,
    /// Servers always acceptable (VPN and home resolvers, a local stub's upstreams).
    pub allow: Vec<IpNet>,
}

impl Default for DnsResolvers {
    fn default() -> Self {
        Self {
            resolv_conf: DEFAULT_RESOLV_CONF
                .split_whitespace()
                .map(PathBuf::from)
                .collect(),
            allow: Vec::new(),
        }
    }
}

impl DnsResolvers {
    /// Whether `ip` is in `allow`.
    pub fn allowed(&self, ip: std::net::IpAddr) -> bool {
        self.allow.iter().any(|n| n.contains(ip))
    }
}

/// Configuration of the `hash_mismatch` rule: an exec whose binary digest differs from the one
/// the manifest lists for its path.
#[derive(Debug, Clone)]
pub struct HashMismatchRule {
    /// Whether the rule is evaluated at all.
    pub enabled: bool,
    /// Severity of the alerts it raises.
    pub severity: Severity,
    /// Expected digests per path.
    pub manifest: Manifest,
}

impl Default for HashMismatchRule {
    fn default() -> Self {
        Self {
            enabled: false,
            severity: Severity::Critical,
            manifest: Manifest::default(),
        }
    }
}

/// All detection rules. The default has every rule disabled.
#[derive(Debug, Clone, Default)]
pub struct Ruleset {
    /// The manifest digest check.
    pub hash_mismatch: HashMismatchRule,
    pub foreign_exec: ForeignExecRule,
    pub foreign_exec_dropped: ForeignExecDroppedRule,
    pub image_mismatch: ImageMismatchRule,
    pub fileless_exec: FilelessExecRule,
    pub stale_binary: StaleBinaryRule,
    pub writable_dir_exec: WritableDirExecRule,
    pub service_shell: ServiceShellRule,
    pub privilege_change: PrivilegeChangeRule,
    pub shell_connect: ShellConnectRule,
    pub new_listener: NewListenerRule,
    pub dns_blocklist: DnsBlocklistRule,
    pub dns_conflicting_response: DnsConflictingResponseRule,
    pub dns_unlisted_resolver: DnsUnlistedResolverRule,
    pub dns_resolver_change: DnsResolverChangeRule,
    pub dns_resolvers: DnsResolvers,
}

impl Ruleset {
    /// Number of enabled rules.
    pub fn enabled_count(&self) -> usize {
        [
            self.hash_mismatch.enabled,
            self.foreign_exec.enabled,
            self.foreign_exec_dropped.enabled,
            self.image_mismatch.enabled,
            self.fileless_exec.enabled,
            self.stale_binary.enabled,
            self.writable_dir_exec.enabled,
            self.service_shell.enabled,
            self.privilege_change.enabled,
            self.shell_connect.enabled,
            self.new_listener.enabled,
            self.dns_blocklist.enabled,
            self.dns_conflicting_response.enabled,
            self.dns_unlisted_resolver.enabled,
            self.dns_resolver_change.enabled,
        ]
        .into_iter()
        .filter(|&e| e)
        .count()
    }
}

/// Thread-safe holder of the active [`Ruleset`]: the tap thread reads it per exec and the DNS
/// thread per exchange while the coordinator thread replaces it on `SIGHUP`.
#[derive(Debug, Default)]
pub struct Rules {
    inner: RwLock<Ruleset>,
}

impl Rules {
    /// Creates a handle holding `ruleset`.
    pub fn new(ruleset: Ruleset) -> Self {
        Self {
            inner: RwLock::new(ruleset),
        }
    }

    /// Atomically replaces the active ruleset.
    pub fn replace(&self, ruleset: Ruleset) {
        *self.inner.write().unwrap_or_else(|p| p.into_inner()) = ruleset;
    }

    /// Read access to the active ruleset.
    pub fn read(&self) -> RwLockReadGuard<'_, Ruleset> {
        self.inner.read().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn glob_has_star_and_question_mark_only() {
        assert!(glob_match("docker-*.scope", "docker-0123abcd.scope"));
        assert!(glob_match("docker-*.scope", "docker-.scope"));
        assert!(!glob_match("docker-*.scope", "libpod-0123.scope"));
        assert!(!glob_match("docker-*.scope", "docker-0123.service"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("a?c", "ac"));
        assert!(glob_match("*a*b*", "xxaYYbzz"));
        assert!(!glob_match("*a*b*", "xxbYYazz"));
        assert!(glob_match("*", ""));
        assert!(!glob_match("", "x"));
        assert!(!glob_match("[ab]", "a"), "no character classes");
        assert!(!glob_match("a\\*", "ab"), "no escapes");
        assert!(glob_match("é?", "éa"));
    }
}
