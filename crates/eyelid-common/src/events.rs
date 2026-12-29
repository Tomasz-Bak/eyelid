use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::proto;
use crate::util::{self, escape_control};

/// Primary event classification tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventType {
    ProcessExec,
    ProcessExit,
    SocketState,
    DnsQuery,
    EncryptedDns,
}

impl EventType {
    /// Returns the string identifier for the event type.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ProcessExec => "process_exec",
            Self::ProcessExit => "process_exit",
            Self::SocketState => "socket_state",
            Self::DnsQuery => "dns_query",
            Self::EncryptedDns => "encrypted_dns",
        }
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What the observer concluded about a DNS query it saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsAction {
    /// Seen and recorded.
    Observed,
    /// The datagram could not be parsed as a DNS query.
    Malformed,
}

impl DnsAction {
    /// Returns the string identifier for the DNS action.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Malformed => "malformed",
        }
    }
}

impl fmt::Display for DnsAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Process execution event emitted when a binary is executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub filename: String,
    pub exe_hash: Option<[u8; 32]>, // BLAKE3 digest
    /// Absolute path of the executable that actually ran, as resolved by the privileged
    /// helper. Present only when it adds information beyond `filename` (the literal execve
    /// argument, which may be relative or a `/proc/self/*` pseudo-path).
    pub exe_path: Option<String>,
    /// True for records synthesized from a `/proc` scan at daemon start (processes that were
    /// already running), not observed live. `timestamp_ns` is then the process start time.
    pub snapshot: bool,
    /// The executable's inode had no links left at exec (memfd, deleted file), as seen by the
    /// kernel probe: known even when the process exits before the helper can read its exe link.
    pub unlinked: bool,
    /// Dentry name of the unlinked executable (`memfd:evil`). Probe-only: the processor folds it
    /// into `exe_path`; it is not logged.
    pub exe_name: String,
    pub timestamp_ns: u64,
}

impl ProcessEvent {
    /// Returns the BLAKE3 hash as 64 lowercase hex characters, if known.
    pub fn exe_hash_hex(&self) -> Option<String> {
        self.exe_hash.as_ref().map(util::hex_encode_32)
    }
}

/// Process exit event emitted when a process terminates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessExitEvent {
    pub pid: u32,
    pub exit_code: i32,
    pub duration_ms: Option<u64>,
    pub timestamp_ns: u64,
}

impl ProcessExitEvent {
    /// Creates a new `ProcessExitEvent` without duration metadata.
    pub fn new(pid: u32, exit_code: i32, timestamp_ns: u64) -> Self {
        Self {
            pid,
            exit_code,
            duration_ms: None,
            timestamp_ns,
        }
    }
}

/// Socket state transition event emitted when TCP/UDP states change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEvent {
    pub pid: u32,
    pub protocol: u8, // IPPROTO_TCP (6), IPPROTO_UDP (17)
    pub family: u8,   // AF_INET (2), AF_INET6 (10)
    pub saddr: IpAddr,
    pub daddr: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub old_state: u8,
    pub new_state: u8,
    pub timestamp_ns: u64,
    /// Domain the remote address was resolved from, attached by eyelidd's DNS answer cache.
    pub remote_domain: Option<String>,
}

impl SocketEvent {
    /// Returns the protocol name ("TCP", "UDP", or "UNKNOWN").
    pub fn protocol_name(&self) -> &'static str {
        proto::protocol_name(self.protocol)
    }

    /// Returns human-readable TCP state name for a Linux kernel TCP state code.
    pub fn tcp_state_name(state: u8) -> &'static str {
        match state {
            proto::TCP_ESTABLISHED => "ESTABLISHED",
            proto::TCP_SYN_SENT => "SYN_SENT",
            proto::TCP_SYN_RECV => "SYN_RECV",
            proto::TCP_FIN_WAIT1 => "FIN_WAIT1",
            proto::TCP_FIN_WAIT2 => "FIN_WAIT2",
            proto::TCP_TIME_WAIT => "TIME_WAIT",
            proto::TCP_CLOSE => "CLOSE",
            proto::TCP_CLOSE_WAIT => "CLOSE_WAIT",
            proto::TCP_LAST_ACK => "LAST_ACK",
            proto::TCP_LISTEN => "LISTEN",
            proto::TCP_CLOSING => "CLOSING",
            proto::TCP_NEW_SYN_RECV => "NEW_SYN_RECV",
            _ => "UNKNOWN",
        }
    }
}

/// A DNS query seen on the wire, paired with its response when one was observed. Nothing is
/// enforced; `action` only records what the observer concluded about the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsEvent {
    pub client_addr: SocketAddr,
    /// Resolver the query was sent to.
    pub server_addr: SocketAddr,
    pub client_pid: Option<u32>,
    pub client_comm: Option<String>,
    pub domain: String,
    pub qtype: u16,
    pub action: DnsAction,
    /// DNS response code, or `None` if no response was seen before the timeout.
    pub rcode: Option<u8>,
    /// Microseconds between query and response; 0 when no response was seen.
    pub latency_us: u64,
    pub timestamp_ns: u64,
    /// A/AAAA addresses returned in the response.
    pub answers: Vec<IpAddr>,
    /// The response's TC flag was set: the answer is incomplete and the client likely retried over TCP (not observed).
    pub truncated: bool,
    /// A response whose query was never seen (capture started late, query lost, or a forged answer). Latency is unknown.
    pub unsolicited: bool,
    /// The response to a query already reported unanswered, arriving within `late_window_ms`: a second event of that query, with its real latency.
    pub late: bool,
}

/// Human-readable DNS query type name (e.g. "A", "AAAA", "CNAME").
pub fn dns_qtype_name(qtype: u16) -> &'static str {
    match qtype {
        proto::QTYPE_A => "A",
        proto::QTYPE_NS => "NS",
        proto::QTYPE_CNAME => "CNAME",
        proto::QTYPE_SOA => "SOA",
        proto::QTYPE_PTR => "PTR",
        proto::QTYPE_MX => "MX",
        proto::QTYPE_TXT => "TXT",
        proto::QTYPE_AAAA => "AAAA",
        proto::QTYPE_ANY => "ANY",
        _ => "UNKNOWN",
    }
}

/// DNS response code name, or `NO-RESPONSE` if none was seen.
pub fn dns_rcode_name(rcode: Option<u8>) -> &'static str {
    match rcode {
        None => "NO-RESPONSE",
        Some(0) => "NOERROR",
        Some(1) => "FORMERR",
        Some(2) => "SERVFAIL",
        Some(3) => "NXDOMAIN",
        Some(4) => "NOTIMP",
        Some(5) => "REFUSED",
        Some(_) => "OTHER",
    }
}

impl DnsEvent {
    /// Returns human-readable DNS query type name (e.g. "A", "AAAA", "CNAME").
    pub fn qtype_name(&self) -> &'static str {
        dns_qtype_name(self.qtype)
    }

    /// Returns the response code name, or `NO-RESPONSE` if none was seen.
    pub fn rcode_name(&self) -> &'static str {
        dns_rcode_name(self.rcode)
    }
}

/// Kind of encrypted DNS transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncryptedDnsKind {
    /// DNS over TLS (TCP port 853).
    Dot,
    /// DNS over QUIC (UDP port 853).
    Doq,
    /// DNS over HTTPS: a connection to a known DoH endpoint on port 443.
    Doh,
}

impl EncryptedDnsKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Dot => "dot",
            Self::Doq => "doq",
            Self::Doh => "doh",
        }
    }
}

/// Why a connection was classified as encrypted DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncryptedDnsBasis {
    /// The well-known port (853).
    Port,
    /// A known DoH resolver address on 443.
    KnownAddress,
    /// An address resolved from a known DoH hostname, on 443.
    KnownHostname,
}

impl EncryptedDnsBasis {
    /// Returns the string identifier for the basis.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Port => "port",
            Self::KnownAddress => "known_address",
            Self::KnownHostname => "known_hostname",
        }
    }
}

impl fmt::Display for EncryptedDnsBasis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A connection that looks like encrypted DNS. The payload cannot be read, so only the
/// endpoint, the process and the evidence for the classification are known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedDnsEvent {
    /// Process that opened the connection (0 if unknown).
    pub pid: u32,
    pub comm: Option<String>,
    pub kind: EncryptedDnsKind,
    pub protocol: u8,
    pub daddr: IpAddr,
    pub dport: u16,
    /// Why the connection was classified: `port` (853), `known_address` or `known_hostname`
    /// (a DoH resolver on 443; a heuristic, since 443 also carries ordinary HTTPS).
    pub basis: EncryptedDnsBasis,
    /// Domain the address was resolved from, when the DNS answer cache knows it.
    pub remote_domain: Option<String>,
    pub timestamp_ns: u64,
}

/// Root telemetry container for unified stream output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TelemetryRecord {
    ProcessExec(ProcessEvent),
    ProcessExit(ProcessExitEvent),
    SocketState(SocketEvent),
    DnsQuery(DnsEvent),
    EncryptedDns(EncryptedDnsEvent),
}

impl TelemetryRecord {
    /// Returns the corresponding `EventType` variant tag.
    pub fn event_type(&self) -> EventType {
        match self {
            Self::ProcessExec(_) => EventType::ProcessExec,
            Self::ProcessExit(_) => EventType::ProcessExit,
            Self::SocketState(_) => EventType::SocketState,
            Self::DnsQuery(_) => EventType::DnsQuery,
            Self::EncryptedDns(_) => EventType::EncryptedDns,
        }
    }

    /// Returns the event timestamp in monotonic/epoch nanoseconds.
    pub fn timestamp_ns(&self) -> u64 {
        match self {
            Self::ProcessExec(e) => e.timestamp_ns,
            Self::ProcessExit(e) => e.timestamp_ns,
            Self::SocketState(e) => e.timestamp_ns,
            Self::DnsQuery(e) => e.timestamp_ns,
            Self::EncryptedDns(e) => e.timestamp_ns,
        }
    }

    /// Formats the record using ANSI 256/16 color codes according to PROJECT_SPEC Section 4.4.
    pub fn format_ansi(&self) -> String {
        self.format_internal(true)
    }

    /// Formats the record as clean columnar text without ANSI color codes.
    pub fn format_plain(&self) -> String {
        self.format_internal(false)
    }

    fn format_internal(&self, ansi: bool) -> String {
        let ts = format_time(self.timestamp_ns());
        match self {
            Self::ProcessExec(p) => {
                let badge = badge(ansi, "1;36", "[EXEC]", "     ");
                let hash_str = match p.exe_hash_hex() {
                    Some(h) => format!(" [blake3:{}...]", &h[..8]),
                    None => String::new(),
                };
                let snapshot_str = if p.snapshot { " [snapshot]" } else { "" };
                let unlinked_str = match (p.unlinked, &p.exe_path) {
                    (false, _) => String::new(),
                    (true, None) => " [unlinked]".to_string(),
                    (true, Some(path)) => format!(" [unlinked: {}]", escape_control(path)),
                };
                format!(
                    "[{}] {} PID: {:<6} PPID: {:<5} COMM: {:<12} PATH: {}{}{}{}",
                    ts,
                    badge,
                    p.pid,
                    p.ppid,
                    escape_control(&p.comm),
                    escape_control(&p.filename),
                    hash_str,
                    unlinked_str,
                    snapshot_str
                )
            }
            Self::ProcessExit(e) => {
                let badge = badge(ansi, "0;90", "[EXIT]", "     ");
                let duration_str = e
                    .duration_ms
                    .map_or_else(String::new, |d| format!("  DURATION: {d}ms"));
                format!(
                    "[{}] {} PID: {:<6} EXIT_CODE: {}{}",
                    ts, badge, e.pid, e.exit_code, duration_str
                )
            }
            Self::SocketState(s) => {
                let badge = badge(ansi, "0;35", "[SOCK]", "     ");
                let old_st = SocketEvent::tcp_state_name(s.old_state);
                let new_st = SocketEvent::tcp_state_name(s.new_state);
                let src = SocketAddr::new(s.saddr, s.sport);
                let dst = SocketAddr::new(s.daddr, s.dport);
                format!(
                    "[{}] {} PID: {:<6} {} {} -> {} [{} -> {}]",
                    ts,
                    badge,
                    s.pid,
                    s.protocol_name(),
                    src,
                    dst,
                    old_st,
                    new_st
                )
            }
            Self::DnsQuery(d) => {
                let badge = match d.action {
                    DnsAction::Observed => badge(ansi, "1;32", "[DNS-SEEN]", ""),
                    DnsAction::Malformed => badge(ansi, "1;35", "[DNS-MALF]", ""),
                };
                let pid_str = d
                    .client_pid
                    .map_or_else(|| "-".to_string(), |pid| pid.to_string());
                let comm_str = escape_control(d.client_comm.as_deref().unwrap_or("-"));
                let server_str = d.server_addr;
                let outcome = if d.truncated {
                    format!("{}+TC", d.rcode_name())
                } else {
                    d.rcode_name().to_string()
                };
                let unsolicited = if d.unsolicited { " [unsolicited]" } else { "" };
                let late = if d.late { " [late]" } else { "" };
                format!(
                    "[{}] {:<11} PID: {:<6} COMM: {:<5} SRV: {} Q: {} ({}) -> {} ({}µs){}{}",
                    ts,
                    badge,
                    pid_str,
                    comm_str,
                    server_str,
                    escape_control(&d.domain),
                    d.qtype_name(),
                    outcome,
                    d.latency_us,
                    unsolicited,
                    late
                )
            }
            Self::EncryptedDns(e) => {
                let badge = badge(ansi, "1;33", "[DNS-ENC]", "");
                let pid_str = if e.pid == 0 {
                    "-".to_string()
                } else {
                    e.pid.to_string()
                };
                let comm_str = escape_control(e.comm.as_deref().unwrap_or("-"));
                let domain_str = escape_control(e.remote_domain.as_deref().unwrap_or("-"));
                format!(
                    "[{}] {:<11} PID: {:<6} COMM: {:<5} {} {} -> {} ({}) [{}]",
                    ts,
                    badge,
                    pid_str,
                    comm_str,
                    e.kind.as_str().to_ascii_uppercase(),
                    proto::protocol_name(e.protocol),
                    SocketAddr::new(e.daddr, e.dport),
                    domain_str,
                    e.basis.as_str()
                )
            }
        }
    }
}

impl fmt::Display for TelemetryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_plain())
    }
}

impl From<ProcessEvent> for TelemetryRecord {
    fn from(e: ProcessEvent) -> Self {
        Self::ProcessExec(e)
    }
}

impl From<ProcessExitEvent> for TelemetryRecord {
    fn from(e: ProcessExitEvent) -> Self {
        Self::ProcessExit(e)
    }
}

impl From<SocketEvent> for TelemetryRecord {
    fn from(e: SocketEvent) -> Self {
        Self::SocketState(e)
    }
}

impl From<DnsEvent> for TelemetryRecord {
    fn from(e: DnsEvent) -> Self {
        Self::DnsQuery(e)
    }
}

impl From<EncryptedDnsEvent> for TelemetryRecord {
    fn from(e: EncryptedDnsEvent) -> Self {
        Self::EncryptedDns(e)
    }
}

/// Colored (`ansi`) or plain record tag; `pad` follows the tag, outside the color span.
fn badge(ansi: bool, sgr: &str, tag: &str, pad: &str) -> String {
    if ansi {
        format!("\x1b[{sgr}m{tag}\x1b[0m{pad}")
    } else {
        format!("{tag}{pad}")
    }
}

/// Formats nanoseconds since the epoch as the UTC time of day, `HH:MM:SS.mmm`.
pub fn format_time(timestamp_ns: u64) -> String {
    let total_secs = timestamp_ns / util::NANOS_PER_SEC;
    let millis = (timestamp_ns % util::NANOS_PER_SEC) / util::NANOS_PER_MILLI;
    let secs = total_secs % 60;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    format!("{hours:02}:{mins:02}:{secs:02}.{millis:03}")
}

#[cfg(test)]
mod tests;
