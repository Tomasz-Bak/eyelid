use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use crate::proto;
use crate::util;
/// Primary event classification tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

/// What the observer concluded about a DNS query it saw. Nothing is ever blocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAction {
    /// Seen and recorded.
    Observed,
    /// The queried name is on the operator's blocklist (detection only; the query was not blocked).
    Listed,
    /// The datagram could not be parsed as a DNS query.
    Malformed,
}

impl DnsAction {
    /// Returns the string identifier for the DNS action.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Observed => "observed",
            Self::Listed => "listed",
            Self::Malformed => "malformed",
        }
    }

    /// Returns true when the queried name is on the blocklist.
    pub const fn is_listed(&self) -> bool {
        matches!(self, Self::Listed)
    }
}

impl fmt::Display for DnsAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Process execution event emitted when a binary is executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    pub filename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exe_hash: Option<String>, // Hex-encoded BLAKE3 digest
    /// Absolute path of the executable that actually ran, as resolved by the privileged
    /// helper. Present only when it adds information beyond `filename` (the literal execve
    /// argument, which may be relative or a `/proc/self/*` pseudo-path).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub exe_path: Option<String>,
    /// True for records synthesized from a `/proc` scan at daemon start (processes that were
    /// already running), not observed live. `timestamp_ns` is then the process start time.
    /// Absent from the JSON when false, so live execs serialize exactly as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub snapshot: bool,
    pub timestamp_ns: u64,
}

impl ProcessEvent {
    /// Parses the hex-encoded BLAKE3 hash into a 32-byte array if present and valid.
    pub fn exe_hash_bytes(&self) -> Option<[u8; 32]> {
        self.exe_hash.as_deref().and_then(util::hex_decode_32)
    }

    /// Sets the hex-encoded BLAKE3 hash from a 32-byte array.
    pub fn set_exe_hash_from_bytes(&mut self, hash: &[u8; 32]) {
        self.exe_hash = Some(util::hex_encode_32(hash));
    }
}

/// Process exit event emitted when a process terminates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessExitEvent {
    pub pid: u32,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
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

    /// Creates a new `ProcessExitEvent` with duration metadata.
    pub fn with_duration(pid: u32, exit_code: i32, duration_ms: u64, timestamp_ns: u64) -> Self {
        Self {
            pid,
            exit_code,
            duration_ms: Some(duration_ms),
            timestamp_ns,
        }
    }
}

/// Socket state transition event emitted when TCP/UDP states change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsEvent {
    pub client_addr: SocketAddr,
    /// Resolver the query was sent to (absent in records written by older versions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_addr: Option<SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_comm: Option<String>,
    pub domain: String,
    pub qtype: u16,
    pub action: DnsAction,
    /// DNS response code, or `None` if no response was seen before the timeout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<u8>,
    /// Microseconds between query and response; 0 when no response was seen.
    pub latency_us: u64,
    pub timestamp_ns: u64,
    /// A/AAAA addresses returned in the response.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub answers: Vec<IpAddr>,
    /// The response's TC flag was set: the answer is incomplete and the client likely retried over TCP (not observed).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// A response whose query was never seen (capture started late, query lost, or a forged answer). Latency is unknown.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unsolicited: bool,
}

impl DnsEvent {
    /// Returns human-readable DNS query type name (e.g. "A", "AAAA", "CNAME").
    pub fn qtype_name(&self) -> &'static str {
        match self.qtype {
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

    /// Returns the response code name, or `NO-RESPONSE` if none was seen.
    pub fn rcode_name(&self) -> &'static str {
        match self.rcode {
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
}

/// Kind of encrypted DNS transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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

/// A connection that looks like encrypted DNS. The payload cannot be read, so only the
/// endpoint, the process and the evidence for the classification are known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedDnsEvent {
    /// Process that opened the connection (0 if unknown).
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comm: Option<String>,
    pub kind: EncryptedDnsKind,
    pub protocol: u8,
    pub daddr: IpAddr,
    pub dport: u16,
    /// Why the connection was classified: `port` (853), `known_address` or `known_hostname`
    /// (a DoH resolver on 443; a heuristic, since 443 also carries ordinary HTTPS).
    pub basis: String,
    /// Domain the address was resolved from, when the DNS answer cache knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_domain: Option<String>,
    pub timestamp_ns: u64,
}

/// Root telemetry container for unified stream output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_type", content = "data", rename_all = "snake_case")]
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
                let badge = if ansi {
                    "\x1b[1;36m[EXEC]\x1b[0m     "
                } else {
                    "[EXEC]     "
                };
                let hash_str = match &p.exe_hash {
                    Some(h) if h.len() >= 8 && h.is_char_boundary(8) => {
                        format!(" [blake3:{}...]", &h[..8])
                    }
                    Some(h) => format!(" [blake3:{}]", h),
                    None => String::new(),
                };
                let snapshot_str = if p.snapshot { " [snapshot]" } else { "" };
                format!(
                    "[{}] {} PID: {:<6} PPID: {:<5} COMM: {:<12} PATH: {}{}{}",
                    ts, badge, p.pid, p.ppid, p.comm, p.filename, hash_str, snapshot_str
                )
            }
            Self::ProcessExit(e) => {
                let badge = if ansi {
                    "\x1b[0;90m[EXIT]\x1b[0m     "
                } else {
                    "[EXIT]     "
                };
                let duration_str = match e.duration_ms {
                    Some(d) => format!("  DURATION: {}ms", d),
                    None => String::new(),
                };
                format!(
                    "[{}] {} PID: {:<6} EXIT_CODE: {}{}",
                    ts, badge, e.pid, e.exit_code, duration_str
                )
            }
            Self::SocketState(s) => {
                let badge = if ansi {
                    "\x1b[0;35m[SOCK]\x1b[0m     "
                } else {
                    "[SOCK]     "
                };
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
                    DnsAction::Observed => {
                        if ansi {
                            "\x1b[1;32m[DNS-SEEN]\x1b[0m"
                        } else {
                            "[DNS-SEEN]"
                        }
                    }
                    DnsAction::Listed => {
                        if ansi {
                            "\x1b[1;31m[DNS-LIST]\x1b[0m"
                        } else {
                            "[DNS-LIST]"
                        }
                    }
                    DnsAction::Malformed => {
                        if ansi {
                            "\x1b[1;35m[DNS-MALF]\x1b[0m"
                        } else {
                            "[DNS-MALF]"
                        }
                    }
                };
                let pid_str = match d.client_pid {
                    Some(pid) => pid.to_string(),
                    None => "-".to_string(),
                };
                let comm_str = match &d.client_comm {
                    Some(c) => c.as_str(),
                    None => "-",
                };
                let server_str = match d.server_addr {
                    Some(a) => a.to_string(),
                    None => "-".to_string(),
                };
                let outcome = if d.truncated {
                    format!("{}+TC", d.rcode_name())
                } else {
                    d.rcode_name().to_string()
                };
                let unsolicited = if d.unsolicited { " [unsolicited]" } else { "" };
                format!(
                    "[{}] {:<11} PID: {:<6} COMM: {:<5} SRV: {} Q: {} ({}) -> {} ({}µs){}",
                    ts, badge, pid_str, comm_str, server_str, d.domain, d.qtype_name(), outcome, d.latency_us, unsolicited
                )
            }
            Self::EncryptedDns(e) => {
                let badge = if ansi {
                    "\x1b[1;33m[DNS-ENC]\x1b[0m"
                } else {
                    "[DNS-ENC]"
                };
                let pid_str = if e.pid == 0 { "-".to_string() } else { e.pid.to_string() };
                let comm_str = e.comm.as_deref().unwrap_or("-");
                let domain_str = e.remote_domain.as_deref().unwrap_or("-");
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
                    e.basis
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

pub fn format_time(timestamp_ns: u64) -> String {
    let total_secs = timestamp_ns / util::NANOS_PER_SEC;
    let millis = (timestamp_ns % util::NANOS_PER_SEC) / util::NANOS_PER_MILLI;
    let secs = total_secs % 60;
    let mins = (total_secs / 60) % 60;
    let hours = (total_secs / 3600) % 24;
    format!("{:02}:{:02}:{:02}.{:03}", hours, mins, secs, millis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn test_process_exec_ndjson_roundtrip() {
        let json_data = r#"{
            "event_type": "process_exec",
            "data": {
                "pid": 28419,
                "ppid": 1420,
                "uid": 1000,
                "gid": 1000,
                "comm": "curl",
                "filename": "/usr/bin/curl",
                "exe_hash": "4f9b8c5a2789d6e812f6c91a3b5c7d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c",
                "timestamp_ns": 1718049281002938472
            }
        }"#;

        let record: TelemetryRecord = serde_json::from_str(json_data).expect("deserialize process_exec");
        assert_eq!(record.event_type(), EventType::ProcessExec);
        assert_eq!(record.timestamp_ns(), 1718049281002938472);

        if let TelemetryRecord::ProcessExec(p) = &record {
            assert_eq!(p.pid, 28419);
            assert_eq!(p.ppid, 1420);
            assert_eq!(p.comm, "curl");
            assert_eq!(p.filename, "/usr/bin/curl");
            let hash_bytes = p.exe_hash_bytes().expect("valid hash bytes");
            assert_eq!(hash_bytes[0], 0x4f);
            assert_eq!(hash_bytes[31], 0x6c);
        } else {
            panic!("expected ProcessExec variant");
        }

        let serialized = serde_json::to_string(&record).expect("serialize process_exec");
        let roundtrip: TelemetryRecord = serde_json::from_str(&serialized).expect("roundtrip");
        assert_eq!(record, roundtrip);
    }

    #[test]
    fn test_process_exit_ndjson_roundtrip() {
        let json_data = r#"{
            "event_type": "process_exit",
            "data": {
                "pid": 28419,
                "exit_code": 0,
                "timestamp_ns": 1718049281504938102
            }
        }"#;

        let record: TelemetryRecord = serde_json::from_str(json_data).expect("deserialize process_exit");
        assert_eq!(record.event_type(), EventType::ProcessExit);

        if let TelemetryRecord::ProcessExit(e) = &record {
            assert_eq!(e.pid, 28419);
            assert_eq!(e.exit_code, 0);
            assert_eq!(e.duration_ms, None);
        } else {
            panic!("expected ProcessExit variant");
        }

        // Test with duration_ms
        let with_dur = TelemetryRecord::ProcessExit(ProcessExitEvent::with_duration(
            28419,
            0,
            502,
            1718049281504938102,
        ));
        let serialized = serde_json::to_string(&with_dur).expect("serialize with duration");
        assert!(serialized.contains(r#""duration_ms":502"#));
        let roundtrip: TelemetryRecord = serde_json::from_str(&serialized).expect("roundtrip with duration");
        assert_eq!(with_dur, roundtrip);
    }

    #[test]
    fn test_socket_state_ndjson_roundtrip() {
        let json_data = r#"{
            "event_type": "socket_state",
            "data": {
                "pid": 28419,
                "protocol": 6,
                "family": 2,
                "saddr": "192.168.1.105",
                "daddr": "93.184.216.34",
                "sport": 48922,
                "dport": 443,
                "old_state": 1,
                "new_state": 7,
                "timestamp_ns": 1718049281105829104
            }
        }"#;

        let record: TelemetryRecord = serde_json::from_str(json_data).expect("deserialize socket_state");
        assert_eq!(record.event_type(), EventType::SocketState);

        if let TelemetryRecord::SocketState(s) = &record {
            assert_eq!(s.pid, 28419);
            assert_eq!(s.protocol, 6);
            assert_eq!(s.protocol_name(), "TCP");
            assert_eq!(SocketEvent::tcp_state_name(s.old_state), "ESTABLISHED");
            assert_eq!(SocketEvent::tcp_state_name(s.new_state), "CLOSE");
            assert_eq!(s.sport, 48922);
            assert_eq!(s.dport, 443);
        } else {
            panic!("expected SocketState variant");
        }

        let serialized = serde_json::to_string(&record).expect("serialize socket_state");
        let roundtrip: TelemetryRecord = serde_json::from_str(&serialized).expect("roundtrip");
        assert_eq!(record, roundtrip);
    }

    #[test]
    fn test_dns_query_ndjson_roundtrip() {
        let json_data = r#"{
            "event_type": "dns_query",
            "data": {
                "client_addr": "127.0.0.1:48920",
                "client_pid": 28419,
                "client_comm": "curl",
                "domain": "tracker.adservice.net",
                "qtype": 1,
                "action": "listed",
                "server_addr": "192.168.1.1:53",
                "rcode": 3,
                "latency_us": 42,
                "timestamp_ns": 1718049281050192837
            }
        }"#;

        let record: TelemetryRecord = serde_json::from_str(json_data).expect("deserialize dns_query");
        assert_eq!(record.event_type(), EventType::DnsQuery);

        if let TelemetryRecord::DnsQuery(d) = &record {
            assert_eq!(d.client_addr, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 48920)));
            assert_eq!(d.client_pid, Some(28419));
            assert_eq!(d.client_comm.as_deref(), Some("curl"));
            assert_eq!(d.domain, "tracker.adservice.net");
            assert_eq!(d.qtype, 1);
            assert_eq!(d.qtype_name(), "A");
            assert_eq!(d.action, DnsAction::Listed);
            assert_eq!(d.server_addr, Some("192.168.1.1:53".parse().unwrap()));
            assert_eq!(d.rcode, Some(3));
            assert_eq!(d.rcode_name(), "NXDOMAIN");
            assert_eq!(d.latency_us, 42);
        } else {
            panic!("expected DnsQuery variant");
        }

        let serialized = serde_json::to_string(&record).expect("serialize dns_query");
        let roundtrip: TelemetryRecord = serde_json::from_str(&serialized).expect("roundtrip");
        assert_eq!(record, roundtrip);
    }

    #[test]
    fn test_exe_hash_bytes_conversion() {
        let mut event = ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "init".to_string(),
            filename: "/sbin/init".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1000,
        };

        assert_eq!(event.exe_hash_bytes(), None);

        let raw_hash = [0xabu8; 32];
        event.set_exe_hash_from_bytes(&raw_hash);
        assert_eq!(
            event.exe_hash.as_deref(),
            Some("abababababababababababababababababababababababababababababababab")
        );
        assert_eq!(event.exe_hash_bytes(), Some(raw_hash));
    }

    #[test]
    fn test_exe_hash_bytes_rejects_invalid_hex() {
        let mut event = ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "init".to_string(),
            filename: "/sbin/init".to_string(),
            exe_hash: Some("zz".repeat(32)),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1000,
        };
        assert_eq!(event.exe_hash_bytes(), None);

        event.exe_hash = Some("ab".repeat(31));
        assert_eq!(event.exe_hash_bytes(), None);
    }

    #[test]
    fn test_formatting_outputs() {
        let exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 28419,
            ppid: 1420,
            uid: 1000,
            gid: 1000,
            comm: "curl".to_string(),
            filename: "/usr/bin/curl".to_string(),
            exe_hash: Some("4f9b8c5a2789d6e812f6c91a3b5c7d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c".to_string()),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1718049281002938472,
        });

        let plain = exec.format_plain();
        assert_eq!(
            plain,
            "[19:54:41.002] [EXEC]      PID: 28419  PPID: 1420  COMM: curl         PATH: /usr/bin/curl [blake3:4f9b8c5a...]"
        );
        assert_eq!(format!("{}", exec), plain);

        let ansi = exec.format_ansi();
        assert_eq!(
            ansi,
            "[19:54:41.002] \x1b[1;36m[EXEC]\x1b[0m      PID: 28419  PPID: 1420  COMM: curl         PATH: /usr/bin/curl [blake3:4f9b8c5a...]"
        );

        let exec_short = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 28419,
            ppid: 1420,
            uid: 1000,
            gid: 1000,
            comm: "curl".to_string(),
            filename: "/usr/bin/curl".to_string(),
            exe_hash: Some("abcd".to_string()),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1718049281002938472,
        });
        assert_eq!(
            exec_short.format_plain(),
            "[19:54:41.002] [EXEC]      PID: 28419  PPID: 1420  COMM: curl         PATH: /usr/bin/curl [blake3:abcd]"
        );
        assert_eq!(format!("{}", exec_short), exec_short.format_plain());

        let exec_none = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 28419,
            ppid: 1420,
            uid: 1000,
            gid: 1000,
            comm: "curl".to_string(),
            filename: "/usr/bin/curl".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1718049281002938472,
        });
        assert_eq!(
            exec_none.format_plain(),
            "[19:54:41.002] [EXEC]      PID: 28419  PPID: 1420  COMM: curl         PATH: /usr/bin/curl"
        );
        assert_eq!(format!("{}", exec_none), exec_none.format_plain());

        let dns = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:48920".parse().unwrap(),
            server_addr: Some("192.168.1.1:53".parse().unwrap()),
            client_pid: Some(28419),
            client_comm: Some("curl".to_string()),
            domain: "tracker.adservice.net".to_string(),
            qtype: 1,
            action: DnsAction::Listed,
            rcode: Some(3),
            latency_us: 42,
            timestamp_ns: 1718049281050192837,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });
        let dns_plain = dns.format_plain();
        assert_eq!(
            dns_plain,
            "[19:54:41.050] [DNS-LIST]  PID: 28419  COMM: curl  SRV: 192.168.1.1:53 Q: tracker.adservice.net (A) -> NXDOMAIN (42µs)"
        );
        assert_eq!(format!("{}", dns), dns_plain);

        let dns_ansi = dns.format_ansi();
        assert_eq!(
            dns_ansi,
            "[19:54:41.050] \x1b[1;31m[DNS-LIST]\x1b[0m PID: 28419  COMM: curl  SRV: 192.168.1.1:53 Q: tracker.adservice.net (A) -> NXDOMAIN (42µs)"
        );

        // No response seen and unknown resolver: both fields degrade to placeholders.
        let silent = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:48920".parse().unwrap(),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "a.test".to_string(),
            qtype: 28,
            action: DnsAction::Malformed,
            rcode: None,
            latency_us: 0,
            timestamp_ns: 1718049281050192837,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });
        assert_eq!(
            silent.format_plain(),
            "[19:54:41.050] [DNS-MALF]  PID: -      COMM: -     SRV: - Q: a.test (AAAA) -> NO-RESPONSE (0µs)"
        );
    }


    #[test]
    fn test_optional_enrichment_fields_omitted_and_defaulted() {
        let dns = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:48920".parse().unwrap(),
            server_addr: None,
            client_pid: Some(28419),
            client_comm: Some("curl".to_string()),
            domain: "example.com".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: None,
            latency_us: 100,
            timestamp_ns: 1718049281050192837,
            answers: Vec::new(),
            truncated: false,
            unsolicited: false,
        });
        let dns_json = serde_json::to_string(&dns).expect("serialize dns_query");
        assert!(!dns_json.contains("\"answers\""));

        let sock = TelemetryRecord::SocketState(SocketEvent {
            pid: 28419,
            protocol: 6,
            family: 2,
            saddr: "192.168.1.105".parse().unwrap(),
            daddr: "93.184.216.34".parse().unwrap(),
            sport: 48922,
            dport: 443,
            old_state: 1,
            new_state: 7,
            timestamp_ns: 1718049281105829104,
            remote_domain: None,
        });
        let sock_json = serde_json::to_string(&sock).expect("serialize socket_state");
        assert!(!sock_json.contains("\"remote_domain\""));

        let dns_with_answers_json = r#"{
            "event_type": "dns_query",
            "data": {
                "client_addr": "127.0.0.1:48920",
                "client_pid": 28419,
                "client_comm": "curl",
                "domain": "one.one.one.one",
                "qtype": 1,
                "action": "observed",
                "latency_us": 850,
                "timestamp_ns": 1794119344008500000,
                "answers": ["1.1.1.1", "2606:4700::1111"]
            }
        }"#;
        let dns_record: TelemetryRecord =
            serde_json::from_str(dns_with_answers_json).expect("deserialize dns_query with answers");
        if let TelemetryRecord::DnsQuery(d) = dns_record {
            let expected: Vec<IpAddr> = vec![
                "1.1.1.1".parse().unwrap(),
                "2606:4700::1111".parse().unwrap(),
            ];
            assert_eq!(d.answers, expected);
        } else {
            panic!("expected DnsQuery");
        }

        let sock_with_domain_json = r#"{
            "event_type": "socket_state",
            "data": {
                "pid": 4242,
                "protocol": 6,
                "family": 2,
                "saddr": "10.0.0.5",
                "daddr": "1.1.1.1",
                "sport": 40001,
                "dport": 443,
                "old_state": 2,
                "new_state": 1,
                "timestamp_ns": 1794119344009000000,
                "remote_domain": "one.one.one.one"
            }
        }"#;
        let sock_record: TelemetryRecord =
            serde_json::from_str(sock_with_domain_json).expect("deserialize socket_state with remote_domain");
        if let TelemetryRecord::SocketState(s) = sock_record {
            assert_eq!(s.remote_domain, Some("one.one.one.one".to_string()));
        } else {
            panic!("expected SocketState");
        }
    }

    #[test]
    fn test_format_plain_ipv6_brackets() {
        let sock = TelemetryRecord::SocketState(SocketEvent {
            pid: 100,
            protocol: proto::IPPROTO_TCP,
            family: proto::AF_INET6,
            saddr: "::1".parse().unwrap(),
            daddr: "::2".parse().unwrap(),
            sport: 443,
            dport: 80,
            old_state: proto::TCP_SYN_SENT,
            new_state: proto::TCP_ESTABLISHED,
            timestamp_ns: 1_000_000_000,
            remote_domain: None,
        });
        let plain = sock.format_plain();
        assert!(plain.contains("[::1]:443 -> [::2]:80"));
    }

    #[test]
    fn test_name_tables_distinct_with_unknown_fallback() {
        let tcp_states = [
            proto::TCP_ESTABLISHED,
            proto::TCP_SYN_SENT,
            proto::TCP_SYN_RECV,
            proto::TCP_FIN_WAIT1,
            proto::TCP_FIN_WAIT2,
            proto::TCP_TIME_WAIT,
            proto::TCP_CLOSE,
            proto::TCP_CLOSE_WAIT,
            proto::TCP_LAST_ACK,
            proto::TCP_LISTEN,
            proto::TCP_CLOSING,
            proto::TCP_NEW_SYN_RECV,
        ];
        let mut tcp_names = std::collections::HashSet::new();
        for &st in &tcp_states {
            let name = SocketEvent::tcp_state_name(st);
            assert_ne!(name, "UNKNOWN");
            assert!(tcp_names.insert(name), "duplicate tcp state name: {name}");
        }
        assert_eq!(tcp_names.len(), 12);
        assert_eq!(SocketEvent::tcp_state_name(0), "UNKNOWN");
        assert_eq!(SocketEvent::tcp_state_name(99), "UNKNOWN");

        let qtypes = [
            proto::QTYPE_A,
            proto::QTYPE_NS,
            proto::QTYPE_CNAME,
            proto::QTYPE_SOA,
            proto::QTYPE_PTR,
            proto::QTYPE_MX,
            proto::QTYPE_TXT,
            proto::QTYPE_AAAA,
            proto::QTYPE_ANY,
        ];
        let mut qtype_names = std::collections::HashSet::new();
        for &qt in &qtypes {
            let ev = DnsEvent {
                client_addr: "127.0.0.1:53".parse().unwrap(),
                server_addr: None,
                domain: "test".to_string(),
                qtype: qt,
                action: DnsAction::Observed,
                client_pid: None,
                client_comm: None,
                rcode: None,
                latency_us: 0,
                answers: vec![],
                truncated: false,
                unsolicited: false,
                timestamp_ns: 0,
            };
            let name = ev.qtype_name();
            assert_ne!(name, "UNKNOWN");
            assert!(qtype_names.insert(name), "duplicate qtype name: {name}");
        }
        assert_eq!(qtype_names.len(), 9);

        let unknown_ev = DnsEvent {
            client_addr: "127.0.0.1:53".parse().unwrap(),
            server_addr: None,
            domain: "test".to_string(),
            qtype: 999,
            action: DnsAction::Observed,
            client_pid: None,
            client_comm: None,
            rcode: None,
            latency_us: 0,
            answers: vec![],
            truncated: false,
            unsolicited: false,
            timestamp_ns: 0,
        };
        assert_eq!(unknown_ev.qtype_name(), "UNKNOWN");

        let tcp_proto = proto::protocol_name(proto::IPPROTO_TCP);
        let udp_proto = proto::protocol_name(proto::IPPROTO_UDP);
        assert_ne!(tcp_proto, "UNKNOWN");
        assert_ne!(udp_proto, "UNKNOWN");
        assert_ne!(tcp_proto, udp_proto);
        assert_eq!(proto::protocol_name(0), "UNKNOWN");
    }

    #[test]
    fn test_format_plain_exit_and_socket_domain() {
        let exit_record = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 12345,
            exit_code: 42,
            duration_ms: Some(150),
            timestamp_ns: 1_000_000_000,
        });
        let exit_plain = exit_record.format_plain();
        assert_eq!(
            exit_plain,
            "[00:00:01.000] [EXIT]      PID: 12345  EXIT_CODE: 42  DURATION: 150ms"
        );
        let exit_ansi = exit_record.format_ansi();
        assert_eq!(
            exit_ansi,
            "[00:00:01.000] \x1b[0;90m[EXIT]\x1b[0m      PID: 12345  EXIT_CODE: 42  DURATION: 150ms"
        );
        assert_eq!(format!("{}", exit_record), exit_plain);

        let exit_no_duration = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 12345,
            exit_code: 0,
            duration_ms: None,
            timestamp_ns: 1_000_000_000,
        });
        assert_eq!(
            exit_no_duration.format_plain(),
            "[00:00:01.000] [EXIT]      PID: 12345  EXIT_CODE: 0"
        );

        let sock_record = TelemetryRecord::SocketState(SocketEvent {
            pid: 200,
            protocol: proto::IPPROTO_TCP,
            family: proto::AF_INET,
            saddr: "127.0.0.1".parse().unwrap(),
            daddr: "127.0.0.1".parse().unwrap(),
            sport: 1000,
            dport: 80,
            old_state: proto::TCP_SYN_SENT,
            new_state: proto::TCP_ESTABLISHED,
            timestamp_ns: 1_000_000_000,
            remote_domain: Some("example.org".to_string()),
        });
        let sock_plain = sock_record.format_plain();
        assert_eq!(
            sock_plain,
            "[00:00:01.000] [SOCK]      PID: 200    TCP 127.0.0.1:1000 -> 127.0.0.1:80 [SYN_SENT -> ESTABLISHED]"
        );
        let sock_ansi = sock_record.format_ansi();
        assert_eq!(
            sock_ansi,
            "[00:00:01.000] \x1b[0;35m[SOCK]\x1b[0m      PID: 200    TCP 127.0.0.1:1000 -> 127.0.0.1:80 [SYN_SENT -> ESTABLISHED]"
        );
        assert_eq!(format!("{}", sock_record), sock_plain);
    }

    #[test]
    fn test_event_type_as_str() {
        assert_eq!(EventType::ProcessExec.as_str(), "process_exec");
        assert_eq!(EventType::ProcessExit.as_str(), "process_exit");
        assert_eq!(EventType::SocketState.as_str(), "socket_state");
        assert_eq!(EventType::DnsQuery.as_str(), "dns_query");
        assert_eq!(EventType::EncryptedDns.as_str(), "encrypted_dns");
    }

    #[test]
    fn test_dns_action_as_str() {
        assert_eq!(DnsAction::Observed.as_str(), "observed");
        assert_eq!(DnsAction::Listed.as_str(), "listed");
        assert_eq!(DnsAction::Malformed.as_str(), "malformed");
    }

    #[test]
    fn test_event_type_display() {
        assert_eq!(format!("{}", EventType::ProcessExec), "process_exec");
        assert_eq!(format!("{}", EventType::ProcessExit), "process_exit");
        assert_eq!(format!("{}", EventType::SocketState), "socket_state");
        assert_eq!(format!("{}", EventType::DnsQuery), "dns_query");
        assert_eq!(format!("{}", EventType::EncryptedDns), "encrypted_dns");
    }

    #[test]
    fn test_dns_action_display() {
        assert_eq!(format!("{}", DnsAction::Observed), "observed");
        assert_eq!(format!("{}", DnsAction::Listed), "listed");
        assert_eq!(format!("{}", DnsAction::Malformed), "malformed");
    }

    #[test]
    fn test_dns_action_is_listed() {
        assert!(!DnsAction::Observed.is_listed());
        assert!(DnsAction::Listed.is_listed());
        assert!(!DnsAction::Malformed.is_listed());
    }

    #[test]
    fn test_encrypted_dns_record_roundtrip_format_and_dispatch() {
        let json = r#"{
            "event_type": "encrypted_dns",
            "data": {
                "pid": 777,
                "comm": "stubby",
                "kind": "dot",
                "protocol": 6,
                "daddr": "9.9.9.9",
                "dport": 853,
                "basis": "port",
                "timestamp_ns": 1000000000
            }
        }"#;
        let rec: TelemetryRecord = serde_json::from_str(json).expect("deserialize encrypted_dns");
        assert_eq!(rec.event_type(), EventType::EncryptedDns);
        assert_eq!(rec.timestamp_ns(), 1_000_000_000);
        assert_eq!(
            rec.format_plain(),
            "[00:00:01.000] [DNS-ENC]   PID: 777    COMM: stubby DOT TCP -> 9.9.9.9:853 (-) [port]"
        );
        let back: TelemetryRecord = serde_json::from_str(&serde_json::to_string(&rec).unwrap()).unwrap();
        assert_eq!(rec, back);
        assert!(!serde_json::to_string(&rec).unwrap().contains("remote_domain"));

        let TelemetryRecord::EncryptedDns(mut e) = rec else { panic!("expected EncryptedDns") };
        e.pid = 0;
        e.comm = None;
        e.kind = EncryptedDnsKind::Doh;
        e.dport = 443;
        e.remote_domain = Some("dns.google".to_string());
        e.basis = "known_hostname".to_string();
        let line = TelemetryRecord::from(e).format_plain();
        assert_eq!(
            line,
            "[00:00:01.000] [DNS-ENC]   PID: -      COMM: -     DOH TCP -> 9.9.9.9:443 (dns.google) [known_hostname]"
        );
    }

    #[test]
    fn test_encrypted_dns_kind_as_str() {
        assert_eq!(EncryptedDnsKind::Dot.as_str(), "dot");
        assert_eq!(EncryptedDnsKind::Doq.as_str(), "doq");
        assert_eq!(EncryptedDnsKind::Doh.as_str(), "doh");
    }

    #[test]
    fn test_dns_rcode_name() {
        let mut ev = DnsEvent {
            client_addr: "127.0.0.1:1".parse().unwrap(),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "x".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: None,
            latency_us: 0,
            timestamp_ns: 0,
            answers: vec![],
            truncated: false,
            unsolicited: false,
        };
        assert_eq!(ev.rcode_name(), "NO-RESPONSE");
        for (code, name) in [(0, "NOERROR"), (1, "FORMERR"), (2, "SERVFAIL"), (3, "NXDOMAIN"), (4, "NOTIMP"), (5, "REFUSED"), (9, "OTHER")] {
            ev.rcode = Some(code);
            assert_eq!(ev.rcode_name(), name);
        }
    }

    #[test]
    fn test_format_dns_truncated_and_unsolicited_flags() {
        let record = TelemetryRecord::DnsQuery(DnsEvent {
            client_addr: "127.0.0.1:48920".parse().unwrap(),
            server_addr: Some("192.168.1.1:53".parse().unwrap()),
            client_pid: None,
            client_comm: None,
            domain: "big.test".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 0,
            timestamp_ns: 1718049281050192837,
            answers: vec![],
            truncated: true,
            unsolicited: true,
        });
        assert_eq!(
            record.format_plain(),
            "[19:54:41.050] [DNS-SEEN]  PID: -      COMM: -     SRV: 192.168.1.1:53 Q: big.test (A) -> NOERROR+TC (0µs) [unsolicited]"
        );
    }

    #[test]
    fn test_dns_event_flags_omitted_when_false_and_default_when_absent() {
        let mut ev = DnsEvent {
            client_addr: "127.0.0.1:1".parse().unwrap(),
            server_addr: None,
            client_pid: None,
            client_comm: None,
            domain: "x".to_string(),
            qtype: 1,
            action: DnsAction::Observed,
            rcode: Some(0),
            latency_us: 1,
            timestamp_ns: 1,
            answers: vec![],
            truncated: false,
            unsolicited: false,
        };
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(!json.contains("\"truncated\""));
        assert!(!json.contains("\"unsolicited\""));
        let back: DnsEvent = serde_json::from_str(&json).expect("deserialize without flags");
        assert!(!back.truncated);
        assert!(!back.unsolicited);

        ev.truncated = true;
        ev.unsolicited = true;
        let json = serde_json::to_string(&ev).expect("serialize");
        assert!(json.contains("\"truncated\":true"));
        assert!(json.contains("\"unsolicited\":true"));
        let back: DnsEvent = serde_json::from_str(&json).expect("deserialize with flags");
        assert_eq!(back, ev);
    }

    #[test]
    fn test_format_internal_short_exe_hash() {
        let exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "short".to_string(),
            filename: "/bin/short".to_string(),
            exe_hash: Some("abcd".to_string()),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        });
        let plain = exec.format_plain();
        assert!(plain.contains("[blake3:abcd]"));
        assert!(!plain.contains("..."));
    }

    #[test]
    fn test_format_internal_non_char_boundary_hash() {
        let hash = "1234567\u{1f980}".to_string();
        assert_eq!(hash.len(), 11);
        assert!(!hash.is_char_boundary(8));
        let exec = TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 100,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "test".to_string(),
            filename: "/bin/test".to_string(),
            exe_hash: Some(hash.clone()),
            exe_path: None,
            snapshot: false,
            timestamp_ns: 1_000_000_000,
        });
        let plain = exec.format_plain();
        assert!(plain.contains(&format!("[blake3:{}]", hash)));
        assert!(!plain.contains("..."));
    }

    #[test]
    fn test_telemetry_record_display() {
        let exit_record = TelemetryRecord::ProcessExit(ProcessExitEvent {
            pid: 12345,
            exit_code: 42,
            duration_ms: Some(150),
            timestamp_ns: 1_000_000_000,
        });
        let display_str = format!("{}", exit_record);
        assert!(!display_str.is_empty());
        assert_eq!(display_str, exit_record.format_plain());
    }

    fn snapshot_exec(snapshot: bool) -> TelemetryRecord {
        TelemetryRecord::ProcessExec(ProcessEvent {
            pid: 7,
            ppid: 1,
            uid: 0,
            gid: 0,
            comm: "sshd".to_string(),
            filename: "/usr/bin/sshd".to_string(),
            exe_hash: None,
            exe_path: None,
            snapshot,
            timestamp_ns: 1_000_000_000,
        })
    }

    #[test]
    fn test_snapshot_flag_absent_from_json_when_false() {
        let json = serde_json::to_string(&snapshot_exec(false)).unwrap();
        assert!(!json.contains("snapshot"), "{json}");
        assert_eq!(
            json,
            r#"{"event_type":"process_exec","data":{"pid":7,"ppid":1,"uid":0,"gid":0,"comm":"sshd","filename":"/usr/bin/sshd","timestamp_ns":1000000000}}"#
        );
        // Records written before the field existed still decode, as live execs.
        match serde_json::from_str::<TelemetryRecord>(&json).unwrap() {
            TelemetryRecord::ProcessExec(e) => assert!(!e.snapshot),
            other => panic!("unexpected record {other:?}"),
        }
    }

    #[test]
    fn test_snapshot_flag_roundtrip_when_true() {
        let rec = snapshot_exec(true);
        let json = serde_json::to_string(&rec).unwrap();
        assert!(json.contains(r#""snapshot":true"#), "{json}");
        assert_eq!(serde_json::from_str::<TelemetryRecord>(&json).unwrap(), rec);
    }

    #[test]
    fn test_snapshot_marker_in_formatted_output_only_when_true() {
        assert!(snapshot_exec(true).format_plain().ends_with(" [snapshot]"));
        assert!(snapshot_exec(true).format_ansi().ends_with(" [snapshot]"));
        assert!(!snapshot_exec(false).format_plain().contains("snapshot"));
    }
}
