//! Frame kinds and the kind bitmask (plan section 3.2).

use eyelid_common::EventType;

/// What one frame carries. The discriminant is the `kind` byte of the frame header.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameKind {
    ProcessExec = 0,
    ProcessExit = 1,
    SocketState = 2,
    DnsQuery = 3,
    EncryptedDns = 4,
    Boot = 5,
    Shutdown = 6,
    Heartbeat = 7,
    Notice = 8,
    Reload = 9,
    LogTamper = 10,
    SegmentStart = 11,
    SegmentEnd = 12,
    Retire = 13,
    Alert = 14,
    DeviceEvent = 15,
    HwInventory = 16,
}

impl FrameKind {
    /// Every kind, in discriminant order.
    pub const ALL: [FrameKind; 17] = [
        Self::ProcessExec,
        Self::ProcessExit,
        Self::SocketState,
        Self::DnsQuery,
        Self::EncryptedDns,
        Self::Boot,
        Self::Shutdown,
        Self::Heartbeat,
        Self::Notice,
        Self::Reload,
        Self::LogTamper,
        Self::SegmentStart,
        Self::SegmentEnd,
        Self::Retire,
        Self::Alert,
        Self::DeviceEvent,
        Self::HwInventory,
    ];

    /// Returns the snake_case name of the kind.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ProcessExec => "process_exec",
            Self::ProcessExit => "process_exit",
            Self::SocketState => "socket_state",
            Self::DnsQuery => "dns_query",
            Self::EncryptedDns => "encrypted_dns",
            Self::Boot => "boot",
            Self::Shutdown => "shutdown",
            Self::Heartbeat => "heartbeat",
            Self::Notice => "notice",
            Self::Reload => "reload",
            Self::LogTamper => "log_tamper",
            Self::SegmentStart => "segment_start",
            Self::SegmentEnd => "segment_end",
            Self::Retire => "retire",
            Self::Alert => "alert",
            Self::DeviceEvent => "device_event",
            Self::HwInventory => "hw_inventory",
        }
    }

    /// True for the five telemetry record kinds (as opposed to lifecycle and log frames).
    pub const fn is_record(&self) -> bool {
        (*self as u8) <= Self::EncryptedDns as u8
    }

    /// Maps a telemetry event type to its frame kind.
    pub const fn from_event_type(t: EventType) -> FrameKind {
        match t {
            EventType::ProcessExec => Self::ProcessExec,
            EventType::ProcessExit => Self::ProcessExit,
            EventType::SocketState => Self::SocketState,
            EventType::DnsQuery => Self::DnsQuery,
            EventType::EncryptedDns => Self::EncryptedDns,
        }
    }
}

impl TryFrom<u8> for FrameKind {
    /// The offending byte.
    type Error = u8;

    fn try_from(b: u8) -> Result<Self, u8> {
        Self::ALL.get(b as usize).copied().ok_or(b)
    }
}

impl std::fmt::Display for FrameKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A set of frame kinds, bit `1 << kind`. Used for filters; never stored in frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KindMask(u32);

impl KindMask {
    /// The five telemetry record kinds (bits 0..=4).
    pub const RECORDS: KindMask = KindMask(0b1_1111);

    /// A mask with no kind set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// A mask with every kind set.
    pub const fn all() -> Self {
        Self((1 << FrameKind::ALL.len()) - 1)
    }

    /// A mask holding only `kind`.
    pub const fn from_kind(kind: FrameKind) -> Self {
        Self(1 << kind as u8)
    }

    /// Adds `kind` to the set.
    pub fn insert(&mut self, kind: FrameKind) {
        self.0 |= 1 << kind as u8;
    }

    /// True when `kind` is in the set.
    pub const fn contains(&self, kind: FrameKind) -> bool {
        self.0 & (1 << kind as u8) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_from_round_trips_and_rejects_unknown() {
        for (i, k) in FrameKind::ALL.iter().enumerate() {
            assert_eq!(*k as u8 as usize, i);
            assert_eq!(FrameKind::try_from(i as u8), Ok(*k));
        }
        assert_eq!(FrameKind::try_from(17), Err(17));
        assert_eq!(FrameKind::try_from(255), Err(255));
    }

    #[test]
    fn records_are_exactly_the_first_five() {
        use FrameKind::*;
        assert_eq!(
            FrameKind::ALL
                .into_iter()
                .filter(|k| k.is_record())
                .collect::<Vec<_>>(),
            [
                ProcessExec,
                ProcessExit,
                SocketState,
                DnsQuery,
                EncryptedDns
            ]
        );
        assert_eq!(
            FrameKind::ALL
                .into_iter()
                .filter(|k| KindMask::RECORDS.contains(*k))
                .collect::<Vec<_>>(),
            [
                ProcessExec,
                ProcessExit,
                SocketState,
                DnsQuery,
                EncryptedDns
            ]
        );
        for (ev, want) in [
            (EventType::ProcessExec, ProcessExec),
            (EventType::ProcessExit, ProcessExit),
            (EventType::SocketState, SocketState),
            (EventType::DnsQuery, DnsQuery),
            (EventType::EncryptedDns, EncryptedDns),
        ] {
            assert_eq!(FrameKind::from_event_type(ev), want);
        }
    }

    #[test]
    fn mask_ops() {
        let mut m = KindMask::empty();
        assert!(!m.contains(FrameKind::Retire));
        m.insert(FrameKind::Retire);
        assert!(m.contains(FrameKind::Retire));
        assert!(!m.contains(FrameKind::SegmentEnd));
        assert_eq!(KindMask::from_kind(FrameKind::Retire), m);
        for k in FrameKind::ALL {
            assert!(KindMask::all().contains(k));
        }
    }

    #[test]
    fn names_are_the_cli_and_json_contract() {
        assert_eq!(
            FrameKind::ALL.map(|k| k.as_str()),
            [
                "process_exec",
                "process_exit",
                "socket_state",
                "dns_query",
                "encrypted_dns",
                "boot",
                "shutdown",
                "heartbeat",
                "notice",
                "reload",
                "log_tamper",
                "segment_start",
                "segment_end",
                "retire",
                "alert",
                "device_event",
                "hw_inventory"
            ]
        );
    }
}
