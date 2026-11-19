//! Event decoder converting raw BPF ring buffer samples to TelemetryRecord.

use eyelid_common::proto::{AF_INET, AF_INET6};
use eyelid_common::{ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// BPF ring buffer event type: process execution (mirrors `vmlinux_defs.h`).
pub const EVENT_TYPE_PROCESS_EXEC: u32 = 1;
/// BPF ring buffer event type: process exit (mirrors `vmlinux_defs.h`).
pub const EVENT_TYPE_PROCESS_EXIT: u32 = 2;
/// BPF ring buffer event type: socket state transition (mirrors `vmlinux_defs.h`).
pub const EVENT_TYPE_SOCKET_STATE: u32 = 3;

/// Wire length in bytes of a process execution event struct.
pub const PROCESS_EXEC_EVENT_LEN: usize = 304;
/// Wire length in bytes of a process exit event struct.
pub const PROCESS_EXIT_EVENT_LEN: usize = 24;
/// Wire length in bytes of a socket state event struct.
pub const SOCKET_EVENT_LEN: usize = 56;

pub fn decode_exit_status(raw: i32) -> i32 {
    if (raw & 0x7f) != 0 {
        128 + (raw & 0x7f)
    } else {
        (raw >> 8) & 0xff
    }
}

pub fn decode_event(sample: &[u8], realtime_offset_ns: u64) -> Option<TelemetryRecord> {
    if sample.len() < 4 {
        return None;
    }
    let event_type = u32::from_le_bytes(sample[0..4].try_into().unwrap());
    match event_type {
        EVENT_TYPE_PROCESS_EXEC => {
            if sample.len() < PROCESS_EXEC_EVENT_LEN {
                return None;
            }
            let pid = u32::from_le_bytes(sample[4..8].try_into().unwrap());
            let ppid = u32::from_le_bytes(sample[8..12].try_into().unwrap());
            let uid = u32::from_le_bytes(sample[12..16].try_into().unwrap());
            let gid = u32::from_le_bytes(sample[16..20].try_into().unwrap());
            let ts = u64::from_le_bytes(sample[24..32].try_into().unwrap());

            let comm_bytes = &sample[32..48];
            let comm_len = comm_bytes.iter().position(|&b| b == 0).unwrap_or(comm_bytes.len());
            let comm = String::from_utf8_lossy(&comm_bytes[..comm_len]).into_owned();

            let filename_bytes = &sample[48..304];
            let fname_len = filename_bytes.iter().position(|&b| b == 0).unwrap_or(filename_bytes.len());
            let filename = String::from_utf8_lossy(&filename_bytes[..fname_len]).into_owned();

            let timestamp_ns = ts.wrapping_add(realtime_offset_ns);

            Some(TelemetryRecord::ProcessExec(ProcessEvent {
                pid,
                ppid,
                uid,
                gid,
                comm,
                filename,
                exe_hash: None,
                exe_path: None,
                snapshot: false,
                timestamp_ns,
            }))
        }
        EVENT_TYPE_PROCESS_EXIT => {
            if sample.len() < PROCESS_EXIT_EVENT_LEN {
                return None;
            }
            let pid = u32::from_le_bytes(sample[4..8].try_into().unwrap());
            let raw_exit = i32::from_le_bytes(sample[8..12].try_into().unwrap());
            let ts = u64::from_le_bytes(sample[16..24].try_into().unwrap());

            let exit_code = decode_exit_status(raw_exit);
            let timestamp_ns = ts.wrapping_add(realtime_offset_ns);

            Some(TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid,
                exit_code,
                duration_ms: None,
                timestamp_ns,
            }))
        }
        EVENT_TYPE_SOCKET_STATE => {
            if sample.len() < SOCKET_EVENT_LEN {
                return None;
            }
            let pid = u32::from_le_bytes(sample[4..8].try_into().unwrap());
            let protocol = sample[8];
            let family = sample[9];
            let old_state = sample[10];
            let new_state = sample[11];
            let sport = u16::from_le_bytes(sample[12..14].try_into().unwrap());
            let dport = u16::from_le_bytes(sample[14..16].try_into().unwrap());

            let (saddr, daddr) = match family {
                AF_INET => {
                    let s = Ipv4Addr::new(sample[16], sample[17], sample[18], sample[19]);
                    let d = Ipv4Addr::new(sample[32], sample[33], sample[34], sample[35]);
                    (IpAddr::V4(s), IpAddr::V4(d))
                }
                AF_INET6 => {
                    let mut s_octets = [0u8; 16];
                    s_octets.copy_from_slice(&sample[16..32]);
                    let mut d_octets = [0u8; 16];
                    d_octets.copy_from_slice(&sample[32..48]);
                    let s = Ipv6Addr::from(s_octets);
                    let d = Ipv6Addr::from(d_octets);
                    (IpAddr::V6(s), IpAddr::V6(d))
                }
                _ => return None,
            };

            let ts = u64::from_le_bytes(sample[48..56].try_into().unwrap());
            let timestamp_ns = ts.wrapping_add(realtime_offset_ns);

            Some(TelemetryRecord::SocketState(SocketEvent {
                pid,
                protocol,
                family,
                saddr,
                daddr,
                sport,
                dport,
                old_state,
                new_state,
                timestamp_ns,
                remote_domain: None,
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_common::{ProcessEvent, ProcessExitEvent, SocketEvent, TelemetryRecord};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_decode_exec() {
        let mut sample = vec![0u8; 304];
        sample[0..4].copy_from_slice(&1u32.to_le_bytes()); // type 1
        sample[4..8].copy_from_slice(&100u32.to_le_bytes()); // pid 100
        sample[8..12].copy_from_slice(&50u32.to_le_bytes()); // ppid 50
        sample[12..16].copy_from_slice(&1000u32.to_le_bytes()); // uid 1000
        sample[16..20].copy_from_slice(&1001u32.to_le_bytes()); // gid 1001
        sample[24..32].copy_from_slice(&5_000u64.to_le_bytes()); // ts 5000
        sample[32..37].copy_from_slice(b"bash\0"); // comm @32
        sample[48..62].copy_from_slice(b"/usr/bin/bash\0"); // filename @48

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exec");
        assert_eq!(
            rec,
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid: 100,
                ppid: 50,
                uid: 1000,
                gid: 1001,
                comm: "bash".into(),
                filename: "/usr/bin/bash".into(),
                exe_hash: None,
                timestamp_ns: 1_005_000,
                exe_path: None,
                snapshot: false,
            })
        );
    }

    #[test]
    fn test_decode_exit() {
        let mut sample = vec![0u8; 24];
        sample[0..4].copy_from_slice(&2u32.to_le_bytes()); // type 2
        sample[4..8].copy_from_slice(&100u32.to_le_bytes()); // pid 100
        sample[8..12].copy_from_slice(&0x0300i32.to_le_bytes()); // raw exit 0x0300
        sample[16..24].copy_from_slice(&7_000u64.to_le_bytes()); // ts 7000

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exit");
        assert_eq!(
            rec,
            TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid: 100,
                exit_code: 3,
                duration_ms: None,
                timestamp_ns: 1_007_000,
            })
        );
    }

    #[test]
    fn test_decode_socket_ipv4() {
        let mut sample = vec![0u8; 56];
        sample[0..4].copy_from_slice(&3u32.to_le_bytes()); // type 3
        sample[4..8].copy_from_slice(&42u32.to_le_bytes()); // pid 42
        sample[8] = 6; // protocol TCP
        sample[9] = 2; // family AF_INET
        sample[10] = 7; // old_state
        sample[11] = 2; // new_state
        sample[12..14].copy_from_slice(&40000u16.to_le_bytes()); // sport
        sample[14..16].copy_from_slice(&443u16.to_le_bytes()); // dport
        sample[16..20].copy_from_slice(&[127, 0, 0, 1]); // saddr
        sample[32..36].copy_from_slice(&[10, 0, 0, 2]); // daddr
        sample[48..56].copy_from_slice(&9u64.to_le_bytes()); // ts 9

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode socket ipv4");
        assert_eq!(
            rec,
            TelemetryRecord::SocketState(SocketEvent {
                pid: 42,
                protocol: 6,
                family: 2,
                saddr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                daddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                sport: 40000,
                dport: 443,
                old_state: 7,
                new_state: 2,
                timestamp_ns: 1_000_009,
                remote_domain: None,
            })
        );
    }

    #[test]
    fn test_decode_socket_ipv6() {
        let mut sample = vec![0u8; 56];
        sample[0..4].copy_from_slice(&3u32.to_le_bytes()); // type 3
        sample[4..8].copy_from_slice(&42u32.to_le_bytes()); // pid 42
        sample[8] = 6; // protocol TCP
        sample[9] = 10; // family AF_INET6
        sample[10] = 7; // old_state
        sample[11] = 2; // new_state
        sample[12..14].copy_from_slice(&40000u16.to_le_bytes()); // sport
        sample[14..16].copy_from_slice(&443u16.to_le_bytes()); // dport
        let saddr_v6: Ipv6Addr = "::1".parse().unwrap();
        let daddr_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        sample[16..32].copy_from_slice(&saddr_v6.octets()); // saddr
        sample[32..48].copy_from_slice(&daddr_v6.octets()); // daddr
        sample[48..56].copy_from_slice(&9u64.to_le_bytes()); // ts 9

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode socket ipv6");
        assert_eq!(
            rec,
            TelemetryRecord::SocketState(SocketEvent {
                pid: 42,
                protocol: 6,
                family: 10,
                saddr: IpAddr::V6(saddr_v6),
                daddr: IpAddr::V6(daddr_v6),
                sport: 40000,
                dport: 443,
                old_state: 7,
                new_state: 2,
                timestamp_ns: 1_000_009,
                remote_domain: None,
            })
        );
    }

    #[test]
    fn test_decode_rejects_short_and_unknown() {
        assert!(decode_event(&[], 1_000_000).is_none());
        assert!(decode_event(&[0u8; 1], 1_000_000).is_none());
        assert!(decode_event(&[0u8; 2], 1_000_000).is_none());
        assert!(decode_event(&[0u8; 3], 1_000_000).is_none());
        assert!(decode_event(&[0u8; 4], 1_000_000).is_none());

        let mut short_exec = vec![0u8; 303];
        short_exec[0..4].copy_from_slice(&1u32.to_le_bytes());
        assert!(decode_event(&short_exec, 1_000_000).is_none());

        let mut short_exit = vec![0u8; 23];
        short_exit[0..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(decode_event(&short_exit, 1_000_000).is_none());

        let mut short_socket = vec![0u8; 55];
        short_socket[0..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(decode_event(&short_socket, 1_000_000).is_none());

        let mut unknown_type = vec![0u8; 304];
        unknown_type[0..4].copy_from_slice(&9u32.to_le_bytes());
        assert!(decode_event(&unknown_type, 1_000_000).is_none());

        let mut bad_family = vec![0u8; 56];
        bad_family[0..4].copy_from_slice(&3u32.to_le_bytes());
        bad_family[9] = 1; // family 1 (unsupported)
        assert!(decode_event(&bad_family, 1_000_000).is_none());
    }

    #[test]
    fn test_decode_exit_status() {
        assert_eq!(decode_exit_status(0x0300), 3);
        assert_eq!(decode_exit_status(0), 0);
        assert_eq!(decode_exit_status(9), 137);
        assert_eq!(decode_exit_status(0x8b), 139);
    }

    #[test]
    fn test_decode_exec_full_width_comm() {
        let mut sample = vec![0u8; 304];
        sample[0..4].copy_from_slice(&1u32.to_le_bytes());
        sample[4..8].copy_from_slice(&100u32.to_le_bytes());
        sample[8..12].copy_from_slice(&50u32.to_le_bytes());
        sample[12..16].copy_from_slice(&1000u32.to_le_bytes());
        sample[16..20].copy_from_slice(&1001u32.to_le_bytes());
        sample[24..32].copy_from_slice(&5_000u64.to_le_bytes());
        sample[32..48].copy_from_slice(b"0123456789abcdef");
        sample[48..62].copy_from_slice(b"/usr/bin/bash\0");

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exec");
        if let TelemetryRecord::ProcessExec(p) = rec {
            assert_eq!(p.comm.chars().count(), 16);
            assert_eq!(p.comm, "0123456789abcdef");
        } else {
            panic!("expected ProcessExec");
        }
    }

    #[test]
    fn test_decode_exec_non_utf8_comm_is_lossy() {
        let mut sample = vec![0u8; 304];
        sample[0..4].copy_from_slice(&1u32.to_le_bytes());
        sample[4..8].copy_from_slice(&100u32.to_le_bytes());
        sample[8..12].copy_from_slice(&50u32.to_le_bytes());
        sample[12..16].copy_from_slice(&1000u32.to_le_bytes());
        sample[16..20].copy_from_slice(&1001u32.to_le_bytes());
        sample[24..32].copy_from_slice(&5_000u64.to_le_bytes());
        sample[32..35].copy_from_slice(&[0xff, 0xfe, b'a']);
        sample[48..62].copy_from_slice(b"/usr/bin/bash\0");

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exec");
        if let TelemetryRecord::ProcessExec(p) = rec {
            assert!(p.comm.contains('\u{FFFD}'));
            assert!(p.comm.contains('a'));
        } else {
            panic!("expected ProcessExec");
        }
    }

    #[test]
    fn test_decode_event_exact_4_bytes() {
        let buf = [0u8; 4];
        assert!(decode_event(&buf, 1_000_000).is_none());
    }

    #[test]
    fn test_decode_event_exec_with_trailing_padding() {
        let mut sample = vec![0u8; 305];
        sample[0..4].copy_from_slice(&1u32.to_le_bytes()); // type 1
        sample[4..8].copy_from_slice(&100u32.to_le_bytes()); // pid 100
        sample[8..12].copy_from_slice(&50u32.to_le_bytes()); // ppid 50
        sample[12..16].copy_from_slice(&1000u32.to_le_bytes()); // uid 1000
        sample[16..20].copy_from_slice(&1001u32.to_le_bytes()); // gid 1001
        sample[24..32].copy_from_slice(&5_000u64.to_le_bytes()); // ts 5000
        sample[32..37].copy_from_slice(b"bash\0"); // comm @32
        sample[48..62].copy_from_slice(b"/usr/bin/bash\0"); // filename @48
        sample[304] = 0xff; // trailing padding byte

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exec with padding");
        assert_eq!(
            rec,
            TelemetryRecord::ProcessExec(ProcessEvent {
                pid: 100,
                ppid: 50,
                uid: 1000,
                gid: 1001,
                comm: "bash".into(),
                filename: "/usr/bin/bash".into(),
                exe_hash: None,
                timestamp_ns: 1_005_000,
                exe_path: None,
                snapshot: false,
            })
        );
    }

    #[test]
    fn test_decode_event_exit_with_trailing_padding() {
        let mut sample = vec![0u8; 25];
        sample[0..4].copy_from_slice(&2u32.to_le_bytes()); // type 2
        sample[4..8].copy_from_slice(&100u32.to_le_bytes()); // pid 100
        sample[8..12].copy_from_slice(&0x0300i32.to_le_bytes()); // raw exit 0x0300
        sample[16..24].copy_from_slice(&7_000u64.to_le_bytes()); // ts 7000
        sample[24] = 0xaa; // trailing padding byte

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode exit with padding");
        assert_eq!(
            rec,
            TelemetryRecord::ProcessExit(ProcessExitEvent {
                pid: 100,
                exit_code: 3,
                duration_ms: None,
                timestamp_ns: 1_007_000,
            })
        );
    }

    #[test]
    fn test_decode_event_socket_with_trailing_padding() {
        let mut sample = vec![0u8; 57];
        sample[0..4].copy_from_slice(&3u32.to_le_bytes()); // type 3
        sample[4..8].copy_from_slice(&42u32.to_le_bytes()); // pid 42
        sample[8] = 6; // protocol TCP
        sample[9] = 2; // family AF_INET
        sample[10] = 7; // old_state
        sample[11] = 2; // new_state
        sample[12..14].copy_from_slice(&40000u16.to_le_bytes()); // sport
        sample[14..16].copy_from_slice(&443u16.to_le_bytes()); // dport
        sample[16..20].copy_from_slice(&[127, 0, 0, 1]); // saddr
        sample[32..36].copy_from_slice(&[10, 0, 0, 2]); // daddr
        sample[48..56].copy_from_slice(&9u64.to_le_bytes()); // ts 9
        sample[56] = 0x55; // trailing padding byte

        let rec = decode_event(&sample, 1_000_000).expect("failed to decode socket with padding");
        assert_eq!(
            rec,
            TelemetryRecord::SocketState(SocketEvent {
                pid: 42,
                protocol: 6,
                family: 2,
                saddr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                daddr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                sport: 40000,
                dport: 443,
                old_state: 7,
                new_state: 2,
                timestamp_ns: 1_000_009,
                remote_domain: None,
            })
        );
    }
}
