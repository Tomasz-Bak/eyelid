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

/// `process_event_t.flags` bit: the exe file's inode had `i_nlink == 0` at exec.
const PROCESS_FLAG_UNLINKED: u32 = 1;

/// Wire length in bytes of a process execution event struct.
pub const PROCESS_EXEC_EVENT_LEN: usize = 368;
/// Wire length in bytes of a process exit event struct.
pub const PROCESS_EXIT_EVENT_LEN: usize = 24;
/// Wire length in bytes of a socket state event struct.
pub const SOCKET_EVENT_LEN: usize = 56;

fn le_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// Lossy UTF-8 text of a NUL-padded fixed-size field, cut at the first NUL.
fn cstr_lossy(field: &[u8]) -> String {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..len]).into_owned()
}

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
    let event_type = le_u32(sample, 0);
    match event_type {
        EVENT_TYPE_PROCESS_EXEC => {
            if sample.len() < PROCESS_EXEC_EVENT_LEN {
                return None;
            }
            let pid = le_u32(sample, 4);
            let ppid = le_u32(sample, 8);
            let uid = le_u32(sample, 12);
            let gid = le_u32(sample, 16);
            let flags = le_u32(sample, 20);
            let ts = le_u64(sample, 24);

            let comm = cstr_lossy(&sample[32..48]);
            let filename = cstr_lossy(&sample[48..304]);
            let unlinked = flags & PROCESS_FLAG_UNLINKED != 0;
            let exe_name = if unlinked {
                cstr_lossy(&sample[304..368])
            } else {
                String::new()
            };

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
                unlinked,
                exe_name,
                timestamp_ns,
            }))
        }
        EVENT_TYPE_PROCESS_EXIT => {
            if sample.len() < PROCESS_EXIT_EVENT_LEN {
                return None;
            }
            let pid = le_u32(sample, 4);
            let raw_exit = le_u32(sample, 8) as i32;
            let ts = le_u64(sample, 16);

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
            let pid = le_u32(sample, 4);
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
                    let s = Ipv6Addr::from(<[u8; 16]>::try_from(&sample[16..32]).unwrap());
                    let d = Ipv6Addr::from(<[u8; 16]>::try_from(&sample[32..48]).unwrap());
                    (IpAddr::V6(s), IpAddr::V6(d))
                }
                _ => return None,
            };

            let ts = le_u64(sample, 48);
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
mod tests;
