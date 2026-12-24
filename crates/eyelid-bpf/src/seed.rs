use crate::sys;
use eyelid_common::proto;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::os::fd::RawFd;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeedStats {
    /// Pre-existing sockets whose owner was written to `seed_pids`.
    pub sockets: usize,
    /// Listening ports whose owner was written to `listen_pids`.
    pub listeners: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcSock {
    pub family: u8,      // 2 for /proc/net/tcp, 10 for /proc/net/tcp6
    pub local: [u8; 16], // network-order bytes; IPv4 in [0..4], rest zero
    pub local_port: u16,
    pub remote: [u8; 16],
    pub remote_port: u16,
    pub state: u8, // kernel TCP state; proto::TCP_LISTEN = LISTEN
    pub inode: u64,
}

fn parse_ip_port(s: &str, family: u8) -> Option<([u8; 16], u16)> {
    let (addr_str, port_str) = s.split_once(':')?;
    let expected_len = match family {
        proto::AF_INET => 8,
        proto::AF_INET6 => 32,
        _ => return None,
    };
    if addr_str.len() != expected_len {
        return None;
    }
    let port = u16::from_str_radix(port_str, 16).ok()?;
    let mut addr = [0u8; 16];
    let num_chunks = expected_len / 8;
    for i in 0..num_chunks {
        let chunk = &addr_str[i * 8..(i + 1) * 8];
        let val = u32::from_str_radix(chunk, 16).ok()?;
        addr[i * 4..(i + 1) * 4].copy_from_slice(&val.to_ne_bytes());
    }
    Some((addr, port))
}

pub(crate) fn parse_proc_net_line(line: &str, family: u8) -> Option<ProcSock> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 10 {
        return None;
    }
    let (local, local_port) = parse_ip_port(fields[1], family)?;
    let (remote, remote_port) = parse_ip_port(fields[2], family)?;
    let state = u8::from_str_radix(fields[3], 16).ok()?;
    let inode = fields[9].parse::<u64>().ok()?;
    if inode == 0 {
        return None;
    }
    Some(ProcSock {
        family,
        local,
        local_port,
        remote,
        remote_port,
        state,
        inode,
    })
}

pub(crate) fn tuple_key(s: &ProcSock, protocol: u8) -> [u8; 40] {
    let mut key = [0u8; 40];
    key[0] = s.family;
    key[1] = protocol;
    key[2..4].copy_from_slice(&s.local_port.to_ne_bytes());
    key[4..6].copy_from_slice(&s.remote_port.to_ne_bytes());
    key[6..8].copy_from_slice(&[0, 0]);
    key[8..24].copy_from_slice(&s.local);
    key[24..40].copy_from_slice(&s.remote);
    key
}

pub(crate) fn listen_key(protocol: u8, port: u16) -> [u8; 4] {
    (((protocol as u32) << 16) | (port as u32)).to_ne_bytes()
}

fn socket_owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut owners = HashMap::new();
    if wanted.is_empty() {
        return owners;
    }
    let proc_dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return owners,
    };
    for entry in proc_dir.flatten() {
        let file_name = entry.file_name();
        let name_str = match file_name.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid = match name_str.parse::<u32>() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let fd_dir_path = entry.path().join("fd");
        let fd_dir = match fs::read_dir(&fd_dir_path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        for fd_entry in fd_dir.flatten() {
            let target = match fs::read_link(fd_entry.path()) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let target_str = match target.to_str() {
                Some(s) => s,
                None => continue,
            };
            if let Some(rest) = target_str.strip_prefix("socket:[") {
                if let Some(inode_str) = rest.strip_suffix(']') {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        if wanted.contains(&inode) {
                            owners
                                .entry(inode)
                                .and_modify(|p| *p = (*p).min(pid))
                                .or_insert(pid);
                        }
                    }
                }
            }
        }
    }
    owners
}

pub(crate) fn seed_socket_owners(seed_fd: RawFd, listen_fd: RawFd) -> io::Result<SeedStats> {
    let mut sockets = Vec::new();
    let mut wanted = HashSet::new();

    let tcp4 = fs::read_to_string("/proc/net/tcp").map_err(sys::context("read /proc/net/tcp"))?;
    for line in tcp4.lines() {
        if let Some(sock) = parse_proc_net_line(line, proto::AF_INET) {
            wanted.insert(sock.inode);
            sockets.push(sock);
        }
    }

    let tcp6 = match fs::read_to_string("/proc/net/tcp6") {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(sys::context("read /proc/net/tcp6")(e)),
    };
    for line in tcp6.lines() {
        if let Some(sock) = parse_proc_net_line(line, proto::AF_INET6) {
            wanted.insert(sock.inode);
            sockets.push(sock);
        }
    }

    let owners = socket_owners(&wanted);
    let mut stats = SeedStats::default();

    for sock in sockets {
        if let Some(&pid) = owners.get(&sock.inode) {
            let key = tuple_key(&sock, proto::IPPROTO_TCP);
            let pid_bytes = pid.to_ne_bytes();
            sys::bpf_map_update_elem(seed_fd, key.as_ptr(), pid_bytes.as_ptr(), sys::BPF_ANY)
                .map_err(sys::context("seed map update"))?;
            stats.sockets += 1;

            if sock.state == proto::TCP_LISTEN {
                let lkey = listen_key(proto::IPPROTO_TCP, sock.local_port);
                match sys::bpf_map_update_elem(
                    listen_fd,
                    lkey.as_ptr(),
                    pid_bytes.as_ptr(),
                    sys::BPF_NOEXIST,
                ) {
                    Ok(_) => stats.listeners += 1,
                    Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                    Err(e) => return Err(sys::context("seed map update")(e)),
                }
            }
        }
    }

    Ok(stats)
}
