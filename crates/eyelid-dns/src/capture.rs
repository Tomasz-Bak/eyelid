//! Passive capture of DNS datagrams: an `AF_PACKET` socket on every interface with a kernel
//! (classic BPF) filter for UDP port 53, locked so the process cannot widen it afterwards.
//!
//! Creating the socket needs `CAP_NET_RAW`; reading it does not. The daemon opens it while still
//! privileged and keeps only the descriptor, so a compromised daemon can read DNS datagrams
//! (the filter is fixed by `SO_LOCK_FILTER`) but nothing else on the wire.

use std::ffi::CString;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{SystemTime, UNIX_EPOCH};

/// Port whose UDP traffic is captured.
pub const DNS_PORT: u16 = 53;

/// Receive buffer requested for the capture socket (the kernel may grant less).
const RCVBUF_BYTES: libc::c_int = 4 * 1024 * 1024;

/// Largest packet copied out of the kernel; a DNS datagram never needs more.
const SNAPLEN: u32 = 4096;

/// Size of the ancillary-data buffer: room for one `SCM_TIMESTAMPNS` message.
const CONTROL_BYTES: usize = 64;

// Classic BPF opcodes used by the filter.
const LD_B_ABS: u16 = 0x30;
const LD_H_ABS: u16 = 0x28;
const LD_H_IND: u16 = 0x48;
const LDX_B_MSH: u16 = 0xb1;
const ALU_RSH_K: u16 = 0x74;
const JMP_JEQ_K: u16 = 0x15;
const JMP_JSET_K: u16 = 0x45;
const RET_K: u16 = 0x06;

fn insn(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// Classic BPF program accepting IPv4 and IPv6 UDP datagrams to or from port 53.
///
/// `SOCK_DGRAM` packet sockets deliver packets starting at the IP header, so offsets are from
/// there. Jump offsets are relative to the following instruction.
pub fn dns_filter() -> Vec<libc::sock_filter> {
    let port = u32::from(DNS_PORT);
    vec![
        /*  0 */ insn(LD_B_ABS, 0, 0, 0), // A = first byte
        /*  1 */ insn(ALU_RSH_K, 0, 0, 4), // A = IP version
        /*  2 */ insn(JMP_JEQ_K, 0, 9, 4), // v4 ? continue : goto 12
        // IPv4
        /*  3 */ insn(LD_B_ABS, 0, 0, 9), // protocol
        /*  4 */ insn(JMP_JEQ_K, 0, 15, 17), // UDP ? continue : drop
        /*  5 */ insn(LD_H_ABS, 0, 0, 6), // flags + fragment offset
        /*  6 */ insn(JMP_JSET_K, 13, 0, 0x3fff), // fragment ? drop
        /*  7 */ insn(LDX_B_MSH, 0, 0, 0), // X = IP header length
        /*  8 */ insn(LD_H_IND, 0, 0, 0), // source port
        /*  9 */ insn(JMP_JEQ_K, 9, 0, port), // 53 ? accept
        /* 10 */ insn(LD_H_IND, 0, 0, 2), // destination port
        /* 11 */ insn(JMP_JEQ_K, 7, 8, port), // 53 ? accept : drop
        // IPv6 (A still holds the version)
        /* 12 */ insn(JMP_JEQ_K, 0, 7, 6), // v6 ? continue : drop
        /* 13 */ insn(LD_B_ABS, 0, 0, 6), // next header
        /* 14 */ insn(JMP_JEQ_K, 0, 5, 17), // UDP (no extension headers) ? continue : drop
        /* 15 */ insn(LD_H_ABS, 0, 0, 40), // source port
        /* 16 */ insn(JMP_JEQ_K, 2, 0, port), // 53 ? accept
        /* 17 */ insn(LD_H_ABS, 0, 0, 42), // destination port
        /* 18 */ insn(JMP_JEQ_K, 0, 1, port), // 53 ? accept : drop
        /* 19 */ insn(RET_K, 0, 0, SNAPLEN), // accept
        /* 20 */ insn(RET_K, 0, 0, 0), // drop
    ]
}

/// One captured packet, starting at its IP header in the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Captured {
    pub len: usize,
    pub ifindex: i32,
    /// When the kernel received the packet, in nanoseconds since the epoch.
    pub timestamp_ns: u64,
}

/// The capture socket.
pub struct PacketSocket {
    fd: OwnedFd,
    loopback: i32,
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn setsockopt<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    check(unsafe {
        libc::setsockopt(fd, level, name, (value as *const T).cast(), mem::size_of::<T>() as libc::socklen_t)
    })
}

/// Current wall-clock time in nanoseconds since the epoch (0 if the clock is before it).
fn wall_clock_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

/// The `SCM_TIMESTAMPNS` control message of a received packet, as nanoseconds since the epoch.
fn kernel_timestamp_ns(msg: &libc::msghdr) -> Option<u64> {
    // SAFETY: `msg` was filled in by a successful `recvmsg` whose control buffer is still alive,
    // so the `CMSG_*` walk stays inside it; `CMSG_DATA` may be unaligned, hence `read_unaligned`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(msg);
        while !cmsg.is_null() {
            let c = &*cmsg;
            if c.cmsg_level == libc::SOL_SOCKET
                && c.cmsg_type == libc::SCM_TIMESTAMPNS
                && c.cmsg_len as usize >= libc::CMSG_LEN(mem::size_of::<libc::timespec>() as u32) as usize
            {
                let ts = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::timespec>());
                return Some((ts.tv_sec as u64).saturating_mul(1_000_000_000).saturating_add(ts.tv_nsec as u64));
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    None
}

impl PacketSocket {
    /// Opens, filters, locks and binds the capture socket. Needs `CAP_NET_RAW`.
    pub fn open() -> io::Result<Self> {
        // Protocol 0: nothing is delivered until bind, so no unfiltered packet can be queued.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `socket` returned a valid descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut program = dns_filter();
        let prog = libc::sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog)?;
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_LOCK_FILTER, &1 as &libc::c_int)?;
        // Receive time is taken by the kernel when the packet arrives, so batching in
        // userspace does not distort latencies.
        setsockopt(raw, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, &1 as &libc::c_int)?;
        // Best effort: a smaller buffer only means more drops under load, which are reported.
        let _ = setsockopt(raw, libc::SOL_SOCKET, libc::SO_RCVBUF, &RCVBUF_BYTES);

        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        check(unsafe {
            libc::bind(raw, (&addr as *const libc::sockaddr_ll).cast(), mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t)
        })?;

        let lo = CString::new("lo").expect("no NUL in literal");
        let loopback = unsafe { libc::if_nametoindex(lo.as_ptr()) } as i32;
        Ok(Self { fd, loopback })
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Reads the next captured packet into `buf` without blocking; `Ok(None)` when none is
    /// pending. Loopback traffic is delivered twice by the kernel (once as outgoing, once as
    /// incoming); only the incoming copy is returned.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Captured>> {
        loop {
            let mut from: libc::sockaddr_ll = unsafe { mem::zeroed() };
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: buf.len() };
            // u64 elements keep the control buffer aligned for `cmsghdr`.
            let mut control = [0u64; CONTROL_BYTES / 8];
            let mut msg: libc::msghdr = unsafe { mem::zeroed() };
            msg.msg_name = (&mut from as *mut libc::sockaddr_ll).cast();
            msg.msg_namelen = mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = CONTROL_BYTES as _;
            let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock => return Ok(None),
                    io::ErrorKind::Interrupted => continue,
                    _ => return Err(err),
                }
            }
            if from.sll_pkttype == libc::PACKET_OUTGOING && from.sll_ifindex == self.loopback {
                continue;
            }
            let timestamp_ns = kernel_timestamp_ns(&msg).unwrap_or_else(wall_clock_ns);
            return Ok(Some(Captured { len: (n as usize).min(buf.len()), ifindex: from.sll_ifindex, timestamp_ns }));
        }
    }

    /// Packets the kernel dropped because this process did not read fast enough since the last
    /// call (the kernel resets the counter on read).
    pub fn take_drops(&self) -> io::Result<u32> {
        let mut stats = libc::tpacket_stats { tp_packets: 0, tp_drops: 0 };
        let mut len = mem::size_of::<libc::tpacket_stats>() as libc::socklen_t;
        check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                (&mut stats as *mut libc::tpacket_stats).cast(),
                &mut len,
            )
        })?;
        Ok(stats.tp_drops)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::fixtures::{v4_packet, v6_packet};
    use std::net::SocketAddr;

    /// Interpreter for the handful of classic BPF opcodes the filter uses, so the program is
    /// checked against packet fixtures without a privileged socket.
    fn run(prog: &[libc::sock_filter], pkt: &[u8]) -> u32 {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let byte = |off: usize| pkt.get(off).copied();
        loop {
            let i = &prog[pc];
            pc += 1;
            match i.code {
                LD_B_ABS => match byte(i.k as usize) { Some(b) => a = u32::from(b), None => return 0 },
                LD_H_ABS | LD_H_IND => {
                    let off = i.k as usize + if i.code == LD_H_IND { x as usize } else { 0 };
                    match (byte(off), byte(off + 1)) {
                        (Some(h), Some(l)) => a = u32::from(u16::from_be_bytes([h, l])),
                        _ => return 0,
                    }
                }
                LDX_B_MSH => match byte(i.k as usize) { Some(b) => x = u32::from(b & 0x0f) * 4, None => return 0 },
                ALU_RSH_K => a >>= i.k,
                JMP_JEQ_K => pc += usize::from(if a == i.k { i.jt } else { i.jf }),
                JMP_JSET_K => pc += usize::from(if a & i.k != 0 { i.jt } else { i.jf }),
                RET_K => return i.k,
                other => panic!("opcode {other:#x} not supported by the test interpreter"),
            }
        }
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_filter_accepts_dns_over_udp_in_both_directions_and_families() {
        let prog = dns_filter();
        let q4 = v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"q", 5, 0, 17);
        let r4 = v4_packet(sa("10.0.0.1:53"), sa("10.0.0.2:40000"), b"r", 5, 0, 17);
        let opt4 = v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"q", 8, 0, 17); // IP options
        let q6 = v6_packet(sa("[fd00::2]:40000"), sa("[fd00::1]:53"), b"q", 17);
        let r6 = v6_packet(sa("[fd00::1]:53"), sa("[fd00::2]:40000"), b"r", 17);
        for (name, pkt) in [("q4", &q4), ("r4", &r4), ("opt4", &opt4), ("q6", &q6), ("r6", &r6)] {
            assert_eq!(run(&prog, pkt), SNAPLEN, "{name} must be accepted");
        }
    }

    #[test]
    fn test_filter_drops_everything_else() {
        let prog = dns_filter();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("udp other port", v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:5353"), b"x", 5, 0, 17)),
            ("tcp 53", v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"x", 5, 0, 6)),
            ("v4 fragment", v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"x", 5, 0x2000, 17)),
            ("v4 later fragment", v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"x", 5, 0x00b9, 17)),
            ("v6 other port", v6_packet(sa("[fd00::2]:40000"), sa("[fd00::1]:853"), b"x", 17)),
            ("v6 tcp", v6_packet(sa("[fd00::2]:40000"), sa("[fd00::1]:53"), b"x", 6)),
            ("v6 extension header", v6_packet(sa("[fd00::2]:40000"), sa("[fd00::1]:53"), b"x", 0)),
            ("unknown ip version", vec![0x10; 60]),
            ("empty", vec![]),
            ("truncated v4", v4_packet(sa("10.0.0.2:40000"), sa("10.0.0.1:53"), b"x", 5, 0, 17)[..21].to_vec()),
        ];
        for (name, pkt) in cases {
            assert_eq!(run(&prog, &pkt), 0, "{name} must be dropped");
        }
    }

    #[test]
    fn test_filter_jump_targets_stay_inside_the_program() {
        let prog = dns_filter();
        for (pc, i) in prog.iter().enumerate() {
            if i.code == JMP_JEQ_K || i.code == JMP_JSET_K {
                assert!(pc + 1 + usize::from(i.jt) < prog.len(), "jt at {pc}");
                assert!(pc + 1 + usize::from(i.jf) < prog.len(), "jf at {pc}");
            }
        }
        assert_eq!(prog.last().map(|i| (i.code, i.k)), Some((RET_K, 0)), "program must end in drop");
    }
}
