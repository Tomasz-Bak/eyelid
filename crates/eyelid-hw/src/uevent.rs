//! Kernel uevents: the netlink socket and the message parser.
//!
//! The kernel multicasts every device event on `NETLINK_KOBJECT_UEVENT` group 1 as
//! `action@devpath\0KEY=VALUE\0...`. Listening needs no capability. Only datagrams whose
//! sender is the kernel (`nl_pid == 0`) are accepted: any other sender is dropped, as is the
//! `libudev` re-broadcast format (group 2 on most systems, but cheap to refuse here too).
//! Parsing is total: arbitrary bytes yield `None`, never a panic.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use eyelid_common::device::DEVICE_MAX_DEVPATH;
use eyelid_common::{DeviceAction, DeviceClass};

/// Receive buffer requested for the socket, in bytes.
const RCVBUF: libc::c_int = 1 << 20;
/// Largest datagram read at once; longer ones are dropped (kernel uevents are far smaller).
const MAX_MESSAGE: usize = 16 * 1024;
/// Devices under this prefix are virtual (loop, dm, veth, bridges, ...) and never inventoried.
pub(crate) const VIRTUAL_PREFIX: &str = "/devices/virtual/";

/// One parsed kernel uevent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uevent {
    pub action: DeviceAction,
    /// Kernel `DEVPATH`, relative to `/sys`.
    pub devpath: String,
    pub subsystem: String,
    pub devtype: Option<String>,
    pub seqnum: Option<u64>,
}

/// Whether `devpath` is a well-formed kernel device path: absolute under `/devices/`, within
/// [`DEVICE_MAX_DEVPATH`], no empty, `.` or `..` segment and no NUL.
pub(crate) fn valid_devpath(devpath: &str) -> bool {
    devpath.len() <= DEVICE_MAX_DEVPATH
        && devpath.len() > "/devices/".len()
        && devpath.starts_with("/devices/")
        && !devpath.contains('\0')
        && devpath[1..]
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
}

/// Parses one kernel uevent datagram. `None` for anything else: libudev messages, a missing
/// or unknown action, a malformed devpath, a missing `SUBSYSTEM`, non-UTF-8 header fields.
pub fn parse(msg: &[u8]) -> Option<Uevent> {
    let mut parts = msg.split(|b| *b == 0);
    let header = std::str::from_utf8(parts.next()?).ok()?;
    let (action, devpath) = header.split_once('@')?;
    let action = DeviceAction::parse(action).filter(|a| *a != DeviceAction::Rescan)?;
    if !valid_devpath(devpath) {
        return None;
    }
    let mut subsystem = None;
    let mut devtype = None;
    let mut seqnum = None;
    for kv in parts {
        let Ok(kv) = std::str::from_utf8(kv) else {
            continue;
        };
        let Some((k, v)) = kv.split_once('=') else {
            continue;
        };
        match k {
            "SUBSYSTEM" if subsystem.is_none() => subsystem = Some(v.to_string()),
            "DEVTYPE" if devtype.is_none() => devtype = Some(v.to_string()),
            "SEQNUM" if seqnum.is_none() => seqnum = v.parse().ok(),
            _ => {}
        }
    }
    let subsystem = subsystem.filter(|s| !s.is_empty())?;
    Some(Uevent {
        action,
        devpath: devpath.to_string(),
        subsystem,
        devtype: devtype.filter(|s| !s.is_empty()),
        seqnum,
    })
}

/// What an event is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// A device of an inventoried class.
    Device(DeviceClass),
    /// A USB interface; the owning device is found with `HostRoot::usb_device_of`.
    UsbInterface,
}

/// Maps an event to the inventory it affects: `usb` `usb_device`, `usb` `usb_interface`,
/// `pci`, `block` whole disks (`DEVTYPE=disk`) and `net`. Virtual devices, partitions and
/// every other subsystem give `None`.
pub fn classify(ev: &Uevent) -> Option<Target> {
    if ev.devpath.starts_with(VIRTUAL_PREFIX) {
        return None;
    }
    match (ev.subsystem.as_str(), ev.devtype.as_deref()) {
        ("usb", Some("usb_device")) => Some(Target::Device(DeviceClass::Usb)),
        ("usb", Some("usb_interface")) => Some(Target::UsbInterface),
        ("pci", _) => Some(Target::Device(DeviceClass::Pci)),
        ("block", Some("disk")) => Some(Target::Device(DeviceClass::Block)),
        ("net", _) => Some(Target::Device(DeviceClass::Net)),
        _ => None,
    }
}

/// Result of one [`UeventSocket::recv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recv {
    Event(Uevent),
    /// Nothing arrived within the timeout (or the wait was interrupted).
    Timeout,
    /// The socket buffer overflowed (`ENOBUFS`): events were lost, rescan everything.
    Overflow,
    /// A datagram was read and dropped: not from the kernel, truncated, or not a uevent.
    Ignored,
}

/// A bound kernel uevent socket.
#[derive(Debug)]
pub struct UeventSocket {
    fd: OwnedFd,
}

impl UeventSocket {
    /// Opens and binds the socket (`SOCK_CLOEXEC | SOCK_NONBLOCK`, kernel group 1) and
    /// enlarges its receive buffer to 1 MiB (`SO_RCVBUFFORCE` when allowed, else `SO_RCVBUF`).
    pub fn open() -> io::Result<Self> {
        // SAFETY: plain syscalls; the descriptor is owned immediately after creation.
        unsafe {
            let raw = libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_KOBJECT_UEVENT,
            );
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let mut addr: libc::sockaddr_nl = mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            addr.nl_groups = 1;
            let rc = libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_nl).cast(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            );
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            let size_set = |opt| {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    (&RCVBUF as *const libc::c_int).cast(),
                    mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
            };
            // A smaller buffer only raises the odds of an overflow, which is handled.
            if !size_set(libc::SO_RCVBUFFORCE) {
                size_set(libc::SO_RCVBUF);
            }
            Ok(Self { fd })
        }
    }

    /// Waits up to `timeout_ms` (negative: forever) for one datagram and parses it.
    pub fn recv(&self, timeout_ms: i32) -> io::Result<Recv> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element array for the call.
        let n = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::Interrupted {
                Ok(Recv::Timeout)
            } else {
                Err(e)
            };
        }
        if n == 0 {
            return Ok(Recv::Timeout);
        }
        let mut buf = [0u8; MAX_MESSAGE];
        // SAFETY: all pointers refer to live locals sized as declared.
        let (len, flags, from) = unsafe {
            let mut from: libc::sockaddr_nl = mem::zeroed();
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            };
            let mut hdr: libc::msghdr = mem::zeroed();
            hdr.msg_name = (&mut from as *mut libc::sockaddr_nl).cast();
            hdr.msg_namelen = mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            hdr.msg_iov = &mut iov;
            hdr.msg_iovlen = 1;
            let r = libc::recvmsg(self.fd.as_raw_fd(), &mut hdr, 0);
            if r < 0 {
                let e = io::Error::last_os_error();
                return match e.raw_os_error() {
                    Some(libc::ENOBUFS) => Ok(Recv::Overflow),
                    Some(libc::EAGAIN) | Some(libc::EINTR) => Ok(Recv::Timeout),
                    _ => Err(e),
                };
            }
            if (hdr.msg_namelen as usize) < mem::size_of::<libc::sockaddr_nl>() {
                from.nl_pid = u32::MAX;
            }
            (r as usize, hdr.msg_flags, from)
        };
        Ok(decode_datagram(
            &buf[..len.min(MAX_MESSAGE)],
            flags,
            from.nl_pid,
        ))
    }
}

/// Filters one received datagram: kernel sender only, not truncated, a valid uevent.
fn decode_datagram(msg: &[u8], flags: libc::c_int, sender_pid: u32) -> Recv {
    if sender_pid != 0 || flags & libc::MSG_TRUNC != 0 {
        return Recv::Ignored;
    }
    parse(msg).map_or(Recv::Ignored, Recv::Event)
}

#[cfg(test)]
mod tests;
