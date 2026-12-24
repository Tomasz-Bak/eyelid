//! Thin libc / syscall wrappers for BPF and perf events.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

/// BPF syscall command: create a map (BPF_MAP_CREATE).
pub(crate) const BPF_MAP_CREATE: libc::c_long = 0;
/// BPF syscall command: read an element of a map (BPF_MAP_LOOKUP_ELEM).
pub(crate) const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
/// BPF syscall command: create or update an element in a map (BPF_MAP_UPDATE_ELEM).
pub(crate) const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
/// BPF syscall command: load an eBPF program (BPF_PROG_LOAD).
pub(crate) const BPF_PROG_LOAD: libc::c_long = 5;
/// BPF syscall command: pin an object in the BPF filesystem (BPF_OBJ_PIN).
pub(crate) const BPF_OBJ_PIN: libc::c_long = 6;
/// BPF syscall command: open a pinned object (BPF_OBJ_GET).
pub(crate) const BPF_OBJ_GET: libc::c_long = 7;
/// BPF syscall command: attach a program through a link object (BPF_LINK_CREATE).
pub(crate) const BPF_LINK_CREATE: libc::c_long = 28;

/// Link attach type for a program on a perf event, including tracepoints (BPF_PERF_EVENT, Linux 5.15+).
pub(crate) const BPF_PERF_EVENT: u32 = 41;

/// BPF map type: hash table (BPF_MAP_TYPE_HASH).
pub(crate) const BPF_MAP_TYPE_HASH: u32 = 1;
/// BPF map type: array (BPF_MAP_TYPE_ARRAY).
pub(crate) const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// BPF map type: ring buffer (BPF_MAP_TYPE_RINGBUF).
pub(crate) const BPF_MAP_TYPE_RINGBUF: u32 = 27;

/// BPF program type: tracepoint (BPF_PROG_TYPE_TRACEPOINT).
pub(crate) const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;

/// BPF map update flag: create new element or update existing (BPF_ANY).
pub(crate) const BPF_ANY: u64 = 0;
/// BPF map update flag: create new element only if it does not exist (BPF_NOEXIST).
pub(crate) const BPF_NOEXIST: u64 = 1;

/// Perf event type: tracepoint (PERF_TYPE_TRACEPOINT).
pub(crate) const PERF_TYPE_TRACEPOINT: u32 = 2;
/// Perf event open flag: close-on-exec (PERF_FLAG_FD_CLOEXEC).
pub(crate) const PERF_FLAG_FD_CLOEXEC: libc::c_long = 8;
/// Perf event ioctl: attach BPF program to perf event (PERF_EVENT_IOC_SET_BPF).
pub(crate) const PERF_EVENT_IOC_SET_BPF: libc::c_ulong = 0x4004_2408;
/// Perf event ioctl: enable perf event counter (PERF_EVENT_IOC_ENABLE).
pub(crate) const PERF_EVENT_IOC_ENABLE: libc::c_ulong = 0x2400;

/// Maximum number of bytes to retain from the tail of the BPF verifier log.
pub(crate) const BPF_LOG_TAIL_BYTES: usize = 4096;

fn owned_cloexec(fd: RawFd) -> OwnedFd {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
        OwnedFd::from_raw_fd(fd)
    }
}

pub(crate) fn context(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |e| io::Error::new(e.kind(), format!("{what}: {e}"))
}
#[repr(C)]
pub(crate) struct MapCreateAttr {
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
}

#[repr(C)]
pub(crate) struct MapElemAttr {
    pub map_fd: u32,
    pub _pad: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

#[repr(C)]
pub(crate) struct ProgLoadAttr {
    pub prog_type: u32,
    pub insn_cnt: u32,
    pub insns: u64,
    pub license: u64,
    pub log_level: u32,
    pub log_size: u32,
    pub log_buf: u64,
    pub kern_version: u32,
    pub _pad: u32,
}

#[repr(C)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

#[repr(C)]
struct LinkCreateAttr {
    prog_fd: u32,
    target_fd: u32,
    attach_type: u32,
    flags: u32,
    /// `perf_event.bpf_cookie`; must be zero-filled.
    bpf_cookie: u64,
}

#[repr(C)]
pub(crate) struct PerfEventAttr {
    pub type_: u32,
    pub size: u32,
    pub config: u64,
    pub sample_period: u64,
    pub sample_type: u64,
    pub read_format: u64,
    pub flags: u64,
    pub wakeup_events: u32,
    pub bp_type: u32,
    pub config1: u64,
}

/// Issues `bpf(cmd, attr, sizeof attr)` and returns the non-negative result.
fn bpf<T>(cmd: libc::c_long, attr: &T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live, fully initialised `#[repr(C)]` attribute struct of the size passed.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *const T as libc::c_long,
            std::mem::size_of::<T>() as libc::c_long,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret)
}

pub(crate) fn bpf_map_create(attr: &MapCreateAttr) -> io::Result<OwnedFd> {
    Ok(owned_cloexec(bpf(BPF_MAP_CREATE, attr)? as RawFd))
}

pub(crate) fn bpf_map_update_elem(
    map_fd: RawFd,
    key: *const u8,
    value: *const u8,
    flags: u64,
) -> io::Result<()> {
    let attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: key as usize as u64,
        value: value as usize as u64,
        flags,
    };
    bpf(BPF_MAP_UPDATE_ELEM, &attr).map(drop)
}

/// Reads the element at `key` into `value`, which must be exactly the map's value size.
pub(crate) fn bpf_map_lookup_elem(
    map_fd: RawFd,
    key: *const u8,
    value: &mut [u8],
) -> io::Result<()> {
    let attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad: 0,
        key: key as usize as u64,
        value: value.as_mut_ptr() as usize as u64,
        flags: 0,
    };
    bpf(BPF_MAP_LOOKUP_ELEM, &attr).map(drop)
}

/// Pins the BPF object behind `fd` at `path` in a BPF filesystem.
pub(crate) fn bpf_obj_pin(fd: RawFd, path: &std::ffi::CStr) -> io::Result<()> {
    let attr = ObjAttr {
        pathname: path.as_ptr() as usize as u64,
        bpf_fd: fd as u32,
        file_flags: 0,
    };
    bpf(BPF_OBJ_PIN, &attr).map(drop)
}

/// Opens the BPF object pinned at `path`.
pub(crate) fn bpf_obj_get(path: &std::ffi::CStr) -> io::Result<OwnedFd> {
    let attr = ObjAttr {
        pathname: path.as_ptr() as usize as u64,
        bpf_fd: 0,
        file_flags: 0,
    };
    Ok(owned_cloexec(bpf(BPF_OBJ_GET, &attr)? as RawFd))
}

/// Attaches `prog_fd` to the tracepoint perf event `perf_fd` through a link. The link holds the
/// perf event, so the attachment outlives `perf_fd` and, once pinned, the calling process.
pub(crate) fn bpf_link_create_perf(prog_fd: RawFd, perf_fd: RawFd) -> io::Result<OwnedFd> {
    let attr = LinkCreateAttr {
        prog_fd: prog_fd as u32,
        target_fd: perf_fd as u32,
        attach_type: BPF_PERF_EVENT,
        flags: 0,
        bpf_cookie: 0,
    };
    Ok(owned_cloexec(bpf(BPF_LINK_CREATE, &attr)? as RawFd))
}

pub(crate) fn bpf_prog_load(prog_type: u32, insns: &[u8], license: &[u8]) -> io::Result<OwnedFd> {
    if !insns.len().is_multiple_of(8) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bpf instructions length must be a multiple of 8",
        ));
    }
    let insn_cnt = (insns.len() / 8) as u32;

    let attr = ProgLoadAttr {
        prog_type,
        insn_cnt,
        insns: insns.as_ptr() as usize as u64,
        license: license.as_ptr() as usize as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        _pad: 0,
    };
    if let Ok(fd) = bpf(BPF_PROG_LOAD, &attr) {
        return Ok(owned_cloexec(fd as RawFd));
    }

    // On failure, retry with log_level 1 and a 1 MiB buffer
    let mut log_buf = vec![0u8; 1024 * 1024];
    let retry_attr = ProgLoadAttr {
        prog_type,
        insn_cnt,
        insns: insns.as_ptr() as usize as u64,
        license: license.as_ptr() as usize as u64,
        log_level: 1,
        log_size: log_buf.len() as u32,
        log_buf: log_buf.as_mut_ptr() as usize as u64,
        kern_version: 0,
        _pad: 0,
    };

    let err = match bpf(BPF_PROG_LOAD, &retry_attr) {
        Ok(fd) => return Ok(owned_cloexec(fd as RawFd)),
        Err(err) => err,
    };
    let nul_pos = log_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(log_buf.len());
    let valid_log = &log_buf[..nul_pos];
    let start = if valid_log.len() > BPF_LOG_TAIL_BYTES {
        valid_log.len() - BPF_LOG_TAIL_BYTES
    } else {
        0
    };
    let log_str = String::from_utf8_lossy(&valid_log[start..]);
    Err(io::Error::new(
        err.kind(),
        format!("{err}; verifier log: {log_str}"),
    ))
}

pub(crate) fn perf_event_open_tracepoint(tp_id: u64) -> io::Result<OwnedFd> {
    let attr = PerfEventAttr {
        type_: PERF_TYPE_TRACEPOINT,
        size: std::mem::size_of::<PerfEventAttr>() as u32,
        config: tp_id,
        sample_period: 1,
        sample_type: 0,
        read_format: 0,
        flags: 0,
        wakeup_events: 1,
        bp_type: 0,
        config1: 0,
    };
    let ret = unsafe {
        libc::syscall(
            libc::SYS_perf_event_open,
            &attr as *const _ as libc::c_long,
            -1 as libc::c_long, // pid
            0 as libc::c_long,  // cpu
            -1 as libc::c_long, // group_fd
            PERF_FLAG_FD_CLOEXEC,
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
}

pub(crate) fn perf_event_attach_bpf(perf_fd: RawFd, prog_fd: RawFd) -> io::Result<()> {
    let ret1 = unsafe { libc::ioctl(perf_fd, PERF_EVENT_IOC_SET_BPF, prog_fd as libc::c_long) };
    if ret1 < 0 {
        return Err(io::Error::last_os_error());
    }
    let ret2 = unsafe { libc::ioctl(perf_fd, PERF_EVENT_IOC_ENABLE, 0 as libc::c_long) };
    if ret2 < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn read_tracepoint_id(category: &str, name: &str) -> io::Result<u64> {
    let path1 = format!("/sys/kernel/tracing/events/{category}/{name}/id");
    let content = match std::fs::read_to_string(&path1) {
        Ok(s) => s,
        Err(_) => {
            let path2 = format!("/sys/kernel/debug/tracing/events/{category}/{name}/id");
            std::fs::read_to_string(&path2).map_err(context(format_args!(
                "read tracepoint id for {category}/{name}"
            )))?
        }
    };
    content.trim().parse::<u64>().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parse tracepoint id: {e}"),
        )
    })
}
