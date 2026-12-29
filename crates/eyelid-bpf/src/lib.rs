//! Kernel eBPF probes for process and socket lifecycle tracking.
//!
//! This crate contains compiled BPF ELF bytecodes compiled from C probes targeting
//! Linux kernel tracepoints (`sched:sched_process_exec`, `sched:sched_process_exit`,
//! `sock:inet_sock_set_state`, and the optional `fib:fib_table_lookup` / `fib6:fib6_table_lookup`).
//!
//! The programs are attached through BPF links and pinned under [`PIN_DIR`], so they keep
//! recording into the ring buffer while no process holds them: `eyelid-init` attaches them before
//! the real init runs, and [`Taps::open`] adopts the pinned set (or loads and pins a new one).

/// Pre-compiled eBPF ELF bytecode for process execution and exit tracing.
pub const PROCESS_BPF_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/process.bpf.o"));

/// Pre-compiled eBPF ELF bytecode for network socket state transition tracing.
pub const SOCKET_BPF_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/socket.bpf.o"));

pub(crate) mod btf;
pub(crate) mod decode;
pub(crate) mod elf;
pub(crate) mod pin;
pub(crate) mod ringbuf;
pub(crate) mod seed;
pub(crate) mod sys;

pub use decode::{decode_event, decode_exit_status};
pub use pin::{bpffs_mounted, BPF_FS_DIR, PIN_DIR};
pub use seed::SeedStats;

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use pin::Meta;

/// Ring buffer size in bytes (must equal RINGBUF_BYTES in bpf/vmlinux_defs.h).
const RINGBUF_BYTES: u32 = 8 * 1024 * 1024;

/// Size of `struct task_offsets_t` in `bpf/vmlinux_defs.h`.
const TASK_OFFSETS_SIZE: u32 = 40;

/// Offsets the exec probe needs to tell whether the new executable is unlinked, in the order of
/// `task_offsets_t` from `mm`: `task_struct.mm`, `mm_struct.exe_file`, `file.f_inode`,
/// `file.f_path.dentry`, `inode.i_nlink`, `dentry.d_name.name`.
fn exe_link_offsets(btf: &btf::Btf) -> io::Result<[u32; 6]> {
    // The link count is a member of an anonymous union, named `__i_nlink` on current kernels
    // and `i_nlink` on older ones.
    let nlink = btf
        .offset("inode", "__i_nlink")
        .or_else(|_| btf.offset("inode", "i_nlink"))?;
    Ok([
        btf.offset("task_struct", "mm")?,
        btf.offset("mm_struct", "exe_file")?,
        btf.offset("file", "f_inode")?,
        btf.offset("file", "f_path.dentry")?,
        nlink,
        btf.offset("dentry", "d_name.name")?,
    ])
}

fn create_map(
    name: &str,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> io::Result<OwnedFd> {
    sys::bpf_map_create(&sys::MapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags: 0,
    })
    .map_err(sys::context(format_args!("create {name} map")))
}

fn clock_ns(clock: libc::clockid_t) -> io::Result<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out-pointer.
    if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((ts.tv_sec as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(ts.tv_nsec as u64))
}

/// `CLOCK_REALTIME - CLOCK_BOOTTIME` in nanoseconds: added to a probe timestamp
/// (`bpf_ktime_get_boot_ns`) it yields wall-clock epoch time. Unlike `CLOCK_MONOTONIC`,
/// `CLOCK_BOOTTIME` keeps counting while the host is suspended, so the offset does not drift
/// across suspend.
pub fn realtime_boot_offset_ns() -> io::Result<u64> {
    Ok(clock_ns(libc::CLOCK_REALTIME)?.wrapping_sub(clock_ns(libc::CLOCK_BOOTTIME)?))
}

/// Identifies the record layout and program set of this build (FNV-1a over both objects and the
/// ring buffer size). Pinned taps are adopted only when it matches.
fn abi_hash() -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in PROCESS_BPF_ELF
        .iter()
        .chain(SOCKET_BPF_ELF)
        .chain(&RINGBUF_BYTES.to_le_bytes())
    {
        h ^= u64::from(*byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// How the taps came to be attached.
#[derive(Debug)]
pub enum Origin {
    /// Opened from the pinned set: attached earlier by `eyelid-init` or a previous daemon.
    Adopted,
    /// Loaded and attached by this process.
    Loaded {
        /// Owners of sockets that already existed, seeded from `/proc`.
        seed: Result<SeedStats, String>,
        /// Whether the set was pinned (and so keeps running after this process exits).
        pinned: Result<(), String>,
        /// Whether the probe can flag unlinked executables; the kernel BTF lacks a field it
        /// reads if not (the flag then stays clear).
        exe_link: Result<(), String>,
        /// Why a pinned set was found unusable and discarded first, if one was.
        discarded: Option<String>,
    },
}

/// Result of [`Taps::pin_detached`].
#[derive(Debug)]
pub enum PinOutcome {
    /// A usable set was already pinned; nothing was loaded.
    AlreadyPinned,
    /// A new set was loaded, attached and pinned.
    Pinned {
        seed: Result<SeedStats, String>,
        fib_attached: bool,
        /// As [`Origin::Loaded`]'s `exe_link`.
        exe_link: Result<(), String>,
        /// Why a pinned set was found unusable and discarded first, if one was.
        discarded: Option<String>,
    },
}

/// A freshly loaded and attached tap set.
struct Loaded {
    ringbuf: OwnedFd,
    drops: OwnedFd,
    meta: OwnedFd,
    /// One link per attached program, when the kernel supports perf-event links (5.15+).
    links: Vec<(String, OwnedFd)>,
    /// Everything else that keeps the set alive while it is not pinned.
    held: Vec<OwnedFd>,
    /// False when some program had to be attached without a link (it cannot be pinned).
    linked: bool,
    attached_at_boot_ns: u64,
    fib_attached: bool,
    seed: Result<SeedStats, String>,
    exe_link: Result<(), String>,
}

impl Loaded {
    fn pin(&self) -> io::Result<()> {
        if !self.linked {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the kernel cannot attach tracepoint programs through BPF links (needs Linux 5.15+)",
            ));
        }
        pin::pin(&pin::Pinnable {
            ringbuf: &self.ringbuf,
            drops: &self.drops,
            meta: &self.meta,
            links: &self.links,
        })
    }
}

/// Creates the maps, fills task offsets from /sys/kernel/btf/vmlinux, loads and attaches the
/// programs, and seeds pre-existing socket owners from /proc.
fn load(abi: u64) -> io::Result<Loaded> {
    // Taken before the first attach: every process started after this is in the ring buffer.
    let attached_at_boot_ns = clock_ns(libc::CLOCK_BOOTTIME)?;

    let ringbuf_fd = create_map("ringbuf", sys::BPF_MAP_TYPE_RINGBUF, 0, 0, RINGBUF_BYTES)?;
    let drops_fd = create_map("drops", sys::BPF_MAP_TYPE_ARRAY, 4, 8, 1)?;
    let meta_fd = create_map("meta", sys::BPF_MAP_TYPE_ARRAY, 4, pin::META_VALUE_SIZE, 1)?;
    let task_offsets_fd = create_map(
        "task_offsets",
        sys::BPF_MAP_TYPE_ARRAY,
        4,
        TASK_OFFSETS_SIZE,
        1,
    )?;
    let sk_pids_fd = create_map("sk_pids", sys::BPF_MAP_TYPE_HASH, 8, 4, 65536)?;
    let listen_pids_fd = create_map("listen_pids", sys::BPF_MAP_TYPE_HASH, 4, 4, 4096)?;
    let seed_pids_fd = create_map("seed_pids", sys::BPF_MAP_TYPE_HASH, 40, 4, 65536)?;

    Meta {
        abi,
        attached_at_boot_ns,
        reported_drops: 0,
    }
    .write(&meta_fd)
    .map_err(sys::context("init meta map"))?;

    let vmlinux_btf = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(sys::context("read /sys/kernel/btf/vmlinux"))?;

    let btf = btf::Btf::parse(&vmlinux_btf).map_err(sys::context("parse vmlinux BTF"))?;
    let real_parent = btf
        .offset("task_struct", "real_parent")
        .map_err(sys::context("lookup task_struct.real_parent"))?;
    let tgid = btf
        .offset("task_struct", "tgid")
        .map_err(sys::context("lookup task_struct.tgid"))?;
    let exit_code = btf
        .offset("task_struct", "exit_code")
        .map_err(sys::context("lookup task_struct.exit_code"))?;
    let exe_link = exe_link_offsets(&btf).map_err(|e| e.to_string());

    let mut offsets_val = [0u8; TASK_OFFSETS_SIZE as usize];
    let mut put = |index: usize, value: u32| {
        offsets_val[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(0, real_parent);
    put(1, tgid);
    put(2, exit_code);
    if let Ok(o) = &exe_link {
        put(3, 1);
        for (i, v) in o.iter().enumerate() {
            put(4 + i, *v);
        }
    }

    let key = 0u32;
    sys::bpf_map_update_elem(
        task_offsets_fd.as_raw_fd(),
        &key as *const u32 as *const u8,
        offsets_val.as_ptr(),
        sys::BPF_ANY,
    )
    .map_err(sys::context("init task_offsets map"))?;

    let mut proc_obj =
        elf::parse_object(PROCESS_BPF_ELF).map_err(sys::context("parse process BPF ELF"))?;
    let mut sock_obj =
        elf::parse_object(SOCKET_BPF_ELF).map_err(sys::context("parse socket BPF ELF"))?;

    let mut links = Vec::new();
    let mut held = Vec::new();
    let mut linked = true;
    let mut fib_attached = false;

    for obj in [&mut proc_obj, &mut sock_obj] {
        for prog in &mut obj.programs {
            for &(off, ref sym) in &prog.map_relocs {
                let map_fd = match sym.as_str() {
                    "ringbuf" => ringbuf_fd.as_raw_fd(),
                    "drops" => drops_fd.as_raw_fd(),
                    "task_offsets" => task_offsets_fd.as_raw_fd(),
                    "sk_pids" => sk_pids_fd.as_raw_fd(),
                    "listen_pids" => listen_pids_fd.as_raw_fd(),
                    "seed_pids" => seed_pids_fd.as_raw_fd(),
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("unknown map relocation symbol: {sym}"),
                        ));
                    }
                };
                elf::patch_map_reloc(&mut prog.insns, off, map_fd)
                    .map_err(sys::context(format_args!("patch map reloc for {sym}")))?;
            }

            let parts: Vec<&str> = prog.section.split('/').collect();
            if parts.len() != 3 || parts[0] != "tracepoint" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid tracepoint section name: {}", prog.section),
                ));
            }
            let category = parts[1];
            let name = parts[2];
            let is_optional = category == "fib" || category == "fib6";
            // An optional program that fails at any step is skipped; a required one is fatal.
            let fail = |what: &str, e: io::Error| -> io::Result<()> {
                if is_optional {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        e.kind(),
                        format!("{what} {}: {e}", prog.section),
                    ))
                }
            };

            let prog_fd = match sys::bpf_prog_load(
                sys::BPF_PROG_TYPE_TRACEPOINT,
                &prog.insns,
                &obj.license,
            ) {
                Ok(fd) => fd,
                Err(e) => {
                    fail("load program", e)?;
                    continue;
                }
            };
            let perf_fd = match sys::read_tracepoint_id(category, name)
                .and_then(sys::perf_event_open_tracepoint)
            {
                Ok(fd) => fd,
                Err(e) => {
                    fail("open perf event for", e)?;
                    continue;
                }
            };
            match sys::bpf_link_create_perf(prog_fd.as_raw_fd(), perf_fd.as_raw_fd()) {
                // The link holds the program and the perf event.
                Ok(link) => links.push((name.to_string(), link)),
                Err(_) => {
                    if let Err(e) =
                        sys::perf_event_attach_bpf(perf_fd.as_raw_fd(), prog_fd.as_raw_fd())
                    {
                        fail("attach", e)?;
                        continue;
                    }
                    linked = false;
                    held.push(prog_fd);
                    held.push(perf_fd);
                }
            }
            fib_attached |= is_optional;
        }
    }

    let seed = seed::seed_socket_owners(seed_pids_fd.as_raw_fd(), listen_pids_fd.as_raw_fd())
        .map_err(|e| e.to_string());

    held.extend([task_offsets_fd, sk_pids_fd, listen_pids_fd, seed_pids_fd]);
    Ok(Loaded {
        ringbuf: ringbuf_fd,
        drops: drops_fd,
        meta: meta_fd,
        links,
        held,
        linked,
        attached_at_boot_ns,
        fib_attached,
        seed,
        exe_link: exe_link.map(drop),
    })
}

/// The attached taps, read through the ring buffer.
pub struct Taps {
    ringbuf: ringbuf::RingBuf,
    epoll_fd: OwnedFd,
    drops_fd: OwnedFd,
    meta_fd: OwnedFd,
    /// The ring buffer map, plus links and other objects that keep an unpinned set attached for
    /// as long as `Taps` lives.
    _held: Vec<OwnedFd>,
    realtime_offset_ns: u64,
    attached_at_boot_ns: u64,
    fib_attached: bool,
    origin: Origin,
}

// SAFETY: the ring buffer mappings are owned by `Taps` and only touched through `&mut self`.
unsafe impl Send for Taps {}

impl Taps {
    /// Adopts the pinned taps when they come from this build; otherwise (nothing pinned, or an
    /// unusable set, which is removed) loads, attaches and pins a new set. Needs root.
    pub fn open() -> io::Result<Taps> {
        let abi = abi_hash();
        let discarded = match pin::adopt(abi) {
            Ok(Some(a)) => {
                let held = a.links.into_iter().map(|(_, fd)| fd).collect();
                return Taps::new(
                    a.ringbuf,
                    a.drops,
                    a.meta,
                    held,
                    a.attached_at_boot_ns,
                    a.fib_attached,
                    Origin::Adopted,
                );
            }
            Ok(None) => None,
            Err(reason) => {
                pin::remove()?;
                Some(reason)
            }
        };
        let loaded = load(abi)?;
        let pinned = loaded.pin().map_err(|e| e.to_string());
        let mut held = loaded.held;
        held.extend(loaded.links.into_iter().map(|(_, fd)| fd));
        Taps::new(
            loaded.ringbuf,
            loaded.drops,
            loaded.meta,
            held,
            loaded.attached_at_boot_ns,
            loaded.fib_attached,
            Origin::Loaded {
                seed: loaded.seed,
                pinned,
                exe_link: loaded.exe_link,
                discarded,
            },
        )
    }

    /// Loads, attaches and pins a tap set, then lets go of it: it keeps recording until a
    /// reader adopts it or [`Taps::unpin`] removes it. Keeps a usable set that is already pinned.
    pub fn pin_detached() -> io::Result<PinOutcome> {
        let abi = abi_hash();
        let discarded = match pin::adopt(abi) {
            Ok(Some(_)) => return Ok(PinOutcome::AlreadyPinned),
            Ok(None) => None,
            Err(reason) => {
                pin::remove()?;
                Some(reason)
            }
        };
        let loaded = load(abi)?;
        loaded.pin()?;
        Ok(PinOutcome::Pinned {
            seed: loaded.seed,
            fib_attached: loaded.fib_attached,
            exe_link: loaded.exe_link,
            discarded,
        })
    }

    /// Removes the pinned taps. Programs stay attached only as long as some process still holds
    /// them (a running daemon). Returns whether anything was pinned.
    pub fn unpin() -> io::Result<bool> {
        pin::remove()
    }

    fn new(
        ringbuf_fd: OwnedFd,
        drops_fd: OwnedFd,
        meta_fd: OwnedFd,
        mut held: Vec<OwnedFd>,
        attached_at_boot_ns: u64,
        fib_attached: bool,
        origin: Origin,
    ) -> io::Result<Taps> {
        let ringbuf = ringbuf::RingBuf::new(ringbuf_fd.as_raw_fd(), RINGBUF_BYTES as usize)
            .map_err(sys::context("init ringbuf mmap"))?;

        // SAFETY: plain syscall; the result is checked before use.
        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `epoll_raw` is a fresh descriptor owned by nothing else.
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: ringbuf_fd.as_raw_fd() as u64,
        };
        // SAFETY: both descriptors are open and `event` is valid.
        if unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                ringbuf_fd.as_raw_fd(),
                &mut event,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        held.push(ringbuf_fd);

        Ok(Taps {
            ringbuf,
            epoll_fd,
            drops_fd,
            meta_fd,
            _held: held,
            realtime_offset_ns: realtime_boot_offset_ns()?,
            attached_at_boot_ns,
            fib_attached,
            origin,
        })
    }

    /// How the taps came to be attached.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// `CLOCK_BOOTTIME` nanoseconds at which the taps were attached: processes started later
    /// are in the ring buffer.
    pub fn attached_at_boot_ns(&self) -> u64 {
        self.attached_at_boot_ns
    }

    /// Whether a `fib`/`fib6` routing-lookup program attached. These are optional; without one
    /// no UDP client is ever attributed to a process.
    pub fn fib_attached(&self) -> bool {
        self.fib_attached
    }

    /// Events lost to a full ring buffer since the last call, across daemon restarts (the
    /// reported count is kept in the pinned `meta` map).
    pub fn take_dropped(&mut self) -> io::Result<u64> {
        let key = 0u32;
        let mut value = [0u8; 8];
        sys::bpf_map_lookup_elem(
            self.drops_fd.as_raw_fd(),
            (&key as *const u32).cast(),
            &mut value,
        )?;
        let total = u64::from_ne_bytes(value);
        let mut meta = Meta::read(&self.meta_fd)?;
        let new = total.saturating_sub(meta.reported_drops);
        if new > 0 {
            meta.reported_drops = total;
            meta.write(&self.meta_fd)?;
        }
        Ok(new)
    }

    /// epoll_wait up to `timeout_ms`, then ALWAYS drain the ring buffer, whether epoll returned 0, >0 or EINTR.
    /// Calls `on_event` once per decoded record and returns the number delivered. EINTR is not an error.
    pub fn poll<F: FnMut(eyelid_common::TelemetryRecord)>(
        &mut self,
        timeout_ms: i32,
        mut on_event: F,
    ) -> io::Result<usize> {
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        // SAFETY: `epoll_fd` is open and `event` is a valid buffer of one entry.
        let ret = unsafe { libc::epoll_wait(self.epoll_fd.as_raw_fd(), &mut event, 1, timeout_ms) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }

        // Probe timestamps are CLOCK_BOOTTIME; REALTIME - BOOTTIME only changes when the
        // wall clock is set (NTP step, settimeofday), so resample to follow such steps.
        if let Ok(offset) = realtime_boot_offset_ns() {
            self.realtime_offset_ns = offset;
        }
        let offset = self.realtime_offset_ns;
        let mut delivered = 0;
        self.ringbuf.drain(|sample| {
            if let Some(rec) = decode::decode_event(sample, offset) {
                on_event(rec);
                delivered += 1;
            }
        });
        Ok(delivered)
    }
}
