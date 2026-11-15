//! Kernel eBPF probes for process and socket lifecycle tracking.
//!
//! This crate contains compiled BPF ELF bytecodes compiled from C probes targeting
//! Linux kernel tracepoints (`sched:sched_process_exec`, `sched:sched_process_exit`,
//! and `sock:inet_sock_set_state`).

/// Pre-compiled eBPF ELF bytecode for process execution and exit tracing.
pub const PROCESS_BPF_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/process.bpf.o"));

/// Pre-compiled eBPF ELF bytecode for network socket state transition tracing.
pub const SOCKET_BPF_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/socket.bpf.o"));

pub(crate) mod sys;
pub(crate) mod elf;
pub(crate) mod btf;
pub(crate) mod ringbuf;
pub(crate) mod decode;
pub(crate) mod seed;

pub use seed::SeedStats;


/// Ring buffer size in bytes (must equal RINGBUF_BYTES in bpf/vmlinux_defs.h).
const RINGBUF_BYTES: u32 = 8 * 1024 * 1024;

fn create_map(
    name: &str,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
) -> std::io::Result<OwnedFd> {
    sys::bpf_map_create(&sys::MapCreateAttr {
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags: 0,
    })
    .map_err(sys::context(format_args!("create {name} map")))
}
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub struct Taps {
    #[allow(dead_code)]
    pub(crate) map_fds: Vec<OwnedFd>,
    #[allow(dead_code)]
    pub(crate) prog_fds: Vec<OwnedFd>,
    #[allow(dead_code)]
    pub(crate) perf_fds: Vec<OwnedFd>,
    pub(crate) ringbuf: Option<ringbuf::RingBuf>,
    pub(crate) epoll_fd: OwnedFd,
    pub(crate) realtime_offset_ns: u64,
    pub(crate) seed: Result<seed::SeedStats, String>,
    pub(crate) fib_attached: bool,
}

unsafe impl Send for Taps {}

/// `CLOCK_REALTIME - CLOCK_BOOTTIME` in nanoseconds: added to a probe timestamp
/// (`bpf_ktime_get_boot_ns`) it yields wall-clock epoch time. Unlike `CLOCK_MONOTONIC`,
/// `CLOCK_BOOTTIME` keeps counting while the host is suspended, so the offset does not drift
/// across suspend.
pub(crate) fn realtime_boot_offset_ns() -> std::io::Result<u64> {
    let now_ns = |clock: libc::clockid_t| -> std::io::Result<u64> {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(clock, &mut ts) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok((ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64))
    };
    Ok(now_ns(libc::CLOCK_REALTIME)?.wrapping_sub(now_ns(libc::CLOCK_BOOTTIME)?))
}

impl Taps {
    /// Creates maps, fills task offsets from /sys/kernel/btf/vmlinux, loads the 3 programs, attaches them,
    /// and seeds pre-existing socket owners from /proc.
    pub fn load() -> std::io::Result<Taps> {
        let realtime_offset_ns = realtime_boot_offset_ns()?;

        let ringbuf_fd = create_map(
            "ringbuf",
            sys::BPF_MAP_TYPE_RINGBUF,
            0,
            0,
            RINGBUF_BYTES,
        )?;
        let task_offsets_fd = create_map(
            "task_offsets",
            sys::BPF_MAP_TYPE_ARRAY,
            4,
            16,
            1,
        )?;
        let sk_pids_fd = create_map(
            "sk_pids",
            sys::BPF_MAP_TYPE_HASH,
            8,
            4,
            65536,
        )?;
        let listen_pids_fd = create_map(
            "listen_pids",
            sys::BPF_MAP_TYPE_HASH,
            4,
            4,
            4096,
        )?;
        let seed_pids_fd = create_map(
            "seed_pids",
            sys::BPF_MAP_TYPE_HASH,
            40,
            4,
            65536,
        )?;

        let vmlinux_btf = std::fs::read("/sys/kernel/btf/vmlinux")
            .map_err(sys::context("read /sys/kernel/btf/vmlinux"))?;

        let real_parent = btf::member_byte_offset(&vmlinux_btf, "task_struct", "real_parent")
            .map_err(sys::context("lookup task_struct.real_parent"))?;
        let tgid = btf::member_byte_offset(&vmlinux_btf, "task_struct", "tgid")
            .map_err(sys::context("lookup task_struct.tgid"))?;
        let exit_code = btf::member_byte_offset(&vmlinux_btf, "task_struct", "exit_code")
            .map_err(sys::context("lookup task_struct.exit_code"))?;

        let mut offsets_val = [0u8; 16];
        offsets_val[0..4].copy_from_slice(&real_parent.to_le_bytes());
        offsets_val[4..8].copy_from_slice(&tgid.to_le_bytes());
        offsets_val[8..12].copy_from_slice(&exit_code.to_le_bytes());
        offsets_val[12..16].copy_from_slice(&0u32.to_le_bytes());

        let key = 0u32;
        sys::bpf_map_update_elem(
            task_offsets_fd.as_raw_fd(),
            &key as *const u32 as *const u8,
            offsets_val.as_ptr(),
            sys::BPF_ANY,
        ).map_err(sys::context("init task_offsets map"))?;

        let mut proc_obj = elf::parse_object(PROCESS_BPF_ELF)
            .map_err(sys::context("parse process BPF ELF"))?;
        let mut sock_obj = elf::parse_object(SOCKET_BPF_ELF)
            .map_err(sys::context("parse socket BPF ELF"))?;

        let mut prog_fds = Vec::new();
        let mut perf_fds = Vec::new();
        let mut fib_attached = false;

        for obj in [&mut proc_obj, &mut sock_obj] {
            for prog in &mut obj.programs {
                for &(off, ref sym) in &prog.map_relocs {
                    let map_fd = match sym.as_str() {
                        "ringbuf" => ringbuf_fd.as_raw_fd(),
                        "task_offsets" => task_offsets_fd.as_raw_fd(),
                        "sk_pids" => sk_pids_fd.as_raw_fd(),
                        "listen_pids" => listen_pids_fd.as_raw_fd(),
                        "seed_pids" => seed_pids_fd.as_raw_fd(),
                        _ => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("unknown map relocation symbol: {sym}"),
                            ));
                        }
                    };
                    elf::patch_map_reloc(&mut prog.insns, off, map_fd)
                        .map_err(sys::context(format_args!("patch map reloc for {sym}")))?;
                }

                let parts: Vec<&str> = prog.section.split('/').collect();
                if parts.len() != 3 || parts[0] != "tracepoint" {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("invalid tracepoint section name: {}", prog.section),
                    ));
                }
                let category = parts[1];
                let name = parts[2];
                let is_optional = category == "fib" || category == "fib6";

                let prog_fd = match sys::bpf_prog_load(sys::BPF_PROG_TYPE_TRACEPOINT, &prog.insns, &obj.license) {
                    Ok(fd) => fd,
                    Err(_) if is_optional => continue,
                    Err(e) => {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!("load program {}: {e}", prog.section),
                        ));
                    }
                };
                let tp_id = match sys::read_tracepoint_id(category, name) {
                    Ok(id) => id,
                    Err(_) if is_optional => continue,
                    Err(e) => {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!("read tracepoint id for {}: {e}", prog.section),
                        ));
                    }
                };
                let perf_fd = match sys::perf_event_open_tracepoint(tp_id) {
                    Ok(fd) => fd,
                    Err(_) if is_optional => continue,
                    Err(e) => {
                        return Err(std::io::Error::new(
                            e.kind(),
                            format!("open perf event for {}: {e}", prog.section),
                        ));
                    }
                };
                if let Err(e) = sys::perf_event_attach_bpf(perf_fd.as_raw_fd(), prog_fd.as_raw_fd()) {
                    if is_optional {
                        continue;
                    }
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("attach {}: {e}", prog.section),
                    ));
                }

                fib_attached |= is_optional;
                prog_fds.push(prog_fd);
                perf_fds.push(perf_fd);
            }
        }

        let seed = seed::seed_socket_owners(seed_pids_fd.as_raw_fd(), listen_pids_fd.as_raw_fd())
            .map_err(|e| e.to_string());

        let ringbuf = ringbuf::RingBuf::new(ringbuf_fd.as_raw_fd(), RINGBUF_BYTES as usize)
            .map_err(sys::context("init ringbuf mmap"))?;

        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };

        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: ringbuf_fd.as_raw_fd() as u64,
        };
        let ctl_ret = unsafe {
            libc::epoll_ctl(
                epoll_fd.as_raw_fd(),
                libc::EPOLL_CTL_ADD,
                ringbuf_fd.as_raw_fd(),
                &mut event,
            )
        };
        if ctl_ret < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let map_fds = vec![ringbuf_fd, task_offsets_fd, sk_pids_fd, listen_pids_fd, seed_pids_fd];
        Ok(Taps {
            map_fds,
            prog_fds,
            perf_fds,
            ringbuf: Some(ringbuf),
            epoll_fd,
            realtime_offset_ns,
            seed,
            fib_attached,
        })
    }

    /// Whether a `fib`/`fib6` routing-lookup program attached. These are optional; without one
    /// no UDP client is ever attributed to a process.
    pub fn fib_attached(&self) -> bool {
        self.fib_attached
    }

    pub fn seed_result(&self) -> Result<SeedStats, &str> {
        self.seed.as_ref().copied().map_err(String::as_str)
    }

    /// epoll_wait up to `timeout_ms`, then ALWAYS drain the ring buffer, whether epoll returned 0, >0 or EINTR.
    /// Calls `on_event` once per decoded record and returns the number delivered. EINTR is not an error.
    pub fn poll<F: FnMut(eyelid_common::TelemetryRecord)>(&mut self, timeout_ms: i32, mut on_event: F) -> std::io::Result<usize> {
        let mut event = libc::epoll_event { events: 0, u64: 0 };
        let ret = unsafe {
            libc::epoll_wait(
                self.epoll_fd.as_raw_fd(),
                &mut event,
                1,
                timeout_ms,
            )
        };
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                return Err(err);
            }
        }

        let mut delivered = 0;
        if let Some(rb) = &mut self.ringbuf {
            // Probe timestamps are CLOCK_BOOTTIME; REALTIME - BOOTTIME only changes when the
            // wall clock is set (NTP step, settimeofday), so resample to follow such steps.
            if let Ok(offset) = realtime_boot_offset_ns() {
                self.realtime_offset_ns = offset;
            }
            let offset = self.realtime_offset_ns;
            rb.drain(|sample| {
                if let Some(rec) = decode::decode_event(sample, offset) {
                    on_event(rec);
                    delivered += 1;
                }
            });
        }

        Ok(delivered)
    }
}

pub use decode::{decode_event, decode_exit_status};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    static TEST_SIGNAL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Sigusr1Reset;
    impl Drop for Sigusr1Reset {
        fn drop(&mut self) {
            unsafe {
                let mut dfl_sa: libc::sigaction = std::mem::zeroed();
                dfl_sa.sa_sigaction = libc::SIG_DFL;
                libc::sigemptyset(&mut dfl_sa.sa_mask);
                libc::sigaction(libc::SIGUSR1, &dfl_sa, std::ptr::null_mut());
            }
        }
    }

    extern "C" fn sigusr1_handler(_: libc::c_int) {}

    #[test]
    fn test_poll_absorbs_eintr() {
        let _lock = TEST_SIGNAL_LOCK.lock().unwrap();
        let _reset = Sigusr1Reset;

        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(epoll_raw >= 0, "epoll_create1 failed");
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };

        let mut taps = Taps {
            map_fds: vec![],
            prog_fds: vec![],
            perf_fds: vec![],
            ringbuf: None,
            epoll_fd,
            realtime_offset_ns: 0,
            seed: Err(String::new()),
            fib_attached: false,
        };

        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = sigusr1_handler as *const () as usize;
        sa.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
            assert_eq!(libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut()), 0);
        }

        let main_thread = unsafe { libc::pthread_self() };
        let done = Arc::new(AtomicBool::new(false));
        let done_clone = done.clone();

        let helper = std::thread::spawn(move || {
            while !done_clone.load(Ordering::Relaxed) {
                unsafe {
                    libc::pthread_kill(main_thread, libc::SIGUSR1);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });

        let start = Instant::now();
        let res = taps.poll(5000, |_| {});
        let elapsed = start.elapsed();

        done.store(true, Ordering::Relaxed);
        helper.join().expect("join helper thread");

        assert_eq!(res.expect("poll should absorb EINTR and succeed"), 0);
        assert!(
            elapsed < Duration::from_secs(2),
            "poll took too long ({:?}), EINTR did not interrupt epoll",
            elapsed
        );
    }

    #[test]
    fn test_poll_propagates_non_eintr_errors() {
        let mut fds = [0; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe2 failed"
        );
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        let mut taps = Taps {
            map_fds: vec![],
            prog_fds: vec![],
            perf_fds: vec![],
            ringbuf: None,
            epoll_fd,
            realtime_offset_ns: 0,
            seed: Err(String::new()),
            fib_attached: false,
        };

        let res = taps.poll(0, |_| {});
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::EINVAL));

        drop(write_fd);
    }

    #[test]
    fn test_seed_result_accessor() {
        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(epoll_raw >= 0, "epoll_create1 failed");
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };

        let mut taps = Taps {
            map_fds: vec![],
            prog_fds: vec![],
            perf_fds: vec![],
            ringbuf: None,
            epoll_fd,
            realtime_offset_ns: 0,
            seed: Err("seed failure".to_string()),
            fib_attached: false,
        };
        assert_eq!(taps.seed_result(), Err("seed failure"));

        taps.seed = Ok(SeedStats {
            sockets: 84,
            listeners: 42,
        });
        assert_eq!(
            taps.seed_result(),
            Ok(SeedStats {
                sockets: 84,
                listeners: 42,
            })
        );
    }

    #[test]
    fn test_poll_timeout_returns_ok_zero() {
        let epoll_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        assert!(epoll_raw >= 0, "epoll_create1 failed");
        let epoll_fd = unsafe { OwnedFd::from_raw_fd(epoll_raw) };

        let mut taps = Taps {
            map_fds: vec![],
            prog_fds: vec![],
            perf_fds: vec![],
            ringbuf: None,
            epoll_fd,
            realtime_offset_ns: 0,
            seed: Err(String::new()),
            fib_attached: false,
        };

        let res = taps.poll(0, |_| {});
        assert_eq!(res.expect("poll timeout should return Ok(0)"), 0);
    }

    #[test]
    fn test_realtime_boot_offset_converts_boottime_to_wall_clock() {
        let boot_ns = || {
            let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
            assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) }, 0);
            (ts.tv_sec as u64) * 1_000_000_000 + ts.tv_nsec as u64
        };
        let before = eyelid_common::util::now_epoch_ns();
        let converted = boot_ns().wrapping_add(realtime_boot_offset_ns().unwrap());
        let after = eyelid_common::util::now_epoch_ns();
        let slack = 50_000_000; // 50 ms for scheduling between the clock reads
        assert!(converted + slack >= before && converted <= after + slack, "{converted} not in [{before}, {after}]");
    }
}

