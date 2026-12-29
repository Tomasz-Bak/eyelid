//! `eyelid-init`: attaches the eyelid eBPF taps as early as the system allows.
//!
//! Booted with `init=/usr/local/sbin/eyelid-init`, it runs as PID 1 right after the root
//! filesystem is mounted (after the initramfs, if any): it mounts what the loader needs
//! (`/proc`, `/sys`, tracefs, the BPF filesystem) when they are missing, attaches and pins the
//! taps under `/sys/fs/bpf/eyelid` from a child process, and then execs the real init with the
//! same arguments. From then on every exec, exit and socket change is recorded into the kernel
//! ring buffer until `eyelidd` starts and adopts the pinned taps.
//!
//! It fails open: whatever goes wrong while loading (including a crash of the child, or a load
//! hanging past [`LOAD_TIMEOUT`]) is logged to the kernel log and the real init still runs.
//! The real init is `/sbin/init`, or the `eyelid_real_init=<path>` kernel parameter.
//!
//! Outside PID 1 it is a maintenance tool: `--load` attaches and pins the taps now, `--unload`
//! removes the pinned taps.

use std::ffi::CString;
use std::io::Write;
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant};

use eyelid_bpf::{PinOutcome, Taps};

/// Kernel parameter (passed to PID 1 as an environment variable) naming the real init.
const REAL_INIT_ENV: &str = "eyelid_real_init";
/// Inits tried in order after the configured one (or first, without one), as the kernel does.
const FALLBACK_INITS: [&str; 4] = ["/sbin/init", "/etc/init", "/bin/init", "/bin/sh"];
/// How long PID 1 waits for the loader child before killing it and booting anyway.
const LOAD_TIMEOUT: Duration = Duration::from_secs(10);

const USAGE: &str = "\
Usage: eyelid-init [--load | --unload]
  As PID 1 (kernel parameter init=/path/to/eyelid-init): attach and pin the eyelid eBPF taps,
  then exec the real init (/sbin/init, or the eyelid_real_init=<path> kernel parameter).
  --load      attach and pin the taps now (root); keeps a usable pinned set
  --unload    remove the pinned taps (root); a running eyelidd keeps its own until it exits
  -h, --help / -V, --version";

fn main() {
    // SAFETY: getpid has no preconditions.
    if unsafe { libc::getpid() } == 1 {
        boot();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--load"] => match Taps::pin_detached() {
            Ok(outcome) => {
                println!("eyelid-init: {}", describe(&outcome));
                0
            }
            Err(err) => {
                eprintln!("eyelid-init: cannot load the taps: {err}");
                1
            }
        },
        ["--unload"] => match Taps::unpin() {
            Ok(true) => {
                println!(
                    "eyelid-init: removed the pinned taps from {}",
                    eyelid_bpf::PIN_DIR
                );
                0
            }
            Ok(false) => {
                println!("eyelid-init: nothing pinned in {}", eyelid_bpf::PIN_DIR);
                0
            }
            Err(err) => {
                eprintln!("eyelid-init: cannot remove the pinned taps: {err}");
                1
            }
        },
        ["-h" | "--help"] => {
            println!("{USAGE}");
            0
        }
        ["-V" | "--version"] => {
            println!("eyelid-init {}", env!("CARGO_PKG_VERSION"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    exit(code);
}

fn describe(outcome: &PinOutcome) -> String {
    match outcome {
        PinOutcome::AlreadyPinned => format!("taps already pinned in {}", eyelid_bpf::PIN_DIR),
        PinOutcome::Pinned {
            seed,
            fib_attached,
            exe_link,
            discarded,
        } => {
            let mut text = format!("taps attached and pinned in {}", eyelid_bpf::PIN_DIR);
            if let Some(reason) = discarded {
                text.push_str(&format!("; discarded the previous set ({reason})"));
            }
            match seed {
                Ok(s) => text.push_str(&format!("; {} pre-existing sockets attributed", s.sockets)),
                Err(err) => text.push_str(&format!("; socket attribution failed: {err}")),
            }
            if let Err(why) = exe_link {
                text.push_str(&format!("; exe link check unavailable: {why}"));
            }
            if !fib_attached {
                text.push_str("; routing-lookup taps unavailable (UDP clients stay unattributed)");
            }
            text
        }
    }
}

/// PID 1: load the taps, then become the real init. Never returns.
fn boot() -> ! {
    mount_prerequisites();
    load_in_child();
    exec_real_init()
}

/// Writes a line to the kernel log (`/dev/kmsg`), or to the console when that is unavailable.
fn log(error: bool, message: &str) {
    let level = if error { 3 } else { 6 };
    let line = format!("<{level}>eyelid-init: {message}\n");
    let written = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/kmsg")
        .and_then(|mut kmsg| kmsg.write_all(line.as_bytes()));
    if written.is_err() {
        eprintln!("eyelid-init: {message}");
    }
}

/// Mounts `fstype` at `target` unless `present`. Failures are logged; loading may still work.
fn ensure_mount(present: bool, fstype: &str, target: &str, data: Option<&str>) {
    if present {
        return;
    }
    let (Ok(source), Ok(target_c), Ok(fstype_c)) = (
        CString::new(fstype),
        CString::new(target),
        CString::new(fstype),
    ) else {
        return;
    };
    let data_c = data.and_then(|d| CString::new(d).ok());
    let data_ptr = data_c
        .as_ref()
        .map_or(std::ptr::null(), |d| d.as_ptr().cast());
    let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RELATIME;
    // SAFETY: all strings are NUL-terminated and outlive the call.
    if unsafe {
        libc::mount(
            source.as_ptr(),
            target_c.as_ptr(),
            fstype_c.as_ptr(),
            flags,
            data_ptr,
        )
    } != 0
    {
        log(
            true,
            &format!(
                "cannot mount {fstype} on {target}: {}",
                std::io::Error::last_os_error()
            ),
        );
    }
}

/// The loader reads `/proc` (socket owners), `/sys/kernel/btf/vmlinux`, tracepoint ids from
/// tracefs, and pins into the BPF filesystem. The later init scripts see these as already
/// mounted and leave them alone.
fn mount_prerequisites() {
    ensure_mount(Path::new("/proc/self").exists(), "proc", "/proc", None);
    ensure_mount(Path::new("/sys/kernel").exists(), "sysfs", "/sys", None);
    let tracefs_present = Path::new("/sys/kernel/tracing/events").exists()
        || Path::new("/sys/kernel/debug/tracing/events").exists();
    ensure_mount(tracefs_present, "tracefs", "/sys/kernel/tracing", None);
    ensure_mount(
        eyelid_bpf::bpffs_mounted(),
        "bpf",
        eyelid_bpf::BPF_FS_DIR,
        Some("mode=0700"),
    );
}

/// Loads and pins the taps in a child, so a crash or hang there cannot take PID 1 down.
fn load_in_child() {
    // SAFETY: PID 1 is single-threaded here; the child only loads and exits.
    let child = unsafe { libc::fork() };
    if child < 0 {
        log(
            true,
            &format!(
                "cannot fork the loader: {}",
                std::io::Error::last_os_error()
            ),
        );
        return;
    }
    if child == 0 {
        let code = match Taps::pin_detached() {
            Ok(outcome) => {
                log(false, &describe(&outcome));
                0
            }
            Err(err) => {
                log(
                    true,
                    &format!("cannot load the taps, booting without early monitoring: {err}"),
                );
                1
            }
        };
        // SAFETY: leaves the forked child without running PID 1's exit handlers.
        unsafe { libc::_exit(code) };
    }

    let deadline = Instant::now() + LOAD_TIMEOUT;
    loop {
        let mut status = 0;
        // SAFETY: `status` is a valid out-pointer.
        let ret = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
        if ret == child {
            if libc::WIFSIGNALED(status) {
                log(
                    true,
                    &format!("loader killed by signal {}", libc::WTERMSIG(status)),
                );
            }
            return;
        }
        if ret < 0 || Instant::now() >= deadline {
            if ret >= 0 {
                log(true, "loader timed out; booting without early monitoring");
            }
            // SAFETY: `child` is our own child; reap it after the kill.
            unsafe {
                libc::kill(child, libc::SIGKILL);
                libc::waitpid(child, &mut status, 0);
            }
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Replaces this process with the real init, passing on PID 1's arguments.
fn exec_real_init() -> ! {
    let configured = std::env::var(REAL_INIT_ENV).ok().filter(|p| !p.is_empty());
    std::env::remove_var(REAL_INIT_ENV);
    let args: Vec<CString> = std::env::args_os()
        .skip(1)
        .filter_map(|a| CString::new(a.into_encoded_bytes()).ok())
        .collect();
    for init in configured
        .as_deref()
        .into_iter()
        .chain(FALLBACK_INITS.iter().copied())
    {
        let Ok(path) = CString::new(init) else {
            continue;
        };
        let mut argv: Vec<*const libc::c_char> = vec![path.as_ptr()];
        argv.extend(args.iter().map(|a| a.as_ptr()));
        argv.push(std::ptr::null());
        // SAFETY: `path` and every argument are NUL-terminated and `argv` is NULL-terminated.
        unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
        log(
            true,
            &format!("cannot execute {init}: {}", std::io::Error::last_os_error()),
        );
    }
    log(true, "no working init found");
    exit(1)
}
