//! Keeping the taps attached without a process: pinning them in the BPF filesystem and
//! adopting pinned ones.
//!
//! Layout under [`PIN_DIR`]: the shared `ringbuf` and `drops` maps, one `link_<tracepoint>`
//! per attached program, and `meta`, pinned last. `meta` holds the ABI hash of the build that
//! loaded the programs (so a different eyelid never decodes foreign records), the boot time the
//! taps attached, and how many drops have been reported. Without `meta` the set is incomplete.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use crate::sys;

/// Directory of the pinned taps.
pub const PIN_DIR: &str = "/sys/fs/bpf/eyelid";
/// Where the BPF filesystem is mounted.
pub const BPF_FS_DIR: &str = "/sys/fs/bpf";
/// `statfs` magic of the BPF filesystem (BPF_FS_MAGIC).
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// Tracepoints that must be attached for the taps to be usable.
pub(crate) const REQUIRED_LINKS: [&str; 3] = [
    "sched_process_exec",
    "sched_process_exit",
    "inet_sock_set_state",
];
/// Optional routing-lookup tracepoints (UDP client attribution).
pub(crate) const FIB_LINKS: [&str; 2] = ["fib_table_lookup", "fib6_table_lookup"];

/// Size of the `meta` map value: ABI hash, attach time (boot ns), reported drops.
pub(crate) const META_VALUE_SIZE: u32 = 24;

/// Contents of the `meta` map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Meta {
    pub abi: u64,
    pub attached_at_boot_ns: u64,
    pub reported_drops: u64,
}

impl Meta {
    pub(crate) fn read(meta_fd: &OwnedFd) -> io::Result<Meta> {
        let mut value = [0u8; META_VALUE_SIZE as usize];
        let key = 0u32;
        sys::bpf_map_lookup_elem(meta_fd.as_raw_fd(), (&key as *const u32).cast(), &mut value)?;
        let word =
            |i: usize| u64::from_ne_bytes(value[i * 8..i * 8 + 8].try_into().unwrap_or_default());
        Ok(Meta {
            abi: word(0),
            attached_at_boot_ns: word(1),
            reported_drops: word(2),
        })
    }

    pub(crate) fn write(&self, meta_fd: &OwnedFd) -> io::Result<()> {
        let mut value = [0u8; META_VALUE_SIZE as usize];
        for (i, word) in [self.abi, self.attached_at_boot_ns, self.reported_drops]
            .into_iter()
            .enumerate()
        {
            value[i * 8..i * 8 + 8].copy_from_slice(&word.to_ne_bytes());
        }
        let key = 0u32;
        sys::bpf_map_update_elem(
            meta_fd.as_raw_fd(),
            (&key as *const u32).cast(),
            value.as_ptr(),
            sys::BPF_ANY,
        )
    }
}

/// File descriptors of an attached tap set, whether just loaded or adopted.
pub(crate) struct Pinnable<'a> {
    pub ringbuf: &'a OwnedFd,
    pub drops: &'a OwnedFd,
    pub meta: &'a OwnedFd,
    pub links: &'a [(String, OwnedFd)],
}

/// A tap set opened from [`PIN_DIR`].
pub(crate) struct Adopted {
    pub ringbuf: OwnedFd,
    pub drops: OwnedFd,
    pub meta: OwnedFd,
    pub links: Vec<(String, OwnedFd)>,
    pub attached_at_boot_ns: u64,
    pub fib_attached: bool,
}

fn path_of(name: &str) -> PathBuf {
    Path::new(PIN_DIR).join(name)
}

/// Pin name of a link. bpffs rejects names containing `.` (reserved for its own files).
fn link_file(tracepoint: &str) -> String {
    format!("link_{tracepoint}")
}

fn cpath(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a NUL byte"))
}

fn get(name: &str) -> io::Result<OwnedFd> {
    sys::bpf_obj_get(&cpath(&path_of(name))?)
        .map_err(sys::context(format_args!("open pinned {name}")))
}

/// Whether a BPF filesystem is mounted at [`BPF_FS_DIR`].
pub fn bpffs_mounted() -> bool {
    let Ok(path) = cpath(Path::new(BPF_FS_DIR)) else {
        return false;
    };
    // SAFETY: `path` is NUL-terminated and `st` is a valid out-pointer.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statfs(path.as_ptr(), &mut st) == 0 && st.f_type as i64 == BPF_FS_MAGIC }
}

/// Opens the pinned taps. `Ok(None)`: nothing is pinned. `Err(reason)`: something is pinned
/// but unusable (another build, or incomplete); the caller removes it and loads fresh.
pub(crate) fn adopt(abi: u64) -> Result<Option<Adopted>, String> {
    if !Path::new(PIN_DIR).exists() {
        return Ok(None);
    }
    let meta = get("meta").map_err(|e| format!("incomplete set ({e})"))?;
    let m = Meta::read(&meta).map_err(|e| format!("unreadable meta map ({e})"))?;
    if m.abi != abi {
        return Err("pinned by a different eyelid build".to_string());
    }
    let ringbuf = get("ringbuf").map_err(|e| e.to_string())?;
    let drops = get("drops").map_err(|e| e.to_string())?;
    let mut links = Vec::new();
    for name in REQUIRED_LINKS {
        let fd = get(&link_file(name)).map_err(|e| format!("required tap missing: {e}"))?;
        links.push((name.to_string(), fd));
    }
    let mut fib_attached = false;
    for name in FIB_LINKS {
        if let Ok(fd) = get(&link_file(name)) {
            links.push((name.to_string(), fd));
            fib_attached = true;
        }
    }
    Ok(Some(Adopted {
        ringbuf,
        drops,
        meta,
        links,
        attached_at_boot_ns: m.attached_at_boot_ns,
        fib_attached,
    }))
}

/// Pins a freshly attached set. On failure nothing stays pinned.
pub(crate) fn pin(set: &Pinnable<'_>) -> io::Result<()> {
    if !bpffs_mounted() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no BPF filesystem mounted at {BPF_FS_DIR}"),
        ));
    }
    let dir = cpath(Path::new(PIN_DIR))?;
    // SAFETY: `dir` is NUL-terminated.
    if unsafe { libc::mkdir(dir.as_ptr(), 0o700) } != 0 {
        return Err(sys::context(format_args!("create {PIN_DIR}"))(
            io::Error::last_os_error(),
        ));
    }
    let result = (|| {
        let mut objects: Vec<(String, &OwnedFd)> =
            vec![("ringbuf".into(), set.ringbuf), ("drops".into(), set.drops)];
        objects.extend(set.links.iter().map(|(name, fd)| (link_file(name), fd)));
        // `meta` last: its presence marks a complete set.
        objects.push(("meta".into(), set.meta));
        for (name, fd) in objects {
            sys::bpf_obj_pin(fd.as_raw_fd(), &cpath(&path_of(&name))?)
                .map_err(sys::context(format_args!("pin {name}")))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = remove();
    }
    result
}

/// Removes every pinned object and [`PIN_DIR`]. Links lose their last reference once no process
/// holds them, which detaches the programs. Returns whether anything was pinned.
pub fn remove() -> io::Result<bool> {
    let entries = match std::fs::read_dir(PIN_DIR) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(sys::context(format_args!("read {PIN_DIR}"))(e)),
    };
    for entry in entries {
        let path = entry?.path();
        std::fs::remove_file(&path)
            .map_err(sys::context(format_args!("unpin {}", path.display())))?;
    }
    std::fs::remove_dir(PIN_DIR).map_err(sys::context(format_args!("remove {PIN_DIR}")))?;
    Ok(true)
}
