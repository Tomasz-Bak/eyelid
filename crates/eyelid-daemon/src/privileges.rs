//! Linux capability inspection and unprivileged user privilege dropping.

use std::ffi::CString;

/// Linux capability bit required to open the `AF_PACKET` DNS capture socket.
pub const CAP_NET_RAW: u8 = 13;

/// Linux capability bit required to set or clear the `chattr +a` / `+i` inode flags.
pub const CAP_LINUX_IMMUTABLE: u8 = 9;

/// Arms `PR_SET_PDEATHSIG(SIGKILL)` and reports whether the original parent `parent` is still
/// alive (`false`: it died before the signal was armed and the caller must exit).
///
/// Credential changes (`setuid` and friends) clear the death signal, so forked helpers call
/// this once at start and again after confining.
pub(crate) fn arm_parent_death(parent: libc::pid_t) -> std::io::Result<bool> {
    unsafe {
        if libc::prctl(
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL as libc::c_ulong,
            0,
            0,
            0,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        Ok(libc::getppid() == parent)
    }
}

/// Shrinks effective and permitted to `current & keep_mask` and clears the ambient set. Needs
/// no privilege; for a non-root process started with file capabilities.
pub(crate) fn reduce_capabilities(keep_mask: u64) -> std::io::Result<()> {
    let current = check_capabilities().prm;
    set_effective_permitted(current & keep_mask)?;
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    Ok(())
}

/// Returns true if the process currently has effective root privileges (EUID 0).
pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Inspection report of Linux process capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityReport {
    /// Effective capability bitmask (`CapEff`).
    pub eff: u64,
    /// Permitted capability bitmask (`CapPrm`).
    pub prm: u64,
    /// Inheritable capability bitmask (`CapInh`).
    pub inh: u64,
    /// Whether `CAP_NET_RAW` is present in effective or permitted sets.
    pub has_net_raw: bool,
}

impl CapabilityReport {
    /// Creates a report by evaluating effective, permitted, and inheritable bitmasks.
    pub fn new(eff: u64, prm: u64, inh: u64) -> Self {
        let has_cap = |bit: u8| -> bool {
            let mask = 1u64 << bit;
            ((eff & mask) != 0) || ((prm & mask) != 0)
        };

        Self {
            eff,
            prm,
            inh,
            has_net_raw: has_cap(CAP_NET_RAW),
        }
    }

    /// Returns true if CAP_NET_RAW is in the effective or permitted set, or if running as root.
    pub fn has_required(&self) -> bool {
        if is_root() {
            return true;
        }
        self.has_net_raw
    }

    /// Formats a human-readable diagnostic report for capability status.
    pub fn format_report(&self) -> String {
        let status = |has: bool| if has { "OK" } else { "MISSING" };
        format!(
            "Linux Capability Status:\n  \
             CapEff: 0x{:016x}\n  \
             CapPrm: 0x{:016x}\n  \
             CapInh: 0x{:016x}\n  \
             CAP_NET_RAW (bit 13): {}",
            self.eff,
            self.prm,
            self.inh,
            status(self.has_net_raw),
        )
    }

    /// Formats targeted remediation guidance when required capabilities are absent.
    pub fn format_remediation(&self) -> String {
        format!(
            "Error: Missing required Linux capability.\n\
             Required: CAP_NET_RAW (open the passive DNS capture socket)\n\
             Detected: CapEff=0x{:016x}, CapPrm=0x{:016x}\n\n\
             Remediation:\n  \
               1. Run as the OpenRC service (starts as root, drops privileges after setup):\n     \
                  rc-service eyelidd start\n  \
               2. Grant a file capability for direct unprivileged execution:\n     \
                  sudo setcap cap_net_raw=+ep /usr/local/bin/eyelidd\n  \
               3. Start as root with automated privilege dropping:\n     \
                  sudo /usr/local/bin/eyelidd --user eyelid --group eyelid\n  \
               4. Run without DNS observation (eBPF taps still need root):\n     \
                  /usr/local/bin/eyelidd --no-observe",
            self.eff, self.prm
        )
    }
}

/// Parses capability masks from `/proc/self/status` formatted text.
pub fn parse_capabilities_from_status(content: &str) -> CapabilityReport {
    let mask = |key: &str| {
        content
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map_or(0, |val| u64::from_str_radix(val.trim(), 16).unwrap_or(0))
    };
    let (eff, prm, inh) = (mask("CapEff:"), mask("CapPrm:"), mask("CapInh:"));
    CapabilityReport::new(eff, prm, inh)
}

/// Inspects current process Linux capabilities via `/proc/self/status`.
pub fn check_capabilities() -> CapabilityReport {
    if let Ok(content) = std::fs::read_to_string("/proc/self/status") {
        parse_capabilities_from_status(&content)
    } else {
        // Fallback for non-Linux or simulated environments
        let (eff, prm, inh) = if is_root() {
            (!0u64, !0u64, !0u64)
        } else {
            (0, 0, 0)
        };
        CapabilityReport::new(eff, prm, inh)
    }
}

/// Clears the ambient set and drops every effective and permitted capability.
///
/// For a process started with file or ambient capabilities: call it once nothing needs them
/// any more (e.g. after opening the capture socket). Needs no privilege.
pub fn drop_capabilities() -> std::io::Result<()> {
    // Ambient capabilities would otherwise survive an exec. EINVAL means the kernel has no
    // ambient set, so there is nothing to clear.
    let rc = unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        )
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    set_effective_permitted(0)
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

pub(crate) fn last_cap() -> u32 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(40)
}

/// Sets the effective and permitted capability sets to exactly `mask` (inheritable empty).
/// Raising bits that are not currently permitted fails with `EPERM`.
pub(crate) fn set_effective_permitted(mask: u64) -> std::io::Result<()> {
    let header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let lo = mask as u32;
    let hi = (mask >> 32) as u32;
    let data = [
        CapData {
            effective: lo,
            permitted: lo,
            inheritable: 0,
        },
        CapData {
            effective: hi,
            permitted: hi,
            inheritable: 0,
        },
    ];
    let rc = unsafe { libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Drops to `uid`/`gid` keeping exactly the capabilities in `keep_mask` (effective and
/// permitted; inheritable, bounding and ambient hold nothing else), sets `NO_NEW_PRIVS`, marks
/// the process non-dumpable, then verifies the outcome from `/proc/self/status`.
pub(crate) fn confine_with_caps(
    uid: libc::uid_t,
    gid: libc::gid_t,
    keep_mask: u64,
) -> std::io::Result<()> {
    use std::io;
    let check = |rc: libc::c_long| {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    unsafe {
        // Bounding set first: shrinking it needs CAP_SETPCAP, which setuid will remove.
        for cap in 0..=last_cap() {
            if keep_mask & (1u64 << cap) == 0 {
                libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0);
            }
        }
        check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) as libc::c_long)?;
        check(libc::setgroups(1, &gid) as libc::c_long)?;
        check(libc::setgid(gid) as libc::c_long)?;
        check(libc::setuid(uid) as libc::c_long)?;

        // setuid cleared the effective set; KEEPCAPS preserved permitted. Re-raise exactly ours.
        set_effective_permitted(keep_mask)?;

        check(libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0,
            0,
            0,
        ) as libc::c_long)?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as libc::c_long)?;
        check(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) as libc::c_long)?;

        if libc::geteuid() == 0 || libc::getegid() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "confined process still has uid or gid 0",
            ));
        }
    }
    let caps = check_capabilities();
    if caps.eff != keep_mask || caps.prm != keep_mask || caps.inh != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "confined capabilities are CapEff={:#x} CapPrm={:#x} CapInh={:#x}, expected {:#x}",
                caps.eff, caps.prm, caps.inh, keep_mask
            ),
        ));
    }
    Ok(())
}

fn c_name(name: &str) -> std::io::Result<CString> {
    CString::new(name).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

/// Resolves `user` and `group` to numeric IDs through the system database.
///
/// A name that exists in the database always wins. Only if no such name exists and the string
/// is a number is it looked up as a UID/GID (`getpwuid`/`getgrgid`), so `--user 1000` works
/// without an account literally named "1000". The ID must still exist in the database.
///
/// Rejects root (UID or GID 0) as a target.
pub(crate) fn resolve_target(
    user: &str,
    group: &str,
) -> std::io::Result<(libc::uid_t, libc::gid_t)> {
    let c_user = c_name(user)?;
    let c_group = c_name(group)?;
    let (uid, gid) = unsafe {
        let mut grp = libc::getgrnam(c_group.as_ptr());
        if grp.is_null() {
            if let Ok(id) = group.parse::<libc::gid_t>() {
                grp = libc::getgrgid(id);
            }
        }
        if grp.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Target group '{}' not found in system database", group),
            ));
        }
        let gid = (*grp).gr_gid;

        let mut pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() {
            if let Ok(id) = user.parse::<libc::uid_t>() {
                pwd = libc::getpwuid(id);
            }
        }
        if pwd.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Target user '{}' not found in system database", user),
            ));
        }
        let uid = (*pwd).pw_uid;
        (uid, gid)
    };

    if uid == 0 || gid == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Target user or group must not be root (UID/GID 0)",
        ));
    }
    Ok((uid, gid))
}

/// Drops elevated root privileges permanently to target user and group credentials.
///
/// Names are validated first; when not root the drop itself is a no-op.
pub fn drop_privileges(user: &str, group: &str) -> std::io::Result<()> {
    c_name(user)?;
    c_name(group)?;

    if !is_root() {
        return Ok(());
    }
    let (uid, gid) = resolve_target(user, group)?;

    unsafe {
        // Drop supplementary groups and assign primary group
        if libc::setgroups(1, &gid as *const libc::gid_t) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setgid(gid) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Permanently drop real, effective, and saved user credentials
        if libc::setuid(uid) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Prevent child processes from acquiring new privileges via execve
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Verify permanent credential drop
        if libc::geteuid() == 0 || libc::getegid() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Failed to drop privileges: effective UID or GID remains 0",
            ));
        }
    }

    Ok(())
}
