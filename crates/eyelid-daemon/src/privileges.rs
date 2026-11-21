//! Linux capability inspection and unprivileged user privilege dropping.

use std::ffi::CString;

/// Linux capability bit required to open the `AF_PACKET` DNS capture socket.
pub const CAP_NET_RAW: u8 = 13;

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
    let mut eff = 0u64;
    let mut prm = 0u64;
    let mut inh = 0u64;

    for line in content.lines() {
        if let Some(val) = line.strip_prefix("CapEff:") {
            eff = u64::from_str_radix(val.trim(), 16).unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("CapPrm:") {
            prm = u64::from_str_radix(val.trim(), 16).unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("CapInh:") {
            inh = u64::from_str_radix(val.trim(), 16).unwrap_or(0);
        }
    }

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
        libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0)
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(err);
        }
    }
    crate::exe_helper::set_effective_permitted(0)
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
pub(crate) fn resolve_target(user: &str, group: &str) -> std::io::Result<(libc::uid_t, libc::gid_t)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capability_report_evaluation() {
        let with_raw = CapabilityReport::new(0, 1u64 << CAP_NET_RAW, 0);
        assert!(with_raw.has_net_raw);
        assert!(with_raw.has_required());

        // CAP_NET_BIND_SERVICE (bit 10) is not what the observer needs.
        let without_raw = CapabilityReport::new(1u64 << 10 | 1u64 << 39, 0, 0);
        assert!(!without_raw.has_net_raw);
        if !is_root() {
            assert!(!without_raw.has_required());
        }
    }

    #[test]
    fn test_parse_capabilities_from_proc_status() {
        let status = "\
Name:\teyelidd
State:\tR (running)
CapInh:\t0000000000000000
CapPrm:\t000000c000002000
CapEff:\t000000c000002000
CapBnd:\t000001ffffffffff
";
        let report = parse_capabilities_from_status(status);
        assert_eq!(report.eff, 0x000000c000002000);
        assert_eq!(report.prm, 0x000000c000002000);
        assert!(report.has_net_raw);
    }
    #[test]
    fn test_drop_privileges_non_root_noop() {
        if !is_root() {
            let res = drop_privileges("nobody", "nogroup");
            assert!(res.is_ok());
        }
    }

    #[test]
    fn test_drop_capabilities_leaves_no_effective_or_permitted_capabilities() {
        if is_root() {
            return; // would strip this test process's own privileges for later tests
        }
        drop_capabilities().expect("dropping capabilities never needs privilege");
        let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        let report = parse_capabilities_from_status(&status);
        assert_eq!((report.eff, report.prm), (0, 0));
        let amb = status.lines().find_map(|l| l.strip_prefix("CapAmb:")).expect("CapAmb line");
        assert_eq!(u64::from_str_radix(amb.trim(), 16).unwrap(), 0);
    }

    #[test]
    fn test_drop_privileges_rejects_nul_bytes() {
        let res1 = drop_privileges("bad\0user", "tester");
        assert!(res1.is_err());
        assert_eq!(res1.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);

        let res2 = drop_privileges("tester", "bad\0grp");
        assert!(res2.is_err());
        assert_eq!(res2.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn test_parse_capabilities_corrupted_status() {
        let cases = [
            "",
            "CapEff:\tzz\nCapPrm:\t0xGG\nCapInh:\t?\n",
            "CapEff:\tffffffffffffffffff\n",
            "Name:\tx\n",
        ];
        for case in cases {
            let report = parse_capabilities_from_status(case);
            assert_eq!(report.eff, 0, "case: {case:?}");
            assert_eq!(report.prm, 0, "case: {case:?}");
            assert_eq!(report.inh, 0, "case: {case:?}");
            assert!(!report.has_net_raw, "case: {case:?}");
        }
    }

    /// `getpwnam`/`getpwuid`/`getgrnam`/`getgrgid` return pointers into shared static buffers, so
    /// tests that use them must not run concurrently. (Production resolves IDs before any
    /// thread exists.)
    static PASSWD_DB_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Name and numeric form of the current (non-root) user and group, if both are in the
    /// system database. Unit stages run non-root; skipped elsewhere.
    fn current_ids() -> Option<(String, String, u32, u32)> {
        unsafe {
            let (uid, gid) = (libc::getuid(), libc::getgid());
            if uid == 0 || gid == 0 {
                return None;
            }
            let pwd = libc::getpwuid(uid);
            let grp = libc::getgrgid(gid);
            if pwd.is_null() || grp.is_null() {
                return None;
            }
            let user = std::ffi::CStr::from_ptr((*pwd).pw_name).to_string_lossy().into_owned();
            let group = std::ffi::CStr::from_ptr((*grp).gr_name).to_string_lossy().into_owned();
            Some((user, group, uid, gid))
        }
    }

    #[test]
    fn test_resolve_target_accepts_numeric_ids_and_matches_names() {
        let _db = PASSWD_DB_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let Some((user, group, uid, gid)) = current_ids() else { return };
        assert_eq!(resolve_target(&user, &group).unwrap(), (uid, gid));
        assert_eq!(resolve_target(&uid.to_string(), &gid.to_string()).unwrap(), (uid, gid));
        // Name and number may be mixed.
        assert_eq!(resolve_target(&uid.to_string(), &group).unwrap(), (uid, gid));
        assert_eq!(resolve_target(&user, &gid.to_string()).unwrap(), (uid, gid));
    }

    #[test]
    fn test_resolve_target_numeric_id_must_exist_and_root_is_rejected() {
        let _db = PASSWD_DB_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let Some((user, group, _, _)) = current_ids() else { return };
        // 4294967294 is (uid_t)-2, "nobody" on some systems but absent from most databases.
        let err = resolve_target("4294967294", &group).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(err.to_string().contains("not found in system database"));
        let err = resolve_target(&user, "4294967294").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);

        // Numeric 0 resolves to root through the fallback and is still refused.
        let err = resolve_target("0", &group).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let err = resolve_target(&user, "0").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
