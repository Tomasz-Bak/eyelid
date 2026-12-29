//! Helper side: decides whether an executed file is the host's own, and for a container's file
//! whether it was written after the container started. Runs in the host mount namespace.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::wire::{FileKind, Origin, MAX_CGROUP_LEN};

/// Most bytes read from a `/proc/<pid>/mountinfo` or `cgroup` file.
const MAX_PROC_READ: u64 = 1 << 20;

/// Classifies the executable `exe` (open file) of `pid` whose path in its own namespace is
/// `path`.
///
/// Host file: `path` names the same (device, inode) here. `memfd:` and deleted executables
/// stay unknown. For a foreign file the origin also carries the mount namespace inode, the
/// cgroup leaf and, when an overlayfs upper layer holds the file, that layer's directory.
pub(crate) fn classify(pid: u32, exe: &File, path: &str) -> Origin {
    if !path.starts_with('/') || path.starts_with("/memfd:") || path.ends_with(" (deleted)") {
        return Origin::default();
    }
    if is_host_file(exe, Path::new(path)) {
        return Origin {
            kind: FileKind::Host,
            ..Origin::default()
        };
    }
    let mntns = fs::metadata(format!("/proc/{pid}/ns/mnt")).map_or(0, |m| m.ino());
    let cgroup = read_bounded(&format!("/proc/{pid}/cgroup"))
        .and_then(|t| cgroup_leaf(&t))
        .unwrap_or_default();
    let upperdir = read_bounded(&format!("/proc/{pid}/mountinfo"))
        .and_then(|t| dropped_upperdir(&t, path, |p| fs::symlink_metadata(p).is_ok()));
    Origin {
        kind: if upperdir.is_some() {
            FileKind::ForeignDropped
        } else {
            FileKind::Foreign
        },
        mntns,
        cgroup,
        upperdir: upperdir.unwrap_or_default(),
    }
}

/// Whether `path` (resolved here) is the file `exe` has open: same device and inode.
fn is_host_file(exe: &File, path: &Path) -> bool {
    let (Ok(open), Ok(named)) = (exe.metadata(), fs::metadata(path)) else {
        return false;
    };
    (open.dev(), open.ino()) == (named.dev(), named.ino())
}

fn read_bounded(path: &str) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(MAX_PROC_READ)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The last path component of the cgroup v2 entry (`0::/a/b/leaf`) of a `/proc/<pid>/cgroup`
/// text, sanitized to `[A-Za-z0-9._@:\\+-]` (anything else becomes `_`) and cut to
/// [`MAX_CGROUP_LEN`] bytes. `None` without a v2 entry or leaf (the root cgroup).
pub(crate) fn cgroup_leaf(text: &str) -> Option<String> {
    let path = text.lines().find_map(|l| l.strip_prefix("0::"))?;
    let leaf = path.rsplit('/').next().filter(|l| !l.is_empty())?;
    let mut out: String = leaf
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | ':' | '\\' | '+' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    out.truncate(MAX_CGROUP_LEN);
    Some(out)
}

/// Decodes the `\040`-style octal escapes of a mountinfo field.
fn unescape(field: &str) -> String {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `upperdir=` of the overlayfs mount that covers `exe_path`, with the path of the file
/// relative to the mount point. The covering mount is the one with the longest mount point
/// that is a prefix of `exe_path`; it must be of type `overlay`. `None` for any other file
/// system or an unparseable line.
pub(crate) fn overlay_upper(mountinfo: &str, exe_path: &str) -> Option<(String, PathBuf)> {
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let Some(mount_point) = fields.nth(4) else {
            continue;
        };
        let mount_point = unescape(mount_point);
        let covers = mount_point == "/"
            || exe_path
                .strip_prefix(mount_point.as_str())
                .is_some_and(|rest| rest.starts_with('/'));
        if covers && best.is_none_or(|(len, _)| mount_point.len() >= len) {
            best = Some((mount_point.len(), line));
        }
    }
    let line = best?.1;
    let mut fields = line.split(' ');
    let mount_point = unescape(fields.nth(4)?);
    let mut rest = fields.skip_while(|f| *f != "-");
    rest.next()?;
    if rest.next()? != "overlay" {
        return None;
    }
    let super_opts = rest.nth(1)?;
    let upper = super_opts
        .split(',')
        .find_map(|o| o.strip_prefix("upperdir="))?;
    let relative = exe_path
        .strip_prefix(mount_point.trim_end_matches('/'))?
        .trim_start_matches('/');
    if relative.is_empty() {
        return None;
    }
    Some((unescape(upper), PathBuf::from(relative)))
}

/// The upper directory when the file at `exe_path` exists in it (`exists` is asked about
/// `<upperdir>/<relative path>`), i.e. it was written or copied up after the container started.
fn dropped_upperdir(
    mountinfo: &str,
    exe_path: &str,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    let (upper, relative) = overlay_upper(mountinfo, exe_path)?;
    exists(&Path::new(&upper).join(relative)).then_some(upper)
}

#[cfg(test)]
mod tests;
