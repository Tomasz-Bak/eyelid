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
/// cgroup leaf and, when an overlayfs upper layer holds the file, that layer's directory;
/// otherwise the canonical path of the topmost overlayfs lower layer that holds it.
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
    let mountinfo = read_bounded(&format!("/proc/{pid}/mountinfo"));
    let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
    let upperdir = mountinfo
        .as_deref()
        .and_then(|t| dropped_upperdir(t, path, exists));
    let layer = if upperdir.is_some() {
        String::new()
    } else {
        mountinfo
            .as_deref()
            .and_then(|t| overlay_layer(t, path, exists))
            .and_then(|dir| fs::canonicalize(dir).ok())
            .and_then(|dir| dir.into_os_string().into_string().ok())
            .unwrap_or_default()
    };
    Origin {
        kind: if upperdir.is_some() {
            FileKind::ForeignDropped
        } else {
            FileKind::Foreign
        },
        mntns,
        cgroup,
        upperdir: upperdir.unwrap_or_default(),
        layer,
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

/// Super options of the overlayfs mount that covers `exe_path`, with the path of the file
/// relative to the mount point. The covering mount is the one with the longest mount point
/// that is a prefix of `exe_path`; it must be of type `overlay`. `None` for any other file
/// system or an unparseable line.
fn covering_overlay<'a>(mountinfo: &'a str, exe_path: &str) -> Option<(&'a str, PathBuf)> {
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
    let relative = exe_path
        .strip_prefix(mount_point.trim_end_matches('/'))?
        .trim_start_matches('/');
    if relative.is_empty() {
        return None;
    }
    Some((super_opts, PathBuf::from(relative)))
}

/// `upperdir=` of the overlayfs mount that covers `exe_path`, with the path of the file
/// relative to the mount point (see [`covering_overlay`]).
pub(crate) fn overlay_upper(mountinfo: &str, exe_path: &str) -> Option<(String, PathBuf)> {
    let (opts, relative) = covering_overlay(mountinfo, exe_path)?;
    let upper = opts.split(',').find_map(|o| o.strip_prefix("upperdir="))?;
    Some((unescape(upper), relative))
}

/// The visible lower layers named by the super options of an overlayfs mount, topmost first.
///
/// `lowerdir=` holds a colon-separated list in which a backslash escapes the next character;
/// layers after an empty entry (`a::b`) are data-only and never hold a visible path.
/// `lowerdir+=` (kernel 6.8 and later) adds one layer per option; `datadir+=` layers are
/// data-only. Option values are mountinfo-escaped (`\040`, `\054` for a comma).
pub fn overlay_lowerdirs(super_opts: &str) -> Vec<String> {
    let mut layers = Vec::new();
    for opt in super_opts.split(',') {
        if let Some(list) = opt.strip_prefix("lowerdir=") {
            layers = split_lowerdirs(&unescape(list));
        } else if let Some(dir) = opt.strip_prefix("lowerdir+=") {
            layers.push(unescape(dir));
        }
    }
    layers
}

/// Splits an overlayfs `lowerdir=` value at unescaped colons, dropping the data-only tail.
fn split_lowerdirs(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = list.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => cur.extend(chars.next()),
            ':' => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    if let Some(data_only) = out.iter().position(String::is_empty) {
        out.truncate(data_only);
    }
    out
}

/// The visible lower layers of the overlayfs mount at `/` of a `/proc/<pid>/mountinfo` text,
/// topmost first (the last such mount wins when mounts are stacked). `None` when `/` is not an
/// overlayfs mount.
pub fn root_overlay_lowerdirs(mountinfo: &str) -> Option<Vec<String>> {
    let root = mountinfo
        .lines()
        .rfind(|l| l.split(' ').nth(4).map(unescape).as_deref() == Some("/"))?;
    // `covering_overlay` resolves the longest mount point; any file below `/` selects it.
    let (opts, _) = covering_overlay(root, "/x")?;
    Some(overlay_lowerdirs(opts))
}

/// The topmost lower layer of the overlayfs mount covering `exe_path` that holds the file
/// (`exists` is asked about `<layer>/<relative path>`), as named in the mount options. Only
/// the mount at `/` counts, so the path is the file's path within the layer. `None` for other
/// file systems and mounts, relative layer paths and files in no lower layer.
pub(crate) fn overlay_layer(
    mountinfo: &str,
    exe_path: &str,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    let (opts, relative) = covering_overlay(mountinfo, exe_path)?;
    if relative != Path::new(exe_path.trim_start_matches('/')) {
        return None;
    }
    overlay_lowerdirs(opts)
        .into_iter()
        .filter(|dir| dir.starts_with('/'))
        .find(|dir| exists(&Path::new(dir).join(&relative)))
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
