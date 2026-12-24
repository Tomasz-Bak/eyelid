//! Package database verification for manifest refreshes.
//!
//! Looks up the package that owns a file in the system package database
//! (dpkg, portage or rpm) and compares the live file against the digest the
//! package recorded at install time.
//!
//! The package database is root-writable, exactly like the manifest. This is a
//! consistency check that catches mistakes and unsophisticated tampering; it
//! is not a security boundary.

use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use md5::Md5;
use sha2::{Digest, Sha256};

/// Directories searched for the helper programs the daemon runs (`rpm`, `systemctl`, ...).
pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// A command that starts from an empty environment (nothing inherited from a possibly
/// hostile caller, e.g. `PATH` or `LD_PRELOAD` under `sudo -E`) with a fixed `PATH`,
/// `HOME` and locale.
pub fn clean_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", CHILD_PATH)
        .env("HOME", "/root")
        .env("LC_ALL", "C");
    cmd
}

/// Reads the contents of `path` in one pass: the final component must not be a symlink
/// and the file must be a regular file. Callers derive every digest from the returned
/// bytes so that a file swapped between hashing passes cannot be blessed.
pub fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    // O_NONBLOCK keeps a FIFO from blocking the open; it has no effect on regular files.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    (&file).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Supported package managers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Manager {
    Dpkg,
    Rpm,
    Portage,
}

impl Manager {
    pub fn as_str(self) -> &'static str {
        match self {
            Manager::Dpkg => "dpkg",
            Manager::Rpm => "rpm",
            Manager::Portage => "portage",
        }
    }
}

/// Outcome of verifying one file against the package database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verification {
    /// Owned by `package` and the live file matches the recorded digest.
    Verified { manager: Manager, package: String },
    /// Owned by `package` but the live file differs from the recorded digest.
    Mismatch { manager: Manager, package: String },
    /// No package claims the file.
    NotOwned,
    /// The database or the file could not be read.
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algo {
    Md5,
    Sha256,
}

/// One recorded file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    /// Absolute path.
    path: String,
    algo: Algo,
    /// Lower-case hex digest.
    digest: String,
}

/// Handle on the system package database.
#[derive(Debug, Clone)]
pub struct PkgDb {
    root: PathBuf,
    manager: Manager,
}

impl PkgDb {
    /// Detect the package manager under `root` ("/" in production).
    ///
    /// dpkg when `<root>/var/lib/dpkg/info` exists, else portage when
    /// `<root>/var/db/pkg` exists, else rpm when `rpm` is on `PATH` and `root`
    /// is "/".
    pub fn detect(root: &Path) -> Option<PkgDb> {
        let manager = if root.join("var/lib/dpkg/info").exists() {
            Manager::Dpkg
        } else if root.join("var/db/pkg").exists() {
            Manager::Portage
        } else if root == Path::new("/") && rpm_on_path() {
            Manager::Rpm
        } else {
            return None;
        };
        Some(PkgDb {
            root: root.to_path_buf(),
            manager,
        })
    }

    pub fn manager(&self) -> Manager {
        self.manager
    }

    /// Verify `path` (absolute) against the package that owns it, reading the live file
    /// (`<root>/path`, not through a final symlink) once when a record needs it.
    pub fn verify(&self, path: &Path) -> Verification {
        let Some(abs) = path.to_str().filter(|p| p.starts_with('/')) else {
            return Verification::Unavailable(format!(
                "{}: path must be absolute and valid UTF-8",
                path.display()
            ));
        };
        let live = Live::File(self.root.join(abs.trim_start_matches('/')));
        self.verify_live(abs, &live)
    }

    /// Verify `path` (absolute) against the package that owns it, using `bytes` as the
    /// file's contents. The caller read `bytes` once and derives every other digest from
    /// them, so the file cannot change between the package check and the digest recorded.
    pub fn verify_bytes(&self, path: &Path, bytes: &[u8]) -> Verification {
        let Some(abs) = path.to_str().filter(|p| p.starts_with('/')) else {
            return Verification::Unavailable(format!(
                "{}: path must be absolute and valid UTF-8",
                path.display()
            ));
        };
        self.verify_live(abs, &Live::Bytes(bytes))
    }

    fn verify_live(&self, abs: &str, live: &Live) -> Verification {
        let result = match self.manager {
            Manager::Dpkg => self.verify_dpkg(abs, live),
            Manager::Portage => self.verify_portage(abs, live),
            Manager::Rpm => self.verify_rpm(abs, live),
        };
        result.unwrap_or_else(Verification::Unavailable)
    }

    /// Regular files installed by `package`.
    pub fn files_of(&self, package: &str) -> io::Result<Vec<PathBuf>> {
        let records = match self.manager {
            Manager::Dpkg => {
                let file = self.dpkg_list_file(package)?;
                parse_dpkg_md5sums(&fs::read_to_string(file)?)
            }
            Manager::Portage => {
                let file = self.portage_contents_file(package)?;
                parse_portage_contents(&fs::read_to_string(file)?)
            }
            Manager::Rpm => {
                let out = run_rpm(&["-q", "--queryformat", RPM_FILES_FORMAT, "--", package])
                    .map_err(io::Error::other)?;
                if !out.status.success() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("package {package} is not installed"),
                    ));
                }
                parse_rpm_digests(&String::from_utf8_lossy(&out.stdout))
            }
        };
        Ok(records.into_iter().map(|r| PathBuf::from(r.path)).collect())
    }

    /// Compare the records for `abs` against the live contents; `owners` pairs each
    /// record with its package. Records naming `abs` exactly take precedence over every
    /// usr-merge alias record: an alias is consulted only when no package (of any owner)
    /// has an exact record, so another package's alias cannot vouch for a file that a
    /// different package owns at that exact path.
    fn judge(
        &self,
        manager: Manager,
        abs: &str,
        live: &Live,
        owners: Vec<(String, Record)>,
    ) -> Result<Verification, String> {
        let mut first_mismatch: Option<String> = None;
        let exact: Vec<&(String, Record)> = owners.iter().filter(|(_, r)| r.path == abs).collect();
        let candidates: Vec<&(String, Record)> = if exact.is_empty() {
            let aliases = path_aliases(abs);
            owners
                .iter()
                .filter(|(_, r)| aliases.contains(&r.path))
                .collect()
        } else {
            exact
        };
        let mut loaded: Option<Vec<u8>> = None;
        for (package, rec) in candidates {
            let bytes: &[u8] = match live {
                Live::Bytes(b) => b,
                Live::File(path) => {
                    if loaded.is_none() {
                        loaded = Some(
                            read_regular(path).map_err(|e| format!("{}: {e}", path.display()))?,
                        );
                    }
                    loaded.as_deref().unwrap_or_default()
                }
            };
            if digest_bytes(bytes, rec.algo) == rec.digest {
                return Ok(Verification::Verified {
                    manager,
                    package: package.clone(),
                });
            }
            first_mismatch.get_or_insert_with(|| package.clone());
        }
        Ok(match first_mismatch {
            Some(package) => Verification::Mismatch { manager, package },
            None => Verification::NotOwned,
        })
    }

    fn verify_dpkg(&self, abs: &str, live: &Live) -> Result<Verification, String> {
        let info = self.root.join("var/lib/dpkg/info");
        let mut owners = Vec::new();
        for file in sorted_entries(&info).map_err(|e| db_err(&info, e))? {
            let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(package) = name.strip_suffix(".md5sums") else {
                continue;
            };
            let text = fs::read_to_string(&file).map_err(|e| db_err(&file, e))?;
            for rec in parse_dpkg_md5sums(&text) {
                owners.push((package.to_string(), rec));
            }
        }
        self.judge(Manager::Dpkg, abs, live, owners)
    }

    fn verify_portage(&self, abs: &str, live: &Live) -> Result<Verification, String> {
        let base = self.root.join("var/db/pkg");
        let mut owners = Vec::new();
        for cat in sorted_entries(&base).map_err(|e| db_err(&base, e))? {
            if !cat.is_dir() {
                continue;
            }
            let Some(cat_name) = cat.file_name().and_then(|n| n.to_str()).map(str::to_string)
            else {
                continue;
            };
            for pkg in sorted_entries(&cat).map_err(|e| db_err(&cat, e))? {
                let Some(pf) = pkg.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let contents = pkg.join("CONTENTS");
                let text = match fs::read_to_string(&contents) {
                    Ok(t) => t,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(db_err(&contents, e)),
                };
                let package = format!("{cat_name}/{pf}");
                for rec in parse_portage_contents(&text) {
                    owners.push((package.clone(), rec));
                }
            }
        }
        self.judge(Manager::Portage, abs, live, owners)
    }

    fn verify_rpm(&self, abs: &str, live: &Live) -> Result<Verification, String> {
        let out = run_rpm(&[
            "-qf",
            "--queryformat",
            "%{NAME}-%{VERSION}-%{RELEASE}\\n",
            "--",
            abs,
        ])?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stdout.contains("not owned by any package")
                || stderr.contains("not owned by any package")
            {
                return Ok(Verification::NotOwned);
            }
            return Err(format!("rpm -qf failed: {}", stderr.trim()));
        }
        let mut owners = Vec::new();
        for package in parse_rpm_owners(&stdout) {
            let out = run_rpm(&["-q", "--queryformat", RPM_FILES_FORMAT, "--", &package])?;
            if !out.status.success() {
                return Err(format!(
                    "rpm -q {package} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            for rec in parse_rpm_digests(&String::from_utf8_lossy(&out.stdout)) {
                owners.push((package.clone(), rec));
            }
        }
        self.judge(Manager::Rpm, abs, live, owners)
    }

    /// `<info>/<package>.md5sums`, also accepting a multi-arch
    /// `<package>:<arch>.md5sums` when the bare name does not exist.
    fn dpkg_list_file(&self, package: &str) -> io::Result<PathBuf> {
        let info = self.root.join("var/lib/dpkg/info");
        if !is_plain_name(package) {
            return Err(invalid_package(package));
        }
        let exact = info.join(format!("{package}.md5sums"));
        if exact.exists() {
            return Ok(exact);
        }
        let prefix = format!("{package}:");
        for file in sorted_entries(&info)? {
            let matches = file
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix) && n.ends_with(".md5sums"));
            if matches {
                return Ok(file);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("package {package} has no md5sums file"),
        ))
    }

    fn portage_contents_file(&self, package: &str) -> io::Result<PathBuf> {
        let rel = Path::new(package);
        let plain = rel.components().count() == 2
            && rel.components().all(|c| matches!(c, Component::Normal(_)));
        if !plain {
            return Err(invalid_package(package));
        }
        Ok(self.root.join("var/db/pkg").join(rel).join("CONTENTS"))
    }
}

/// Contents of the file being verified: bytes the caller already read, or a file to read
/// (once) when a record needs it.
enum Live<'a> {
    Bytes(&'a [u8]),
    File(PathBuf),
}

const RPM_FILES_FORMAT: &str = "[%{FILENAMES}\\t%{FILEDIGESTALGO}\\t%{FILEDIGESTS}\\n]";

fn invalid_package(package: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("invalid package name: {package}"),
    )
}

fn is_plain_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && name != "." && name != ".."
}

fn db_err(path: &Path, e: io::Error) -> String {
    format!("package database {}: {e}", path.display())
}

fn sorted_entries(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut v = fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<io::Result<Vec<_>>>()?;
    v.sort();
    Ok(v)
}

/// `abs` plus its usr-merge counterpart (`/bin/x` <-> `/usr/bin/x`, likewise
/// sbin, lib, lib32, lib64).
fn path_aliases(abs: &str) -> Vec<String> {
    const DIRS: [&str; 5] = ["bin/", "sbin/", "lib/", "lib32/", "lib64/"];
    let mut out = vec![abs.to_string()];
    if let Some(rest) = abs.strip_prefix("/usr/") {
        if DIRS.iter().any(|d| rest.starts_with(d)) {
            out.push(format!("/{rest}"));
        }
    } else if let Some(rest) = abs.strip_prefix('/') {
        if DIRS.iter().any(|d| rest.starts_with(d)) {
            out.push(format!("/usr/{rest}"));
        }
    }
    out
}

fn is_hex_of_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// dpkg `*.md5sums`: `<md5>  <path without leading />`.
fn parse_dpkg_md5sums(text: &str) -> Vec<Record> {
    text.lines()
        .filter_map(|line| {
            let digest = line.get(..32)?;
            let path = line.get(32..)?.strip_prefix("  ")?;
            if !is_hex_of_len(digest, 32) || path.is_empty() {
                return None;
            }
            Some(Record {
                path: format!("/{}", path.trim_start_matches('/')),
                algo: Algo::Md5,
                digest: digest.to_ascii_lowercase(),
            })
        })
        .collect()
}

/// portage `CONTENTS`: only `obj <path> <md5> <mtime>` lines; the path may
/// contain spaces, so md5 and mtime are taken from the end.
fn parse_portage_contents(text: &str) -> Vec<Record> {
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("obj ")?;
            let mut it = rest.rsplitn(3, ' ');
            let mtime = it.next()?;
            let digest = it.next()?;
            let path = it.next()?;
            if !mtime.bytes().all(|b| b.is_ascii_digit())
                || mtime.is_empty()
                || !is_hex_of_len(digest, 32)
                || !path.starts_with('/')
            {
                return None;
            }
            Some(Record {
                path: path.to_string(),
                algo: Algo::Md5,
                digest: digest.to_ascii_lowercase(),
            })
        })
        .collect()
}

/// `rpm -qf` output: one `NAME-VERSION-RELEASE` per line, duplicates removed.
fn parse_rpm_owners(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !out.iter().any(|o| o == line) {
            out.push(line.to_string());
        }
    }
    out
}

/// `rpm -q` file listing: `<path>\t<algo>\t<digest>` per line. Directories,
/// ghosts and unsupported algorithms (empty digest or unknown algo) and
/// malformed lines are skipped.
fn parse_rpm_digests(text: &str) -> Vec<Record> {
    text.lines()
        .filter_map(|line| {
            let mut it = line.split('\t');
            let path = it.next()?;
            let algo = it.next()?;
            let digest = it.next()?;
            if it.next().is_some() || !path.starts_with('/') {
                return None;
            }
            let (algo, len) = match algo.trim() {
                "1" => (Algo::Md5, 32),
                "8" => (Algo::Sha256, 64),
                _ => return None,
            };
            if !is_hex_of_len(digest, len) {
                return None;
            }
            Some(Record {
                path: path.to_string(),
                algo,
                digest: digest.to_ascii_lowercase(),
            })
        })
        .collect()
}

fn run_rpm(args: &[&str]) -> Result<std::process::Output, String> {
    clean_command("rpm")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run rpm: {e}"))
}

fn rpm_on_path() -> bool {
    // The same directories `run_rpm` will search.
    std::env::split_paths(CHILD_PATH).any(|dir| dir.join("rpm").is_file())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn digest_bytes(bytes: &[u8], algo: Algo) -> String {
    match algo {
        Algo::Md5 => hex(Md5::digest(bytes).as_ref()),
        Algo::Sha256 => hex(Sha256::digest(bytes).as_ref()),
    }
}

#[cfg(test)]
mod tests;
