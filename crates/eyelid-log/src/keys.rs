//! `eyelid-log setup-keys`: creates the seal state file and prints the seed once.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use eyelid_logfmt::seal::{initial_file, wipe, Seed};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Creates the seal state file at `path` for a fresh seed and prints the seed and its
/// fingerprint to `out`. Requires euid 0.
pub fn setup_keys(
    path: &Path,
    epoch_len_s: u32,
    force: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    setup(path, epoch_len_s, force, out, true)
}

/// A new file `path` (or, without `force`, refuses an existing one), created exclusively with
/// mode 0600 and fsynced. With `force` the content goes to a fresh sibling file that is
/// renamed over `path`, so the old inode is never truncated or rewritten in place.
fn write_state(path: &Path, parent: Option<&Path>, state: &[u8], force: bool) -> io::Result<()> {
    let create = |p: &Path| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)
    };
    let fill = |p: &Path| -> io::Result<()> {
        let mut file = create(p)?;
        file.write_all(state)?;
        file.sync_all()
    };
    if force {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
        let mut tmp_name = std::ffi::OsString::from(".");
        tmp_name.push(name);
        tmp_name.push(format!(".new.{}", std::process::id()));
        let tmp = path.with_file_name(tmp_name);
        let renamed = fill(&tmp).and_then(|()| std::fs::rename(&tmp, path));
        if renamed.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        renamed.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    } else {
        fill(path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{} already exists; use --force to replace it (logs sealed with the existing seed will then need that old seed to verify)",
                        path.display()
                    ),
                )
            } else {
                io::Error::new(e.kind(), format!("{}: {e}", path.display()))
            }
        })?;
    }
    if let Some(parent) = parent {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn setup(
    path: &Path,
    epoch_len_s: u32,
    force: bool,
    out: &mut dyn Write,
    require_root: bool,
) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if require_root && unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "setup-keys must run as root",
        ));
    }
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        if !parent.exists() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
    }

    let existing = path.symlink_metadata();
    if force {
        if let Ok(meta) = &existing {
            if meta.file_type().is_symlink() {
                return Err(io::Error::other(format!(
                    "{} is a symbolic link; refusing to replace it",
                    path.display()
                )));
            }
            eprintln!(
                "eyelid-log: replacing {}; logs sealed with the old seed need the old seed to verify",
                path.display()
            );
        }
    }

    let seed = Seed::generate()?;
    let now_ns = eyelid_common::util::now_epoch_ns();
    let mut state = initial_file(&seed, epoch_len_s, now_ns);
    let written = write_state(path, parent, &state, force);
    wipe(&mut state);
    written?;

    writeln!(out, "Seal seed (64 hex characters):")?;
    writeln!(out)?;
    writeln!(out, "  {}", seed.to_hex())?;
    writeln!(out)?;
    writeln!(out, "Fingerprint: {}", hex(&seed.fingerprint()))?;
    writeln!(
        out,
        "Seal state:  {} (epoch length {epoch_len_s} s)",
        path.display()
    )?;
    writeln!(out)?;
    writeln!(
        out,
        "Store the seed off-host now (password manager or paper). It is not kept on this machine \
         and cannot be shown again."
    )?;
    writeln!(
        out,
        "Then restart the daemon so it seals with the new state:"
    )?;
    // Same detection as install.sh: systemd when it is the running init, else OpenRC.
    let restart = if Path::new("/run/systemd/system").is_dir() {
        "systemctl restart eyelidd"
    } else {
        "rc-service eyelidd restart"
    };
    writeln!(out, "  {restart}")?;
    writeln!(
        out,
        "Verify logs later with the seed in a file (or on stdin):"
    )?;
    writeln!(out, "  eyelid-log verify --key-file <file>")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyelid_logfmt::seal::{select_active, FILE_LEN};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("eyelid-log-keys-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn printed_seed(out: &[u8]) -> Seed {
        String::from_utf8_lossy(out)
            .lines()
            .find_map(|l| Seed::from_hex(l.trim()).filter(|_| l.trim().len() == 64))
            .expect("seed line")
    }

    #[test]
    fn writes_private_state_matching_printed_seed_and_refuses_overwrite() {
        let d = tmpdir("write");
        let path = d.join("sub").join("seal.key");
        let mut out = Vec::new();
        setup(&path, 900, false, &mut out, false).unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        assert_eq!(meta.len(), FILE_LEN as u64);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );

        let bytes: [u8; FILE_LEN] = std::fs::read(&path).unwrap().try_into().unwrap();
        let (_, state) = select_active(&bytes).unwrap();
        let seed = printed_seed(&out);
        assert_eq!(state.fingerprint, seed.fingerprint());
        assert_eq!(state.epoch_len_s, 900);
        assert!(String::from_utf8(out.clone())
            .unwrap()
            .contains(&hex(&seed.fingerprint())));

        let err = setup(&path, 900, false, &mut Vec::new(), false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        let mut out2 = Vec::new();
        setup(&path, 600, true, &mut out2, false).unwrap();
        let bytes2: [u8; FILE_LEN] = std::fs::read(&path).unwrap().try_into().unwrap();
        let (_, state2) = select_active(&bytes2).unwrap();
        assert_eq!(state2.fingerprint, printed_seed(&out2).fingerprint());
        assert_ne!(state2.fingerprint, state.fingerprint);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn force_replaces_through_a_new_inode_with_mode_0600() {
        use std::os::unix::fs::MetadataExt;
        let d = tmpdir("force-inode");
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("seal.key");
        std::fs::write(&path, b"old state").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        // An open handle on the old inode must keep seeing the old bytes.
        let old = File::open(&path).unwrap();
        let old_ino = old.metadata().unwrap().ino();

        setup(&path, 900, true, &mut Vec::new(), false).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        assert_ne!(meta.ino(), old_ino);
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), FILE_LEN as u64);
        assert_eq!(old.metadata().unwrap().len(), b"old state".len() as u64);
        // No temp file left behind.
        let names: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn symlink_target_is_not_followed() {
        let d = tmpdir("symlink");
        std::fs::create_dir_all(&d).unwrap();
        let target = d.join("victim");
        std::fs::write(&target, b"keep").unwrap();
        let link = d.join("seal.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = setup(&link, 900, true, &mut Vec::new(), false).unwrap_err();
        // Not InvalidInput: main maps that to exit 2 (usage), but this is a
        // refusal at run time, which setup-keys reports with exit 1.
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
