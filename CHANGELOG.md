# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release may change
command-line options, configuration keys and on-disk formats; such changes are listed
under **Changed** with the migration path.

## [Unreleased]

### Added

- Hardware inventory and USB monitoring in `eyelidd`. At every start it records six classes
  (`usb`, `pci`, `dmi`, `block`, `net`, `cpu`) as `hw_inventory` frames with a digest, and while
  running it logs kernel device events (USB, PCI, disk and network device add, remove, change,
  bind) as `device_event` frames. Events come from the kernel uevent netlink socket; datagrams
  not sent by the kernel are ignored. Periodic rescans (`[devices] rescan_secs`, default 600)
  catch lost events. `[devices] monitor = false` or `--no-devices` turns it off.
- Audited hardware baseline `/etc/eyelid/hardware.toml`, generated once by `install.sh` when
  absent and changed only by `eyelidd hardware show|diff|accept|remove` (root and `--reason`
  for the write commands, annotations, tombstones, `hardware.toml.prev`, `--force` for a
  changed USB identity or DMI item). `diff` needs root and exits 0 when identical, 1 when
  different and 3 on failure (including not root); the write commands exit 1 when refused.
  `--force` is also needed to re-accept a removed USB or DMI key and to remove the DMI item.
  `[hardware_change] classes` rejects `usb`.
- Detection rules in `rules.toml`: `hardware_change`, `usb_unknown_device`, `usb_new_hid`,
  `usb_identity_mismatch`, `usb_suspicious_composite` and `usb_mass_storage` (off in the
  template), with `allow` lists of `vid:pid[:serial]`. Every change to the baseline file is
  alerted as `hardware_baseline_change` at the next reload (critical for a forced change, a
  hand edit or a change made while the daemon was stopped). The `SIGHUP` reload also reloads
  the baseline (`Reload` frame target `hardware`).
- Device-sourced text is escaped in alerts, `eyelid-log` and renderers, bidirectional and
  zero-width characters included. Without a working privileged reader a disk keeps the
  serial of the earlier sighting at the same device path.
- The exe helper reads allowlisted root-only sysfs attributes (DMI serials, disk serials) for
  the device monitor after the privilege drop.
- `eyelid-log`: `--type device_event|hw_inventory|device` for `filter`, a `Devices` section in
  `summary`, `Devices near T` in `timeline --pid N --at T`, and the new `eyelid-log hardware
  [--run N | --at T] [--class C]...` that reassembles an inventory and re-checks its digest.
- `eyelid-top`: a Devices tab (key `5`) with recent device events and the USB devices present.
- Manual pages describe the new subcommands, options and rules.
- `install.sh --early-boot` installs the early-boot loader as `/usr/local/sbin/eyelid-init`.
  Every later `install.sh` updates an installed loader so it matches `eyelidd`, and refuses
  before any change when `eyelid-init` was not built (`cargo build --release -p eyelid-init`).
  The `init=` kernel parameter is still added by hand. `install.sh` warns when the kernel
  command line names `init=/usr/local/sbin/eyelid-init` but the loader is not installed.

Eyelid only logs and alerts about hardware. Blocking devices (USBGuard-style) is planned for a
future release; nothing in this version authorizes or deauthorizes a device.

### Changed

- Log format: new frame kinds 15 (`device_event`) and 16 (`hw_inventory`). The format version
  stays 1, but 0.1.x readers (`eyelid-log`, `eyelid-top`, `eyelid-notify` of 0.1.x) reject a log
  that contains these frames. Upgrade the readers together with the daemon, or keep logs
  written by this version away from old tools.
- The exe helper protocol is tagged (resolve or read-sysfs-attribute request); daemon and
  helper are the same binary, so nothing needs to be migrated.
- `init/systemd/eyelidd.service` allows `AF_NETLINK` (uevent socket). A unit copy or drop-in
  that sets `RestrictAddressFamilies` must add it, or the device events stop (the periodic
  rescan keeps working).
- Existing installs keep their `rules.toml`, which has no device rules: the hardware baseline
  is generated, but the rules stay off until the `[hardware_change]` and `[usb_*]` sections
  from `init/rules.toml` are added (`install.sh` prints a hint) and the daemon is reloaded.
- `uninstall.sh` keeps `hardware.toml` and `hardware.toml.prev`; `--purge` removes them with
  `/etc/eyelid`.
- `uninstall.sh` removes `/usr/local/sbin/eyelid-init`. While the running kernel was booted
  with `init=/usr/local/sbin/eyelid-init` it refuses before any change; remove the parameter
  from the boot loader configuration, then rerun with `--force`. Previously the loader was
  installed and removed by hand.

## [0.1.1] - 2026-12-25

### Removed

- `scripts/install.sh --purge-legacy` and the installer's migration of pre-release NDJSON
  configurations (`format = "ndjson"`, `log_path`, `EYELID_APPEND_ONLY`). The NDJSON log was
  never released, so no released install needs either.
- `install.sh` and `uninstall.sh` no longer delete `/etc/logrotate.d/eyelidd`; no release
  installs a logrotate policy.

## [0.1.0] - 2026-12-24

First release.

### Added

- `eyelidd`: eBPF monitor of process execs and exits, TCP connection state and UDP DNS
  routing, with a custom ELF/BTF loader (no libbpf), BLAKE3 hashing of executables through a
  privileged exe helper, and a passive DNS observer that attributes queries to processes and
  classifies encrypted DNS (DoT, DoQ, known DoH resolvers).
- Privilege model: starts as root, opens what it needs, then drops to a dedicated user with
  only the required capabilities; `--check-caps` reports the effective set.
- Binary log format v1: hash-chained frames in rotated segments, with retention, heartbeats,
  and forward-secure seals from an epoch-ratcheted `seal.key` (`eyelid-log setup-keys`).
  The append-only log keeper, orphaned-output check and fanotify log tamper tap record
  tampering attempts in the log itself.
- Detection rules in `/etc/eyelid/rules.toml`: `hash_mismatch` against an integrity
  manifest, `fileless_exec`, `writable_dir_exec`, `service_shell`, `privilege_change`,
  `shell_connect`, `new_listener` and `dns_blocklist`; reloadable with `SIGHUP`.
- Audited manifest maintenance: `eyelidd manifest diff|refresh|add|remove`, verified against
  the dpkg, rpm or Portage database, with annotations and tombstones, `manifest_change`
  alerts graded by how well the change is verified, and package manager hooks for apt and
  Portage.
- `eyelid-top`: live terminal view of processes, connections, DNS and alerts.
- `eyelid-log`: offline `filter`, `summary`, `timeline` (including point-in-time
  `--pid --at` reports), `verify` and `setup-keys` over the binary log.
- `eyelid-notify`: forwards alerts, notices and tamper reports to stderr, syslog and
  configurable adapter commands (`notify.toml`), with a mako desktop adapter.
- `eyelid-init`: optional early-boot loader that pins the taps before the init system starts.
- OpenRC and systemd integration (`Type=notify`, watchdog, journal priorities, sandboxing),
  `scripts/install.sh` and `scripts/uninstall.sh`, and man pages `eyelidd(8)`,
  `eyelid-log(1)` and `eyelid-notify(1)`.
- Docker test stages (`scripts/docker-test.sh`) for the privileged daemon, install and
  systemd paths, and CI for formatting, lints, tests (stable and Rust 1.88), man pages and
  scripts.

### Known limitations

See [ARCHITECTURE.md, section 11](ARCHITECTURE.md#11-known-limitations).

[Unreleased]: https://github.com/Tomasz-Bak/eyelid/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/Tomasz-Bak/eyelid/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Tomasz-Bak/eyelid/releases/tag/v0.1.0
