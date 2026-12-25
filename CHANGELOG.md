# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release may change
command-line options, configuration keys and on-disk formats; such changes are listed
under **Changed** with the migration path.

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

[0.1.1]: https://github.com/Tomasz-Bak/eyelid/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Tomasz-Bak/eyelid/releases/tag/v0.1.0
