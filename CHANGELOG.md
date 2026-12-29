# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, a minor release may change
command-line options, configuration keys and on-disk formats; such changes are listed
under **Changed** with the migration path.

## [Unreleased]

### Added

- Rule `stale_binary` (low): a process still running a binary that an upgrade replaced (exe
  `... (deleted)`) whose digest, taken by the exe helper, matches the manifest entry of the original
  path or `manifest.b3.prev`. It replaces the critical `fileless_exec` false positive for
  such processes; a deleted binary without a digest match stays `fileless_exec`. Add the
  `[stale_binary]` section from `init/rules.toml` to a kept `rules.toml` (`install.sh` says so).
- Rules `foreign_exec` (medium) and `foreign_exec_dropped` (high): an executed file that is not
  the host's own file at that path (a container's own binary), from the image layers or from the
  overlayfs writable layer (written or modified after the container started). `foreign_exec`
  takes `allow` globs on the cgroup leaf (`docker-*.scope`); `foreign_exec_dropped` has no allow
  list. Both need the exe helper. Add the `[foreign_exec]` and `[foreign_exec_dropped]` sections
  from `init/rules.toml` to a kept `rules.toml` (`install.sh` says so).
- Notice category `containers` (low): one notice per container id on its first executable not
  covered by a manifest.
- Rule `image_mismatch` (critical) and `eyelidd manifest image`: audit the lower layers of a
  container image (`--layers "$(docker inspect -f '{{.GraphDriver.Data.LowerDir}}' IMAGE)"` or
  `--pid PID`, `--name REF`, `--force`, `--no-reload`; `--prune` drops manifests of deleted layers;
  the daemon is reloaded afterwards). One manifest
  per layer goes to `/etc/eyelid/images/` (`image_manifests` in `[image_mismatch]`; created by
  `install.sh`, read at start and reload, `manifest` notice for a file that is untrusted,
  unparsable or misnamed). An exec from an audited layer that matches raises nothing; a different
  digest or an unlisted path is `image_mismatch` instead of `foreign_exec`; unaudited layers stay
  `foreign_exec`. The exe helper now reports the layer (topmost overlayfs `lowerdir`, including
  `lowerdir+=`) of foreign files. Add the `[image_mismatch]` section from `init/rules.toml` to a
  kept `rules.toml` (`install.sh` says so), create the directory with
  `install -d -m 0755 /etc/eyelid/images` on an upgraded host, reload, audit your images.
- `scripts/docker-test.sh daemon|install|systemd` run in a qemu VM booting the host's own kernel
  (needs KVM, qemu and mke2fs), so an eyelidd installed on the host no longer logs their devices,
  execs and alerts; `--no-vm` keeps the privileged-container mode. The kernel image and modules of
  the release are copied into the VM cache (`~/.cache/eyelid-vm`) on first use; later runs boot the
  copies when `/boot` is unavailable (`EYELID_VM_RELEASE` picks another cached release). The VM has
  an emulated USB keyboard for the uevent checks. The daemon stage gains a fake-container check
  (overlay root, own mount namespace).
- With a seal key, a start that finds fewer log segments than the seal state has seen (log
  wiped while `eyelidd` was stopped) raises a critical `log_history_missing` alert (details
  `last_segment`, `newest_present`).
- The seal state keeps the last manifest and hardware baseline fingerprints (tagged with the
  configured path); when no log segment holds a notice for the path, a start compares against them
  and raises the critical `... changed while eyelidd was not running` alerts.
- `install.sh --default-config`: replaces `eyelid.toml`, `rules.toml`, `notify.toml` and, under
  OpenRC, `/etc/conf.d/eyelidd` and `/etc/conf.d/eyelid-notify` with the shipped defaults; each
  previous file is kept as `<file>.<UTC timestamp>` (owner and mode preserved). A failed
  validation restores the previous files.
- `install.sh` builds the release binaries first (`cargo build --release --locked` as the
  repository's owner; cargo rebuilds only what changed). `--no-build` installs the existing build
  and refuses a binary older than one of its sources (cargo's `<bin>.d` dep-info).
- `eyelidd manifest refresh --installed`: attests eyelid's own binaries
  (`/usr/local/bin/{eyelidd,eyelid-top,eyelid-log,eyelid-notify}`, `/usr/local/sbin/eyelid-init`)
  with basis `install:eyelid-<version>`, without a package database; other paths are refused. The
  daemon re-verifies the basis (its own version, the live digest and, for `eyelidd`, its running
  executable): medium `manifest_change` when it holds, critical otherwise. A manifest changed while
  the daemon was stopped is judged per entry against `manifest.b3.prev` when that file has the last
  logged fingerprint, instead of one critical alert.
- `[notices]` in `eyelid.toml`: every daemon notice has a category (`taps`, `exe_helper`, `log`,
  `seal`, `devices`, `hardware_baseline`, `manifest`, `rules`, `dns_observer`, `dns_resolvers`;
  listed in eyelidd(8)) and the operator sets its severity per category (`low|medium|high|critical`,
  `default` for the rest). Built-in: fingerprint and resolver announcements low, degraded modes
  (taps, exe helper, log, seal, devices) high, the rest medium. Read at start, not on `SIGHUP`. An
  unknown category or severity is a configuration error. `eyelid-notify` forwards the configured
  severity (`min_severity` drops routine notices) and the category as `details.category`
  (`rule` stays `daemon_notice`); `eyelid-top` raises its header notice for medium and above
  instead of recognising announcement texts; `eyelid-log summary` lists `[category severity]`.
- DNS security rules in `rules.toml`: `dns_conflicting_response` (critical: two different
  responses to one query, the trace of a spoofing race), `dns_unlisted_resolver` (high: a query
  to a server that is neither a configured resolver nor in `allow`) and `dns_resolver_change`
  (every change; medium when it adds a resolver outside `allow`, low otherwise, high when a
  process outside `writers` wrote the files). The configured resolvers are read from
  `/etc/resolv.conf` and systemd-resolved's upstream list (`resolv_conf`) and re-read when the
  files change, so a VPN reconnecting is followed; the previous resolvers stay acceptable for
  60 s. The writer of a change (pid, `comm`, executable, ancestors) comes from a second `fanotify`
  watch on the directories of the resolver files and their symlink targets (needs root at start;
  otherwise the notice `resolver writer watch disabled: REASON`; `writers` is also not checked
  without the exe helper, or for 60 s after a kernel event-queue overflow, which is a `rules` notice). `[dns_resolver_change]` takes
  `allowed_severity` (default `low`), `writers` (absolute executable paths allowed to write the
  files, default empty: not checked) and `writer_severity` (default `high`). A kept
  `rules.toml` does not have these sections: copy them from `init/rules.toml` (install.sh says
  so) and list your VPN and home resolvers in `[dns_unlisted_resolver] allow`.
- `[dns] late_window_ms` (default 30000): a response arriving after `response_timeout_ms` but
  within this window is logged as the late answer to its query instead of as unsolicited.
- `eyelid-top` Hardware tab: PCI devices are named from `pci.ids` (vendor, device, class,
  subsystem), USB devices without strings from `usb.ids`, and network interfaces after the PCI
  or USB device they were registered on, with the driver. New `SOURCE` column (how an item was
  first learned of, e.g. inventory, hotplug, rescan) and `GONE` count; the details show the
  registration (bus, parent, port, driver, devpath, first seen and last change with how).

### Changed

- The systemd watchdog also requires the log tamper tap and resolver tap threads to make progress
  (`STATUS=` adds `log tap: on` and `resolver tap: on`).
- The resolver writer watch follows resolver files in directories created after start (or
  recreated, as `/run/systemd/resolve` is when systemd-resolved restarts), retargeted symlinks and
  a `resolv_conf` list changed by `SIGHUP`, without a restart. The first write right after a
  directory appears may still go unattributed.
- The start-time manifest and hardware baseline comparison reads older log segments, newest
  first, when the newest has no notice for the path (only the newest before).
- Seal state: slot version 2 (160 bytes) adds the baseline fingerprints; `seal.key` keeps its
  8192-byte size and slot offsets. New builds read version 1 and 2 and write 2 at the next save;
  an older `eyelidd` or `eyelid-log` cannot read a version 2 slot, so a downgrade needs
  `eyelid-log setup-keys --force`.
- Log format: `Boot` flag bit 5 (`taps_loaded`) says the run loaded a new eBPF tap set, so its
  `/proc` snapshot lists every process started before the taps attached (`taps_loaded=` on the
  `[BOOT]` stream line). The format version stays 1; 0.2.x readers reject a `Boot` with the bit
  set (as for the new `notice` payload; upgrade readers with the daemon); current readers decode
  older logs with it false and keep the previous snapshot rule.
- Log format: `dns_query` flag bit 5 (`late`) marks the answer that arrives within
  `late_window_ms` after its query was logged unanswered (`[late]` in text output). The format
  version stays 1; 0.2.x readers reject a frame with the bit set (as for the new `notice` payload;
  upgrade readers with the daemon), and current readers still read older logs.
  `eyelid-log summary` counts such an answer under `late answers`, not as a second query;
  `eyelid-top` marks the row `LATE` and does not count it again; the DNS rules do not judge it a
  second time.
- Log format: the `notice` frame carries a category and a severity after the message. The
  format version stays 1; readers of 0.2.x (`eyelid-log`, `eyelid-top`, `eyelid-notify`) reject
  the new frames, so upgrade them together with the daemon. Current readers still read 0.2.x
  logs (category `general`, severity medium). `eyelid-notify` forwarded every notice as medium;
  it now forwards the configured severity, so adapters with `min_severity = "medium"` no longer
  get the low-severity announcements (manifest, hardware baseline, DNS resolvers).
  Restart `eyelidd` after upgrading (`install.sh` does): notices written by a daemon that is
  still the older version count as medium, so `eyelid-top` shows its announcements in red.
- A daemon adopting pinned taps (after `eyelid-init` or a restart) now also snapshots processes
  that started after the taps attached but have no exec in the ring-buffer backlog (forked
  without exec: zygotes, `dhcpcd`, `supervise-daemon`). They were unknown to `eyelid-top` and
  `eyelid-log` before.
- Hardware items record more of their identity: `pci` gains `driver` (the bound driver) and
  `net` gains `parent` (`pci:<slot>`; `usb:<vid>:<pid>:<serial>`, the USB item's key, or
  `usb:<vid>:<pid>` without a serial, so `eyelid-top` names each of two identical adapters after
  its own device; else `<subsystem>:<name>`). A PCI bind or unbind now rescans the class, so
  rebinding a device to another driver (`vfio-pci`) raises `hardware_change` at once instead of at
  the next periodic rescan. **Migration:**
  existing baselines lack these attributes, so every bound PCI device and every physical
  network interface reports `changed` after the upgrade; review `sudo eyelidd hardware diff`,
  then `sudo eyelidd hardware accept --all --class pci --class net --reason "new hardware attributes"`.
- `eyelid-top` history, reports, timelines, summary and alert export cover the current system
  boot instead of the current daemon run: a daemon restart (rules update, development) no longer
  hides what the earlier runs of the same boot logged. Runs are told apart by the kernel boot id
  in `Boot`; the history stops at a run of another boot or one without a boot id, and reports
  `history truncated` when the start of a run of this boot is retired or damaged. The
  export note for it reads `history truncated` (it said `by --history-mb`).
- `eyelid-top` history also fills the Processes, Connections, DNS and Events tabs. Processes
  and connections still running from before a daemon restart stay listed (with adopted taps the
  new run's `/proc` snapshot holds only the oldest processes, so the earlier runs' log is the only
  place their exec is recorded); a restart snapshot that shows a process gone drops it and its
  connections. DNS and event lists get the history's newest rows first; per-domain counts add up.
  The header counters `exec`, `exit`, `sock`, `dns` and `enc-dns` include the history too, so they
  match the tabs (they counted only what the log delivered since start).
- Sample configs `init/eyelid.toml`, `init/rules.toml`, `init/notify.toml`: comments cut to a line
  or two per rule or key; rationale and procedures are in eyelidd(8) and eyelid-notify(1). No key
  or default changed. Existing installs keep their files; `install.sh --default-config` swaps them.

### Fixed

- `fileless_exec` no longer misses a short-lived memfd binary: the exec probe now flags an
  executable whose inode has no links, so the alert (and the logged `exe_path`
  `/memfd:NAME (deleted)`) no longer depends on the exe helper reading `/proc/PID/exe` before the
  process exits. Kernels whose BTF lacks the needed fields keep the old behaviour and write a
  `taps` notice `exe link check unavailable: ...`. Pinned taps from an older build are replaced
  at the next start (one `taps` notice).
- Log format: `process_exec` flag bit 3 (`unlinked`; `[unlinked: PATH]` in text output). The
  format version stays 1; readers of earlier releases (`eyelid-log`, `eyelid-top`,
  `eyelid-notify`) reject a `process_exec` with the bit set, so upgrade them with the daemon.
- `hash_mismatch` compares only the host's own files: a container's own `/usr/bin/tr` no longer
  raises a critical alert against the host manifest. Without the exe helper (`--no-bpf`) it compares
  by path as before.
- Upgrades no longer raise `hash_mismatch` for eyelid's own binaries: with a kept manifest,
  `install.sh` stops `eyelidd`, replaces the binaries, refreshes their entries with
  `eyelidd manifest refresh --installed` and starts it again (one medium `manifest_change` per
  changed binary).
- `log_tamper`: an actor that already exited is named from the exec the eBPF taps recorded
  (kept 30 s after its exit) instead of `pid N ?`.
- `eyelid-top`: a process that started after every surviving process and exited while no
  daemon ran no longer stays listed after a restart that loaded new taps.
- DNS exchanges of short-lived clients (`dig`) are attributed to the client's PID: a process's
  UDP sockets stay resolvable for `response_timeout_ms` + `late_window_ms` + 250 ms after it exits;
  a new socket on the same port replaces the exited entry at once.
- `eyelid-top` keeps removed devices listed (`REMOVED`, greyed out) when the daemon writes a
  new inventory; before, a new inventory dropped every device it no longer listed. An inventory
  that lists an unchanged device no longer resets its last change time or device path.

## [0.2.0] - 2026-12-27

### Added

- `eyelid-log verify-json --json FILE|- [--key-file F]... [--strict] [PATH...]` checks notification
  JSON lines (`eyelid-log alerts`, `notify-file`'s `alerts.jsonl`, `eyelid-top` exports) against
  the sealed log: each line is parsed strictly, the frame named by `src.link` is looked up, the
  notification rebuilt from it must equal the line (`MISMATCH <field>`, `not found`,
  `invalid: ...`, `unverifiable` for anomalies) and the seal covering the frame is reported
  (`valid`, `unchecked`, `unsealed`, `not yet covered`) or fails the line (`SEAL INVALID`, `LATE`,
  `CHAIN BROKEN`, `NOT COVERED`, `STRIPPED`, `UNCHECKED`; `--strict` also fails unsealed, unchecked,
  not yet covered and unverifiable lines). A frame is covered only by a seal reached through an
  unbroken chain and continuous segments. `host` is not covered, and on a run that declared no
  sealing it proves consistency with the log, not authenticity.
- CSV exports of `eyelid-log alerts` and `eyelid-top` gain the columns `segment,seq,link` after
  `details`, the same provenance as the JSON `src`.
- `eyelid_logfmt::json`, a strict RFC 8259 parser (no duplicate keys, depth limit 64) used by
  `verify-json`, and `SegmentTracker` to learn the segment of a frame while reading.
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
- `eyelid-top` is rebuilt as a dashboard with six tabs (`1` Alerts, `2` Hardware, `3` Processes,
  `4` Connections, `5` DNS, `6` Events). Selections follow their row while rows arrive, `/`
  filters, Enter opens details, `S` summarizes the current run, `?` shows the keys.
  - Alerts: every alert and log tamper event of the run, with a severity floor (`s`), unseen
    markers (`a` marks all seen) and drill-downs to the process report and timeline of an alert (`r`, `t`) and
    to its device (`h`).
  - Hardware: all six device classes with each item compared to the hardware baseline file
    (`known`, `NEW`, `CHANGED`, `tombstoned`, `MISSING`), the inventory digest check, recent device
    events and item details. A warning shows when the daemon logged another baseline fingerprint
    than the file has now. `a` shows the `eyelidd hardware accept` command; `eyelid-top` itself
    never writes anything.
  - Reports, timelines and summaries of a process or the whole run open in a popup.
  - History: at start the current daemon run before the replay window is read in the
    background (`--history-mb`, default 256; `--no-history`), so alerts and devices are not
    lost to a short replay. The header shows progress, `history truncated` or
    `history approximate`.
  - `e` exports the listed alerts; `eyelid-top --export-alerts FILE [--format jsonl|csv]
    [--force]` does the same without a terminal. `--snapshot COLSxROWS[:TAB]` prints one screen
    as plain text. `--baseline PATH` names another baseline file.
- `eyelid-log alerts`: exports the alerts of the log, oldest first, as JSON lines (the alert
  object `eyelid-notify` passes to adapters) or CSV, with `--min-severity`, `--rule`, `--kind`
  (default `alert,log_tamper`), `--since`, `--until`, `--host` and `-o FILE [--force]`. Export
  files are created with mode 0600 and never replaced without `--force`. CSV fields are quoted
  and escaped, and a leading `=`, `+`, `-`, `@`, tab or CR is neutralised so a spreadsheet does
  not run it.
- `man eyelid-top`; `install.sh` installs it and `uninstall.sh` removes it.
- Manual pages describe the new subcommands, options and rules.
- `install.sh --early-boot` installs the early-boot loader as `/usr/local/sbin/eyelid-init`.
  Every later `install.sh` updates an installed loader so it matches `eyelidd`, and refuses
  before any change when `eyelid-init` was not built (`cargo build --release -p eyelid-init`).
  The `init=` kernel parameter is still added by hand. `install.sh` warns when the kernel
  command line names `init=/usr/local/sbin/eyelid-init` but the loader is not installed.

- Shipped notification adapter `/usr/local/libexec/eyelid/notify-file`, enabled in the
  `notify.toml` template: it appends every notification as one JSON line to
  `/var/log/eyelid-notify/alerts.jsonl` (`0640`, readable by group `eyelid`), rotated to
  `alerts.jsonl.1` at 16 MiB. `NOTIFY_FILE_PATH` and `NOTIFY_FILE_MAX_KB` (through `pass_env`)
  change the file and the size. An existing `notify.toml` is kept; `install.sh` prints a hint
  when it lacks the `[adapter.file]` table. `uninstall.sh --purge` removes
  `/var/log/eyelid-notify`. The directory is created by tmpfiles (systemd) or the notifier's
  `start_pre` (OpenRC), and `eyelid-notify.service` may write to it.
- Docker test stages (`scripts/docker-test.sh`) cover the new features: the `daemon` stage checks the
  hardware inventory, USB hotplug monitoring (it loads kernel modules of the host kernel; a check
  whose module is missing prints `SKIP`), `eyelid-top` snapshots and alert export and
  `eyelid-log alerts`; the `install` stage covers the hardware baseline, `--early-boot`, the man
  pages and the viewer setup.

Eyelid only logs and alerts about hardware. Blocking devices (USBGuard-style) is planned for a
future release; nothing in this version authorizes or deauthorizes a device.

### Changed

- Notification JSON payload v1 (adapter stdin, `alerts.jsonl`, `eyelid-log alerts`, `eyelid-top`
  exports): every object now starts with `"v":1` and ends with
  `"src":{"segment":N|null,"seq":N,"link":"<32 hex>"}` (`null` for `anomaly`). Adapters that
  match the exact key set, the exact line text or the last key must be updated; they should check
  `v` and ignore keys they do not know. A `details` key that occurs more than once is now
  renamed from its second occurrence on (`key`, `key#2`, `key#3`), so `details` keys are unique.
- `eyelid-top`: tabs are renumbered (Alerts `1`, Hardware `2`, Processes `3`, Connections `4`,
  DNS `5`, Events `6`). Alerts and log tamper events are rows in the Alerts tab and no longer
  replace the header message; the header turns red only for a daemon notice.
- The terminal UI code is a separate crate, `eyelid-tui`; `eyelid-top` itself contains no
  `unsafe` code. Build the dashboard with `-p eyelid-top`.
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

[Unreleased]: https://github.com/Tomasz-Bak/eyelid/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Tomasz-Bak/eyelid/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Tomasz-Bak/eyelid/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Tomasz-Bak/eyelid/releases/tag/v0.1.0
