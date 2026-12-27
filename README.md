# Eyelid

A lightweight, high-performance Linux system telemetry and DNS observation daemon.

<details open>
<summary><h2>Quick Start</h2></summary>

Needs the tools under Prerequisites. `install.sh` detects the init system: systemd when `/run/systemd/system` exists, otherwise OpenRC (override with `--init openrc|systemd`).

**1. Build** (as your user):

```bash
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-top -p eyelid-log -p eyelid-notify
```

**2. Install and start** (as root). This creates the `eyelid` accounts, installs the binaries, configs and services, and starts `eyelidd` and `eyelid-notify`. `--viewer` lets your user read the log; log out and back in for the group to apply.

```bash
sudo ./scripts/install.sh --viewer "$USER"
```

The installer also installs the manual pages: `man eyelidd`, `man eyelid-log`, `man eyelid-notify`, `man eyelid-top`.

**3. Seal the log.** Without a seal key the log is hash-chained but not sealed. Create the key, store the printed seed **off this host** (see "Seal Key Security"), then restart the daemon (see "Log Integrity"):

```bash
sudo eyelid-log setup-keys
```

**4. Check and operate the services:**

| Task | OpenRC | systemd |
|---|---|---|
| Restart (e.g. after `setup-keys`) | `sudo rc-service eyelidd restart` | `sudo systemctl restart eyelidd` |
| Status | `rc-service eyelidd status; rc-service eyelid-notify status` | `systemctl status eyelidd eyelid-notify` |
| Reload whitelist, rules, manifest, hardware baseline | `sudo rc-service eyelidd reload` | `sudo systemctl reload eyelidd` |
| Daemon and notifier messages | syslog, tags `eyelidd` and `eyelid-notify` | `journalctl -u eyelidd -u eyelid-notify` |
| Start at boot | enabled by `install.sh` (`default` runlevel) | enabled by `install.sh` |

**5. Look at what it records:**

```bash
eyelid-top                                                # live dashboard: alerts, hardware, processes, connections, DNS
eyelid-log summary /var/log/eyelid                        # counts, top processes and domains, alerts
eyelid-log alerts --min-severity high --format csv -o a.csv  # export alerts (JSON lines or CSV)
eyelid-log filter --type dns_query /var/log/eyelid        # records of one type
eyelid-log hardware /var/log/eyelid                       # hardware inventory of the newest run
eyelid-log verify --key-file seed.txt /var/log/eyelid     # chain and seals; best run off-host
eyelid-log verify-json --json /var/log/eyelid-notify/alerts.jsonl --key-file seed.txt /var/log/eyelid  # alert lines vs the log
```

**6. Optional: record from early boot.** `eyelid-init` attaches the taps before the init system starts, so udev, module loading and early services are in the log as well (see "Early Boot Monitoring"). `install.sh --early-boot` installs it as `/usr/local/sbin/eyelid-init`; later runs of `install.sh` keep an installed loader in step with `eyelidd`, with or without the option. Adding the kernel parameter that runs it stays a manual step. What happens when the `init=` program is missing depends on the boot path. Without an initramfs the kernel panics. With an initramfs, its init decides: ugrd, for example, warns on the console and starts `/sbin/init`, so the system boots normally without early monitoring and only `Running init: /sbin/init` appears in `dmesg`; other initramfs generators may drop to a rescue shell. So the binary must be on the root filesystem, not on a separate `/usr` that the initramfs does not mount, and you should try it for one boot and check `dmesg` (below) before making it permanent.

```bash
sudo ./scripts/install.sh --early-boot
```

Try it once: at the GRUB menu press `e`, append `init=/usr/local/sbin/eyelid-init` to the line starting with `linux`, and boot with Ctrl-X. If your init is not `/sbin/init`, also append `eyelid_real_init=/path/to/init`. The edit is forgotten at the next boot. Then check:

```bash
sudo dmesg | grep eyelid-init     # taps attached and pinned in /sys/fs/bpf/eyelid; ...
grep -o 'init=[^ ]*' /proc/cmdline
```

`eyelidd`'s start message (syslog on OpenRC, `journalctl -b -u eyelidd` on systemd) then reads `adopted the eBPF taps pinned in /sys/fs/bpf/eyelid (attached 1.2s after boot)`, with the time counted from kernel start, instead of `pinned the eBPF taps in /sys/fs/bpf/eyelid`, which means `eyelidd` loaded the taps itself. A loader failure is logged by `eyelid-init`, and the system boots without early monitoring.

To make it permanent, add the parameter to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub` and regenerate the configuration: `sudo grub-mkconfig -o /boot/grub/grub.cfg`, or `sudo update-grub` on Debian and Ubuntu. Unlike `GRUB_CMDLINE_LINUX`, this variable leaves the recovery entries without the parameter as a fallback. With another boot loader, add it to that loader's kernel command line. To undo, remove the parameter and regenerate the configuration first, then run `uninstall.sh`, which removes the loader with the rest. While `/proc/cmdline` still has `init=/usr/local/sbin/eyelid-init` (until the next boot) it refuses without changing anything; `--force` removes the loader anyway.

**Next:** detection rules and alert adapters (email, chat, desktop) are in "Detection Rules & Notifications". Installer details are in "Installation"; the init-specific details are in "OpenRC Service Integration" and "systemd Service Integration"; the log layout and how it is verified are in "Log Format and Layout" and "Log Integrity". To uninstall, run `sudo ./scripts/uninstall.sh`; add `--purge` to also remove the configs, the seal key, the log and the accounts.

</details>

<details>
<summary><h2>Architecture</h2></summary>

Eyelid couples kernel-level process and socket tracing via eBPF with a passive DNS observer: plaintext DNS is read off the wire and paired into query/response records, and encrypted DNS (DoT, DoQ, known DoH) is detected from connections. Telemetry records are correlated with process identities and streamed as ANSI badges or written to a hash-chained, forward-secure sealed binary log (`eyelid-logfmt`) read by `eyelid-log` and the `eyelid-top` dashboard. It also inventories the hardware (USB, PCI, DMI, disks, network interfaces, CPU), watches kernel device events and alerts on devices that differ from an audited baseline, such as a new USB keyboard (see "Hardware Inventory & USB Monitoring"). See [ARCHITECTURE.md](ARCHITECTURE.md).

</details>

<details>
<summary><h2>Prerequisites</h2></summary>

- Linux kernel 5.8+ (for `BPF_MAP_TYPE_RINGBUF` and CO-RE); 5.15+ for pinned taps (BPF links on tracepoints), 6.5+ for the lost-event counter after the privilege drop
- Kernel BTF (`CONFIG_DEBUG_INFO_BTF`, readable as `/sys/kernel/btf/vmlinux`) for the CO-RE field offsets
- Clang 16+ with BPF target support (`clang -target bpf`; set `CLANG=/path/to/clang` to pick one)
- Rust 1.88+ (Edition 2021; declared as `rust-version` in `Cargo.toml`)
- For the `daemon` test stage's hotplug checks only (each missing piece makes its check print `SKIP`, the stage still passes; `scripts/docker-test.sh` lists what is missing before it starts), loadable modules of the running kernel under `/lib/modules/$(uname -r)`:

  | Check | Modules | Kernel options |
  |---|---|---|
  | USB gadget (HID + mass storage) | `dummy_hcd`, `libcomposite`, `usb_f_hid`, `usb_f_mass_storage` | `CONFIG_USB_GADGET`, `CONFIG_USB_DUMMY_HCD`, `CONFIG_USB_CONFIGFS`, `CONFIG_USB_CONFIGFS_F_HID`, `CONFIG_USB_CONFIGFS_MASS_STORAGE` (needs `CONFIG_CONFIGFS_FS`) |
  | Disk hotplug | `scsi_debug` | `CONFIG_SCSI_DEBUG` |
  | Network interface hotplug | `netdevsim` | `CONFIG_NETDEVSIM` |

  Eyelid itself needs none of these. The stage unloads the modules it loaded when it ends.

</details>

<details>
<summary><h2>Building</h2></summary>

```bash
# Check all workspace crates
cargo check --workspace

# Build daemon, early-boot loader, TUI, log tool and notifier binaries in release mode
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-top -p eyelid-log -p eyelid-notify
```

</details>

<details>
<summary><h2>Installation</h2></summary>

`scripts/install.sh` and `scripts/uninstall.sh` handle both init systems. Run them as root after building (see "Building"). `install.sh` reads the release binaries from `$CARGO_TARGET_DIR/release` when that variable is set, else from `target/release`.

```bash
# Install binaries, init scripts and default configs, create the eyelid and eyelid-notify users, enable and start both services
sudo ./scripts/install.sh [--init openrc|systemd] [--viewer USER] [--early-boot]

# Complete uninstallation and cleanup
sudo ./scripts/uninstall.sh [--init openrc|systemd] [--purge] [--force]
```

- **Init detection.** systemd when `/run/systemd/system` exists, otherwise OpenRC. `--init openrc|systemd` overrides the detection, for both scripts.
- **`--viewer USER`** adds that user to group `eyelid`, so they can read the log (log out and back in for the group to apply).
- **`--early-boot`** also installs the early-boot loader `/usr/local/sbin/eyelid-init` (build it with `-p eyelid-init`). It is replaced atomically after a test run, never left half-written. The kernel parameter `init=/usr/local/sbin/eyelid-init` is not touched (see Quick Start step 6). Once the loader is installed, every later `install.sh` updates it so it always matches `eyelidd`, and refuses before changing anything when `eyelid-init` was not built. When the kernel command line names `init=/usr/local/sbin/eyelid-init` but the loader is not installed, `install.sh` warns.
- **Installed and enabled.** The `eyelid` and `eyelid-notify` accounts, the binaries, the notifier and its mako adapter, the manual pages, the init scripts or units, and default configs (`eyelid.toml`, `rules.toml`, `notify.toml`, `whitelist.txt`, a comments-only `blocklist.txt`). It enables and starts `eyelidd` and `eyelid-notify`. `eyelid-init` is installed only with `--early-boot` (or when already present). The integrity manifest `/etc/eyelid/manifest.b3` and the hardware baseline `/etc/eyelid/hardware.toml` are generated only when absent (see "Integrity Manifest Management" and "Hardware Inventory & USB Monitoring"). A kept `rules.toml` is never rewritten: when it has no device rules the installer prints a hint to copy the `[hardware_change]` and `[usb_*]` sections from `init/rules.toml`.
- **Re-installing** keeps existing configs and restarts the services.
- **Uninstalling** stops both services and removes the code, the early-boot loader included, but keeps configs, rules, manifest, hardware baseline (`hardware.toml` and `.prev`), seal key, log and accounts (a later install picks them up); `--purge` removes everything, append-only segments included. When the running kernel was booted with `init=/usr/local/sbin/eyelid-init`, `uninstall.sh` refuses before changing anything: remove the parameter from the boot loader configuration, then rerun with `--force`.

</details>

<details>
<summary><h2>OpenRC Service Integration</h2></summary>

For Gentoo, Alpine, and other OpenRC-based distributions, Eyelid provides first-class `supervise-daemon` service scripts (`eyelidd` and `eyelid-notify`). Installation is described in "Installation"; for systemd hosts see "systemd Service Integration".

Configuration lives in `/etc/eyelid/eyelid.toml`, plus the environment files `/etc/conf.d/eyelidd` (daemon) and `/etc/conf.d/eyelid-notify` (notifier, where `EYELID_NOTIFY_OPTS` holds its options; see "Notifier (`eyelid-notify`)").

Under OpenRC the supervisor's stdout goes to `/dev/null` and stderr to syslog (`logger -t eyelidd`; the notifier uses the tag `eyelid-notify`). With the binary log the daemon writes the log itself, so nothing meaningful is lost on stdout.

### Service Management

```bash
# Verify process capabilities and configuration
rc-service eyelidd checkconfig

# Start service
rc-service eyelidd start

# Hot-reload whitelist, rules and manifest without restarting daemon
rc-service eyelidd reload

# Notifier service (installed and enabled alongside eyelidd)
rc-service eyelid-notify restart

# Validate the notifier's adapter configuration
rc-service eyelid-notify checkconfig

# Stop service
rc-service eyelidd stop

# Enable service at system startup (only needed if you disabled it; install.sh enables it)
rc-update add eyelidd default
```

</details>

<details>
<summary><h2>systemd Service Integration</h2></summary>

On systemd hosts `install.sh` installs code-owned units under `/usr/local/lib/systemd/` and a tmpfiles entry for the log and seal state directories, then enables and starts both services. No `/etc/conf.d` files are used: the daemon's settings live in `/etc/eyelid/eyelid.toml`, and anything else is changed with a drop-in, which survives reinstalls (a drop-in that changes `ExecStart=` must clear it first with an empty `ExecStart=`).

```bash
sudo ./scripts/install.sh --init systemd     # --init is optional when systemd is running (see "Installation")

systemctl status eyelidd eyelid-notify
systemctl reload eyelidd                      # whitelist, rules and manifest (SIGHUP)
journalctl -u eyelidd -u eyelid-notify       # diagnostics and notifications
journalctl -u eyelidd -p warning             # warnings and errors only
systemctl edit eyelidd                        # drop-in in /etc/systemd/system/eyelidd.service.d/
```

### Readiness, reload and watchdog

`eyelidd.service` is `Type=notify`: `systemctl start` returns only once the daemon has written its boot frames and its taps and DNS observer are running, and fails if start-up fails. `systemctl reload` sends `SIGHUP`; the daemon reports `RELOADING` and then `READY`, so the reload shows in `systemctl status`. `WatchdogSec=30s`: the daemon pings systemd from its main loop, and only while the BPF tap and DNS observer threads are making progress. If the main loop, the log writer or one of those threads hangs (the log tamper tap is not part of the check), systemd kills the service and `Restart=on-failure` starts it again (at most 5 times in 60 s). `KillMode=mixed` sends `SIGTERM` to the daemon alone, so it can write and seal its `Shutdown` frame before its helper processes are stopped.

### Journal priorities

Under systemd, stdout and stderr of both services go to the journal. Their diagnostic lines carry a priority (`<2>` critical to `<6>` info), so `journalctl -p` filters them: daemon errors and warnings, and notifier lines by notification severity (`critical` → crit, `high` → err, `medium` → warning, `low` → info). Under OpenRC the same lines go to `logger` unchanged.

### Sandbox

The daemon must start as root (eBPF, `AF_PACKET`, `fanotify`) and must see the whole host, so its sandbox restricts what it can change rather than what it can observe:

- `CapabilityBoundingSet` is limited to the capabilities the root phase, the privilege drop and the two helper processes use; the unit file names the reason for each.
- `ProtectSystem=strict` with write access only to `/var/log/eyelid`, `/var/lib/eyelid` and `/sys/fs/bpf`; `ProtectHome=read-only`; `NoNewPrivileges`, `PrivateTmp`, restricted address families and namespaces, `MemoryDenyWriteExecute`, `LockPersonality`.
- Deliberately not used, because each would blind the monitor: `ProtectProc` and `PrivatePIDs` (every process must be visible), `PrivateDevices` (perf and tracing need `/dev`), `PrivateNetwork` (DNS capture), `ProtectKernelTunables`/`Modules`/`Logs` and `ProtectControlGroups` (bpffs and tracefs), and `SystemCallFilter` (`bpf`, `perf_event_open`, `fanotify_*`).

`eyelid-notify.service` runs as `eyelid-notify:eyelid` with no capabilities and a read-only system. Adapters run inside the same sandbox; one that must write somewhere needs a drop-in, for example `ReadWritePaths=/var/spool/my-adapter`.

The desktop notifier for mako is a user unit, `eyelid-notify-desktop.service` (see "Desktop notifications (mako)").

</details>

<details>
<summary><h2>Standalone Execution (<code>eyelidd</code>)</h2></summary>

The `eyelidd` binary can be run directly from the command line in standalone mode.

```
Usage: eyelidd [OPTIONS]
       eyelidd manifest <diff|refresh|add|remove> [OPTIONS] [PATH...]  (see eyelidd manifest --help)
       eyelidd hardware <show|diff|accept|remove> [OPTIONS] [ID...]  (see eyelidd hardware --help)

Options:
  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]
      --format <ansi|binary>    Telemetry output format [default: auto (ansi on TTY, binary otherwise)]
      --seal-key <PATH>         Forward-secure seal state file [default: /var/lib/eyelid/seal.key]
      --log-dir <PATH>          Binary log segment directory; "" writes to stdout [default: /var/log/eyelid]
  -f, --foreground              Run daemon in foreground [default: true in standalone]
  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist
      --rules <PATH>            Path to the detection ruleset (rules.toml) [default: none]
      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root
      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root
  -p, --pidfile <PATH>          Path to process lock and PID file
      --check-caps              Inspect and display process capabilities, then exit
      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)
      --no-bpf                  Disable eBPF process/socket taps (DNS observer only; needs CAP_NET_RAW instead of root)
      --no-observe              Disable the passive DNS observer (taps only)
      --no-devices              Disable the hardware inventory and USB/device monitoring
  -h, --help                    Print help information and exit
  -V, --version                 Print version information and exit
```

Each `--hash` takes one file; repeat the flag for more files. A glob or several paths after one `--hash` are rejected.

### Usage Examples

```bash
# Interactive terminal execution with colored ANSI badges (needs root or CAP_NET_RAW):
sudo eyelidd --no-bpf --format ansi

# Binary log into a segment directory (default /var/log/eyelid), read back with eyelid-log.
# The directory must exist; without --user the daemon keeps running as root, so pass your own account
# to make the segments readable by you (or read them with sudo). --seal-key points at a path that does not
# exist so this test run never opens the production seal state (/var/lib/eyelid/seal.key) and cannot disturb
# the service's run counter; a seal key already held by another eyelidd is refused (the run is unsealed):
mkdir -p /tmp/eyelid-log
sudo eyelidd --no-bpf --format binary --log-dir /tmp/eyelid-log --seal-key /nonexistent/seal.key --user "$USER" --group "$(id -gn)"
eyelid-log summary /tmp/eyelid-log

# Root startup with automated privilege dropping to unprivileged credentials:
sudo eyelidd --user eyelid --group eyelid

# Taps only, no DNS observation:
sudo eyelidd --no-observe --user eyelid --group eyelid
```

</details>

<details>
<summary><h2>POSIX Signals &amp; Dynamic Reload</h2></summary>

- **Graceful Shutdown (`SIGINT` / `SIGTERM`):**
  Signals a clean shutdown, reports queries still waiting for a response, flushes telemetry, and empties the PID file (it is left in place on purpose: the `flock` lives on its inode, and unlinking it would let two daemons lock different inodes).
- **Dynamic Reload (`SIGHUP`):**
  Re-reads the trusted binary whitelist and the detection rules with their manifest, DNS blocklist and hardware baseline, without restarting. Observation continues uninterrupted. One `reload` record is written per reloaded file, and each manifest entry that was added, changed or removed since the last load raises a `manifest_change` alert (the same alert fires if the new rules no longer load the manifest). If the whitelist cannot be read, the previous entries are kept and a warning goes to stderr. If the rules, manifest or blocklist cannot be read or are invalid, the whole previous ruleset is kept and a `notice` is logged.

</details>

<details>
<summary><h2>Linux Capabilities &amp; Privilege Management</h2></summary>

Eyelid supports two execution models:

1. **Root Startup with Automated Privilege Dropping (Default & Production):**
   Loading eBPF kernel probes requires root (EUID 0) at startup. When started as root with `--user` (and optionally `--group`, which defaults to the user's name), `eyelidd` opens the DNS capture socket, loads all BPF maps and probes, seeds pre-existing socket tables, and then permanently drops privileges via `setgroups`, `setgid`, `setuid`, and `PR_SET_NO_NEW_PRIVS` to the specified unprivileged account. Non-root startup without `--no-bpf` is rejected by `Coordinator::new`.
   Before the drop, `eyelidd` forks a small **exe helper** process (a separate process, never a thread) that keeps only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` under the same `--user`. It opens `/proc/<pid>/exe` for exec events and returns the BLAKE3 digest and absolute path of the binary that actually ran, so relative paths, `/proc/self/exe` re-execs and unreadable binaries are attributed correctly (`exe_path` in the log, shown in `eyelid-top`). It needs those two capabilities in the host namespace (a default container lacks them: use `--cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH` or `--privileged`); if it cannot acquire them, `eyelidd` refuses to start. If it dies later, the daemon warns once (`eyelid-top` header turns red) and falls back to hashing by absolute path.
   With the binary log format, a second forked **log keeper** keeps only `CAP_LINUX_IMMUTABLE` (to set the append-only flag on segments) under the same `--user`; see "Log Format and Layout". Both helpers are forked while the process is still root and single-threaded, the exe helper first.

2. **Unprivileged Execution with File Capabilities (`--no-bpf` only):**
   With `--no-bpf`, kernel probes are disabled and `eyelidd` only observes DNS (no process attribution, no encrypted-DNS detection). That needs just `CAP_NET_RAW`, to open the capture socket:
   ```bash
   sudo setcap cap_net_raw=+ep /usr/local/bin/eyelidd
   ```
   `eyelidd` drops every capability as soon as the socket is open. Process capabilities can be inspected with `eyelidd --check-caps` (exit 0 when `CAP_NET_RAW` is held or running as root, else 1 with remediation steps).

</details>

<details>
<summary><h2>DNS Observation</h2></summary>

`eyelidd` is not in the DNS path. It reads a copy of the plaintext DNS traffic from the wire (an `AF_PACKET` socket on every interface, with a kernel filter for UDP port 53 that is locked with `SO_LOCK_FILTER`), pairs each query with its response and logs one `dns_query` record per exchange: the client, the resolver it went to (`server_addr`), the name, the type, the response code (`rcode`), the latency, the answers and, with the eBPF taps, the process that sent it. Because it only watches, stopping or crashing `eyelidd` can never interrupt name resolution, and no resolver setting (`/etc/resolv.conf` or otherwise) is changed.

- Queries to *any* server are seen, including ones that bypass the configured resolver. A query with no response within `response_timeout_ms` is logged without `rcode`.
- Not seen: DNS over TCP, fragmented datagrams, and IPv6 packets with extension headers.
- The kernel's packet-drop counter is polled; if the observer cannot keep up, a `notice` record says how many packets were lost.
- The socket is opened while still privileged and the daemon keeps only that descriptor, so a compromised daemon can read DNS datagrams and nothing else on the wire.

### Encrypted DNS

Encrypted DNS cannot be read, but connections that look like it are logged as `encrypted_dns` records (process, endpoint, and why it was classified). This uses the eBPF taps, so it is off with `--no-bpf`.

| Kind | Detected when | `basis` |
|---|---|---|
| `dot` (DNS over TLS) | TCP connection to port 853 | `port` |
| `doq` (DNS over QUIC) | UDP datagram to port 853 | `port` |
| `doh` (DNS over HTTPS) | TCP connection to port 443 of a well-known public resolver, by address or by the hostname the address was resolved from | `known_address`, `known_hostname` |

`doh` is a heuristic: those hosts also serve ordinary HTTPS. DoH to a resolver that is not on the built-in list, and DoH over HTTP/3 (UDP 443), are not detected. The same process reaching the same endpoint again within 30 seconds is reported once.

</details>

<details>
<summary><h2>Early Boot Monitoring (<code>eyelid-init</code>)</h2></summary>

The eBPF taps are pinned in the BPF filesystem (`/sys/fs/bpf/eyelid`), so they keep recording into the kernel ring buffer while no daemon runs. `eyelidd` adopts a pinned set at start and drains what it recorded in the meantime; without one it loads and pins a new set. Daemon restarts (log rotation, crashes, upgrades) therefore do not lose process and socket events.

`eyelid-init` attaches the taps before the rest of the system starts; installing it (`install.sh --early-boot`) and enabling it is Quick Start step 6. Boot with the kernel parameter `init=/usr/local/sbin/eyelid-init` (with an initramfs this is the init it runs after switching to the real root): as PID 1 it mounts `/proc`, `/sys`, tracefs and the BPF filesystem if they are missing, attaches and pins the taps from a child process, and execs the real init (`eyelid_real_init=<path>` if given, else `/sbin/init`, falling back to `/etc/init`, `/bin/init`, `/bin/sh`) with the same arguments, about 15 ms later. Everything after that — udev and the processes it runs for each device, module loading, mounts, network setup — is in the log once `eyelidd` starts. Loading is fail-open: an error, a crash of the loader child or a load hanging past 10 s is logged to the kernel log and the boot continues without early monitoring.

- The process snapshot written at daemon start then only contains user-space processes that started before the taps attached (with `eyelid-init`, essentially init itself); everything later comes from the ring buffer backlog, with its original timestamps, after the `boot` line.
- The ring buffer holds 8 MiB (roughly 25,000 process events). When it fills before the daemon drains it, the kernel counts what it drops and the daemon reports it as a `notice` ("eBPF ring buffer was full: N events lost"); the count survives daemon restarts, so each loss is reported once.
- Pinned taps are tied to the build that loaded them: a daemon from a different build discards them, loads its own and says so in a `notice`, as it does when the set is incomplete (for example after someone removed a pin).
- `eyelid-init --load` attaches and pins the taps on a running system; `eyelid-init --unload` removes the pins (a running `eyelidd` keeps its own until it exits). Pins otherwise last until reboot.

</details>

<details>
<summary><h2>Log Format and Layout</h2></summary>

With `--format binary` (the service default) `eyelidd` writes the log itself, so nothing meaningful goes to stdout. Diagnostics on stderr go to syslog (`logger -t eyelidd`) under OpenRC and to the journal under systemd. The log is a directory of segments:

```
/var/log/eyelid/
├── eyelidd-0000000001.elog   # segments, index order; never renamed or reopened
├── eyelidd-0000000002.elog
└── current.elog -> eyelidd-0000000002.elog
```

Each segment starts with a `SegmentStart` frame and ends with `SegmentEnd` (rotation), `Shutdown` (clean stop) or nothing (crash). Every frame carries a BLAKE3 link to the previous one, across segments and runs, so any reader detects edited, deleted or inserted frames. Read it with `eyelid-log` (`filter`, `summary`, `timeline`, `verify`, `verify-json`); `eyelid-top` follows `current.elog`. There is no JSON output.

Rotation and retention are done by the daemon (through a small forked log keeper that holds only `CAP_LINUX_IMMUTABLE`), not by logrotate. Configure them in `[log]` of `/etc/eyelid/eyelid.toml` (`--log-dir` overrides `dir`):

| key | default | meaning |
|---|---|---|
| `dir` | `/var/log/eyelid` | segment directory; `""` writes binary to stdout, without rotation |
| `segment_max_bytes` | 64 MiB | rotate at this size (1 MiB - 1 GiB) |
| `segment_max_age` | 1d | rotate at this age (1 min - 30 days) |
| `retain_bytes` | 2 GiB | total budget; oldest segments retire first (at least 2 x `segment_max_bytes`) |
| `retain_age` | 0 (off) | also retire segments whose last frame is older; when set it must be at least `retain_min_age` |
| `retain_min_age` | 7d | never retire younger segments, even over budget (a notice is written); at most 365d |
| `append_only` | true | `chattr +a` on segments |

Segments are compact binary and are not compressed (a compressed file can be neither tailed nor append-only).

A custom `[log] dir` must exist and be `eyelid:eyelid` `0750` (the services only create `/var/log/eyelid`). `dir = ""` (stdout) and `--format ansi` are for interactive or piped runs: under OpenRC stdout is `/dev/null` (the systemd unit always uses `--format binary`), and the stdout log is never sealed.

</details>

<details>
<summary><h2>Log Integrity</h2></summary>

- **Append-only.** The keeper sets `chattr +a` on every segment it creates (`[log] append_only`), so the kernel refuses truncate, rename, delete and in-place writes until root clears the flag. Where the filesystem does not support it, the daemon writes a notice and carries on. The keeper holds only `CAP_LINUX_IMMUTABLE`, plus `CAP_DAC_OVERRIDE | CAP_FOWNER` when the daemon runs as root without `--user`.
- **Tamper tap.** `eyelidd` marks the log directory with `fanotify` (Linux 5.9+) and writes a `log_tamper` frame (pid, `comm`, operations) for every create, delete, rename, `chattr` or close-after-write not made by the daemon or keeper; `eyelid-top` lists it in its Alerts tab. The tap is best-effort: it is skipped with one `eyelidd: log tap disabled: <reason>` line when the kernel refuses, and it cannot see root clearing the flag and killing the daemon.
- **Chain.** Always on, unkeyed: anyone can run `eyelid-log verify` and see a `ChainBreak`, sequence gap or missing segment at the exact offset.
- **Seals.** Heartbeat, rotation and shutdown frames carry a forward-secure keyed MAC (modelled on journald FSS). The key ratchets once per epoch (15 minutes by default; `setup-keys --epoch` sets it, 1m to 1d) and the old key is overwritten, so root at time t cannot forge frames sealed before t. Without a seal key the daemon runs unsealed (chained only) and `verify` says so.

```bash
# Once, as root: create /var/lib/eyelid/seal.key (0600) and print the seed.
sudo eyelid-log setup-keys [--path P] [--epoch 15m] [--force]
# Store the printed 64-hex seed OFF the host (the seed is never written to disk), then restart the daemon:
rc-service eyelidd restart         # OpenRC
systemctl restart eyelidd          # systemd

# Verify the whole retained history (pass the directory); the seed is read from a file or stdin, never argv:
eyelid-log verify --key-file seed.txt /var/log/eyelid
eyelid-log verify --key-file - /var/log/eyelid < seed.txt
eyelid-log verify --key-file old-seed.txt --key-file seed.txt /var/log/eyelid   # history re-keyed by setup-keys: one seed per key lineage
eyelid-log verify /var/log/eyelid            # without a key: chain only, seals reported as "not checked"
eyelid-log verify --strict /var/log/eyelid   # also fails on unclean stops, a torn tail in the newest segment, segments retired during the scan, and unsealed runs (runs whose seals were not checked, for lack of a key, stay warnings)
```

`verify` exits 0 when clean, 1 on any anomaly, invalid or late seal, or run-counter gap, and 2 on a usage error. A long unsealed tail is an error in an older run and only a warning in the newest run, even with `--strict`. `--key-file` is repeatable; a seed that does not match a run's key fingerprint is an error. Verifying a single segment file instead of the directory reports its predecessor as unaccounted for (the earlier segments are not part of the input), so verify the directory for a clean result. `Retire` frames only explain segments older than the oldest segment present. If the seed is kept on the host, an attacker with root gets it too; keep it off-host. The seal state file `/var/lib/eyelid/seal.key` is 8192 bytes: two 128-byte slots at offsets 0 and 4096. See ARCHITECTURE.md section 10 (10.4, control 8).

</details>

<details>
<summary><h2>Detection Rules &amp; Notifications</h2></summary>

`eyelidd` checks telemetry against a ruleset and writes each match to the log as a separate `alert` frame. `eyelid-notify` follows the log and forwards alerts, log tamper events, daemon notices and log integrity anomalies. `eyelid-log summary` lists alerts in its **Alerts** section, `eyelid-top` lists them in its Alerts tab (a daemon notice turns its header red), and `eyelid-log alerts` or `eyelid-top --export-alerts` exports them as JSON lines or CSV (see Dashboard).

```mermaid
flowchart LR
  exec[exec / boot snapshot<br/>TCP state, DNS] --> rules[rules.toml + manifest.b3<br/>+ blocklist.txt]
  rules -->|alert frame| log[(sealed log)]
  tap[log tamper tap] -->|log_tamper frame| log
  daemon[daemon notices] -->|notice frame| log
  log --> notify[eyelid-notify]
  notify --> syslog[syslog: tag eyelid-notify]
  notify -->|JSON on stdin| adapters[adapter programs<br/>email, chat, pager, ...]
```

### Rules

The ruleset is `/etc/eyelid/rules.toml`, set by `[telemetry] rules` in `eyelid.toml` or by `--rules`. Without one, no rules run. The file is strict: an unknown section or key, an invalid value or an unreadable file stops the daemon at startup. `rc-service eyelidd reload` (`systemctl reload eyelidd` on systemd) re-reads the rules, the manifest and the DNS blocklist; a failed reload keeps the previous rules and logs a notice. A missing or empty manifest at startup disables `hash_mismatch` with a notice.

Inside a present section `enabled` defaults to `true`; a rule whose section is absent is off. Writing a section without `enabled` therefore turns the rule on, including `privilege_change` and `new_listener`, which the shipped `rules.toml` sets to `enabled = false`. All rules accept `severity` (`low`, `medium`, `high`, `critical`). Lists are one quoted string of space-separated items; comm names are kernel comm names (15 bytes at most). Each rule reports the same key at most once every 10 minutes. Exec rules also check processes already running at daemon start (alert detail `snapshot = true`).

| Rule | Shipped default | Severity | Fires when | Main keys |
|---|---|---|---|---|
| `hash_mismatch` | on | critical | A binary listed in the manifest runs and its BLAKE3 digest differs from the listed one; this covers processes already running when the daemon starts. Unlisted binaries and binaries that could not be hashed are never reported. The same path and digest is reported at most once every 10 minutes. | `manifest` (`/etc/eyelid/manifest.b3`) |
| `fileless_exec` | on | critical | A process runs from `/memfd:` or a deleted binary (`(deleted)`) | none |
| `writable_dir_exec` | on | high | A binary runs from `dirs` (`/tmp /var/tmp /dev/shm`) | `dirs`, `allow_paths`, `allow_parents` |
| `service_shell` | on | high | A network service (`services`) starts a shell, interpreter or network tool (`shells`) | `shells`, `services` |
| `privilege_change` | off | high | A root process whose parent ran as a non-root user, unless the parent is in `allow_parents` | `allow_parents` |
| `shell_connect` | on | high | A shell or network tool (`comms`) opens an outgoing TCP connection (reverse shell) | `comms`, `ports`, `ignore_loopback` |
| `new_listener` | off | medium | A process starts listening on a TCP port not in `allow_ports` by a program not in `allow_comms` | `allow_ports`, `allow_comms`, `ignore_loopback` |
| `dns_blocklist` | on | high | A DNS query names a listed domain or a subdomain of one | `blocklist` (`/etc/eyelid/blocklist.txt`) |

The shipped `rules.toml` lists every key with its default and notes how to allowlist. Typical false positives:

- `fileless_exec`: software still running after a package upgrade replaced its binary, and some JIT or sandbox launchers.
- `writable_dir_exec`: build and test runs, installers and package scripts in `/tmp`. Add `allow_paths` or `allow_parents`.
- `service_shell`: services that spawn helpers through a shell (PHP mail, node or java tooling). Remove the shell or service from the lists.
- `privilege_change`: setuid helpers and desktop session components. Add the parent to `allow_parents`. Off by default; enable it once the list fits the host.
- `shell_connect`: administrators using `nc` or `telnet`, scripts using `/dev/tcp`. Narrow `comms` or `ports`.
- `new_listener`: any new daemon or development server. Off by default; add expected ports and programs to the allow lists.
- `dns_blocklist`: a listed domain that is also used legitimately. Remove it from the file.

`dns_blocklist` reads one domain per line from the blocklist file (`#` comments and blank lines allowed; invalid entries are skipped). An entry matches the name and every subdomain, case-insensitively. A missing or unreadable file at startup disables the rule with a notice naming the file; at reload it makes the reload fail and the previous rules stay active. An empty file is valid and matches nothing. The alert has the client process as `pid`/`comm` and carries `domain`, `listed`, `qtype` and `server`. `install.sh` installs a comments-only `blocklist.txt` when absent; `uninstall.sh` keeps it and `--purge` removes it.

Alert details by rule: `fileless_exec` `path`, `uid`, `ppid`; `writable_dir_exec` `path`, `uid`, `ppid`, `parent_comm`; `service_shell` `parent_comm`, `ppid`, `path`, `uid`; `privilege_change` `parent_comm`, `parent_uid`, `ppid`, `path`; `shell_connect` `remote`, `remote_domain` (when known), `local_port`; `new_listener` `address`, `port`.

A `hash_mismatch` alert carries `path`, `expected` and `actual` digests, `filename` (the literal `execve` path, when it differs from `path`), `uid`, `ppid`, and `snapshot = true` for processes found at daemon start.

The `hash_mismatch` manifest, how to keep it current after upgrades, and the alerts every change produces are described in "Integrity Manifest Management" below.

The device rules (`hardware_change` and the `usb_*` rules) live in the same `rules.toml`; they are described in "Hardware Inventory & USB Monitoring" below.

### Notifier (`eyelid-notify`)

```
Usage: eyelid-notify [OPTIONS]
  --log PATH            binary eyelid log to follow (default /var/log/eyelid/current.elog)
  --config PATH         adapter configuration (default /etc/eyelid/notify.toml; optional at
                        the default path, required when given)
  --check-config        parse the adapter configuration, list the adapters and exit
  --min-severity LEVEL  drop notifications below low|medium|high|critical (default low)
  --from-start          process the existing log from its start (default: only new frames)
  -h, --help            show this help
  -V, --version         show version
```

The service runs as user `eyelid-notify` (group `eyelid`, which can read the log). It never touches the daemon. Options go in `EYELID_NOTIFY_OPTS` in `/etc/conf.d/eyelid-notify` (OpenRC) or a `systemctl edit eyelid-notify` drop-in that resets and replaces `ExecStart` (systemd). `rc-service eyelid-notify checkconfig` (OpenRC) or `eyelid-notify --check-config` validates the adapters; on both init systems an invalid `notify.toml` keeps the service from starting. It starts at the end of the log, so notifications for frames written while it was stopped are not sent; `eyelid-log summary` still lists them. A log that does not exist yet is retried every 3 s.

| Source | `type` | `rule` | `severity` |
|---|---|---|---|
| `alert` frame | `alert` | rule id (e.g. `hash_mismatch`) | from the rule |
| `log_tamper` frame | `log_tamper` | `log_tamper` | `high` |
| `notice` frame | `notice` | `daemon_notice` | `medium` |
| decoder anomaly (chain break, corrupt frame, ...) | `anomaly` | `log_integrity` | `high` |

Every notification is written as one line to stderr, which the service sends to syslog under tag `eyelid-notify`.

### Adapters

Email, chat, pager and any other delivery channel are **adapters**: separate programs or scripts, in any language, listed in `/etc/eyelid/notify.toml` (`0640 root:eyelid`, installed when absent). The notifier serializes each notification once and hands it to every adapter whose `min_severity` it meets, in file order:
- The adapter is executed directly, with no shell and no arguments, as the user eyelid-notify runs as (`eyelid-notify` for the service).
- Its environment holds only `PATH=/usr/bin:/bin`, `EYELID_TYPE`, `EYELID_RULE`, `EYELID_SEVERITY`, `EYELID_HOST`, `EYELID_PID` (empty when unknown), `EYELID_COMM` and `EYELID_SUMMARY` (control characters escaped), plus the variables listed in its `pass_env`, copied from eyelid-notify's own environment.
- It reads one JSON line on stdin (simple adapters can use the environment instead) and exits 0 on success.
- It is killed after `timeout_secs`. A timeout, a non-zero exit or a failed start is reported on stderr, and the remaining adapters still run.

```toml
[adapter.email]
command = "/usr/local/libexec/eyelid/notify-email"   # absolute path, required
min_severity = "high"                                # low (default), medium, high, critical
timeout_secs = 30                                    # 1..3600, default 10

[adapter.pager]
command = "/usr/local/libexec/eyelid/notify-pager"
min_severity = "critical"
pass_env = "HTTPS_PROXY"                             # optional, space-separated variable names
```

Adapters keep their own settings (recipients, tokens) in their own files. Unknown sections or keys and bad values are errors. Restart the service after editing: `rc-service eyelid-notify restart` (`systemctl restart eyelid-notify` on systemd).

The input an adapter receives:

```json
{"v":1,"type":"alert","rule":"hash_mismatch","severity":"critical","time":"2026-12-19T10:04:05.123Z","timestamp_ns":1797674645123000000,"host":"web1","pid":4242,"comm":"ls","summary":"binary /usr/bin/ls does not match the manifest","details":{"path":"/usr/bin/ls","expected":"7f1e…","actual":"02a9…","uid":"0","ppid":"4100"},"src":{"segment":3,"seq":1042,"link":"9c41d0e7a2b35f6819ae04c7d2b8f130"}}
```

- **`v`** is the schema version, the number `1`. An adapter must check it and ignore keys it does not know; a change that removes or retypes a field raises `v`.
- **`details`** is an object of string values with unique keys. A key a notification carries more than once is renamed from its second occurrence on: `key`, `key#2`, `key#3`, … (the same in JSON and CSV).
- **`src`** is the last key and says where the notification came from: `seq` is the frame's sequence number in its segment, `link` its 16-byte chain link as 32 lowercase hex digits (enough to find the frame), `segment` the segment index, or `null` when the reader does not know it. `src` is `null` for `anomaly` notifications, which have no frame. `eyelid-log verify-json` uses it to check a line against the log (below).
- **`host`** is the name of the machine that produced the JSON. It is not in the log, so nothing can verify it.

All `details` values are strings. Process-controlled text (`comm`, paths, `summary`) is escaped in the JSON and in the stderr line, but an adapter must still treat it as untrusted, for example before putting it into a mail header or a shell command.

### Alert file (`notify-file`)

The shipped template enables one adapter for the system service, `/usr/local/libexec/eyelid/notify-file`:

```toml
[adapter.file]
command = "/usr/local/libexec/eyelid/notify-file"
```

It appends every notification, the JSON object above, as one line to `/var/log/eyelid-notify/alerts.jsonl`. The file is `0640 eyelid-notify:eyelid`, so members of group `eyelid` can read it, e.g. `jq 'select(.severity == "critical")' /var/log/eyelid-notify/alerts.jsonl` or a log shipper for a SIEM.
- **Rotation:** at 16 MiB the file is renamed to `alerts.jsonl.1`, replacing the previous one, so both together stay around 32 MiB.
- **Settings:** set `NOTIFY_FILE_PATH` (absolute path; the directory must exist and be writable by the notifier) or `NOTIFY_FILE_MAX_KB` (`0` never rotates) in eyelid-notify's environment and list them in the adapter's `pass_env`.
- **Directory:** `/var/log/eyelid-notify` (`0750 eyelid-notify:eyelid`) is created by the tmpfiles entry (systemd) or the init script (OpenRC). The systemd unit allows writes there and nowhere else.
- **Not evidence:** the notifier's account can rewrite the file. The sealed log in `/var/log/eyelid` stays the record, and `eyelid-log alerts` exports the same objects from it.
- **Upgrades:** an existing `notify.toml` is never rewritten. `install.sh` prints a hint when it lacks the `[adapter.file]` table; add the table to enable the file. `uninstall.sh` keeps `/var/log/eyelid-notify`, `--purge` removes it.

The adapter refuses to write through a symlink and rejects input that is not one JSON object on one line. JSON escapes control characters, but other text (bidi marks, non-ASCII) is stored as logged, so read the file with `jq` or `less` rather than `cat`.

#### Checking a JSON line against the log

Because the file is not evidence, `eyelid-log verify-json` checks each line against the sealed log: it parses the line strictly, finds the frame named by `src.link`, rebuilds the notification from that frame and compares it with the line (key order ignored; `host` is taken from the line):

```bash
eyelid-log verify-json --json /var/log/eyelid-notify/alerts.jsonl --key-file seed.txt /var/log/eyelid
eyelid-log alerts --min-severity high | eyelid-log verify-json --json - /var/log/eyelid   # a pipeline
```

Each line gets one result: `verified (seal valid|unchecked|unsealed|not yet covered)`, `MISMATCH <field path>` (an edited field), `not found` (no frame with that link, for example a forged link or a retired segment), `invalid: <reason>`, `unverifiable (src is null)` for anomalies, or `SEAL <STATE> (<why>)`. A summary line follows: `lines N verified V mismatch M not_found F invalid I unverifiable U seal_failed S result ok|failed (host is not covered by the log)`. Decoder anomalies met while scanning give a warning on stderr pointing to `eyelid-log verify`.

A notification frame has no seal of its own. It is covered by the next seal-bearing frame (heartbeat, rotation, shutdown), and only if every frame from it up to that seal is linked and the segment boundaries continue (the next file's `SegmentStart` names the previous segment, seq and link). `not yet covered` is only for frames after the last seal of the last scanned file, the live tail. The `SEAL` states are: `INVALID` (forged or damaged seal), `LATE`, `CHAIN BROKEN` (the chain breaks at or after the frame, before its seal), `NOT COVERED` (no intact seal follows the frame, for example the tail of a crashed segment or a next segment that does not continue the previous one), `STRIPPED` (an unsealed trailer in a run whose `Boot` declared sealing) and `UNCHECKED` (the seal does not verify with the given key files; only with `--key-file`). With `--strict`, `UNSEALED`, `UNCHECKED` and `NOT YET COVERED` fail as well as unverifiable lines; given any `--key-file`, an unchecked seal fails. Exit status 0 only when every line is verified (unverifiable lines too, without `--strict`), 1 otherwise (also an unreadable `--json` file or a missing log), 2 on a usage error. `host` is not covered.

This proves that the line says what the log says, not that the log is intact: `eyelid-log verify` is still what proves the log itself. Authenticity needs a sealed run. In a run whose `Boot` declared no sealing, a forger who rewrites or appends correctly linked frames cannot be told from the genuine run, so on unsealed logs `verify-json` proves consistency with the log file as it is, not authenticity.

### Desktop notifications (mako)

`install.sh` also ships `/usr/local/libexec/eyelid/notify-mako`. It shows each notification as a desktop notification with `notify-send` (libnotify) through the session's notification daemon: mako, or any other `org.freedesktop.Notifications` server.

Only the logged-in user can reach their session bus, so this adapter runs in a second, per-user `eyelid-notify` started from the compositor, not in the system service. That user must be able to read the log; install with `--viewer USER` or add them to group `eyelid`.

```toml
# ~/.config/eyelid/notify.toml
[adapter.desktop]
command = "/usr/local/libexec/eyelid/notify-mako"
pass_env = "DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR"
min_severity = "medium"
```

```bash
# ~/.config/sway/config
exec eyelid-notify --config ~/.config/eyelid/notify.toml
```

On systemd hosts, use the shipped user unit instead of the `exec` line. The session must hand the bus address to the user manager first:

```bash
# ~/.config/sway/config
exec dbus-update-activation-environment --systemd DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY

# once, as the desktop user
systemctl --user enable --now eyelid-notify-desktop
```

`pass_env` hands the session bus address to the adapter. It is required where the bus is not at `$XDG_RUNTIME_DIR/bus`, for example a `dbus-launch` session. Notifications use app name `eyelid`, category `eyelid.<type>` and an urgency set by the severity: `low` → low, `medium` → normal, `high` and `critical` → critical. The text is escaped for Pango markup. Mako criteria can style or pin them:

```ini
# ~/.config/mako/config
[app-name=eyelid urgency=critical]
background-color=#8b0000
default-timeout=0
```

</details>

<details>
<summary><h2>Integrity Manifest Management</h2></summary>

The integrity manifest, `/etc/eyelid/manifest.b3`, lists the expected BLAKE3 digest of each system binary. It drives the `hash_mismatch` rule: when a listed binary runs with a different digest, `eyelidd` raises a critical alert. That makes the manifest the first thing an attacker who replaced `/usr/bin/ssh` wants to change, so every change to it is recorded, checked and alerted, and the daemon itself never writes it.

| File | Purpose |
|---|---|
| `/etc/eyelid/manifest.b3` | Expected digests, `<blake3>  <path>` per line (same format as `whitelist.txt`); root-owned, `0644` |
| `/etc/eyelid/manifest.b3.prev` | The previous version, kept by every `eyelidd manifest` write |
| `[hash_mismatch] manifest` in `rules.toml` | Which manifest the daemon loads and the write commands accept |
| `/usr/local/libexec/eyelid/manifest-refresh` | Package-manager hook |
| `/etc/apt/apt.conf.d/80eyelid-manifest` | Runs the hook after every dpkg run (Debian, Ubuntu) |
| `/etc/portage/bashrc` (marked block) | Runs the hook after every merged package (Gentoo) |

### Initial setup

`install.sh` generates the manifest once, when it does not exist, from `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` and `/usr/local/bin`. Generate it only on a system you trust, ideally right after installation from known media; whatever is on disk at that moment becomes the reference. To build one by hand (`--hash` takes one file per use, hence one `eyelidd` per file):

```bash
sudo sh -c 'find /usr/bin /usr/sbin -maxdepth 1 -type f -print0 | sort -z | xargs -0 -n1 eyelidd --hash > /etc/eyelid/manifest.b3'
sudo rc-service eyelidd reload       # or: sudo systemctl reload eyelidd
```

If the manifest is missing or empty at startup, `hash_mismatch` is disabled and a notice in the log says why. After the initial setup, never regenerate the whole file: that blesses whatever is on disk, a trojaned binary included.

### Commands

```bash
eyelidd manifest diff                       # which listed files differ from the manifest (exit 1 if any)
sudo eyelidd manifest refresh --reason "apt upgrade openssh" /usr/bin/ssh
sudo eyelidd manifest refresh --package openssh-client --reason "apt upgrade openssh"
sudo eyelidd manifest refresh --all --reason "full upgrade"   # every entry whose file differs
sudo eyelidd manifest add --reason "new tool" /usr/local/bin/mytool
sudo eyelidd manifest remove --reason "package removed" /usr/bin/oldtool
```

- `refresh`, `add` and `remove` need root and a `--reason` (1 to 200 characters; no control, bidi or other invisible characters). They only write the configured manifest, which must be a root-owned regular file not writable by group or other. They write atomically under a lock, keep the previous file as `manifest.b3.prev`, and reload the daemon afterwards (`--no-reload` to skip).
- Paths must be absolute and contain no whitespace. `refresh` refuses a path that is not listed and `add` refuses one that already is; `--force` and `--verified-only` cannot be combined. When there is nothing to change the command exits 0 without writing or reloading. The reload runs `systemctl reload` or `rc-service eyelidd reload`; if it fails the manifest stays written and the command exits 1. Exit codes: 0 success, 1 refused or failed, 2 usage error.
- **Verification.** Unless `--force` is given, each file must belong to a package and match the digest that package recorded (dpkg `*.md5sums`, portage `CONTENTS`, rpm file digests). The entry then carries the basis `dpkg:<package>`, `portage:<category>/<pf>` or `rpm:<name-version-release>`. Anything else is refused and nothing is written; `--verified-only` skips such paths with a note instead (the hooks use it).
- **`--force`** skips verification and records the basis `forced`. It is meant for files no package owns, such as a local build in `/usr/local/bin`, after you have checked them yourself. It always raises a critical alert.
- Every written entry gets an annotation line, `#@ changed=… by=… basis=… reason=…` (`by` comes from the login uid, so it names the admin even under sudo); a removal leaves `#@ removed path=… basis=manual …` at the end of the file. Older parsers read these lines as comments.

### After package upgrades

| Package manager | What happens |
|---|---|
| dpkg (apt) | The hook runs after every dpkg run and refreshes every changed entry dpkg can verify (`--all --verified-only`). |
| portage | The hook runs after each merged package and refreshes that package's entries (`--package CAT/PF --verified-only`). |
| rpm (dnf, zypper) | No hook: run `sudo eyelidd manifest refresh --all --verified-only --reason "dnf upgrade"` after upgrading. |

Entries the hook cannot verify are left alone and keep raising `hash_mismatch` when they run, so a person has to look at them. The hook never fails the package manager. The installer edits `/etc/portage/bashrc` only between its own BEGIN and END markers, and only when each appears exactly once in that order; if `bashrc` already defines `post_pkg_postinst` (or the markers are damaged), it leaves the file alone and prints the line to add by hand. A `post_pkg_postinst` defined in a file that `bashrc` sources is not detected. `uninstall.sh` removes the hook, the apt drop-in and the `bashrc` block.

### Procedure

1. Upgrade as usual. The hook refreshes the entries the package database confirms.
2. Run `eyelidd manifest diff` (with `sudo` if some files are unreadable to you). Every remaining `changed` line is a binary that differs from the manifest and that no package vouched for.
3. For each one, find out why before touching the manifest: a local build, a file no package owns, a package that failed to install cleanly, or tampering. `hash_mismatch` alerts for that path tell you when and by which process it was last run.
4. Refresh it only once you are satisfied, with a specific `--reason` ("rebuilt mytool 2.1 from source"). Use `--force` only for files no package owns; expect the critical alert it raises.
5. Check that the `manifest_change` alerts reached your off-host notification channel, and that their `by`, `basis` and `reason` match what you did. An alert you cannot account for is an incident.
6. Do not edit the manifest by hand, and do not stop the daemon to change it: both are reported as critical (below).

### What gets recorded

On every reload the daemon compares the old and new manifest and writes one `manifest_change` alert per added, changed or removed entry into the sealed log, with `path`, `old`, `new`, `basis`, `by`, `reason`, `changed` and, for dpkg and portage, `reverified`: the daemon re-checks the annotation against the package database itself (`ok`, `failed`, or `unavailable` for rpm and unreadable files).

| Change | Severity |
|---|---|
| Refresh or add verified against the package database (dpkg, portage, rpm) that the daemon re-verified, or could not re-verify (`unavailable`) | medium |
| Removal with a new tombstone | high |
| `hash_mismatch` disabled by a reload (the next enable diffs against the last loaded manifest) | high |
| `--force`, an edit by hand (digest changed without a new annotation), an annotation reused from an earlier change, a removal without a new tombstone, a failed re-verification | critical |
| The manifest changed while the daemon was stopped (detected at the next start) | critical |

The daemon also logs `manifest <path>: <N> entries, fingerprint <16 hex>` at every start, reload and log rotation; at startup it compares the current fingerprint with the last one in the newest log segment, which is how a change made while it was stopped is caught. `manifest_change` is part of `hash_mismatch` and has no settings of its own.

### Limits

- Package verification is a consistency check, not a security boundary. The package database is writable by root, so an attacker with root can edit it together with the binary and get a verified (medium) refresh. The check catches mistakes and unsophisticated tampering; the control that matters is that every change is sealed in the log and forwarded off-host, where root on this host cannot take it back.
- rpm annotations and files the daemon cannot read are not re-verified (`reverified=unavailable`), because the running (unprivileged) daemon does not run other programs.
- Like everything the log records, alerts written after an attacker gained root can be suppressed from then on; earlier sealed alerts cannot be removed without `eyelid-log verify` noticing (see "Seal Key Security").

</details>

<details>
<summary><h2>Hardware Inventory &amp; USB Monitoring</h2></summary>

`eyelidd` records the hardware of the host and watches it change. Every start writes the inventory to the log, kernel device events (a USB stick or keyboard plugged in, a PCI hotplug, a disk or network interface appearing) are logged as they happen, and both are compared with an audited baseline, `/etc/eyelid/hardware.toml`. The device rules in `rules.toml` raise alerts for what differs. Turn it off with `[devices] monitor = false` or `--no-devices`.

**Eyelid only logs and alerts. It does not block, authorize or deauthorize devices.** Hardware blocking (USBGuard-style `authorized=0`) is planned for a future release. Alerts are written after the kernel has bound the device, so a malicious keyboard may already have typed by then.

### What is recorded

| Class | Item key | Attributes (examples) |
|---|---|---|
| `usb` | `vid:pid:serial`, or `vid:pid@port` without a serial | `manufacturer`, `product`, `port`, `interfaces` (class/subclass/protocol triples) |
| `pci` | slot, e.g. `0000:00:1f.3` | `vendor`, `device`, subsystem ids, `class`, `revision` |
| `dmi` | `dmi` | vendor, product, BIOS, and the root-only serials and UUID |
| `block` | `wwn:…`, else `serial:<model>:<serial>` | `model`, `serial`, `wwn`, `removable`, `transport` (whole disks only) |
| `net` | `mac:<permanent address>` | `driver`, `bus`, `perm_addr` (physical interfaces only) |
| `cpu` | `cpu` | model, family, stepping, `microcode`, `logical_cpus` |

Two devices of one class with the same key (clones sharing a serial) are both kept, the later one as `<key>#<sysfs name>`. Virtual devices (loop, device-mapper, veth, bridges: anything under `/devices/virtual/`) are never recorded. Each class is written at every start as `hw_inventory` records with a digest, and rewritten when the class changes; each add, remove, change, bind or rescan finding is a `device_event` record. DMI serials and disk serials are root-only: they are read while the daemon is still root and, after the privilege drop, through the exe helper (allowlisted sysfs attributes only, on a separate helper channel, so a failed read never affects exe hashing). DMI is read once, at startup, and never rescanned. Events come from the kernel uevent netlink socket (datagrams not sent by the kernel are ignored; no capability is needed); a lost event buffer or `[devices] rescan_secs` (default 600, `0` off, otherwise 60 to 86400) triggers a full rescan.

### Rules

All are in `rules.toml` (settings and shipped defaults in the file); `allow` is one quoted string of space-separated `vid:pid` or `vid:pid:serial` entries. A USB device is *known* when the baseline has its key.

| Rule | Shipped default | Severity | Fires when |
|---|---|---|---|
| `hardware_change` | on | high; `dmi` critical | A PCI device, disk, network interface, DMI item or CPU (`classes`, default `pci dmi block net cpu`; `usb` is rejected, USB is judged by the `usb_*` rules) is added, removed or changed against the baseline. Removal of removable hardware (USB disks and network adapters) is never reported |
| `usb_unknown_device` | on | medium | A USB device that is not in the baseline and not allowed |
| `usb_new_hid` | on | high | An unknown USB device with a keyboard/mouse/HID interface (BadUSB, "rubber ducky") |
| `usb_identity_mismatch` | on | critical | A known USB device that now presents other interfaces than the baseline recorded |
| `usb_suspicious_composite` | on | high | One device that is HID and storage or network at once, even when known |
| `usb_mass_storage` | off | low | Any USB mass storage interface |
| `hardware_baseline_change` | always | medium; critical | The baseline file changed at a reload: medium for an annotated `eyelidd hardware` change, critical for `--force` or a hand edit. A baseline changed while the daemon was stopped is critical at the next start |

`hardware_change` and the `usb_*` rules use `[hardware_change] baseline` (default `/etc/eyelid/hardware.toml`). A missing or invalid baseline disables all of them with a notice (`device rules disabled: <why>`). Typical false positives: hardware you add or replace on purpose (accept it, below), a USB device without serial that moves to another port (it has no stable identity), and USB sticks for `usb_mass_storage`. USB ids and serials are chosen by the device: an attack tool that copies a trusted keyboard exactly is only caught when its interfaces differ.

### Baseline workflow

`install.sh` creates `/etc/eyelid/hardware.toml` once, from what is attached at that moment, so install on a system you trust. It is never regenerated. Afterwards it changes only through `eyelidd hardware`:

```bash
eyelidd hardware show                       # live inventory as class:key plus name=value lines (non-root: warns that root-only attributes are omitted)
eyelidd hardware show --baseline            # the baseline file, with each item's annotation
sudo eyelidd hardware diff                  # what differs from the baseline (needs root; exit 1 if anything)
sudo eyelidd hardware diff --class usb --class pci
sudo eyelidd hardware accept --reason "new docking station" usb:17ef:1234:ABC123
sudo eyelidd hardware accept --all --reason "reviewed after RAM and NIC swap"
sudo eyelidd hardware remove --reason "dock returned" usb:17ef:1234:ABC123
```

- IDs are `class:key` as printed by `show`. `accept` records the live item; an ID that is not present now is refused. `accept --all` takes every live difference, removals of fixed hardware included.
- `accept` and `remove` need root and a `--reason` (at most 200 characters). They write atomically under a lock, keep the previous file as `hardware.toml.prev`, annotate each change (`#@ changed=… by=… basis=… reason=…`; removals leave a `#@ removed` tombstone) and reload the daemon (`--no-reload` to skip).
- `--force` is needed to accept a USB device whose interfaces changed against the baseline, to re-accept a USB or DMI key that has a tombstone, to change the DMI item, and to `remove dmi:…` (also for a DMI removal inside `accept --all`). It records the basis `forced` and raises a critical `hardware_baseline_change` at the next reload.
- A baseline that does not parse, is not a root-owned regular file or is writable by group or other is never modified. Do not edit it by hand: a hand edit is reported as critical.
- Exit status: `show` 0 (1 failed); `diff` 0 identical, 1 differs, 3 failed (no or unreadable baseline, or not root: `diff` needs root because DMI and disk serials are root-only); `accept` and `remove` 0 success, 1 refused or failed; 2 usage error for every command.
- The daemon logs `hardware baseline <path>: <N> entries, fingerprint <16 hex>` at every start, reload and log rotation, which is how a change made while it was stopped is noticed.

### Reading it back

```bash
eyelid-log filter --type device_event /var/log/eyelid     # plug and unplug events
eyelid-log filter --type device /var/log/eyelid           # events and inventories
eyelid-log filter --type process_exec --type device_event /var/log/eyelid
eyelid-log summary /var/log/eyelid                        # has a Devices section
eyelid-log timeline --pid 4321 --at 2026-12-25T10:15:00Z  # "Devices near T" lists nearby device events
eyelid-log hardware /var/log/eyelid                       # inventory of the newest run that logged one
eyelid-log hardware --run 3 --class usb /var/log/eyelid
eyelid-log hardware --at 2026-12-24T12:00:00Z /var/log/eyelid
```

- `--type device_event`, `hw_inventory` or `device` (both) select the new frames; `filter` prints them only when named, so existing output is unchanged. They honour `--since`/`--until`; `--pid`, `--comm`, `--domain` and `--exe-hash` exclude them.
- **Devices** (in `summary`): event counts by class and action, the USB devices seen with first and last sighting, and per daemon run the item count and digest of each class, flagged `CHANGED since the previous run` when the digest differs.
- `eyelid-log hardware` reassembles the inventory parts, checks that all are present and recomputes the digest (`verified`, `unverified` or `MISMATCH`). Any warning exits 1. `--run N` counts daemon runs from 1; `--at T` takes the newest inventory per class at or before T; `--class` is repeatable.
- `eyelid-top` has a **2 Hardware** tab: the six classes, each item with its status against the baseline (`known`, `NEW`, `CHANGED`, `tombstoned`, `MISSING`) and its inventory check, and recent device events; Enter shows an item. `a` shows the `eyelidd hardware accept` command (see Dashboard).

### Limits

- Alerts follow the device: blocking is not implemented (planned for a future release).
- Devices present before the daemon started are found by the startup scan, not by events; their alerts carry the scan time.
- A container with its own network namespace gets no kernel uevents and relies on the periodic rescan.
- Without a working exe helper (`--no-bpf`, helper lost, read denied) root-only attributes are read only at startup; a disk seen again at the same device path keeps its earlier serial when model, size, removable and transport match, so an identical replacement disk whose serial cannot be read is taken for the old one.
- Text chosen by a device (USB strings, serials) is escaped in alerts and by `eyelid-log`, bidirectional and zero-width characters as `\u{…}`.
- The log format gains two frame kinds (15 `device_event`, 16 `hw_inventory`); 0.1.x readers reject a log that contains them.
- A `rules.toml` kept from an older install has no device rules; copy the `[hardware_change]` and `[usb_*]` sections from `init/rules.toml`, then reload.

</details>

<details>
<summary><h2>Dashboard (<code>eyelid-top</code>)</h2></summary>

`eyelid-top` is a read-only live view of the log. It needs read access to the log: root or membership in group `eyelid` (`install.sh --viewer USER`). It never writes to the log or the baseline; the only file it ever writes is an alert export you ask for.

```
Usage: eyelid-top [--replay-mb N] [--history-mb N] [--no-history] [--baseline PATH]
                  [--snapshot COLSxROWS[:TAB]]
                  [--export-alerts FILE [--format jsonl|csv] [--force]] [PATH|-]
```

At start it replays the last 16 MiB of the log (`--replay-mb`), then follows it. In the background it also reads the older part of the **current daemon run** (at most `--history-mb`, default 256) and merges it in at the point where the replay begins, so the Alerts and Hardware tabs do not start empty. The header shows `history N%` while it runs, `history truncated` when the run is larger than the budget and `history approximate` when live device frames could not all be reconciled. `--no-history` skips it; standard input (`-`) has none.

| Tab | Shows |
|---|---|
| `1` Alerts | alerts and log tamper events, newest first; unseen ones in bold; the header counts unseen alerts by severity |
| `2` Hardware | the six device classes, their items with a status against the baseline file, and recent device events |
| `3` Processes | live processes with parent, age, hash and path |
| `4` Connections | live sockets with owning process |
| `5` DNS | recent queries and the domains seen |
| `6` Events | the raw event lines |

Keys: `1`-`6`, Tab and Shift-Tab switch tabs; Up/Down or `j`/`k`, PgUp/PgDn, Home/End or `g`/`G` move the selection (it follows its row while rows arrive); `/` filters; Enter shows details of the row; `S` summarizes the current run; `p` pauses; `?` shows help; `q` or Ctrl-C quits. In Alerts, `s` cycles the severity floor (all, medium+, high+, critical), `a` marks all seen and `e` exports the listed rows; in an alert's details `r` shows a report and `t` a timeline of its process, `h` jumps to its device. In Hardware, Left/Right switch panes and `a` shows the `eyelidd hardware accept` command for the device (it is never run for you). In Processes and Connections, Enter is the process report and `t` its timeline.

**Hardware statuses** compare every item with `/etc/eyelid/hardware.toml` (`--baseline PATH`): `known`, `NEW`, `CHANGED`, `tombstoned`, `MISSING` (in the baseline, not present) or `no baseline`. This is what the *file* says. The daemon's alerts are authoritative: it uses the baseline it loaded, and when it has logged a different fingerprint than the file has now, the tab warns that the daemon has not loaded the file's current content (reload with `sudo rc-service eyelidd reload` or `sudo systemctl reload eyelidd`). Each class also shows whether its logged inventory digest is `verified`, `incomplete` or `MISMATCH`.

**Alert export.** `e` in the Alerts tab asks for a file name (prefilled `./eyelid-alerts-<UTC time>.jsonl`; `.csv` gives CSV), asks before replacing an existing file and exports the rows currently listed. Without a terminal:

```bash
eyelid-top --export-alerts alerts.jsonl                  # every alert and log tamper event of the run
eyelid-top --export-alerts alerts.csv --force            # CSV from the extension; replace the file
eyelid-top --snapshot 200x50:hardware                    # one screen as plain text (alerts|hardware|processes|connections|dns|events)
eyelid-log alerts --min-severity high --since 1d         # the same export straight from the log files
eyelid-log alerts --format csv -o alerts.csv /var/log/eyelid
```

JSON lines are the alert object `eyelid-notify` hands to adapters (schema `v` 1, with `src` provenance; see Adapters), and `eyelid-log verify-json` checks them against the log. CSV has the columns `time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link` (the last three are `src`, empty when unknown or absent; repeated `details` keys are renamed `key#2`, …), every field quoted, untrusted text escaped, and a leading `'` on fields that start with `=`, `+`, `-`, `@`, tab or CR so spreadsheets do not run them. Export files are created `0600` and an existing file is never replaced without `--force` (or the `y` at the prompt). `eyelid-log alerts` selects with `--min-severity`, `--rule`, `--kind alert|log_tamper|notice|anomaly` (default `alert,log_tamper`), `--since`, `--until`, `--host`. Exit status 0 on success, 1 on failure, 2 on a usage error. See `man eyelid-top` and `man eyelid-log`.

</details>

<details>
<summary><h2>Seal Key Security: Standard Operating Procedure</h2></summary>

The seal key is symmetric. Whoever holds the **seed** can verify seals and also forge them for any epoch. Whoever holds the on-host state (`/var/lib/eyelid/seal.key`) can forge seals from its current epoch onward. Sealing protects history only while the seed stays off-host and old epoch keys are really gone. The baseline below keeps both true.

1. **Generate on the monitored host.**
   - Run `sudo eyelid-log setup-keys` on the host itself, once, after install.
   - Choose `--epoch` deliberately (1m to 1d, default 15m). Root can rewrite at most the current epoch, so a shorter epoch narrows that window. Both clocks still need to agree to within 2 epochs.
   - Restart the daemon (commands in "Log Integrity") and confirm the next `Boot` carries seal info: `eyelid-log verify` should no longer report the run as unsealed.
2. **Keep the seed off-host and redundant.**
   - Store the seed in at least two independent places, for example a password manager entry and a sealed paper copy.
   - Record the hostname, the creation date and the printed fingerprint with each copy. The fingerprint is public (it is in every `Boot` frame), and you use it to pick the right seed for a log.
   - Never put the seed on the monitored host or in its backups, its configuration management, a repository or a ticket.
3. **Verify somewhere else.**
   - Copy the segment directory to a trusted machine and run `verify` there.
   - Verification commands are in "Log Integrity". Supply the seed on stdin (`--key-file -`) or from a file on tmpfs, and delete that file afterwards. Never pass the seed as a command-line argument.
   - Verify on a schedule and with `--strict` for audits. Investigate every unsealed or "not checked" run, invalid or late seal, and run-counter gap.
4. **Keep old epoch keys from surviving.**
   - `seal.key` must stay `0600` and root-owned: the daemon refuses a file owned by another user or accessible to group or others, and then runs unsealed. Keep `/var/lib/eyelid` `0700 root:root` (the installer sets it).
   - Exclude `/var/lib/eyelid/` from backups, VM and filesystem snapshots, and image templates. A copy of an old slot holds an old epoch key that can forge seals from that epoch onward.
   - Prefer a non-copy-on-write filesystem without snapshots for `/var/lib/eyelid` (ext4 or XFS rather than btrfs or ZFS snapshots). Overwritten slots can persist on copy-on-write filesystems and, at the physical level, on SSDs.
   - Disable swap or encrypt it. Key memory is not locked, so it can be swapped out. Keep core dumps disabled; the daemon already marks itself non-dumpable.
5. **Watch for seal health.**
   - Alert on daemon notices about the seal key, such as "seal key could not be saved" or the key being missing or unusable at startup, and on `log_tamper` frames. `eyelid-notify` forwards both (see Detection Rules & Notifications); give it an adapter that reaches someone off-host.
   - A failed key save weakens forward security until the next successful save. A missing or unusable key at startup means the run is unsealed.
   - Run only one `eyelidd` per seal state. A second daemon is refused the key and runs unsealed.
6. **Re-key on events, keep old seeds for retention.**
   - Run `setup-keys --force` and restart the daemon after a suspected root compromise (once the host is rebuilt), a suspected seed leak, or a change of the people who hold the seed.
   - Keep each retired seed as long as segments it sealed are retained. `verify` takes one `--key-file` per key lineage.
7. **Respond to a compromise.**
   - If root was compromised at time *t*, trust only frames covered by seals from epochs before *t*. Everything later may be forged.
   - Copy the log off-host immediately, then re-key.
   - Sealing provides tamper-evidence, not prevention. For prevention, ship the stream off-host.

</details>

<details>
<summary><h2>Workspace Layout</h2></summary>

```
crates/
├── eyelid-common     # Shared event types (ProcessEvent, SocketEvent, DnsEvent, EncryptedDnsEvent), alert, config, journal, protocol and utility modules
├── eyelid-dns        # Passive DNS observer: AF_PACKET capture, wire parser, query/response pairing
├── eyelid-bpf        # C eBPF kernel probes with build.rs compilation via Clang; pinning and adoption of the taps
├── eyelid-init       # Early-boot loader (eyelid-init): attaches and pins the taps as PID 1, then runs the real init
├── eyelid-hw         # Hardware inventory (sysfs scanners, uevent socket, digest), audited baseline file, device detection rules
├── eyelid-telemetry  # BLAKE3 hasher with inode cache, concurrent SocketTable, whitelist, integrity manifest, DNS blocklist, exe-helper protocol, detection rules
├── eyelid-logfmt     # Binary log format: frames (incl. device_event, hw_inventory), hash chain, forward-secure seals, segment history
├── eyelid-daemon     # Master coordinator engine, standalone eyelidd binary, signals & privilege dropping
├── eyelid-tui        # Terminal UI framework (library): raw terminal, buffer, widgets, event loop; the only unsafe code of the UI
├── eyelid-top        # Terminal dashboard (eyelid-top binary): tabs, history backfill, baseline comparison, alert export; no unsafe
├── eyelid-log        # Log reader: filter, summary, per-process timeline, point-in-time report, hardware inventory, alert export, verify, setup-keys (eyelid-log)
└── eyelid-notify     # Notifier: follows the log, forwards alerts and tamper events to syslog and adapter programs (eyelid-notify)
init/
├── eyelid.toml       # Production configuration template
├── rules.toml        # Detection ruleset template
├── blocklist.txt     # DNS blocklist template (comments only)
├── notify.toml       # Notification adapter list template
├── adapters/
│   ├── notify-file   # Alert file adapter (JSON lines in /var/log/eyelid-notify, enabled by default)
│   └── notify-mako   # Desktop notification adapter (notify-send to mako)
├── whitelist.txt     # Trusted executable hash whitelist template
├── hooks/
│   └── manifest-refresh  # apt/portage hook: refreshes package-verified manifest digests
├── openrc/
│   ├── eyelidd.initd        # OpenRC supervise-daemon service runscript
│   ├── eyelidd.confd        # OpenRC environment configuration
│   ├── eyelid-notify.initd  # Notifier service runscript
│   └── eyelid-notify.confd  # Notifier options (config path, minimum severity)
└── systemd/
    ├── eyelidd.service                # Daemon unit (Type=notify, watchdog, sandbox)
    ├── eyelid-notify.service          # Notifier unit
    ├── eyelid-notify-desktop.service  # Per-user desktop notifier (systemd --user)
    └── eyelid.tmpfiles                # Log and seal state directories
man/
├── eyelidd.8         # Daemon manual page (section 8)
├── eyelid-log.1      # Log reader manual page
├── eyelid-notify.1   # Notifier manual page
└── eyelid-top.1      # Dashboard manual page
docker/
├── Dockerfile        # Test image (toolchain, dnsmasq, dig, e2fsprogs, OpenRC)
├── Dockerfile.systemd # Test image booting systemd as PID 1 for the systemd stage
└── stages.sh         # Test stages run inside the container
scripts/
├── docker-test.sh    # Runs the test stages in containers (no root needed on the host)
├── install.sh        # System installation and service setup script
└── uninstall.sh      # Service teardown and uninstallation script
```

</details>

<details>
<summary><h2>Testing</h2></summary>

```bash
cargo test --workspace          # unit tests, no privileges needed
scripts/docker-test.sh          # all stages in containers: unit, daemon, install, systemd
scripts/docker-test.sh e2e      # only the privileged stages (daemon, install, systemd)
scripts/docker-test.sh install  # only install.sh / uninstall.sh under OpenRC
scripts/docker-test.sh systemd  # only install.sh / uninstall.sh under systemd (booted as PID 1)
```

`scripts/docker-test.sh` needs a running Docker daemon (`rc-service docker start`, once, as root) and membership in group `docker`; nothing else runs as root on the host. There are four stages: `unit`, `daemon`, `install` and `systemd`. The `unit` stage builds every target with `-D warnings` and runs the test suite as an unprivileged user. The `daemon` stage runs as root in a `--privileged --pid=host` container and checks what otherwise needs a root install:

- `setup-keys` writes a root-only 0600 seal state and never stores the seed; it refuses to overwrite without `--force`, and `--force` replaces the file without disturbing a running daemon.
- `eyelidd` with eBPF taps drops to uid 1000 with no capabilities; the exe helper keeps only `CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE`, the log keeper only `CAP_LINUX_IMMUTABLE`, and only the daemon holds the seal key open.
- Segments are append-only (root's in-place write and unlink are refused), rotate by age, are retired by `retain_age`, and the seal key ratchets with the old slot wiped.
- The tamper tap names a process that creates and deletes a file in the log directory, and never the daemon or keeper; the helpers die with a `SIGKILL`ed daemon.
- All seven detection rules (`fileless_exec`, `writable_dir_exec`, `service_shell`, `privilege_change`, `shell_connect`, `new_listener`, `dns_blocklist`) raise their alert, and an `allow_paths` exec stays silent; exec, DNS and TCP records reach the log. eBPF taps require `--user`, and sealing needs non-zero heartbeats.
- `eyelid-log verify` passes a four-run history spanning a re-key with both seeds, fails with `--strict` on the killed run, with only the new seed, after a one-byte edit and after a middle segment is deleted.
- The hardware inventory: at start the daemon logs one `HwInventory` set per class (usb, pci, dmi, block, net, cpu), `eyelid-log hardware` verifies all six digests, and the boot inventory equals `eyelidd hardware show`. A `hardware_change` alert fires at start for an item missing from the baseline. `--no-devices` writes no device frames.
- Hotplug, per mechanism, with an explicit `SKIP <mechanism>: <reason>` line when one is unavailable: kernel uevents of real USB devices (`add`/`bind` written to sysfs `uevent`) produce `DeviceEvent` frames and `usb_unknown_device` / `usb_new_hid` (plus `usb_suspicious_composite` / `usb_mass_storage` when the device matches); a `dummy_hcd` + `libcomposite` HID + mass-storage gadget, `scsi_debug` disks and `netdevsim` interfaces need the host's kernel modules (mounted read-only from `/lib/modules`; see "Prerequisites"); a uevent forged from userspace and virtual devices are ignored; a reload after `eyelidd hardware remove` raises `hardware_baseline_change`. Eyelid only logs and alerts; blocking is planned.
- With the USB gadget: `eyelid-top --snapshot` lists the gadget in the Hardware tab as `NEW` against the baseline and `usb_new_hid` in the Alerts tab; `eyelid-top --export-alerts` writes `0600` JSON lines and CSV files that contain the alert, refuses to replace a file without `--force`; `eyelid-log alerts` selects the alert and writes a `0600` CSV file.

The `install` stage runs `scripts/install.sh` and `scripts/uninstall.sh` as root in a privileged container with OpenRC (Debian's `openrc` package, a stub `localmount` service and `net` declared provided), on release binaries taken from `$CARGO_TARGET_DIR/release`:

- A fresh install with `--viewer` creates the account and group membership, installs binaries, init script and templates, adds the runlevel entry, starts the service as user `eyelid` with an append-only segment, and hints at `setup-keys`; the viewer can read the log and render `eyelid-top --snapshot`; the man pages (`eyelid-top.1` included) are installed and removed.
- After `setup-keys` and `rc-service eyelidd restart` the service seals and its log verifies; `rc-service eyelidd reload` is recorded.
- A re-install keeps the configs and restarts the service; installs refused for an `ansi` format or an invalid config leave configs, binaries and the running service untouched.
- The notifier service runs as user `eyelid-notify`. A binary whose manifest digest was changed raises a `hash_mismatch` alert when it runs, and that alert reaches each notify.toml adapter whose severity floor it meets (and no other), as JSON; an invalid notify.toml keeps the notifier from starting. The log still verifies afterwards.
- The audited manifest workflow runs against the live service: `eyelidd manifest diff/refresh/add/remove`, the `manifest-refresh dpkg` hook and the apt drop-in (and the portage `bashrc` block), with `manifest_change` alerts delivered to an adapter; a non-root write is refused.
- `install.sh` generates `/etc/eyelid/hardware.toml` (root:root 0644, parses, `eyelidd hardware diff` exits 0) and keeps it on re-install; the service logs its baseline and a verified inventory and receives kernel uevents; `eyelidd hardware remove/accept --reason` annotate the file, keep `.prev`, reload without a restart and raise `hardware_baseline_change`.
- The early-boot loader, against a fake `/proc/cmdline` bind-mounted over the real one: a fresh install leaves it out; `--early-boot` installs `/usr/local/sbin/eyelid-init` (root:root 0755, identical to the build, no temporary file left) and says how to activate it; a later install without the option replaces a stale copy and reports the `init=` in use; an install without a built loader is refused before any change; `install.sh` warns when `init=` names the loader but it is missing; `uninstall.sh` refuses, changing nothing, while `init=` names the installed loader, and `--force` removes it.
- `uninstall.sh` stops both services and removes code (the early-boot loader included) but keeps configs, rules, manifest, hardware baseline, seal key, log and accounts (a later install picks them up); `--purge` removes everything, append-only segments included.

The `systemd` stage boots `docker/Dockerfile.systemd` (systemd as PID 1, privileged) and runs `install.sh --init systemd` and `uninstall.sh`. It checks:

- the installed units, tmpfiles entry and desktop user unit match `init/systemd/`, and `systemd-analyze verify` is clean on all three units;
- the service runs as `eyelid` with an append-only segment, and journal priorities are right (warnings under `-p warning`);
- the capability sets of the daemon, keeper, exe helper and notifier, plus the unit's `CapabilityBoundingSet`;
- `setup-keys` and `systemctl restart/reload`, with the log verifying afterwards;
- the same manifest workflow as the `install` stage;
- the same hardware baseline workflow as the `install` stage, with no "monitoring disabled" notice in the journal (the unit's sandbox lets the device thread open its uevent socket);
- a `log_tamper` alert reaching the notify adapters (this stage cannot trigger `hash_mismatch`, because systemd must be PID 1 and so `--pid=host` is not possible);
- a broken `eyelid.toml` failing the restart (readiness);
- a SIGSTOPped daemon killed and restarted by a 3 s watchdog;
- re-install and refused install;
- uninstall and `--purge`.

The log directory is a tmpfs (an ext4 loop image when tmpfs lacks the append-only flag), since the container's overlay root supports neither the flag nor fanotify name reporting. The taps are not pinned in the container (no BPF filesystem is mounted there), so nothing outlives the test on the host. The image build and `cargo fetch` use the host network (the bridge network may not reach a VPN or local resolver); the stages then run offline. The daemon stage takes about three minutes, mostly waiting for rotations and an epoch change. A failed check in any privileged stage copies the log, the daemon or script output and the configs to `$EYELID_E2E_OUT/e2e` (default `/tmp/eyelid-e2e/e2e`).

</details>

<details>
<summary><h2>License</h2></summary>

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.

The eBPF programs (`crates/eyelid-bpf/src/bpf/*.bpf.c`) declare the license string `Dual MIT/GPL` to the kernel, which requires a GPL-compatible declaration for the helpers they use; they are offered under MIT or, at your option, the GPL.

Security issues: see [SECURITY.md](SECURITY.md).

</details>
