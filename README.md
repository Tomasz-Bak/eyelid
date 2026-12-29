# Eyelid

Linux host telemetry daemon: eBPF process and socket tracing, passive DNS observation, hardware inventory and device monitoring, rule-based alerts, written to a hash-chained, forward-secure sealed binary log. Design: [ARCHITECTURE.md](ARCHITECTURE.md). Reference: `eyelidd(8)`, `eyelid-log(1)`, `eyelid-notify(1)`, `eyelid-top(1)`.

<details open>
<summary><h2>Quick Start</h2></summary>

Requires the tools under Prerequisites. `install.sh` picks systemd when `/run/systemd/system` exists, else OpenRC; `--init openrc|systemd` overrides.

**1. Build** (optional; `install.sh` builds first):

```bash
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-top -p eyelid-log -p eyelid-notify
```

**2. Install and start** (root). Creates the accounts, installs binaries, configs, units and man pages (`eyelidd`, `eyelid-log`, `eyelid-notify`, `eyelid-top`), starts `eyelidd` and `eyelid-notify`. `--viewer USER` adds USER to group `eyelid` (log read access; takes effect at next login).

```bash
sudo ./scripts/install.sh --viewer "$USER"
```

**3. Enable sealing.** Without a seal key the log is chained but unsealed. Store the printed seed off-host (see "Seal Key Security"), then restart `eyelidd`:

```bash
sudo eyelid-log setup-keys
```

**4. Operate:**

| Task | OpenRC | systemd |
|---|---|---|
| Restart | `rc-service eyelidd restart` | `systemctl restart eyelidd` |
| Status | `rc-service eyelidd status; rc-service eyelid-notify status` | `systemctl status eyelidd eyelid-notify` |
| Reload whitelist, rules, manifest, hardware baseline | `rc-service eyelidd reload` | `systemctl reload eyelidd` |
| Diagnostics | syslog, tags `eyelidd`, `eyelid-notify` | `journalctl -u eyelidd -u eyelid-notify` |
| Start at boot | enabled by `install.sh` (`default` runlevel) | enabled by `install.sh` |

**5. Read the log:**

```bash
eyelid-top                                                   # live dashboard
eyelid-log summary /var/log/eyelid                           # counts, top processes and domains, alerts
eyelid-log alerts --min-severity high --format csv -o a.csv  # alert export (JSON lines or CSV)
eyelid-log filter --type dns_query /var/log/eyelid
eyelid-log hardware /var/log/eyelid                          # hardware inventory of the newest run
eyelid-log verify --key-file seed.txt /var/log/eyelid        # chain and seals; run off-host
eyelid-log verify-json --json /var/log/eyelid-notify/alerts.jsonl --key-file seed.txt /var/log/eyelid
```

**6. Optional: early-boot capture** (see "Early Boot Monitoring"). Install the loader:

```bash
sudo ./scripts/install.sh --early-boot
```

Test once: at the GRUB menu press `e`, append `init=/usr/local/sbin/eyelid-init` to the `linux` line (plus `eyelid_real_init=/path` if init is not `/sbin/init`), boot with Ctrl-X. Check:

```bash
sudo dmesg | grep eyelid-init
grep -o 'init=[^ ]*' /proc/cmdline
```

`eyelidd`'s start message then reads `adopted the eBPF taps pinned in /sys/fs/bpf/eyelid (attached 1.2s after boot)` instead of `pinned the eBPF taps in /sys/fs/bpf/eyelid`.

Make it permanent in `GRUB_CMDLINE_LINUX_DEFAULT` (`/etc/default/grub`; recovery entries stay without it), then `grub-mkconfig -o /boot/grub/grub.cfg` or `update-grub`. Other loaders: add it to their kernel command line. `install.sh` never edits the command line.

> [!WARNING]
> A missing `init=` target is fatal without an initramfs (kernel panic). With an initramfs its init decides: ugrd warns on the console and boots `/sbin/init` (only `Running init: /sbin/init` in `dmesg`); others may drop to a rescue shell. The loader must be on the root filesystem, not a separate `/usr` the initramfs does not mount. Check `dmesg` after the test boot.

To undo: remove the parameter and regenerate the boot configuration, then `uninstall.sh`. While `/proc/cmdline` still names the loader, `uninstall.sh` refuses; `--force` overrides.

**Uninstall:** `sudo ./scripts/uninstall.sh`; `--purge` also removes configs, seal key, log and accounts.

</details>

<details>
<summary><h2>Architecture</h2></summary>

eBPF taps trace exec, exit and TCP state; a passive `AF_PACKET` observer pairs plaintext DNS queries and responses; encrypted DNS (DoT, DoQ, known DoH) is classified from connections. Records are attributed to processes, checked against `rules.toml` and written to a sealed segment log read by `eyelid-log`, `eyelid-top` and `eyelid-notify`. Hardware (USB, PCI, DMI, disks, NICs, CPU) is inventoried and kernel device events are compared with an audited baseline. Details: [ARCHITECTURE.md](ARCHITECTURE.md).

</details>

<details>
<summary><h2>Prerequisites</h2></summary>

| Requirement | Why |
|---|---|
| Linux 5.8+ | `BPF_MAP_TYPE_RINGBUF`, CO-RE |
| Linux 5.15+ | pinned taps (BPF links on tracepoints) |
| Linux 6.5+ | lost-event counter after the privilege drop |
| Linux 5.9+ | fanotify log tamper tap |
| `CONFIG_DEBUG_INFO_BTF` (`/sys/kernel/btf/vmlinux`) | CO-RE field offsets |
| Clang 16+ with BPF target | probe build; `CLANG=/path/to/clang` selects one |
| Rust 1.88+ | `rust-version` in `Cargo.toml` |

Test-only: the privileged stages of `scripts/docker-test.sh` (`daemon`, `install`, `systemd`) run in a qemu VM that boots the host's own kernel, so an eyelidd installed on the host sees nothing of them. The VM needs qemu with KVM (read/write access to `/dev/kvm`) and a kernel image with its modules: the first run copies a readable `/boot/vmlinuz-$(uname -r)` and `/lib/modules/$(uname -r)` into the VM cache, later runs boot the cached copies when `/boot` or the modules are gone; without either the script fails and names `--no-vm`. `--no-vm` runs the stages in privileged containers on the host kernel instead: the host's eyelidd then logs and alerts on their devices (the gadget `1209:0e2e`, `dummy_hcd`, `scsi_debug`, `netdevsim`), execs and file events, and its eyelid-top Hardware tab shows the devices (as removed once the stage ends). The `daemon` stage's hotplug checks load modules from `/lib/modules/$(uname -r)` (offered to the VM read-only). The VM has an emulated USB keyboard (`qemu-xhci`, `usb-kbd`) for the synthetic and forged uevent checks. A missing module makes its check `SKIP`; `scripts/docker-test.sh` lists them before starting. Eyelid itself needs none. Modules the stage loaded are unloaded at the end.

| Check | Modules | Kernel options |
|---|---|---|
| USB gadget (HID + mass storage) | `dummy_hcd`, `libcomposite`, `usb_f_hid`, `usb_f_mass_storage` | `CONFIG_USB_GADGET`, `CONFIG_USB_DUMMY_HCD`, `CONFIG_USB_CONFIGFS`, `CONFIG_USB_CONFIGFS_F_HID`, `CONFIG_USB_CONFIGFS_MASS_STORAGE` (needs `CONFIG_CONFIGFS_FS`) |
| Disk hotplug | `scsi_debug` | `CONFIG_SCSI_DEBUG` |
| NIC hotplug | `netdevsim` | `CONFIG_NETDEVSIM` |

</details>

<details>
<summary><h2>Building</h2></summary>

```bash
cargo check --workspace
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-top -p eyelid-log -p eyelid-notify
```

</details>

<details>
<summary><h2>Installation</h2></summary>

```bash
sudo ./scripts/install.sh   [--init openrc|systemd] [--viewer USER] [--early-boot] [--default-config] [--no-build]
sudo ./scripts/uninstall.sh [--init openrc|systemd] [--purge] [--force]
```

`install.sh` first runs `cargo build --release --locked` as the repository's owner (login shell), so a stale build is never installed; `--no-build` installs the existing build and refuses a binary older than its sources (cargo's `<bin>.d`). Binaries are read from `$CARGO_TARGET_DIR/release`, else `target/release`.

| Action | Result |
|---|---|
| Install | accounts `eyelid`, `eyelid-notify`; binaries; `notify-file` and `notify-mako` adapters; man pages; init scripts or units; configs `eyelid.toml`, `rules.toml`, `notify.toml`, `whitelist.txt`, comments-only `blocklist.txt` (each only when absent). Generates `/etc/eyelid/manifest.b3` and `/etc/eyelid/hardware.toml` when absent; creates `/etc/eyelid/images` (root, 0755). Enables and starts both services. |
| Re-install / upgrade | keeps configs, manifest and baseline; with a kept manifest, stops `eyelidd` while the binaries are replaced and refreshes their entries (`eyelidd manifest refresh --installed`, basis `install:eyelid-<version>`, one medium `manifest_change` per changed binary); updates an installed `eyelid-init` with or without `--early-boot` (with `--no-build`: refuses before any change if `eyelid-init` was not built); warns when `init=` names the loader but it is missing; restarts both services. |
| `--default-config` | replaces `eyelid.toml`, `rules.toml`, `notify.toml` (and the OpenRC `conf.d` files) with the shipped ones; each previous file is kept as `<file>.<UTC timestamp>`. Manifest, baseline and seal key are kept. |
| `--viewer USER` | adds USER to group `eyelid` |
| `--early-boot` | installs `/usr/local/sbin/eyelid-init` (test-run, then atomic rename). Never touches the kernel command line. |
| Kept `rules.toml` without a rule section | not rewritten; prints a hint per missing group (device, DNS, container, `[image_mismatch]`, `[stale_binary]`) to copy it from `init/rules.toml` |
| Kept `notify.toml` without `[adapter.file]` | not rewritten; prints a hint |
| Uninstall | stops services, removes code including `eyelid-init`. Keeps configs, rules, manifest, `/etc/eyelid/images`, hardware baseline (`hardware.toml`, `.prev`), seal key, log, accounts. Refuses while `/proc/cmdline` has `init=/usr/local/sbin/eyelid-init`; `--force` overrides. |
| `--purge` | removes everything, append-only segments and `/var/log/eyelid-notify` included |

</details>

<details>
<summary><h2>OpenRC Service Integration</h2></summary>

`supervise-daemon` services `eyelidd` and `eyelid-notify`. Config: `/etc/eyelid/eyelid.toml`; environment: `/etc/conf.d/eyelidd`, `/etc/conf.d/eyelid-notify` (`EYELID_NOTIFY_OPTS`). stdout goes to `/dev/null`, stderr to syslog (`logger -t eyelidd` / `eyelid-notify`).

```bash
rc-service eyelidd checkconfig        # capabilities and configuration
rc-service eyelidd start|stop|restart
rc-service eyelidd reload             # SIGHUP: whitelist, rules, manifest, blocklist, hardware baseline
rc-service eyelid-notify checkconfig  # adapter configuration
rc-update add eyelidd default         # only if disabled; install.sh enables it
```

</details>

<details>
<summary><h2>systemd Service Integration</h2></summary>

Units under `/usr/local/lib/systemd/`, tmpfiles entry for the log and seal state directories. No `/etc/conf.d`: settings live in `eyelid.toml`; everything else via drop-ins (`systemctl edit eyelidd`), which survive reinstalls. A drop-in replacing `ExecStart=` must clear it first with an empty `ExecStart=`.

```bash
systemctl status eyelidd eyelid-notify
systemctl reload eyelidd                 # SIGHUP
journalctl -u eyelidd -u eyelid-notify
journalctl -u eyelidd -p warning
```

### Readiness, reload and watchdog

- `Type=notify`: `start` returns after the boot frames are written and the taps and DNS observer run; start-up failure fails the unit. `reload` reports `RELOADING` then `READY`.
- `WatchdogSec=30s`, pinged from the main loop only while the tap and DNS threads make progress. A hung main loop, log writer or observer thread (not the tamper tap) gets killed; `Restart=on-failure`, at most 5 times in 60 s.
- `KillMode=mixed`: `SIGTERM` to the daemon alone, so it seals its `Shutdown` frame before its helpers are stopped.

### Journal priorities

Diagnostic lines carry `<2>`…`<6>` prefixes, so `journalctl -p` works. Notifier lines map severity `critical`→crit, `high`→err, `medium`→warning, `low`→info. OpenRC passes the same lines to `logger` unchanged.

### Sandbox

`eyelidd` starts as root and must observe the whole host; the sandbox restricts writes, not visibility.

| Setting | Value |
|---|---|
| `CapabilityBoundingSet` | only what the root phase, the drop and the two helpers use (reasons in the unit) |
| Writable | `/var/log/eyelid`, `/var/lib/eyelid`, `/sys/fs/bpf` (`ProtectSystem=strict`) |
| Also set | `ProtectHome=read-only`, `NoNewPrivileges`, `PrivateTmp`, restricted address families and namespaces, `MemoryDenyWriteExecute`, `LockPersonality` |
| Not set (would blind the monitor) | `ProtectProc`, `PrivatePIDs`, `PrivateDevices`, `PrivateNetwork`, `ProtectKernelTunables`/`Modules`/`Logs`, `ProtectControlGroups`, `SystemCallFilter` |

`eyelid-notify.service`: `eyelid-notify:eyelid`, no capabilities, read-only system, writes only to `/var/log/eyelid-notify`. Adapters inherit the sandbox; one that writes elsewhere needs `ReadWritePaths=` in a drop-in. Per-user desktop notifier: `eyelid-notify-desktop.service` (see "Desktop notifications (mako)").

</details>

<details>
<summary><h2>Standalone Execution (<code>eyelidd</code>)</h2></summary>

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

`--hash` takes one file per flag.

```bash
sudo eyelidd --no-bpf --format ansi                  # interactive, ANSI badges (root or CAP_NET_RAW)
sudo eyelidd --user eyelid --group eyelid            # root start, privilege drop
sudo eyelidd --no-observe --user eyelid --group eyelid   # taps only

# Scratch binary log, readable by you. --seal-key points at a nonexistent path so the
# production seal state is never opened (a key held by another eyelidd is refused anyway).
mkdir -p /tmp/eyelid-log
sudo eyelidd --no-bpf --format binary --log-dir /tmp/eyelid-log --seal-key /nonexistent/seal.key --user "$USER" --group "$(id -gn)"
eyelid-log summary /tmp/eyelid-log
```

</details>

<details>
<summary><h2>POSIX Signals &amp; Dynamic Reload</h2></summary>

| Signal | Effect |
|---|---|
| `SIGINT`, `SIGTERM` | clean shutdown: reports unanswered queries, flushes, empties (does not unlink) the PID file; the `flock` lives on its inode |
| `SIGHUP` | re-reads whitelist, rules, manifest, DNS blocklist, hardware baseline. One `reload` record per file; one `manifest_change` alert per changed manifest entry. Unreadable whitelist: previous entries kept, stderr warning. Invalid rules, manifest or blocklist: whole previous ruleset kept, `notice` logged. |

</details>

<details>
<summary><h2>Linux Capabilities &amp; Privilege Management</h2></summary>

**Root start with privilege drop (production).** As root with `--user` (`--group` defaults to the user's name), `eyelidd` opens the DNS socket, loads BPF maps and probes, seeds socket tables, then drops permanently (`setgroups`, `setgid`, `setuid`, `PR_SET_NO_NEW_PRIVS`). Non-root start without `--no-bpf` is rejected. Two helpers are forked while still root and single-threaded, under the same `--user`:

| Helper | Keeps | Does |
|---|---|---|
| exe helper | `CAP_SYS_PTRACE`, `CAP_DAC_READ_SEARCH` | opens `/proc/<pid>/exe`, returns BLAKE3 and real path of the executed binary (`exe_path`); reads allowlisted root-only sysfs attributes. Missing capabilities: `eyelidd` refuses to start (containers: `--cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH` or `--privileged`). Dies later: one warning (`eyelid-top` header turns red), fallback to hashing by absolute path. |
| log keeper | `CAP_LINUX_IMMUTABLE` | sets `chattr +a` on segments, retires old segments |

**`--no-bpf` with file capabilities.** DNS only, no process attribution, no encrypted-DNS detection. Needs only `CAP_NET_RAW`, dropped once the socket is open:

```bash
sudo setcap cap_net_raw=+ep /usr/local/bin/eyelidd
eyelidd --check-caps   # exit 0 with CAP_NET_RAW or as root, else 1 with remediation
```

</details>

<details>
<summary><h2>DNS Observation</h2></summary>

Passive: an `AF_PACKET` socket on all interfaces with a locked (`SO_LOCK_FILTER`) UDP/53 filter. Not in the resolution path; `/etc/resolv.conf` untouched; a stopped or crashed daemon cannot break DNS. One `dns_query` record per exchange: client, `server_addr`, name, type, `rcode`, latency, answers, and the sending process (with taps).

- Sees queries to any server, including ones bypassing the configured resolver. No response within `response_timeout_ms`: logged without `rcode`. A response that still arrives within `late_window_ms` (default 30 s) after that is logged as the late answer to its query (a second event flagged `late`, with the real latency; summaries and `eyelid-top` count the query once), not as unsolicited.
- Spoofing and hijacking: a second, different response to one query raises `dns_conflicting_response` (critical); a query to a server that is not a configured resolver raises `dns_unlisted_resolver` (high). The configured resolvers are the `nameserver` lines of `/etc/resolv.conf` (and systemd-resolved's upstream list), re-read when the file changes: every change raises `dns_resolver_change` (low, medium when it adds a resolver outside `allow`) naming the process that wrote the file and its ancestors, found by a `fanotify` watch; with `writers` set, a change made by a process none of whose ancestry runs one of those executables is high. List your VPN and home resolvers in `[dns_unlisted_resolver] allow` so a VPN reconnecting is only a low alert, and set `min_severity = "medium"` on the notifier adapters to keep low ones out of your notifications.
- Blind to DNS over TCP, fragmented datagrams, IPv6 with extension headers.
- Kernel packet drops are reported as a `notice`.
- The daemon keeps only the socket descriptor: a compromised daemon reads DNS datagrams, nothing else on the wire.

### Encrypted DNS

`encrypted_dns` records (process, endpoint, `basis`); requires the taps.

| Kind | Detected when | `basis` |
|---|---|---|
| `dot` | TCP to port 853 | `port` |
| `doq` | UDP to port 853 | `port` |
| `doh` | TCP to 443 of a built-in public resolver, by address or resolved hostname | `known_address`, `known_hostname` |

`doh` is heuristic (those hosts serve ordinary HTTPS too). Not detected: DoH to unlisted resolvers, DoH over HTTP/3. Same process and endpoint within 30 s: reported once.

</details>

<details>
<summary><h2>Early Boot Monitoring (<code>eyelid-init</code>)</h2></summary>

Taps are pinned in `/sys/fs/bpf/eyelid` and keep filling the ring buffer while no daemon runs. `eyelidd` adopts a pinned set at start and drains the backlog, else loads and pins its own. Restarts, rotation and upgrades lose no process or socket events.

`init=/usr/local/sbin/eyelid-init` (with an initramfs: the init it switches to) runs as PID 1: mounts `/proc`, `/sys`, tracefs and bpffs if missing, attaches and pins the taps from a child, then execs the real init with the same arguments ~15 ms later: `eyelid_real_init=<path>`, else `/sbin/init`, `/etc/init`, `/bin/init`, `/bin/sh`. Fail-open: a load error, child crash or load exceeding 10 s is logged to the kernel log and boot continues unmonitored.

- The daemon-start process snapshot then holds only processes older than the taps (essentially init); the rest comes from the backlog with original timestamps, after the `boot` line.
- Ring buffer: 8 MiB (~25,000 process events). Overflow before the daemon drains it is counted by the kernel and reported once as a `notice` (`eBPF ring buffer was full: N events lost`).
- Pins are build-specific: a different build, or an incomplete set, is discarded and replaced, with a `notice`.
- `eyelid-init --load` pins taps on a running system; `--unload` removes the pins. Otherwise they last until reboot.

</details>

<details>
<summary><h2>Log Format and Layout</h2></summary>

```
/var/log/eyelid/
├── eyelidd-0000000001.elog   # segments in index order; never renamed or reopened
├── eyelidd-0000000002.elog
└── current.elog -> eyelidd-0000000002.elog
```

Segments begin with `SegmentStart` and end with `SegmentEnd` (rotation), `Shutdown` (clean stop) or nothing (crash). Every frame carries a BLAKE3 link to its predecessor across segments and runs. Uncompressed (compression breaks tailing and append-only). No JSON output; use `eyelid-log`.

Rotation and retention are done by the log keeper, not logrotate. `[log]` in `eyelid.toml` (`--log-dir` overrides `dir`):

| Key | Default | Meaning |
|---|---|---|
| `dir` | `/var/log/eyelid` | segment directory; `""` = binary to stdout, no rotation, never sealed |
| `segment_max_bytes` | 64 MiB | rotate at size (1 MiB - 1 GiB) |
| `segment_max_age` | 1d | rotate at age (1 min - 30 days) |
| `retain_bytes` | 2 GiB | total budget, oldest retired first (≥ 2 × `segment_max_bytes`) |
| `retain_age` | 0 (off) | also retire segments whose last frame is older (≥ `retain_min_age`) |
| `retain_min_age` | 7d | never retire younger segments; over budget writes a notice (≤ 365d) |
| `append_only` | true | `chattr +a` on segments |

A custom `dir` must exist, `eyelid:eyelid 0750`; services create only `/var/log/eyelid`. Under OpenRC stdout is `/dev/null`, so `dir = ""` and `--format ansi` are for interactive runs only.

</details>

<details>
<summary><h2>Log Integrity</h2></summary>

| Control | Property |
|---|---|
| Append-only | `chattr +a` per segment: truncate, rename, delete and in-place writes refused until root clears the flag. Unsupported filesystem: notice, continue. |
| Tamper tap | fanotify on the log directory; any create, delete, rename, `chattr` or close-after-write not by the daemon or keeper writes a `log_tamper` frame (pid, `comm`, operations). Best-effort: disabled with one `log tap disabled: <reason>` line if refused. Cannot see root clearing the flag and killing the daemon. |
| Chain | always on, unkeyed; `eyelid-log verify` reports `ChainBreak`, sequence gaps, missing segments with offsets |
| Seals | forward-secure MAC on heartbeat, rotation and shutdown frames (journald FSS model). Key ratchets every epoch (default 15m, 1m-1d); the old key is overwritten, so root at *t* cannot forge seals before *t*. |

```bash
sudo eyelid-log setup-keys [--path P] [--epoch 15m] [--force]   # prints the seed once; store off-host; restart eyelidd

eyelid-log verify --key-file seed.txt /var/log/eyelid
eyelid-log verify --key-file - /var/log/eyelid < seed.txt
eyelid-log verify --key-file old-seed.txt --key-file seed.txt /var/log/eyelid   # spans a re-key
eyelid-log verify /var/log/eyelid            # no key: chain only, seals "not checked"
eyelid-log verify --strict /var/log/eyelid   # also fails unclean stops, torn tail, retired-during-scan, unsealed runs
```

- Exit 0 clean, 1 any anomaly (invalid or late seal, run-counter gap), 2 usage.
- The seed is read from a file or stdin, never argv. A seed not matching a run's fingerprint is an error.
- Verify the directory: a single segment reports its predecessor as unaccounted for.
- Long unsealed tail: error in older runs, warning in the newest (also with `--strict`).
- `/var/lib/eyelid/seal.key`: 8192 bytes, two 160-byte slots at offsets 0 and 4096. Threat model: ARCHITECTURE.md section 10.

</details>

<details>
<summary><h2>Detection Rules &amp; Notifications</h2></summary>

Rule matches are written as `alert` frames. `eyelid-notify` forwards alerts, `log_tamper` frames, daemon notices and integrity anomalies to syslog and adapters. Every daemon notice has a category and a severity set per category in `[notices]` (`eyelid.toml`), so adapters' `min_severity` drops routine notices. Alerts also appear in `eyelid-log summary`, the `eyelid-top` Alerts tab, and exports (`eyelid-log alerts`, `eyelid-top --export-alerts`).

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

`/etc/eyelid/rules.toml`, selected by `[telemetry] rules` or `--rules`; none configured = no rules. Strict parsing: unknown section or key, bad value or unreadable file aborts startup; at reload the previous ruleset stays and a notice is logged.

- Absent section = rule off. Present section = on unless `enabled = false` (the shipped file disables `privilege_change` and `new_listener` this way).
- Every rule takes `severity` (`low|medium|high|critical`). Lists are one space-separated string; comm names are kernel comms (≤ 15 bytes).
- Dedup: same key at most once per 10 minutes. Exec rules also check processes running at daemon start (`snapshot = true`).

| Rule | Default | Severity | Fires when | Keys | Alert details |
|---|---|---|---|---|---|
| `hash_mismatch` | on | critical | a manifest-listed host binary runs with another BLAKE3 (unlisted, unhashable or a container's own file: never) | `manifest` | `path`, `expected`, `actual`, `filename` (if differs), `uid`, `ppid`, `snapshot` |
| `foreign_exec` | on | medium | exec of a container's own file (not the host's file at that path) from the image layers; needs the exe helper | `allow` (glob patterns on the cgroup leaf) | `path`, `hash`, `cgroup`, `mntns`, `snapshot` |
| `image_mismatch` | on | critical | exec of a file from an audited container image layer (`eyelidd manifest image`) whose digest differs from the layer manifest or is not listed; replaces `foreign_exec`, a match raises nothing; needs the exe helper | `image_manifests` (directory, default `/etc/eyelid/images`) | `path`, `hash`, `expected` (if listed), `layer`, `image`, `cgroup`, `mntns`, `snapshot` |
| `foreign_exec_dropped` | on | high | exec of a container file from the overlayfs writable layer; no allowlist | | `path`, `hash`, `cgroup`, `mntns`, `upperdir`, `snapshot` |
| `stale_binary` | on | low | a deleted binary whose helper-taken digest the manifest or `manifest.b3.prev` lists for the original path (process outliving an upgrade); replaces `fileless_exec` for it | | `path`, `hash`, `matched` (`current`/`previous`), `uid`, `ppid`, `snapshot` |
| `fileless_exec` | on | critical | exec from `/memfd:` or a deleted or unlinked binary not matched by `stale_binary` (also when the process exits before the helper reads it) | | `path`, `uid`, `ppid`, `snapshot` |
| `writable_dir_exec` | on | high | exec from `dirs` (`/tmp /var/tmp /dev/shm`) | `dirs`, `allow_paths`, `allow_parents` | `path`, `uid`, `ppid`, `parent_comm` |
| `service_shell` | on | high | a `services` process starts a `shells` program | `shells`, `services` | `parent_comm`, `ppid`, `path`, `uid` |
| `privilege_change` | off | high | root process whose parent ran non-root, parent not in `allow_parents` | `allow_parents` | `parent_comm`, `parent_uid`, `ppid`, `path` |
| `shell_connect` | on | high | a `comms` program opens outbound TCP | `comms`, `ports`, `ignore_loopback` | `remote`, `remote_domain`, `local_port` |
| `new_listener` | off | medium | TCP listen on a port not in `allow_ports` by a program not in `allow_comms` | `allow_ports`, `allow_comms`, `ignore_loopback` | `address`, `port` |
| `dns_blocklist` | on | high | query for a listed domain or subdomain | `blocklist` | `domain`, `listed`, `qtype`, `server` |
| `dns_conflicting_response` | on | critical | two different responses (addresses or rcode) to one query, same client, server, id and question: one is forged | | `domain`, `qtype`, `server`, `client`, `first_rcode`, `first_answers`, `second_rcode`, `second_answers` |
| `dns_unlisted_resolver` | on | high | query to a server not listed in the `resolv_conf` files (the previous ones stay valid 60 s after a change) nor in `allow`; loopback skipped; quiet when no file lists a resolver | `resolv_conf`, `allow`, `ignore_loopback` | `domain`, `qtype`, `server`, `client`, `resolvers` |
| `dns_resolver_change` | on | medium | the resolvers of the `resolv_conf` files changed; medium when one outside `[dns_unlisted_resolver] allow` was added, `allowed_severity` (low) otherwise, `writer_severity` (high) when a process that wrote them, with all its ancestors, runs none of `writers` | `allowed_severity`, `writers`, `writer_severity` | `old`, `new`, `added`, `files`, `writer`, `lineage`, `writer_allowed` |

Device rules (`hardware_change`, `usb_*`): see "Hardware Inventory & USB Monitoring". Manifest handling: see "Integrity Manifest Management".

Common false positives:

| Rule | Typical cause | Tune |
|---|---|---|
| `foreign_exec` | every container image binary of an unaudited layer | audit the layer (`eyelidd manifest image`), or `allow` |
| `fileless_exec` | JIT or sandbox launchers; a process outliving an upgrade that `stale_binary` cannot match (no manifest entry or digest) | `enabled = false` |
| `writable_dir_exec` | builds, tests, installers in `/tmp` | `allow_paths`, `allow_parents` |
| `service_shell` | services shelling out (PHP mail, node, java tooling) | trim `shells`/`services` |
| `privilege_change` | setuid helpers, session components | `allow_parents` |
| `shell_connect` | admin `nc`/`telnet`, `/dev/tcp` scripts | narrow `comms`, `ports` |
| `new_listener` | new daemons, dev servers | `allow_ports`, `allow_comms` |
| `dns_blocklist` | listed domain used legitimately | remove from file |
| `dns_unlisted_resolver` | `dig @server`, a local stub's upstreams (dnsmasq, unbound), VMs or containers routed through the host | add the server to `allow` |
| `dns_resolver_change` | VPN connecting, another network's DHCP resolver (low unless a new resolver is outside `allow`) | add its resolvers to `[dns_unlisted_resolver] allow`; list the connecting program in `writers` |

**Blocklist** (`/etc/eyelid/blocklist.txt`): one domain per line, `#` comments, invalid lines skipped, case-insensitive, matches subdomains. Empty = matches nothing. Missing at startup: rule disabled with a notice; missing at reload: reload fails, previous rules kept.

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

Runs as `eyelid-notify` (group `eyelid`). Options: `EYELID_NOTIFY_OPTS` (OpenRC) or an `ExecStart` drop-in (systemd). An invalid `notify.toml` prevents start. Starts at the log tail: frames written while stopped are not sent (`eyelid-log summary` still has them). Missing log: retried every 3 s. Each notification is also one stderr line (syslog tag `eyelid-notify`).

| Source | `type` | `rule` | `severity` |
|---|---|---|---|
| `alert` frame | `alert` | rule id | from the rule |
| `log_tamper` frame | `log_tamper` | `log_tamper` | `high` |
| `notice` frame | `notice` | `daemon_notice` | from the notice (`[notices]`) |
| decoder anomaly | `anomaly` | `log_integrity` | `high` |

### Adapters

Delivery channels are external programs listed in `/etc/eyelid/notify.toml` (`0640 root:eyelid`). Each notification goes to every adapter whose `min_severity` it meets, in file order.

- Executed directly: no shell, no arguments, as the notifier's user.
- Environment: only `PATH=/usr/bin:/bin`, `EYELID_TYPE`, `EYELID_RULE`, `EYELID_SEVERITY`, `EYELID_HOST`, `EYELID_PID` (empty if unknown), `EYELID_COMM`, `EYELID_SUMMARY` (control chars escaped), plus `pass_env` names.
- stdin: one JSON line. Exit 0 = success.
- Killed after `timeout_secs`. Timeout, non-zero exit or failed start: stderr report, remaining adapters still run. No retries.

```toml
[adapter.email]
command = "/usr/local/libexec/eyelid/notify-email"   # absolute path, required
min_severity = "high"                                # low (default), medium, high, critical
timeout_secs = 30                                    # 1..3600, default 10

[adapter.pager]
command = "/usr/local/libexec/eyelid/notify-pager"
min_severity = "critical"
pass_env = "HTTPS_PROXY"                             # space-separated variable names
```

Unknown sections or keys are errors. Restart `eyelid-notify` after editing.

Payload (schema v1):

```json
{"v":1,"type":"alert","rule":"hash_mismatch","severity":"critical","time":"2026-12-19T10:04:05.123Z","timestamp_ns":1797674645123000000,"host":"web1","pid":4242,"comm":"ls","summary":"binary /usr/bin/ls does not match the manifest","details":{"path":"/usr/bin/ls","expected":"7f1e…","actual":"02a9…","uid":"0","ppid":"4100"},"src":{"segment":3,"seq":1042,"link":"9c41d0e7a2b35f6819ae04c7d2b8f130"}}
```

| Field | Contract |
|---|---|
| `v` | schema version (`1`). Check it; ignore unknown keys. Removing or retyping a field bumps it. |
| `details` | object of strings, unique keys; repeats renamed `key#2`, `key#3`, … (same in CSV) |
| `src` | last key: `segment` (index or `null`), `seq` (frame number in segment), `link` (chain link, 32 hex). `null` for `anomaly`. |
| `host` | producer's hostname; not in the log, unverifiable |

Process-controlled text (`comm`, paths, `summary`) is escaped but untrusted: sanitize before mail headers or shell use.

### Alert file (`notify-file`)

Enabled in the shipped `notify.toml`:

```toml
[adapter.file]
command = "/usr/local/libexec/eyelid/notify-file"
```

Appends each payload as one line to `/var/log/eyelid-notify/alerts.jsonl` (`0640 eyelid-notify:eyelid`; readable by group `eyelid`, e.g. `jq 'select(.severity == "critical")'` or a SIEM shipper).

| Aspect | Behavior |
|---|---|
| Rotation | at 16 MiB to `alerts.jsonl.1` (replaced), ~32 MiB total |
| Settings | `NOTIFY_FILE_PATH` (absolute; directory must exist and be writable), `NOTIFY_FILE_MAX_KB` (`0` = never rotate); export in the notifier's environment and list in `pass_env` |
| Directory | `/var/log/eyelid-notify` `0750 eyelid-notify:eyelid`, from tmpfiles (systemd) or the init script (OpenRC) |
| Input | refuses symlinks; rejects anything but one JSON object on one line |
| Trust | not evidence: the notifier account can rewrite it. The sealed log is the record; verify lines with `verify-json`. |
| Display | non-ASCII and bidi text is stored as logged: read with `jq` or `less`, not `cat` |

#### Checking a JSON line against the log

`eyelid-log verify-json` parses each line strictly, finds the frame by `src.link`, rebuilds the notification and compares (key order ignored, `host` taken from the line):

```bash
eyelid-log verify-json --json /var/log/eyelid-notify/alerts.jsonl --key-file seed.txt /var/log/eyelid
eyelid-log alerts --min-severity high | eyelid-log verify-json --json - /var/log/eyelid
```

- Per line: `verified (…)`, `MISMATCH <field>`, `not found`, `invalid: …`, `unverifiable` (anomalies), or `SEAL <STATE>`; then a summary. Exit 0 only if every line verifies, 1 otherwise, 2 usage. `--strict` also fails unsealed, unchecked, not-yet-covered and unverifiable lines. States and seal coverage rules: `eyelid-log(1)`.
- Proves the line matches the log, not that the log is intact (`eyelid-log verify`). On unsealed runs correctly chained forgeries are indistinguishable: consistency only, not authenticity.

### Desktop notifications (mako)

`/usr/local/libexec/eyelid/notify-mako` sends each notification via `notify-send` to any `org.freedesktop.Notifications` server. Needs the user's session bus, so it runs in a per-user `eyelid-notify`; that user needs group `eyelid`.

```toml
# ~/.config/eyelid/notify.toml
[adapter.desktop]
command = "/usr/local/libexec/eyelid/notify-mako"
pass_env = "DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR"
min_severity = "medium"
```

```bash
# ~/.config/sway/config (without systemd)
exec eyelid-notify --config ~/.config/eyelid/notify.toml

# systemd: export the bus to the user manager, then use the shipped user unit
exec dbus-update-activation-environment --systemd DBUS_SESSION_BUS_ADDRESS WAYLAND_DISPLAY   # sway config
systemctl --user enable --now eyelid-notify-desktop                                          # once
```

`pass_env` is required when the bus is not at `$XDG_RUNTIME_DIR/bus` (e.g. `dbus-launch`). App name `eyelid`, category `eyelid.<type>`, urgency `low`→low, `medium`→normal, `high`/`critical`→critical; text is Pango-escaped.

```ini
# ~/.config/mako/config
[app-name=eyelid urgency=critical]
background-color=#8b0000
default-timeout=0
```

</details>

<details>
<summary><h2>Integrity Manifest Management</h2></summary>

`/etc/eyelid/manifest.b3` holds the expected BLAKE3 of system binaries and drives `hash_mismatch`. It is the obvious target after a binary swap, so every change is annotated, re-verified, sealed and alerted; the daemon never writes it.

| File | Purpose |
|---|---|
| `/etc/eyelid/manifest.b3` | `<blake3>  <path>` per line (`whitelist.txt` format); `root:root 0644` |
| `/etc/eyelid/manifest.b3.prev` | previous version, kept by every `eyelidd manifest` write |
| `[hash_mismatch] manifest` | path the daemon loads and the write commands accept |
| `/usr/local/libexec/eyelid/manifest-refresh` | package-manager hook |
| `/etc/apt/apt.conf.d/80eyelid-manifest` | runs the hook after each dpkg run |
| `/etc/portage/bashrc` (marked block) | runs the hook after each merged package |

### Initial setup

`install.sh` generates it once, when absent, from `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`. Do this only on a trusted system: the disk content becomes the reference. Manual build:

```bash
sudo sh -c 'find /usr/bin /usr/sbin -maxdepth 1 -type f -print0 | sort -z | xargs -0 -n1 eyelidd --hash > /etc/eyelid/manifest.b3'
sudo rc-service eyelidd reload   # or systemctl reload eyelidd
```

Missing or empty at startup: `hash_mismatch` disabled with a notice. Never regenerate the whole file later; that blesses whatever is on disk.

### Commands

```bash
eyelidd manifest diff                                   # exit 1 if any listed file differs
sudo eyelidd manifest refresh --reason "apt upgrade openssh" /usr/bin/ssh
sudo eyelidd manifest refresh --package openssh-client --reason "apt upgrade openssh"
sudo eyelidd manifest refresh --all --reason "full upgrade"
sudo eyelidd manifest add --reason "new tool" /usr/local/bin/mytool
sudo eyelidd manifest remove --reason "package removed" /usr/bin/oldtool
```

- Writes need root, `--reason` (1-200 chars, no control/bidi/invisible chars), and a root-owned, non-group/other-writable manifest. Atomic under a lock, previous kept as `.prev`, daemon reloaded (`--no-reload` skips). Nothing to change: exit 0, no write.
- Verification (default): the file must match its package database digest (dpkg `*.md5sums`, portage `CONTENTS`, rpm). Basis recorded: `dpkg:<pkg>`, `portage:<cat>/<pf>`, `rpm:<nvr>`. Unverifiable: refused; `--verified-only` skips with a note instead.
- `--force`: no verification, basis `forced`, always a critical alert. For unpackaged files you checked yourself.
- `--installed`: eyelid's own five binaries, basis `install:eyelid-<version>`, re-verified by the daemon (medium); run by `install.sh`.
- Each entry gets `#@ changed=… by=… basis=… reason=…` (`by` = login uid, survives sudo); removals leave a `#@ removed` tombstone.
- Exit: 0 success, 1 refused or failed (incl. failed reload; the write stays), 2 usage. Full option matrix: `eyelidd(8)`.

### After package upgrades

| Package manager | Behavior |
|---|---|
| dpkg (apt) | hook after each dpkg run: `refresh --all --verified-only` |
| portage | hook after each merge: `refresh --package CAT/PF --verified-only` |
| rpm (dnf, zypper) | no hook; run `sudo eyelidd manifest refresh --all --verified-only --reason "dnf upgrade"` |

Unverifiable entries stay and keep alerting. The hook never fails the package manager. The portage block is edited only between its own markers (each present exactly once, in order); if `bashrc` defines `post_pkg_postinst` or the markers are damaged, the file is left alone and the line to add is printed (a definition in a sourced file is not detected). `uninstall.sh` removes hook, apt drop-in and `bashrc` block.

### Procedure

1. Upgrade; the hook refreshes package-verified entries.
2. `eyelidd manifest diff` (sudo if files are unreadable). Remaining `changed` lines are unvouched.
3. Explain each (local build, unowned file, broken install, tampering) before touching the manifest; `hash_mismatch` alerts give when and by whom it ran.
4. Refresh with a specific `--reason`; `--force` only for unowned files. eyelid's own binaries: `install.sh` refreshes them with `--installed`.
5. Confirm the `manifest_change` alerts arrived off-host with matching `by`, `basis`, `reason`. An unexplained one is an incident.
6. No hand edits. While the daemon is stopped, at most one `eyelidd manifest` write: any other change is critical at next start.

### What gets recorded

Each reload diffs old and new manifest: one `manifest_change` alert per entry with `path`, `old`, `new`, `basis`, `by`, `reason`, `changed`, `reverified` (`ok`, `failed: …`, `unavailable: …`; rpm is always `unavailable`).

| Change | Severity |
|---|---|
| package-verified refresh or add, re-verified or `unavailable` | medium |
| `refresh --installed` (eyelid's own binaries, by `install.sh`), re-verified | medium |
| removal with a new tombstone | high |
| `hash_mismatch` disabled by reload | high |
| `--force`, hand edit, reused annotation, removal without tombstone, failed re-verification | critical |
| changed while the daemon was stopped (caught at next start) | critical; per entry as above when `manifest.b3.prev` matches the logged fingerprint |

The daemon logs `manifest <path>: <N> entries, fingerprint <16 hex>` at start, reload and rotation, and at start compares with the last one logged: the newest segment holding a notice for the path, else the seal key's saved fingerprint.

### Container images

`hash_mismatch` never judges a container's own files. Audit an image's layers instead, after every pull or build, while the image is known good (the layer contents become the reference):

```bash
sudo eyelidd manifest image --layers "$(docker inspect -f '{{.GraphDriver.Data.LowerDir}}' app:1)" --name app:1
sudo eyelidd manifest image --pid 4242                  # the lower layers of a running container's overlayfs root
sudo eyelidd manifest image --prune                     # after `docker image prune`: drop manifests of deleted layers
```

- One manifest per lower layer in `/etc/eyelid/images/` (`image_manifests` in `[image_mismatch]`), named by the first 16 hex of BLAKE3 of the layer's canonical path; `--name` and the time are recorded in it. Only executables (any execute bit) are listed; symlinks are not followed. The writable upper layer is never audited.
- An already audited layer is refused without `--force` (nothing is written for any layer). `--prune` removes only manifests whose layer directory is gone. After a write or prune the daemon is reloaded (`--no-reload` skips).
- A container exec is checked against the topmost lower layer that holds the file: a digest match is silent (no `foreign_exec`, no `containers` notice); a different digest or an unlisted path is a critical `image_mismatch`. Unaudited layers stay `foreign_exec`; files in the writable layer stay `foreign_exec_dropped`.
- The daemon reads the directory at start and reload; a file that is not root-owned, is group/other-writable, does not parse or does not match its name is skipped with a `manifest` notice. Needs overlayfs (docker and podman default); other storage drivers stay `foreign_exec`. Full reference: `eyelidd(8)`.

### Limits

- Package verification is a consistency check, not a boundary: root can edit the package database too. The control is the sealed, off-host-forwarded alert.
- rpm and daemon-unreadable files are not re-verified (the unprivileged daemon runs no programs).
- Alerts after a root compromise can be suppressed; earlier sealed ones cannot be removed undetected.
- Layer manifests are only as good as the moment they were written: an image already tampered with at audit time is blessed.

</details>

<details>
<summary><h2>Hardware Inventory &amp; USB Monitoring</h2></summary>

Each start logs the hardware inventory; kernel device events are logged as they occur; both are compared with `/etc/eyelid/hardware.toml`. Disable with `[devices] monitor = false` or `--no-devices`.

> [!IMPORTANT]
> Monitoring only: no blocking, authorization or deauthorization. Alerts follow the kernel binding the device; a malicious keyboard may already have typed. USBGuard-style blocking (`authorized=0`) is planned for a future release.

### What is recorded

| Class | Item key | Attributes (examples) |
|---|---|---|
| `usb` | `vid:pid:serial`, else `vid:pid@port` | `manufacturer`, `product`, `port`, `interfaces` (class/subclass/protocol) |
| `pci` | slot (`0000:00:1f.3`) | `vendor`, `device`, subsystem ids, `class`, `revision`, `driver` (bound driver) |
| `dmi` | `dmi` | vendor, product, BIOS, root-only serials and UUID |
| `block` | `wwn:…`, else `serial:<model>:<serial>` | `model`, `serial`, `wwn`, `removable`, `transport` (whole disks) |
| `net` | `mac:<permanent address>` | `driver`, `bus`, `parent` (`pci:<slot>`, `usb:<vid>:<pid>[:<serial>]`, else `<subsystem>:<name>`), `perm_addr` (physical only) |
| `cpu` | `cpu` | model, family, stepping, `microcode`, `logical_cpus` |

- Duplicate keys within a class (cloned serials): later one stored as `<key>#<sysfs name>`. `/devices/virtual/` is never recorded.
- `hw_inventory` records per class with a digest, at start and on change; `device_event` per add, remove, change, bind or rescan finding.
- Root-only attributes (DMI and disk serials): read as root at start, then via the exe helper (allowlisted paths, separate channel). DMI is read once.
- Source: kernel uevent netlink (non-kernel senders ignored, no capability needed). Buffer overrun or `[devices] rescan_secs` (default 600; `0` off; 60-86400) triggers a full rescan.

### Rules

In `rules.toml`. `allow`: space-separated `vid:pid` or `vid:pid:serial`. *Known* USB device = key present in the baseline.

| Rule | Default | Severity | Fires when |
|---|---|---|---|
| `hardware_change` | on | high; `dmi` critical | PCI, disk, NIC, DMI or CPU added, removed or changed vs baseline (`classes`, default `pci dmi block net cpu`; `usb` rejected). Removal of removable hardware is ignored. |
| `usb_unknown_device` | on | medium | USB device not in baseline and not allowed |
| `usb_new_hid` | on | high | unknown USB device with a HID interface (BadUSB) |
| `usb_identity_mismatch` | on | critical | known USB device presenting different interfaces |
| `usb_suspicious_composite` | on | high | device that is HID plus storage or network, even if known |
| `usb_mass_storage` | off | low | any USB mass storage interface |
| `hardware_baseline_change` | always | medium; critical | baseline changed at reload: medium if annotated, critical for `--force` or hand edit, critical if changed while stopped |

Baseline path: `[hardware_change] baseline` (default `/etc/eyelid/hardware.toml`). Missing or invalid: all device rules disabled, notice `device rules disabled: <why>`. USB identity is device-chosen: an exact clone of a trusted keyboard is caught only if its interfaces differ. Serial-less devices changing ports have no stable identity.

### Baseline workflow

Created once by `install.sh` from attached hardware (install on a trusted system), never regenerated. Change it only with `eyelidd hardware`:

```bash
eyelidd hardware show                       # live inventory; non-root omits root-only attributes (warns)
eyelidd hardware show --baseline            # baseline with annotations
sudo eyelidd hardware diff [--class C]...   # exit 1 if different; needs root
sudo eyelidd hardware accept --reason "new docking station" usb:17ef:1234:ABC123
sudo eyelidd hardware accept --all --reason "reviewed after RAM and NIC swap"
sudo eyelidd hardware remove --reason "dock returned" usb:17ef:1234:ABC123
```

- IDs are `class:key` from `show`. `accept` records the live item (absent IDs refused); `--all` takes every difference, fixed-hardware removals included.
- Writes need root and `--reason` (≤ 200 chars); atomic under lock, `.prev` kept, annotated, daemon reloaded (`--no-reload` skips).
- `--force` required to: accept a USB device with changed interfaces, re-accept a tombstoned USB or DMI key, change or remove the DMI item. Records basis `forced`; critical alert at next reload.
- An unparsable, non-root-owned or group/other-writable baseline is never modified. Hand edits alert critical.
- Exit: `show` 0/1; `diff` 0 same, 1 differs, 3 failed (no baseline, unreadable, not root); `accept`/`remove` 0/1; 2 usage.
- Daemon logs `hardware baseline <path>: <N> entries, fingerprint <16 hex>` at start, reload, rotation.

### Reading it back

```bash
eyelid-log filter --type device_event /var/log/eyelid     # device events
eyelid-log filter --type device /var/log/eyelid           # events and inventories
eyelid-log summary /var/log/eyelid                        # Devices section
eyelid-log timeline --pid 4321 --at 2026-12-25T10:15:00Z  # includes device events near T
eyelid-log hardware [--run N | --at T] [--class C]... /var/log/eyelid
```

- `filter` prints device frames only when selected by `--type`; `--pid`, `--comm`, `--domain`, `--exe-hash` exclude them.
- `summary` Devices: event counts by class and action, USB devices with first and last sighting, per-run item count and digest, `CHANGED since the previous run` on digest change.
- `hardware` reassembles the inventory and recomputes digests (`verified`, `unverified`, `MISMATCH`); any warning exits 1.
- `eyelid-top` tab 2 shows per-item baseline status (see Dashboard).

### Limits

- Pre-existing devices are found by the start-up scan; their alerts carry the scan time.
- A separate network namespace receives no uevents; only the periodic rescan applies.
- Without the exe helper (`--no-bpf`, helper lost, read denied) root-only attributes are read at start only; a disk reappearing at the same path with identical model, size, removable and transport keeps its old serial, so an identical replacement is taken for the original.
- Device-supplied strings are escaped in alerts and `eyelid-log`; bidi and zero-width characters as `\u{…}`.
- Frame kinds 15 (`device_event`) and 16 (`hw_inventory`) were added in 0.2.0; 0.1.x readers reject logs containing them.

</details>

<details>
<summary><h2>Dashboard (<code>eyelid-top</code>)</h2></summary>

Read-only live view; needs root or group `eyelid`. Writes nothing except alert exports you request.

```
Usage: eyelid-top [--replay-mb N] [--history-mb N] [--no-history] [--baseline PATH]
                  [--snapshot COLSxROWS[:TAB]]
                  [--export-alerts FILE [--format jsonl|csv] [--force]] [PATH|-]
```

Replays the last 16 MiB (`--replay-mb`), then follows. A background pass reads the rest of the current system boot, across daemon restarts with the same kernel boot id (≤ `--history-mb`, default 256) and merges it, so every tab starts populated (processes and connections still running from before a daemon restart included). Header: `history N%`, `history truncated`, `history approximate`. `--no-history` disables; stdin has none.

| Tab | Content |
|---|---|
| `1` Alerts | alerts and tamper events, newest first; unseen in bold; header counts unseen by severity |
| `2` Hardware | six classes, per-item baseline status, devices removed this boot kept as `REMOVED`, how each was first seen, PCI and USB names from `pci.ids`/`usb.ids`, recent device events |
| `3` Processes | live processes: parent, age, hash, path |
| `4` Connections | sockets with owning process |
| `5` DNS | recent queries (`LATE` marks a late answer), domains seen |
| `6` Events | raw event lines |

| Keys | Action |
|---|---|
| `1`-`6`, Tab, Shift-Tab | switch tab |
| Up/Down, `j`/`k`, PgUp/PgDn, Home/End, `g`/`G` | move selection (sticks to its row) |
| `/` | filter (Esc clears) |
| Enter | details; process report in Processes and Connections; none in DNS and Events |
| `S` / `p` / `?` / `q`, Ctrl-C | summary of the current system boot / pause / help / quit |
| Alerts: `s`, `a`, `e` | cycle severity floor / mark all seen / export listed rows |
| Alert details: `r`, `t`, `h` | process report / timeline / jump to device |
| Hardware: Left/Right, `a` | switch pane / show the `eyelidd hardware accept` command (never run) |
| Processes, Connections: `t` | process timeline |

Full key reference: `eyelid-top(1)`.

**Hardware status** is computed against the baseline *file* (`--baseline PATH`): `known`, `NEW`, `CHANGED`, `tombstoned`, `MISSING`, `no baseline`. Daemon alerts are authoritative; if the daemon logged a different baseline fingerprint, the tab warns that the file is not loaded (reload `eyelidd`). Per class the logged inventory digest shows `verified`, `incomplete` or `MISMATCH`.

**Alert export.** `e` prompts for a file (default `./eyelid-alerts-<UTC time>.jsonl`; `.csv` selects CSV) and confirms overwrites. Headless:

```bash
eyelid-top --export-alerts alerts.jsonl                # all alerts and tamper events of the current boot
eyelid-top --export-alerts alerts.csv --force          # replace existing file
eyelid-top --snapshot 200x50:hardware                  # one screen as text (alerts|hardware|processes|connections|dns|events)
eyelid-log alerts --min-severity high --since 1d       # same export from the log files
eyelid-log alerts --format csv -o alerts.csv /var/log/eyelid
```

- JSON lines: the adapter payload (schema v1 with `src`), checkable with `verify-json`.
- CSV columns: `time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link`. All fields quoted, untrusted text escaped, leading `'` on fields starting with `=`, `+`, `-`, `@`, tab or CR.
- Files are created `0600`; existing files are replaced only with `--force` (or `y` at the prompt).
- `eyelid-log alerts` selectors: `--min-severity`, `--rule`, `--kind alert|log_tamper|notice|anomaly` (default `alert,log_tamper`), `--since`, `--until`, `--host`. Exit 0/1, 2 usage.

</details>

<details>
<summary><h2>Seal Key Security: Standard Operating Procedure</h2></summary>

The seal key is symmetric. The **seed** verifies and forges seals for any epoch; the on-host state (`/var/lib/eyelid/seal.key`) forges from its current epoch on. History is protected only while the seed is off-host and old epoch keys are gone.

1. **Generate on the host.** `sudo eyelid-log setup-keys` once after install. Pick `--epoch` (1m-1d, default 15m): root can rewrite at most the current epoch; clocks must agree within 2 epochs. Restart `eyelidd`; `eyelid-log verify` must no longer report the run unsealed.
2. **Store the seed off-host, twice** (e.g. password manager plus sealed paper), with hostname, date and fingerprint (public, in every `Boot` frame). Never on the host, its backups, config management, repositories or tickets.
3. **Verify elsewhere.** Copy the segment directory to a trusted machine. Seed via stdin (`--key-file -`) or a tmpfs file deleted afterwards; never argv. Verify on a schedule; `--strict` for audits. Investigate every unsealed or "not checked" run, invalid or late seal, run-counter gap.
4. **Prevent old keys from surviving.**
   - `seal.key` `0600 root`; the daemon refuses other owners or group/other access and runs unsealed. `/var/lib/eyelid` `0700 root:root`.
   - Exclude `/var/lib/eyelid/` from backups, VM and filesystem snapshots, images: an old slot forges from its epoch on.
   - Prefer non-CoW storage without snapshots (ext4, XFS). Overwritten slots can persist on CoW filesystems and SSDs.
   - Disable or encrypt swap (key memory is not locked); keep core dumps off (the daemon is non-dumpable).
5. **Monitor seal health.** Alert on seal notices (`seal key could not be saved`, missing or unusable key) and on `log_tamper`, via an off-host adapter. A failed save weakens forward security until the next save; a missing key means an unsealed run. With a seal key, a start that finds fewer segments than the seal state has seen (log wiped while stopped) raises a critical `log_history_missing` alert. One `eyelidd` per seal state; a second is refused the key.
6. **Re-key** (`setup-keys --force`, restart) after a root compromise (once rebuilt), a seed leak, or a change of seed holders. Keep retired seeds while their segments are retained; `verify` takes one `--key-file` per lineage.
7. **On compromise at *t*:** trust only frames covered by seals from epochs before *t*. Copy the log off-host first, then re-key. Sealing is tamper evidence, not prevention; ship the stream off-host for prevention.

</details>

<details>
<summary><h2>Workspace Layout</h2></summary>

```
crates/
├── eyelid-common     # shared event types, alert, config, journal, protocol, utilities
├── eyelid-dns        # passive DNS observer: AF_PACKET capture, parser, query/response pairing
├── eyelid-bpf        # eBPF probes (C, built with Clang in build.rs); tap pinning and adoption
├── eyelid-init       # early-boot loader (eyelid-init)
├── eyelid-hw         # hardware inventory, uevent socket, digests, baseline file, device rules
├── eyelid-telemetry  # BLAKE3 hasher, socket table, whitelist, manifest, blocklist, exe-helper protocol, rules
├── eyelid-logfmt     # log format: frames, hash chain, forward-secure seals, segment history
├── eyelid-daemon     # coordinator, eyelidd binary, signals, privilege drop
├── eyelid-tui        # terminal UI library: raw terminal, buffer, widgets, event loop; all UI unsafe code
├── eyelid-top        # dashboard (eyelid-top): tabs, history backfill, baseline comparison, export; no unsafe
├── eyelid-log        # log reader (eyelid-log): filter, summary, timeline, hardware, alerts, verify, verify-json, setup-keys
└── eyelid-notify     # notifier (eyelid-notify): follows the log, runs adapters
init/
├── eyelid.toml, rules.toml, notify.toml, whitelist.txt, blocklist.txt   # config templates
├── adapters/notify-file, adapters/notify-mako                           # shipped adapters
├── hooks/manifest-refresh                                               # apt/portage manifest hook
├── openrc/eyelidd.{initd,confd}, openrc/eyelid-notify.{initd,confd}
└── systemd/eyelidd.service, eyelid-notify.service, eyelid-notify-desktop.service, eyelid.tmpfiles
man/        eyelidd.8, eyelid-log.1, eyelid-notify.1, eyelid-top.1
docker/     Dockerfile (OpenRC test image), Dockerfile.systemd (systemd as PID 1), stages.sh
scripts/    docker-test.sh, install.sh, uninstall.sh
```

</details>

<details>
<summary><h2>Testing</h2></summary>

```bash
cargo test --workspace          # unit tests, unprivileged
scripts/docker-test.sh          # all stages: unit, daemon, install, systemd
scripts/docker-test.sh e2e      # privileged stages only (daemon, install, systemd), in a VM
scripts/docker-test.sh --no-vm e2e   # the same in privileged containers on the host kernel
scripts/docker-test.sh install  # install.sh / uninstall.sh under OpenRC
scripts/docker-test.sh systemd  # install.sh / uninstall.sh under systemd (PID 1)
```

Needs a running Docker daemon and group `docker`; nothing runs as root on the host. The privileged stages also need qemu, `/dev/kvm` access and a kernel image, read from `/boot` once and then cached (see Prerequisites).

| Stage | Environment | Covers |
|---|---|---|
| `unit` | unprivileged container | all targets with `-D warnings`, test suite including `#[ignore]`d environment tests |
| `daemon` | VM, root | seal key handling, privilege drop and helper capabilities, append-only and rotation, retention, tamper tap, every detection rule, `verify` across re-keys and damage, hardware inventory, USB/disk/NIC hotplug (SKIP without modules), `eyelid-top` snapshot and export, `eyelid-log alerts`, `verify-json` |
| `install` | VM, OpenRC | install, re-install, upgrade (self-refresh of eyelid's manifest entries), `--default-config`, refused installs, `--viewer`, `--early-boot` against a fake `/proc/cmdline`, sealing and reload, notifier and adapters, manifest and hardware baseline workflows, uninstall, `--purge` |
| `systemd` | VM, systemd PID 1 | unit and tmpfiles content, `systemd-analyze verify`, capabilities, journal priorities, readiness, watchdog restart, manifest and baseline workflows, `log_tamper` delivery, re-install, upgrade (self-refresh of eyelid's manifest entries), `--default-config`, refused install, uninstall, `--purge` |

- VM: the host kernel, 4 GiB (`EYELID_VM_MEM`) and up to 8 CPUs, no network, root filesystem from the stage's Docker image, working tree (tracked and untracked, not ignored) read-only at `/src`, 40 min limit (`EYELID_VM_TIMEOUT`, seconds). Root images, the kernel image per release (`vmlinuz-<release>`, refreshed when `/boot`'s copy differs) with its modules image (`modules-<release>.img`, built once), and the persistent `/target` build cache (the first run builds everything) live in `${XDG_CACHE_HOME:-~/.cache}/eyelid-vm` (`EYELID_VM_CACHE`), outside the repository. `EYELID_VM_RELEASE` boots another cached release. Deleting the cache starts over and needs `/boot` again. Building a root image runs the Docker image's tools in a container once, which a host eyelidd reports (`foreign_exec`; `hash_mismatch` before this release); stage runs add nothing.
- Log directory: tmpfs, or ext4 on a scratch disk (VM) or a loop image (`--no-vm`) when tmpfs lacks the append-only flag.
- No BPF filesystem at start, so no pins outlive a test.
- Image build and `cargo fetch` use the host network; stages run offline.
- `daemon` takes ~3 min (rotation and epoch waits).
- On failure, logs, output and configs are copied to `$EYELID_E2E_OUT/e2e` (default `/tmp/eyelid-e2e/e2e`).
- Per-check detail: `docker/stages.sh`.

</details>

<details>
<summary><h2>License</h2></summary>

Apache-2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT ([LICENSE-MIT](LICENSE-MIT)), at your option. Contributions are dual-licensed likewise unless stated otherwise.

eBPF programs (`crates/eyelid-bpf/src/bpf/*.bpf.c`) declare `Dual MIT/GPL` to the kernel (required for the helpers used) and are offered under MIT or GPL.

Security issues: [SECURITY.md](SECURITY.md).

</details>
