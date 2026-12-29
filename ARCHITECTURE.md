# Eyelid Architecture

## 1. Overview

Eyelid is a Linux telemetry and DNS observation suite. `eyelidd` combines eBPF process/socket tracing with a passive DNS observer (plaintext DNS off the wire, encrypted DNS from connection metadata), attributes sockets and DNS exchanges to process identities and binary hashes, inventories the hardware, and writes a hash-chained, forward-secure sealed binary log. It never sits in the DNS path: nothing is forwarded, answered, blocked or reconfigured.

| Component | Role |
|---|---|
| `eyelidd` | Daemon: tracing, DNS observation, device monitoring, detection rules, sealed log |
| `eyelid-top` | Terminal dashboard; follows the log live, backfills the current system boot, exports alerts |
| `eyelid-log` | Offline reader: verify, filter, summarize, per-process history |
| `eyelid-notify` | Alert notifier |
| `eyelid-init` | Optional early-boot loader |

`eyelidd` rules:

- Process and network: hash mismatch against an integrity manifest, container binaries against audited image layers, stale (replaced) binaries, fileless or writable-directory exec, service shells, privilege changes, shell connects, new listeners.
- DNS: blocklist, conflicting responses, unlisted resolvers, resolver changes.
- Hardware: inventory of USB, PCI, DMI, disks, network interfaces and CPU plus kernel device events, compared with an audited baseline; alerts on new, changed or suspicious devices (BadUSB-style keyboards, spoofed USB identities, implant PCI devices, swapped firmware).

Eyelid currently only logs and alerts; hardware blocking (USBGuard-style) is planned. Settings: `init/rules.toml`.

## 2. Crate Map

### Dependency Graph

```mermaid
graph TD
    daemon[eyelid-daemon] --> bpf[eyelid-bpf]
    init[eyelid-init] --> bpf
    daemon --> telemetry[eyelid-telemetry]
    daemon --> dns[eyelid-dns]
    daemon --> common[eyelid-common]
    daemon --> logfmt[eyelid-logfmt]
    daemon --> hw[eyelid-hw]
    telemetry --> hw
    hw --> common
    log --> hw
    telemetry --> dns
    telemetry --> common
    bpf --> common
    dns --> common
    logfmt --> common
    top[eyelid-top] --> common
    top --> logfmt
    top --> hw
    top --> log
    top --> tui[eyelid-tui]
    log[eyelid-log] --> common
    log --> logfmt
    notify[eyelid-notify] --> common
    notify --> logfmt
```

### Workspace Crates

| Crate | Responsibility | Key types |
|---|---|---|
| `eyelid-common` | Event schemas, alerts, protocol constants, `conf` (TOML-subset helpers), `journal` (syslog-priority stderr) | `TelemetryRecord`, `Alert` |
| `eyelid-hw` | Hardware inventory/monitoring: sysfs scanners, root-only attribute allowlist, uevent socket, inventory digest, audited baseline, device rules | `HostRoot`, `Baseline` |
| `eyelid-dns` | Passive DNS observer: locked `AF_PACKET` capture, decoding, pairing, conflict detection | `Observer` |
| `eyelid-bpf` | Custom ELF64/BTF loader, tracepoint links, pinning/adoption, ringbuf consumer | `Taps` |
| `eyelid-init` | Early-boot loader (PID 1); `--load`/`--unload` outside PID 1 | binary |
| `eyelid-telemetry` | BLAKE3 hashing, socket/domain tables, whitelist, the fifteen detection rules, encrypted-DNS classification, exe-helper protocol (`HelperClient` implements `eyelid_hw::sysfs::PrivReader`) | `TapProcessor` |
| `eyelid-daemon` | `eyelidd`: config, privilege phases, helper and keeper processes, log tap, seal state, `sd_notify`, device thread, `eyelidd manifest`/`hardware` | `Coordinator` |
| `eyelid-tui` | Terminal UI library; the only `unsafe` of the UI | `App` |
| `eyelid-top` | Dashboard, no `unsafe` | `app::Top` |
| `eyelid-logfmt` | Binary log format (version 1): codec, hash chain, seals, history verification, follower, strict RFC 8259 JSON parser | `FrameEncoder`, `StreamDecoder` |
| `eyelid-log` | Reader library and CLI | `Filter` |
| `eyelid-notify` | Log follower; notifications to stderr (syslog) and JSON on stdin of the `notify.toml` adapters | binary |

External dependencies: `libc` and `blake3` everywhere (`eyelid-top` has none of its own), plus `md-5` and `sha2` in `eyelid-daemon` only (`pkgdb`, package-database digests for `eyelidd manifest`).

## 3. Runtime Process Model

`eyelidd` runs in the foreground under OpenRC (`supervise-daemon`) or systemd (`Type=notify`, section 3.2). Options and defaults: `eyelidd(8)`, `init/eyelid.toml`.

1. **Root Initialization Phase (EUID 0):**
   - DNS observer: opens the `AF_PACKET` socket (`CAP_NET_RAW`), attaches the kernel filter, locks it with `SO_LOCK_FILTER`.
   - Forks the exe helper (phase 3; single-threaded, before any BPF object exists), then `Taps::open`. A complete set pinned by the same build (section 3.1) is adopted and the next four items (BTF through pinning) are skipped; an incomplete or other-build set is removed and reported in a `notice`, then a new set is loaded:
   - Kernel BTF (`/sys/kernel/btf/vmlinux`, parsed once) gives the `task_offsets` map: `task_struct` members, and for the exec probe's exe link check `task_struct.mm`, `mm_struct.exe_file`, `file.f_inode`, `file.f_path.dentry`, `inode.i_nlink` (`__i_nlink`) and `dentry.d_name.name`. A missing member leaves the check off (`exe_check` = 0) and raises a `taps` notice `exe link check unavailable: <why>`; loading still succeeds.
   - Maps: `ringbuf` (8 MiB), `drops`, `meta` (userspace only, section 3.1), `task_offsets`, `sk_pids` (socket to PID), `listen_pids`, `seed_pids` (pre-existing sockets).
   - Tracepoints attached through BPF links (Linux 5.15+; older kernels use `PERF_EVENT_IOC_SET_BPF`, not pinnable): `sched:sched_process_exec`, `sched:sched_process_exit`, `sock:inet_sock_set_state`, and optionally `fib:fib_table_lookup`/`fib6:fib6_table_lookup` (UDP DNS (53) and DNS-over-QUIC (853) client attribution).
   - Seeds `seed_pids` from `/proc/net/tcp{,6}` (section 5, item 3), then pins the set (section 3.1); a pin failure is a warning (taps then live only as long as the daemon).
   - Devices (unless disabled): loads the hardware baseline (only when a device rule is enabled), opens the uevent socket (`NETLINK_KOBJECT_UEVENT`, group 1; no capability) and scans all six classes while root: DMI serials/UUID and SCSI `vpd_pg80`/`vpd_pg83` are root-only, and DMI is read only here, never rescanned. A uevent socket failure is a startup notice and periodic rescans still run; an unreadable or invalid baseline disables the device rules.
   - Taps and exe helper require root with `--user`; `--no-bpf` skips both.
   - Opens the log directory (`O_DIRECTORY | O_NOFOLLOW`), forks the log keeper (phase 4), opens the `fanotify` log tap (directory mark on `[log] dir`; best-effort; `fanotify_init` needs `CAP_SYS_ADMIN`, the descriptor is used after the drop).
   - Only then opens the seal state (`O_NOFOLLOW`, `root`-owned, no group/other access) with an exclusive non-blocking `flock`, so no child inherits the key descriptor. A missing or unusable file, or a key held by another `eyelidd`, is a startup notice and the run is unsealed (two daemons must never share a seal state). `heartbeat_secs = 0` with a seal key is a startup error; `heartbeat_secs` must not exceed the seal epoch length. Stdout mode is never sealed.
   - Opens the resolver writer tap (second `fanotify` group, same mechanism; only with the DNS observer and an enabled `dns_resolver_change`; best-effort, otherwise the notice `resolver writer watch disabled: <reason>`): directory marks on the parent of every `resolv_conf` file and of every symlink target along its chain, resolved now, plus marks on the nearest existing ancestor of each path (re-resolved later, see the resolver tap thread in this section); opened after the seal state (it forks nothing, so no child inherits either descriptor).

2. **Privilege Dropping Phase:**
   - `privileges::drop_privileges` runs once sockets are bound and programs attached: no-op when not root; `--group` without `--user` is an error; `--user` alone uses the user name as group. `setgroups(1, &gid)`, `setgid`, `setuid`, then `PR_SET_NO_NEW_PRIVS`.
   - Started unprivileged with file or ambient capabilities: `privileges::drop_capabilities` instead (no credential change; `PR_SET_NO_NEW_PRIVS` is not set).
   - The exe helper and log keeper are forked before the drop and are the only processes that keep privileges.

3. **Exe Helper Process (`exe_helper::spawn`):**
   - A separate process, not a privileged thread: the DNS observer parses untrusted packets in the daemon's address space.
   - Closes all inherited descriptors but its socketpair end, `PR_SET_PDEATHSIG(SIGKILL)`, exits on socket EOF.
   - Drops to `--user`/`--group`, keeps exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (bounding and ambient sets cleared, `NO_NEW_PRIVS`, non-dumpable so the same-uid daemon cannot ptrace it); verifies `CapEff`/`CapPrm` before serving.
   - Protocol over a `SOCK_SEQPACKET` socketpair; tag byte 1 = resolve, 2 = `ReadSysAttr`, 3 = exe path. Resolve: request `pid` u32, `comm` 16 bytes; response `status` 1 byte, BLAKE3 32 bytes, `kind` 1 byte (0 unknown, 1 host file, 2 foreign, 3 foreign in the overlayfs upper layer), mount namespace inode u64, path length u16, cgroup length u8, upperdir length u16, layer length u16, then path (at most 4096 bytes), cgroup leaf (at most 128 bytes, sanitized), upperdir (at most 4096 bytes) and layer (at most 4096 bytes: the canonical path of the topmost lower layer of the overlayfs mount at the container's `/` that holds the file, found with `lstat` from `lowerdir=`/`lowerdir+=` in `/proc/<pid>/mountinfo`; empty when unknown, for dropped files and for other file systems). The helper opens `/proc/<pid>/exe`, checks the comm still matches the exec event (guards PID reuse and a second exec), reads the path from and hashes the open descriptor, so the digest belongs to the file that ran. Host file test: `fstat` of the open descriptor against `stat(path)` in the helper's own (host) mount namespace; same (device, inode) = host file, so sandboxed host binaries stay host files; `memfd:` and deleted executables stay unknown. For a foreign file the helper adds `/proc/<pid>/ns/mnt`'s inode, the last component of the cgroup v2 path (`/proc/<pid>/cgroup`) and, when the `/proc/<pid>/mountinfo` mount covering the path (longest mount point) is an `overlay`, whether `<upperdir>/<path relative to the mount point>` exists (`kind` 3, `upperdir` filled). The helper has its own inode hash cache (`hash_cache_capacity`), separate from the daemon's path-hash fallback cache.
   - `ReadSysAttr(path)` (the device thread cannot read root-only sysfs attributes after the drop): request tag, `u16` length 1..=4096, path; reply status (ok, denied, error), `u16` length, up to 4096 bytes. Accepts only an absolute path without `..`, canonicalizes the parent, re-checks the allowlist (`eyelid_hw::sysfs::is_privileged_attr`: `/sys/devices/virtual/dmi/id/{product_serial,product_uuid,board_serial,chassis_serial}`, `/sys/devices/**/<H:C:T:L>/vpd_pg80|vpd_pg83`), opens the final component `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`. A denied or failed read does not disconnect the helper. Attribute reads use a separate socketpair with a 2 s reply timeout and never disable exe hashing. With `--no-bpf` there is no helper; root-only attributes come only from the startup scan.
   - `ExePath(pid, comm)` (tag 3, the resolver tap's lineage walk): same body as resolve, on the attribute channel; the helper reads the `/proc/<pid>/exe` link, checks the comm and replies with the path (status ok or error, no hashing), so a slow hash or a timeout cannot stall the tap or disconnect hashing. `HelperClient::is_connected` reports the resolve channel without waiting for it.
   - `TapProcessor` resolution: helper result, else hash by absolute non-pseudo path, else unresolved (never trusted). If the helper dies, times out (5 s) or breaks the protocol, the daemon logs once, emits a `notice` and falls back to path hashing.

4. **Log Keeper Process (`log_keeper::spawn`):**
   - Forked after the exe helper and log directory fd, before the seal key (root, single-threaded). Rotating an append-only file needs `CAP_LINUX_IMMUTABLE`; the daemon parses untrusted packets and never holds it.
   - Same scaffolding as the exe helper (it also keeps the log directory fd); keeps exactly `CAP_LINUX_IMMUTABLE`.
   - Works only relative to the directory fd (`openat`, `unlinkat`, `symlinkat`, `renameat`), so replacing the directory path cannot redirect it. Protocol: `Open { Start | Size | Age }`; the answer carries the new segment fd (`SCM_RIGHTS`), the previous segment's tail link and the retired segments. The keeper verifies the request itself (`Size`/`Age` only when its own `fstat` shows the limit reached).
   - Creates `eyelidd-<index>.elog` (`O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW`, `0640`), sets `+a`, swaps the `current.elog` symlink, enforces retention (oldest first, never younger than `retain_min_age`). Segments are never renamed, truncated or reopened for writing.
   - Daemon not root: keeper runs as the same user, segments lack `+a` (notice). Daemon root without `--user`: keeper also keeps `CAP_DAC_OVERRIDE | CAP_FOWNER`. Keeper death stops rotation for the run with a notice: evidence wins over disk space.

5. **Thread Architecture:**
   - **Main Coordinator Tick:** shutdown signals (`SIGINT`, `SIGTERM`); `SIGHUP` hot-reload (whitelist, rules, their manifest, DNS blocklist, hardware baseline); every 5 s evicts expired socket entries and checks the writer's segment is still the file at its path (`log_guard`, section 10.4); rotates on `segment_max_age`; writes a sealed `heartbeat` frame every `heartbeat_secs`.
   - **DNS Observer thread** (`eyelid_dns::observer::run`): reads the kernel-filtered (UDP port 53, locked) `AF_PACKET` socket, pairs responses with queries by `(client, server, transaction id)`, emits one `DnsEvent` per exchange (pending table 4096, oldest evicted). Unanswered queries are reported after `response_timeout_ms`; a response within `late_window_ms` after that pairs as a late answer (a second event of the query, flagged `late`; not counted or judged again). A later response to the same question with different answers is a `Conflict` (once per exchange). The daemon's `DnsSink` checks events against `dns_blocklist` and `dns_unlisted_resolver`, conflicts against `dns_conflicting_response` (an `alert` frame follows the `dns_query` it judged; a conflict writes only its alert), and re-reads the resolver files once a second when their stat changed (`dns_resolver_change`, attributed to the writer of the resolver tap). Paired answers populate the domain cache (taps on). Events whose client is not yet in the socket table are held up to 250 ms; NAT copies of a query within 2 s are merged; malformed datagrams are rate-limited per flow; kernel packet drops are reported as a `notice` (polled every 5 s). The observer never sends a packet.
   - **BPF Tap Thread:** drains the ring buffer (`Taps::poll`, 100 ms timeout) into `TapProcessor` (hashing, whitelist suppression, exec/socket rules, encrypted-DNS records, socket and domain tables); the coordinator emits the alerts.
   - **Boot Snapshot (BPF tap thread, before its poll loop):** scans `/proc` and emits one `snapshot` `process_exec` per running user-space process that started before the taps attached (all of them for a freshly loaded set; section 3.1) or, with adopted taps, started after and has no exec in the ring-buffer backlog, then processes the backlog. The DNS observer blocks until the snapshot is out, so no live event precedes it. The `Boot` frame is written earlier, from the main thread, right after the drop. A clean stop ends with a sealed `Shutdown` frame after both threads have joined. See "Boot and Shutdown Frames".
   - **Device thread (`devices`):** blocks in `UeventSocket::recv` (100 ms timeout); accepts only datagrams from `nl_pid` 0 (the kernel; user space can multicast to the group); ignores `/devices/virtual/` devpaths. `usb_device` bind: item read from sysfs, `usb_*` rules run. `usb_interface` add/bind: re-reads the owning USB device and writes a `Change` event if it differs, re-evaluating the rules except `usb_identity_mismatch`. Other classes: rescan, `hardware_change` on the diff. Each event is a `DeviceEvent` frame; removals carry the cached item (at most 4096 devpaths). `ENOBUFS` overflow: notice and full rescan. Every `[devices] rescan_secs` (default 600) a full rescan logs `Rescan` or `Remove` events and rewrites an inventory only when a class digest changed. Alerts are deduplicated per `(rule, key)` for 600 s (table of 4096, cleared when full).
   - **Resolver Tap (`resolver-tap` thread):** polls its `fanotify` descriptor (200 ms timeout, one liveness bump per pass) for `FAN_CLOSE_WRITE | FAN_MOVED_TO | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_ATTRIB` on the watched entry names and queues one record per writer (pid, `comm`, lineage, entry; a repeat by the same pid within 1 s is dropped; queue of 64, oldest dropped) for the DNS observer's `DnsRuleChecker`. An event counts when its directory (file handle from the `DFID_NAME` record, compared with the handle of each marked directory) and entry name both match; `WriterRecord.path` is the real directory joined with the name. A kernel queue overflow is a `rules` notice (at most one per minute) and the queue is not trusted for 60 s; a read error is a `rules` notice and ends the tap. **Re-marking:** each path also has anchors (`path_anchors`): every symlink component, the final component, and the first component that does not exist, each as (physical directory, name); the nearest existing ancestor of a missing directory is marked too (marks carry `FAN_ONDIR | FAN_DELETE_SELF | FAN_MOVE_SELF`). A create, move or delete of an anchor name, a marked directory deleted or moved, or a queue overflow makes the thread resolve every path again and mark what is new, as does a `resolv_conf` list (read from the live ruleset each pass) that differs from the one marked, i.e. a `SIGHUP` reload; at most once per second, changes in between are coalesced. Marks are only added (the group cannot be recreated after the privilege drop; the kernel drops the marks of deleted directories, and re-adding a marked inode is a no-op). Lineage: the writer and up to 8 ancestors, stopping before pid 1; each from the exec table `Lineage` (every exec the tap processor saw, 65 536 entries, exits kept 30 s) first, else `/proc` (parent and start time from `stat`, executable by the helper's `ExePath`; a table entry whose process exited is replaced by a `/proc` process that started after the exit), else unknown. Unknown steps are retried against the table when the change is reported. A change seen with no record yet, or with unknown lineage steps, is held one tick (about 1 s). `writers` is judged only while the tap is trusted and the exe helper is connected (`--no-bpf` or a lost helper: `writer_allowed` is `unchecked`). Joined before the `Shutdown` frame.
   - **Log Tamper Tap (`log-tap` thread):** polls the `fanotify` descriptor (200 ms timeout) and writes a `LogTamper` frame for each event not caused by the daemon (coalesced, rate-limited). An actor no longer in `/proc` is named from the tap processor's `Lineage` (exits kept 30 s). Joined before the `Shutdown` frame. See section 10.4, control 6, and "LogTamper Frame".

### 3.1 Pinned Taps and Early Boot

Taps are pinned under `/sys/fs/bpf/eyelid` (`eyelid_bpf::PIN_DIR`): maps `ringbuf` and `drops`, one `link_<tracepoint>` per program, and `meta`, pinned last so its presence marks a complete set. `meta` holds the build's ABI hash (FNV-1a over both BPF objects and the ring buffer size), the `CLOCK_BOOTTIME` attach time and the drops already reported. Pinned links keep the programs attached without any process.

- **`eyelid-init`** (`init=/usr/local/sbin/eyelid-init`, installed by `install.sh --early-boot`; `init=` stays manual) runs as PID 1 once the root filesystem is mounted: mounts `proc`, `sysfs`, `tracefs` and the BPF filesystem (mode 0700) when absent (`nosuid,nodev,noexec,relatime`), forks a child that calls `Taps::pin_detached` (waited at most 10 s, then killed), and execs the real init (`eyelid_real_init`, else `/sbin/init`, `/etc/init`, `/bin/init`, `/bin/sh`). Failures go to `/dev/kmsg` and boot continues; the loader never runs in PID 1 itself.
- The pin set holds no socket-attribution maps (`sk_pids`, `listen_pids`, `seed_pids`, `task_offsets`); they stay alive through the pinned program links.
- **Adoption:** `eyelidd` drains the backlog buffered since attach; records keep their `CLOCK_BOOTTIME` timestamps, converted with the current `REALTIME - BOOTTIME` offset. The backlog is drained before the boot snapshot and processed after it; the snapshot covers processes started before the attach time (one clock tick of slack) and later ones without an exec in the backlog (section 3, item 5, Boot Snapshot).
- **Losses:** programs count failed `bpf_ringbuf_reserve` in `drops`; the tap thread reads it after the first drain, then every 5 s, and emits `eBPF ring buffer was full: N events lost` for the unreported part, recorded in `meta`. Before kernel 6.5 the lookup is refused after the drop; the daemon warns once and stops checking.

### 3.2 Service Manager Integration

Under systemd the daemon talks to the service manager itself (`sd_notify.rs`, no libsystemd); units: `init/systemd/`, `eyelidd(8)`.

- **Notifications:** `READY=1` (with `STATUS=`) after the boot frames and worker threads, `RELOADING=1` around `SIGHUP` reloads, `STOPPING=1` on exit; only the main process sends (`NotifyAccess=main`); no-op without `$NOTIFY_SOCKET`.
- **Watchdog:** `WATCHDOG=1` about every half `WATCHDOG_USEC`, only when every started worker thread advanced its liveness counter since the last ping (tap thread per poll and snapshot record, DNS observer per 50 ms pass, device thread per receive pass, log tamper tap and resolver tap threads per 200 ms poll pass; `STATUS=` carries `; devices: on`, `; log tap: on` and `; resolver tap: on` while they run). A hung main loop, a blocked log writer (the heartbeat runs on the main loop) or a stuck worker stops the pings.
- **Journal priorities:** stderr lines get a `<2>`..`<6>` syslog prefix when stderr is the `JOURNAL_STREAM` stream, unchanged otherwise; `eyelid-notify` uses the notification severity.
- **Units:** `eyelidd.service` uses `KillMode=mixed` so only the main process gets `SIGTERM` and can write the sealed `Shutdown` frame.

## 4. Data Flow

```mermaid
flowchart LR
    subgraph Kernel
        TP[Tracepoints: exec, exit,<br/>inet_sock_set_state]
        FIB[FIB lookups]
        RB[(Ringbuf 8 MiB)]
        MAPS[(sk_pids, listen_pids,<br/>seed_pids)]
    end
    subgraph Eyelidd [eyelidd]
        Taps[Taps]
        Proc[TapProcessor]
        Snap["/proc snapshot"]
        Obs[Observer<br/>AF_PACKET + pairing]
        ST[SocketTable]
        DC[DomainCache]
        Tap["log-tap thread<br/>fanotify"]
        Keeper["log keeper<br/>CAP_LINUX_IMMUTABLE"]
        Helper["exe helper<br/>CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH"]
        Coord["coordinator: manifest, baseline,<br/>reload, startup alerts"]
        Dev["device thread<br/>uevents, rescans, device rules"]
    end
    subgraph Out [Distribution]
        STDOUT[frame stream]
        LOGFILE["/var/log/eyelid/<br/>*.elog + current.elog"]
        TUI[eyelid-top]
        LOGCLI[eyelid-log]
        NOTIFY[eyelid-notify]
    end
    UEV[(uevents)]
    SYS[("/sys, /proc")]
    BASE[("hardware.toml")]
    Wire[DNS datagrams]

    TP --> RB
    TP --> MAPS
    FIB --> RB
    RB --> Taps --> Proc
    Snap --> Proc
    Proc --> ST
    Proc --> DC
    Proc <-->|pid, comm / BLAKE3, path| Helper
    Proc -->|exec/socket alerts| STDOUT
    Wire -->|copy of UDP/53| Obs
    Obs -->|PID lookup| ST
    Obs -->|answers| DC
    Obs -->|DNS frames, alerts| STDOUT
    Coord --> STDOUT
    UEV --> Dev
    SYS --> Dev
    BASE --> Dev
    BASE -->|diff at reload| Coord
    Dev <-->|ReadSysAttr| Helper
    Dev -->|device frames, alerts| STDOUT
    STDOUT --> LOGFILE
    STDOUT <-->|segment fd via SCM_RIGHTS| Keeper
    Keeper -->|create, chattr +a, retention| LOGFILE
    LOGFILE -.->|fanotify events| Tap
    Tap -->|log_tamper| STDOUT
    LOGFILE --> NOTIFY
    LOGFILE --> TUI
    LOGFILE --> LOGCLI
```

Device frames and alerts come from the device thread; manifest and hardware-baseline alerts from the coordinator at start and reload; DNS alerts and `DNS resolvers` notices from the observer. The whitelist suppresses only exec and exit records; rules still run on whitelisted binaries. FIB records for UDP/53 and /853 are bookkeeping, suppressed after updating the `SocketTable`.

### 4.1 `eyelid-top` data flow

`eyelid-top` only reads the log; it writes nothing except a user-named export file.

1. **Replay and live tail.** `LogSource` replays the tail of `current.elog` into the `Model`, then polls it. The first frame delivered is the **cutoff**: earlier frames were not seen live.
2. **Backfill.** Live device frames are buffered (live exits, closes and run snapshots remembered) while a worker `Job` (`eyelid_log::backfill`) folds the current system boot's segments up to the cutoff. The walk continues into earlier runs with the same kernel `boot_id`, stopping at a different id or a `Boot` without one; retired, damaged or over-budget segments are left out and reported as truncated. A `Boot` followed by `/proc` snapshot records drops known processes that are absent from it and started no later than the newest snapshot entry (with `taps_loaded`: no later than the `Boot`).
3. **Merge at the cutoff.** The live part wins: alerts merge in time order; history processes and connections stay unless the live part saw them exit or close; history DNS and event rows go in front. No frame is in both parts. A lossy merge sets `history approximate` in the header.
4. **Hardware view.** Items are compared with the baseline file and with the baseline the daemon announced in its `Notice`; a differing daemon fingerprint is a warning, since the daemon's alerts are authoritative.
5. **Drill-downs.** Reports, timelines and summaries are further `Job`s over the current boot.
6. **Headless modes** (`--snapshot`, `--export-alerts`) run steps 1-3 synchronously, then render one frame or export. Export: mode 0600, `O_NOFOLLOW`, temp file renamed over the target with `--force`, removed on failure.

### 4.2 The TUI framework: unsafe boundary and write path

`eyelid-top` is `#![forbid(unsafe_code)]` with no direct `libc` dependency; `eyelid-tui` owns the terminal handling.

- **Unsafe boundary.** All UI `unsafe` code (termios, `TIOCGWINSZ`, signal handlers, `poll`, `isatty`) is in the `term` module; every other module forbids it. The terminal is restored on every exit path, including panics.
- **Sanitizing write path.** Log text reaches the screen only through `Buffer`, which applies `text::sanitize`: control, C1, bidirectional and zero-width characters are replaced and every character takes one column, so untrusted text cannot move the cursor, change styles or spoof the layout. Only the framework's own glyphs bypass it.

## 5. Socket PID Attribution

1. **Outbound TCP (`sk_pids`).** On `sock:inet_sock_set_state`, `TCP_SYN_SENT` and `TCP_LISTEN` record the current PID in `sk_pids`, keyed by the `struct sock` pointer (`ctx->skaddr`); `TCP_CLOSE` removes it.
2. **Inbound TCP (`listen_pids`).** A listener is also registered in `listen_pids`, keyed by `(protocol << 16) | local_port`. An unknown child first seen in `TCP_SYN_RECV` (softirq context) inherits the listening port's owner.
3. **Pre-existing sockets (`seed_pids`).** At startup the daemon maps `/proc/net/tcp{,6}` inodes to `/proc/<pid>/fd/*` owners into `seed_pids`. TCP only, and only when a new tap set is loaded (not when adopting a pinned one); listeners also enter `listen_pids`. Entries are keyed by the 40-byte tuple of family, protocol, ports and addresses and consumed on the socket's first state change; for shared sockets the lowest PID wins.
4. **UDP DNS clients (FIB tracepoints).** `fib_table_lookup` and `fib6_table_lookup` report the calling PID and source port for datagrams to port 53 or 853. Only locally originated lookups (`iif` = loopback ifindex) are reported, shaped as an established UDP socket event. `TapProcessor` records the port in the `SocketTable`, suppresses the event and, for 853, derives an `encrypted_dns` record.
5. **Userspace `SocketTable`.** Indexed by `(protocol, family, port)` and `pid`. After an exchange the observer looks up the client's source port in the DNS server's address family; the entry's last routed destination must equal the server. An unknown client with FIB probes attached holds the event up to 250 ms; after that, or without FIB probes, it carries no PID. Entries are removed on `TCP_CLOSE` and evicted after `stale_socket_timeout_secs` (default 120 s); on process exit they stay resolvable for `response_timeout_ms` + `late_window_ms` + 250 ms and a new socket on the same key replaces them at once.
6. **Encrypted DNS detection (`TapProcessor`).** `encrypted_dns::classify` marks port 853 as DoT (TCP) or DoQ (UDP), and port 443 to a built-in list of public DoH resolvers (matched by address or by resolved hostname via `DomainCache`) as DoH. The record follows the causing event; the same `(pid, protocol, address, port)` is reported at most once per 30 s.

## 6. Log Format

Framed binary log, version 1 (`eyelid-logfmt`). All integers little-endian. No JSON output.

- **Segment**: one file. Begins with `SegmentStart` (seq 0); ends with `SegmentEnd` (rotation), `Shutdown` (clean stop) or nothing (crash). Each file carries its own chain anchor; no separate file header.
- **History**: the segments of the log directory in index order. The chain runs unbroken across segments and daemon runs.
- **Run**: frames from one `Boot` to its `Shutdown`; may span several segments. Every run starts in a fresh segment: the daemon never appends to a segment it did not create in this run.
- Stdout mode (`[log] dir = ""`): one segment, index 0, no predecessor, never sealed.

### Frame

```
off      size  field
0        2     magic    0xE7 0x1D
2        1     version  0x01
3        1     kind     FrameKind (exactly one per frame)
4        4     len      payload length; 0 < len <= MAX_PAYLOAD (65536)
8        8     ts       epoch ns = the record's timestamp (not monotonic: snapshot execs, BPF backlog)
16       8     seq      0 for SegmentStart, +1 per frame within the segment
24       len   payload
24+len   16    link     chain state s_n (section 10.4, control 7)
```

Overhead 40 bytes per frame. `timestamp_ns` lives only in the header.

| Kind | Name | Meaning |
|---|---|---|
| 0 | `ProcessExec` | Binary execution (`sched:sched_process_exec`) |
| 1 | `ProcessExit` | Process termination (`sched:sched_process_exit`) |
| 2 | `SocketState` | TCP state transition (`sock:inet_sock_set_state`) |
| 3 | `DnsQuery` | One observed plaintext DNS exchange (query paired with its response) |
| 4 | `EncryptedDns` | A connection that looks like encrypted DNS (see README "Encrypted DNS") |
| 5 | `Boot` | First frame of a run (after `SegmentStart`) |
| 6 | `Shutdown` | Clean end of a run, sealed |
| 7 | `Heartbeat` | Liveness and seal, every `heartbeat_secs` |
| 8 | `Notice` | Operator-visible warning |
| 9 | `Reload` | Whitelist reload confirmation |
| 10 | `LogTamper` | Another process touched the log directory |
| 11 | `SegmentStart` | First frame of every segment |
| 12 | `SegmentEnd` | Last frame of a rotated segment, sealed |
| 13 | `Retire` | A segment was deleted by retention |
| 14 | `Alert` | A detection rule matched (see "Alert Frame") |
| 15 | `DeviceEvent` | A kernel device event or a rescan difference (see "Device Frames") |
| 16 | `HwInventory` | One part of a class inventory, written at startup and when a class changed (see "Device Frames") |

Kinds 0-4 are telemetry records; the rest are out-of-band. Kinds 15 and 16 were added in 0.2.0: the format stays version 1, but a 0.1.x reader rejects a log containing them (unknown kind byte = invalid header). `DnsQuery` flag bit 5 (late) was added after 0.2.x: a 0.2.x reader rejects a frame with it set (unknown flag bit), a current reader accepts logs without it. The `Notice` payload gained `category` and `severity` after 0.2.x: a 0.2.x reader rejects such a frame (trailing bytes), a current reader accepts both forms.

### Primitives

| Name | Encoding |
|---|---|
| `u8/u16/u32/u64/i32` | fixed width, LE |
| `bool` | not stored on its own: a bit in the struct's `flags: u8`; unknown flag bits are a decode error |
| `str` | `u16` byte length followed by UTF-8; at most 16384 bytes (the encoder truncates at a char boundary; the decoder rejects longer strings and invalid UTF-8) |
| `ip` | `u8` tag (`4` or `6`) followed by 4 or 16 bytes |
| `sockaddr` | `ip` then `u16` port (IPv6 flowinfo and scope id are not stored) |
| `[u8; N]` | raw |
| `opt<T>` | presence bit in `flags`; the value follows only when the bit is set, in field order |

Decoding is total: reads are bounds-checked and error instead of panicking; bytes left after the last field are an error.

### Payloads

Field order is normative. Optional fields are in brackets.

| Kind | Fields | `flags` bits |
|---|---|---|
| `ProcessExec` | `pid u32, ppid u32, uid u32, gid u32, flags u8, comm str, filename str, [exe_hash [u8;32]], [exe_path str]` | 0 exe_hash, 1 exe_path (only when it differs from `filename`), 2 snapshot, 3 unlinked (the exe's inode had no links at exec; with no helper answer `exe_path` is then synthesized: `/memfd:<name> (deleted)`, `<filename> (deleted)`, or `<filename> (deleted, <dentry name>)` for a `/dev/fd/N` or `/proc/<pid>/fd/N` exec) |
| `ProcessExit` | `pid u32, exit_code i32, flags u8, [duration_ms u64]` | 0 duration_ms |
| `SocketState` | `pid u32, protocol u8, family u8, old_state u8, new_state u8, saddr ip, sport u16, daddr ip, dport u16, flags u8, [remote_domain str]` | 0 remote_domain |
| `DnsQuery` | `client sockaddr, server sockaddr, flags u8, [client_pid u32], [client_comm str], domain str, qtype u16, action u8, [rcode u8], latency_us u64, answer_count u16, answers ip x count` | 0 client_pid, 1 client_comm, 2 rcode (absent when no response arrived within `response_timeout_ms`), 3 truncated, 4 unsolicited, 5 late (response within `late_window_ms` after the query was reported unanswered) |
| `EncryptedDns` | `pid u32, kind u8, protocol u8, daddr ip, dport u16, basis u8, flags u8, [comm str], [remote_domain str]` | 0 comm, 1 remote_domain |
| `Boot` | `daemon_pid u32, version str, flags u8, [boot_id [u8;16]], [boot_time_ns u64], [seal_info]` | 0 bpf, 1 observe, 2 boot_id, 3 boot_time_ns, 4 seal_info, 5 taps_loaded (this run loaded and attached a new tap set, so its snapshot lists every process live before the taps attached; 0 in older logs) |
| `Shutdown` | `flags u8, [boot_id [u8;16]], seal_trailer` | 0 boot_id |
| `Heartbeat` | `beat u64, seal_trailer` | none |
| `Notice` | `level u8, message str, category str, severity u8` | level 1 = warning, others rejected; `category` at most 32 bytes (see "Notice Frame"); `severity` 1-4 as in `Alert`; a payload that ends after `message` is a 0.2.x notice, read as category `general`, severity medium |
| `Reload` | `target str, rules u32, elapsed_ms u32 (saturating), path str` | none |
| `LogTamper` | `pid u32, ops u8, flags u8, [comm str], path str` | 0 comm |
| `SegmentStart` | `segment u64, flags u8, [prev_segment u64, prev_link [u8;16], prev_seq u64]` | 0 prev, 1 prev_truncated, 2 prev_unreadable |
| `SegmentEnd` | `next_segment u64, seal_trailer` | none |
| `Retire` | `segment u64, bytes u64, last_ts u64, reason u8` | reason 0 = retain_bytes, 1 = retain_age |
| `DeviceEvent` | `action u8, class u8, flags u8, devpath str(<=1024), [item]` | 0 item (the item's class must equal `class`) |
| `HwInventory` | `class u8, part u16, parts u16, digest [u8;32], item_count u16, item x count` | none |
| `Alert` | `rule str(<=64), severity u8, flags u8, [pid u32], [comm str(<=4096)], summary str(<=4096), detail_count u8 (<=8), (key str(<=64), value str(<=4096)) x count` | 0 pid, 1 comm; severity 1 = low, 2 = medium, 3 = high, 4 = critical, others rejected |

`item` = `class u8, key str(<=256), attr_count u8 (<=24), (name str(<=32), value str(<=512)) x count`; attributes sorted by name; the encoder truncates at char boundaries and drops attributes past 24.

Enumerations:

- `DeviceEvent.action`: 0 = add, 1 = remove, 2 = change, 3 = bind, 4 = unbind, 5 = move, 6 = rescan
- `class` (both frames): 0 = usb, 1 = pci, 2 = dmi, 3 = block, 4 = net, 5 = cpu
- `DnsQuery.action`: 0 = observed, 1 = malformed
- `EncryptedDns.kind`: 0 = dot, 1 = doq, 2 = doh
- `EncryptedDns.basis`: 0 = port, 1 = known_address, 2 = known_hostname

`answer_count` is `u16` because a 4 KiB EDNS response can exceed 255 A records (at most 1500 answers are written). `client_pid`/`client_comm` come from the eBPF taps; absent without them (`--no-bpf`) or when the socket was not seen.

`seal_info` (in `Boot`) = `run u64, prev_segment u64, epoch_len_s u32, epoch_start_ns u64, fingerprint [u8;16]` (60 <= `epoch_len_s` <= 86400, otherwise the frame is undecodable). `prev_segment` is the last segment index the seal state recorded before this run (0 when none). `seal_trailer` (only on `Heartbeat`, `Shutdown`, `SegmentEnd`; always the last field) = `sealed u8 (0|1), [epoch u64, mac [u8;32]]`.

Seal state file (`seal.key`, 8192 bytes; slot 0 at offset 0, slot 1 at 4096; the valid slot with the higher `generation` is active). Slot version 2, 160 bytes, little-endian: `magic "EYSK" [0..4], version u8 = 2 [4], pad [5..8], generation u64 [8], epoch_len_s u32 [16], pad [20..24], epoch_start_ns u64 [24], epoch u64 [32], run u64 [40], last_segment u64 [48], key [u8;32] [56], fingerprint [u8;16] [88], manifest fp [u8;8] [104], manifest path tag [u8;8] [112], hardware fp [u8;8] [120], hardware path tag [u8;8] [128], flags u8 [136] (bit 0 manifest set, bit 1 hardware set), pad [137..144], check [u8;16] [144]`. `fp` is the 16-hex-digit fingerprint of the `manifest <path>` / `hardware baseline <path>` notice; the path tag is the first 8 bytes of the BLAKE3 hash of that path. `check` = first 16 bytes of `derive_key("eyelid-logfmt v1 seal state", slot[..144])`. Version 1 slots (128 bytes, no fingerprints, `check` at [104] over `slot[..104]`) still decode; the daemon writes version 2.

`LogTamper.ops` is a non-zero bit mask:

| Bit | Op | Event |
|---|---|---|
| 0 | `close_write` | a file in the log directory was closed after writing |
| 1 | `attrib` | attributes changed, including `chattr` |
| 2 | `create` | a directory entry was created |
| 3 | `delete` | a directory entry was deleted |
| 4 | `moved_from` | an entry was renamed out of the directory |
| 5 | `moved_to` | an entry was renamed into the directory |
| 6 | `dir_gone` | the directory itself was moved or deleted |
| 7 | `overflow` | the kernel event queue overflowed |

### Reload Frame

`SIGHUP` emits one `Reload` frame per reloaded file (`target` `"whitelist"`, `"rules"`, `"manifest"` when loaded, `"hardware"` when device rules are active). `rules` holds the whitelist rule count, enabled-rule count, manifest entry count or baseline entry count; `path` the file reloaded. Ruleset and hardware baseline reload together; if either fails both previous versions stay and a `Notice` is written. Switching the device rules off raises a high alert.

### Device Frames

One `HwInventory` record set per class at every start; `DeviceEvent` frames while running. The decoder rejects oversize strings, unknown enumerations or flag bits, an item whose class differs from the frame's, and a `part` outside `1..=parts`.

- **Item keys**: `usb` `<vid>:<pid>:<serial>`, or `<vid>:<pid>@<port>` without serial; `pci` the slot; `dmi` and `cpu` a single item; `block` `wwn:<wwn>`, else `serial:<model>:<serial>`, else `path:<devpath>`; `net` `mac:<perm_addr>`, else `path:<devpath>`. Same key twice: both kept, the later as `<key>#<sysfs name>`. Attributes: `eyelid_common::device`. Below `/devices/virtual/` nothing is inventoried.
- **`HwInventory`**: `digest` = BLAKE3 `derive_key("eyelid-hw v1 inventory")` over a canonical length-prefixed encoding, items sorted by key (`eyelid_hw::digest::class_digest`). A class too large for one payload is split by encoded size into parts (`eyelid_logfmt::split_inventory`); an empty class is one part with no items. `eyelid-log hardware` checks all parts and recomputes the digest.
- **`DeviceEvent`**: the item is read from sysfs when the event was handled; a removal carries the cached item (none if never seen). A rescan difference has an empty `devpath`.
- Device-sourced text is untrusted: escaped in alerts, `eyelid-log` and renderers (bidirectional and zero-width characters as `\u{…}`).
- `usb_suspicious_composite` counts interface classes `03` as HID, `08` as storage and `02`, `0a`, `e0`, `ef/04/01` as network.
- Device rules and baseline file: README.md, eyelidd(8), init/rules.toml. A baseline file the strict parser rejects is never modified by `eyelidd hardware`.
- Eyelid never authorizes or deauthorizes a device; alerts arrive after the device is active.

### Alert Frame

`TapProcessor` evaluates the exec and socket rules (including boot-time snapshot execs); the DNS observer evaluates the DNS rules. An alert follows the record that raised it, except `dns_conflicting_response` (raised by a second response, not logged as a record) and `dns_resolver_change`. Alerts are not sealed themselves; the next seal covers them. Never written to stderr. Rules, details, severities: init/rules.toml, eyelidd(8).

- `hash_mismatch` skips files the helper reports as foreign; `foreign_exec` and `foreign_exec_dropped` fire on them (dedup per container id = cgroup leaf and digest), and the first foreign exec per container id (4,096 remembered, oldest dropped; snapshot execs count) writes a `containers` notice. Without the exe helper neither fires and `hash_mismatch` compares by path.
- `image_mismatch` takes a foreign (not dropped) exec whose helper-reported layer has a manifest in `image_manifests` (`eyelid-telemetry/src/image_manifest.rs`; loaded at start and reload by the coordinator, each `*.b3` trust-checked like `manifest.b3.prev` and skipped with a `manifest` notice when it is not): the helper's digest equal to the entry for the path raises nothing and skips the `containers` notice; a different digest or an unlisted path raises `image_mismatch` instead of `foreign_exec` (dedup per container id, digest and path). Layers without a manifest and an empty layer fall through to `foreign_exec`. Manifests are written only by `eyelidd manifest image` (root).
- `hash_mismatch` looks up the helper-resolved path, then the literal `execve` path; only without a helper-resolved path is the literal path canonicalized. Unlisted or unhashable binaries never fire.
- Every string has a hard bound, so the worst case stays below `MAX_PAYLOAD`; the encoder truncates at a char boundary and drops details past 8; the decoder rejects longer fields, an empty rule and an unknown severity.
- Ruleset swapped atomically on `SIGHUP` (`Rules`, an `RwLock`). At startup an invalid rules file is fatal; an unreadable or empty manifest, or an unreadable DNS blocklist, only disables `hash_mismatch` or `dns_blocklist` with a startup notice. On reload all three failures keep the previous ruleset.
- The daemon never writes the manifest (`eyelidd manifest` does). At start, a manifest fingerprint differing from the last logged one (the last `manifest <path>` notice of the newest segment that has one; else the seal state's, see control 8) raises a critical alert, unless the trusted `<manifest>.prev` (root-owned, not group/other-writable) has the logged fingerprint: then the per-entry alerts of its diff against the manifest are raised, as on a reload.

### Notice Frame

Operator-visible daemon warnings, also written to stderr as `Warning: <message>`. Every notice has a `category` (stable snake_case name, `NoticeCategory`; the list is in eyelidd(8)) and a `severity` the operator set per category in `[notices]` (read at start, not on `SIGHUP`); the daemon writes the resolved severity into the frame, so readers need no configuration. A category name a reader does not know is kept as written. Consumers decide by severity: `eyelid-notify` forwards it (adapters filter with `min_severity`), `eyelid-top` raises its header notice for medium and above.

### Notification JSON v1

`Notification::to_json` writes one line, fields in this order:

```
{"v":1,"type":T,"rule":R,"severity":S,"time":"YYYY-MM-DDTHH:MM:SS.mmmZ","timestamp_ns":N,
 "host":H,"pid":N|null,"comm":S|null,"summary":S,"details":{"k":"v",...},"src":SRC}
```

- `v` is `SCHEMA_VERSION` (1). Consumers must check it and ignore unknown keys. Adding a field keeps `v`; removing, retyping or reordering the meaning of one raises it.
- `details`: string values, unique keys; a repeated key becomes `key#2`, `key#3`, … (`unique_detail_keys`, shared with the CSV writer).
- `host` is the producing host (notifier or exporter); not in the log.
- `src` = `{"segment":N|null,"seq":N,"link":"<32 hex>"}` for notifications built from a log frame (`alert`, `log_tamper`, `notice`): `seq` is the frame's sequence number in its segment, `link` its 16-byte chain link (identifies the frame alone), `segment` the segment read from (`null` for stdin before the first `SegmentStart`). `null` for `anomaly` notifications. CSV exports carry `segment,seq,link` as columns.
- A `notice` notification keeps `rule` `daemon_notice`, takes `severity` from the frame and carries `details.category`.
- `eyelid_logfmt::json::parse` is strict: RFC 8259, no duplicate keys, depth at most 64.

`eyelid-log verify-json` (eyelid-log(1)) rebuilds each line from the frame named by `src.link` and compares it structurally. A notification frame is covered only by the next seal-bearing frame with an intact chain up to it; `host` is not covered. Known limit: in a run whose `Boot` declared no sealing, a forger who rewrites or appends correctly linked frames is indistinguishable from the genuine run.

### Boot and Shutdown Frames

A run starts in a fresh segment: `SegmentStart` (with the previous run's tail link), `Boot`, one `Retire` per segment retired during the open, startup notices, startup alerts, boot snapshot, live events.

- `Boot` is written in `Coordinator::run` after the privilege drop, before any tap or observer thread emits. `boot_time_ns` = `CLOCK_REALTIME - CLOCK_BOOTTIME`; `boot_id` = `/proc/sys/kernel/random/boot_id`; both omitted when unreadable. With sealing on, `seal_info` carries the run counter, so `verify` with the seed detects a deleted run.
- `Shutdown` is the last, sealed frame of a clean stop (`SIGINT`/`SIGTERM`), after the observer and tap threads drained. A `Boot` with no `Shutdown` before the next `Boot` marks an unclean end.
- Pinned-tap events from while the daemon was down are drained after `Boot` with their original timestamps.

### Heartbeat Frame

Binary mode, every `[daemon] heartbeat_secs` (default 60; `0` disables; max 86400); with a seal key `0` is a startup error and it must not exceed the seal epoch length. `beat` starts at 1 per run, +1 each; the first is one interval after `Boot`. `eyelid-log` reports heartbeats more than 2.5 intervals apart inside a run as a coverage gap, and a `beat` that is not previous+1 as a jump or reset (section 10.4).

**Boot-time snapshot.** Only with BPF taps, right after `Boot`, the daemon scans `/proc` once and emits a `ProcessExec` with the snapshot flag per user-space process already running when the taps attached, in ascending pid order. With adopted taps it also covers a process that started after the attach and has no exec record in the ring-buffer backlog (forked without exec).

- `filename` is the `/proc/<pid>/exe` target, or, when unreadable after the privilege drop, `[comm]` with `/` replaced by `_` (`comm` is process-controlled; the fallback must never look like a path the processor would hash or whitelist).
- Timestamp is the process start time (`starttime` / `CLK_TCK` + `boot_time_ns`), or the `Boot` timestamp when that cannot be computed or lies in the future.
- The scan runs in the tap thread before polling and the DNS observer waits for it, so no live event precedes the snapshot. Records pass through `TapProcessor` like live execs. Kernel threads and zombies are skipped. With adopted taps the tap thread first drains the backlog into memory (what is in the ring at that moment, at most its size) and collects the pids of its execs; the snapshot is emitted, then the buffered backlog is processed. A later process whose exec is in the backlog arrives through it; only one that started in the attach clock tick, or exec'd after the drain, can appear twice.

### Segment Frames

- `SegmentStart`: `prev_segment`, `prev_link`, `prev_seq` name the last whole frame of the previous segment. `prev_truncated`: it ended in a torn frame. `prev_unreadable`: no valid frame, the chain restarts from zeros (`verify` reports it).
- `SegmentEnd`: last, sealed frame of a rotated segment; the next file is `eyelidd-<next_segment:010>.elog`.
- `Retire`: one per segment the keeper deleted during this open, so a seal covers the deletion. It only explains segments older than the oldest present; a missing segment inside the retained range stays an anomaly.

### LogTamper Frame

The `log-tap` thread writes one frame per reported event (section 10.4, control 6). Identical `(pid, ops, path)` within 1 s are reported once; at most 20 reports per second, the rest dropped and counted in a stderr line at shutdown.

- `ops` are the operations of one `fanotify` event. `overflow` stands alone: `pid` 0, `comm` omitted, `/proc` never read, events were lost.
- `comm` from `/proc/<pid>/comm`, else the comm of the pid's last exec the taps recorded (kept 30 s after its exit); omitted when neither knows it. Process-controlled: capped at 64 bytes, decoded lossily.
- `path` is the log directory joined with the entry name, or the directory itself.
- The daemon's and the keeper's own pids are skipped. Any other create, delete, rename, `chattr` or close-after-write is reported, including an operator's.
## 7. Configuration

Sources, highest precedence first: command-line options, `/etc/eyelid/eyelid.toml` (`--config` selects another; a missing default is skipped, a missing explicit file is an error). Unknown keys are ignored; a line without `=` is an error.

Reference: options, defaults, ranges and CLI flags in `eyelidd(8)` and `init/eyelid.toml`; per-rule settings in `init/rules.toml`; adapters in `init/notify.toml` and `eyelid-notify(1)`; subcommands (`manifest`, `hardware`, `--hash`, `--check-caps`) and their exit codes in `eyelidd(8)` and README.md.

Behaviour that spans components:
- `[log] dir = ""` writes binary to stdout: no rotation, no keeper, never sealed. A custom `dir` must exist and be `eyelid:eyelid` `0750`; only the default is created by the init script.
- `seal_key` is opened as root at startup; when missing or unusable the run is unsealed and a notice says why. `heartbeat_secs = 0` with a seal key present is a startup error; with sealing on it must not exceed the seal epoch.
- `rules` unreadable or invalid is a startup error; without it no rules run. `SIGHUP` rebuilds the whole ruleset (rules, manifest, blocklist) and keeps the previous one on any error.
- Every rule reports the same key at most once per 600 s (one 4,096-entry table shared by the exec and socket rules, one of the same size for the DNS rules; cleared when full).
- A missing or invalid hardware baseline disables every device rule with a notice (`device rules disabled: <why>`); a missing or unreadable blocklist disables `dns_blocklist` with a notice.
- `rules.toml` and `notify.toml` are strict: unknown sections or keys, keys outside a section and malformed lines are errors. An invalid `notify.toml` prevents the notifier from starting (`start_pre` runs `--check-config`).
- Notifier adapters run directly (no shell, no arguments) with `PATH=/usr/bin:/bin`, a fixed `EYELID_*` environment, the JSON line on stdin, and are killed (SIGKILL) at `timeout_secs`.
- `eyelidd manifest refresh|add|remove` and `eyelidd hardware accept|remove` need root and `--reason` (at most 200 characters); `diff` is read-only. They write atomically, keep a `.prev` copy and reload the daemon unless `--no-reload`. The hardware baseline is never modified if it fails to parse, is a symlink, is not owned by the invoking owner or is group- or world-writable.

## 8. Installed Artifacts

`scripts/install.sh` (and `scripts/uninstall.sh`) define the full file list, init-system variants (OpenRC, systemd), and install/uninstall/`--purge` behaviour; see README.md. Security-relevant layout:

| Path | Mode | Owner:Group | Role |
|---|---|---|---|
| `/usr/local/bin/{eyelidd,eyelid-top,eyelid-log,eyelid-notify}` | `0755` | `root:root` | Binaries |
| `/usr/local/sbin/eyelid-init` | `0755` | `root:root` | Early-boot loader; only with `install.sh --early-boot`; never edits the kernel command line (section 3.1) |
| `/etc/eyelid/` | `0755` | `root:root` | Configuration |
| `/etc/eyelid/{eyelid.toml,rules.toml,blocklist.txt,whitelist.txt}` | `0644` | `root:root` | Installed when absent, kept on uninstall |
| `/etc/eyelid/notify.toml` | `0640` | `root:eyelid` | Adapter list (commands the notifier executes) |
| `/etc/eyelid/images/` | `0755` | `root:root` | Audited image layer manifests (`*.b3`, `0644` root), written by `eyelidd manifest image`; created by the installer, kept on uninstall unless `--purge` |
| `/etc/eyelid/manifest.b3`, `/etc/eyelid/hardware.toml` | `0644` | `root:root` | Generated once by the installer when absent (hardware: basis `install`; manifest: plain); afterwards changed only by `eyelidd manifest` / `eyelidd hardware` (root), which annotate each change and keep `.prev` (the manifest's is read at start: section 6) |
| `/var/lib/eyelid/` | `0700` | `root:root` | Seal state directory |
| `/var/lib/eyelid/seal.key` | `0600` | `root:root` | Created by `eyelid-log setup-keys` run by an operator, never by the installer (the seed must be shown to a human) |
| `/var/log/eyelid/` | `0750` | `eyelid:eyelid` | Log directory; created by tmpfiles (systemd) or `start_pre` (OpenRC), not by `install.sh` |
| `/var/log/eyelid/eyelidd-<index>.elog` | `0640` | `eyelid:eyelid` | Segments, created by the log keeper; `chattr +a` unless `[log] append_only = false` |
| `/var/log/eyelid/current.elog` | symlink | `eyelid:eyelid` | Newest segment |
| `/var/log/eyelid-notify/` | `0750` | `eyelid-notify:eyelid` | Output of the shipped `notify-file` adapter (`alerts.jsonl`, `0640`, rotated to `.1` at 16 MiB; refuses symlinks and non-JSON input) |
| `/usr/local/libexec/eyelid/` | `0755` | `root:root` | Adapters (`notify-file`, `notify-mako`) and the `manifest-refresh` package-manager hook (apt `DPkg::Post-Invoke`, Gentoo `post_pkg_postinst`; never fails the package manager) |

System accounts: group `eyelid`; user `eyelid` (primary group `eyelid`) runs the daemon after privilege drop; user `eyelid-notify` (primary group `eyelid`, to read the log) runs the notifier and its adapters and cannot write the log or read the seal key. Both have shell `/sbin/nologin`, home `/var/empty`. Log viewers (`eyelid-top`) are added to `eyelid`.

Daemon and notifier stderr go to syslog under OpenRC and to the journal under systemd with per-line priorities (section 3.2).

## 9. Design Constraints

1. **Hand-Rolled ELF64/BTF Loader:** `eyelid-bpf` has no libbpf or Aya dependency. An in-crate ELF64 parser resolves only relocation type 1 (`R_BPF_64_64`) against known BPF map symbols (no BPF-to-BPF calls or global variables); kernel programs use Clang CO-RE with field offsets resolved from `/sys/kernel/btf/vmlinux` by an in-crate BTF parser.

2. **Zero Async Runtime:** no `tokio` or `async-std`; blocking or polled sockets with standard library threads and `libc::poll`/`epoll`.

3. **Minimal Dependencies:** `libc` and `blake3` (hashing, log chain, seals) everywhere; `md-5` and `sha2` in `eyelid-daemon` only (package-database digest verification for `eyelidd manifest`). Log serialization is hand-written in `eyelid-logfmt`; DNS parsing follows RFC 1035 without DNS crates.

4. **Bounded In-Memory Tables:** all daemon structures are bounded:
   - eBPF ring buffer: 8 MiB (`RINGBUF_BYTES`).
   - Binary hash cache: `hash_cache_capacity` (default 4,096).
   - Domain cache 16,384; live process tracker 65,536; rule dedup tables 4,096 each.
   - Device thread: device paths 4,096, alert dedup 4,096 (cleared when full); baseline file at most 8 MiB and 65,536 items; `allow` lists at most 1,024 entries.
   - Log decoder: rejects any frame longer than `MAX_FRAME` (65,576 bytes) at its header.
   - `eyelid-top`: 32,768 processes, 16,384 connections, 1,000 DNS exchanges, 4,096 domains, 5,000 events, 10,000 alerts, 256 device events, 4,096 items per hardware class, 8,192 buffered live hardware frames while history loads; at capacity the oldest entry is dropped first (hardware items: absent ones first).

5. **Offline Tools Are Not Bounded:** `eyelid-log` is a single-pass streaming reader, but `report` keeps an index entry per process lifetime (tens of MB for hundreds of thousands of processes) and `summary` keeps counters sized by distinct keys; memory grows with the log.

## 10. Log Integrity and Threat Model

Status: controls 1 to 8 are implemented and exercised by the `daemon`, `install` and `systemd` stages of `scripts/docker-test.sh` (privileged container). Not run on a real OpenRC host; `error_logger` reaching syslog is untested.

### 10.1 Assets and trust boundaries

- **Asset:** the binary log, the only durable record of what ran and who connected where.
- **Writer path:** the daemon writes frames itself, one `write(2)` per frame under a lock. The log keeper, a separate process with only `CAP_LINUX_IMMUTABLE` (a root dev run without `--user` also keeps `CAP_DAC_OVERRIDE` and `CAP_FOWNER`), creates each segment and hands over the descriptor; the daemon never creates, renames or reopens a segment and never holds the capability.
- **Readers:** group `eyelid` (files `0640`, directory `0750`); they cannot write. Nothing detects it if root does.
- **Seal state:** `/var/lib/eyelid/seal.key`, root-only; the daemon keeps a descriptor opened before the drop. The seed is printed once by `setup-keys` and must live off-host.

### 10.2 Observed incident

2026-11-19: the live log ends at 19:10:04Z with a `vim` exec by uid 0; the next daemon start is logged at 2026-11-20T04:01:40Z, with the daemon apparently running in between. The file was edited by hand as root; mechanism unproven. [INFERENCE] An editor saving by rename-and-rewrite leaves the supervisor's descriptor on an unlinked inode, so later records vanish on service restart. No mode or ownership setting prevents this against root.

### 10.3 Threats

Alert rules and severities: `init/rules.toml`, eyelidd(8).

| Threat | Actor | Detected |
|---|---|---|
| In-place edit keeping line count and seq | root | `ChainBreak` at the edited frame; with the seed the covering seal fails even if the chain was recomputed |
| Delete or insert frames | root | `SeqGap` and `ChainBreak` at the exact offset |
| Delete a whole run | root | With the seed: gap in the `run` counter carried by `Boot` |
| Backdate forged frames after compromise | root | With the seed: seal epoch later than the frames' timestamp epoch is "sealed late" |
| Rewrite history at time t | root | Frames sealed before t cannot be forged without the off-host seed |
| Truncate the unsealed tail | root | Unchanged: `Boot` without `Shutdown`; at most one heartbeat interval exposed. Deleting the seal key: `verify` reports later runs `unsealed` |
| Delete, replace or rename a log file | root, operator | Segments are never renamed or reopened. Any create, delete, rename, `chattr` or close-after-write by anyone but daemon or keeper is a `LogTamper` frame (control 6). Missing segment without `Retire` frame: `verify` anomaly; with the seed a reused or lower segment index too. With a seal key, a start whose seal state saw a newer segment than the directory holds (log wiped while stopped) raises a critical `log_history_missing` alert (`last_segment`, `newest_present`); root can rewrite the seal state too |
| Flood the log so retention deletes history | compromised daemon | Out of scope. Retention never deletes a segment younger than `retain_min_age` (default 7 days) |
| Stop or kill the daemon | root | Partly: `Boot` without preceding `Shutdown`; missing heartbeats (controls 2, 4). Process and socket events of the downtime are recorded by the pinned taps and drained at next start (section 3.1); DNS has no such buffer. Removing the pins too detaches the taps; the next start is indistinguishable from a first start |
| Compromised daemon (`eyelid` user) | local | Out of scope. It cannot clear `+a` or open `seal.key` by path, but holds the current epoch's key and can produce validly sealed frames for it; earlier epochs stay unforgeable |
| Replace or patch a system binary | root, package compromise | If listed in the integrity manifest: `hash_mismatch` alert on next exec (and at daemon start if running). Not detected if the manifest is regenerated from the trojaned file, or the binary never runs |
| Replace or add a binary in an audited container image layer | root on the host, a process in the container | `image_mismatch` (critical) on exec when the layer was audited: a changed digest or an unlisted path. The audit is the trust point: a layer tampered with before `eyelidd manifest image` ran, or an image whose layers were never audited (`foreign_exec` only), is not detected; the helper's layer claim is checked only through the digest, never by trusting the container's mount options |
| Refresh the manifest to bless a trojaned binary | root, package compromise | Not prevented; every change is logged as a `manifest_change` alert per entry, with annotation (`by`, `basis`, `reason`, `changed`, `reverified`). Hand edits, `--force`, reused annotations, removals without tombstone and failed re-verification are critical; disabling `hash_mismatch` or dropping its manifest is high. The package-database check is only a consistency check: root can edit database and binary together. `eyelidd manifest refresh --installed` (basis `install:eyelid-<version>`) covers only eyelid's five binaries (`EYELID_INSTALL_PATHS`) and is medium only when the version is the running daemon's, the live digest is the listed one and, for `eyelidd`, `/proc/self/exe` has that digest; root can still forge the basis for those five paths, not for others. A manifest changed while the daemon was stopped is reported per entry when `.prev` is the logged version (an install replaces the binaries with the daemon stopped), else critical. Alerts written after root was gained can be suppressed; only earlier sealed alerts and the off-host copy are safe |
| BadUSB keystroke injection | physical access | `usb_new_hid` (HID not in baseline), `usb_suspicious_composite` (HID plus storage or network, even if known), `usb_unknown_device` (any other new device). Detection only: the device is active when the alert is written |
| Spoofed USB identity | physical access | Only if the interface list differs from the baseline: `usb_identity_mismatch` (critical). A byte-identical clone is indistinguishable |
| Implant PCI or network device | physical access, compromised host | `hardware_change` (high) against the baseline, from startup scan, uevents and periodic rescan |
| Firmware swap (BIOS, microcode, PCI revision) | physical access, root-level flash | `hardware_change`: `dmi` item critical; `cpu` and PCI attributes high. Not detected if the replacement reports the same values |
| Bless a hostile device into the baseline (`eyelidd hardware accept --force`, editing `hardware.toml`) | root, operator | Not prevented. Every baseline change is alerted at next reload as `hardware_baseline_change` with annotation (`by`, `basis`, `reason`); `--force` and hand edits are critical. `accept` refuses a changed USB identity and any `dmi` change without `--force`. A change made while the daemon was stopped is critical at next start |
| Poison fields (`comm`, future exec args) | local process | Mitigated: `comm` is kernel length-bounded; renderers and notifier summaries escape control characters (control 5). Exec arguments are not logged |

Out of scope: an attacker with root who wants to hide completely; they can stop the daemon. Sealing limits what root can rewrite afterwards to the current epoch and later, while the seed stays off-host. The goal is tamper-evidence, not prevention; prevention needs the stream shipped off-host.

### 10.4 Controls

1. **Orphaned-output check (`eyelid-daemon/src/log_guard.rs`):** after `Boot` and every 5 s (directory mode), the main tick compares the writer's segment descriptor with `dir/eyelidd-<segment>.elog`; broken means `st_nlink == 0`, a ` (deleted)` target in `/proc/self/fd/<fd>`, or `stat` giving `ENOENT` or another `(dev, ino)` (other `stat` errors: no verdict). No extra capabilities. One `Notice` (stderr `Warning: ...` plus a frame, `eyelid-top` turns red) on healthy-to-broken, one on recovery. After an unlink or replacement the notice lands in the orphaned file, so the stderr line (syslog) is what a supervisor shows.
2. **Heartbeat frames:** `Heartbeat` every `[daemon] heartbeat_secs` (default 60, `0` disables, binary only), `beat` starting at 1 per daemon run, +1 each; monotonic clock, first one interval after `Boot`. Carries the seal (control 8). About 1,440 frames a day at the default.
3. **Append-only flag (`eyelid-daemon/src/log_keeper.rs`):** the keeper opens each segment with `O_APPEND` and sets `FS_APPEND_FL` right after creation (`[log] append_only`, default `true`); the kernel then refuses truncate, rename, delete and in-place writes, even for root, until `chattr -a`. Only the keeper holds `CAP_LINUX_IMMUTABLE`, and clears the flag only to delete a segment retired by retention. If setting fails (unsupported filesystem), a `Notice` is written and the segment is used without it. Root can still clear it; that becomes a deliberate step the tap (control 6) names.
4. **Reader-side gap report:** `eyelid-log summary` (*Coverage gaps*, Integrity) and `report`. Within a daemon run the expected interval is the median heartbeat delta (at least 3 heartbeats, else 60 s); a delta, or boot-to-first-heartbeat delta, over 2.5x is a coverage gap. `beat > prev+1` is a *beat jump* (records possibly missing); `beat <= prev` a *beat reset* (file replaced, or restart without `Boot`). Heartbeats before any `Boot` form an implicit run.
5. **Rendering safety (`eyelid-common/src/util.rs`):** `escape_control` replaces control characters (U+0000..001F, U+007F..009F) with `\xNN` in the `eyelid-top` and `eyelid-log` renderers and the notifier summary, so `comm`, paths and DNS names cannot inject terminal escapes or fake lines. Alert free text also rejects deceptive characters (bidirectional overrides, zero-width characters, line separators). A prerequisite for ever logging exec arguments.
6. **Log tamper tap (`eyelid-daemon/src/log_tap.rs`):** a `fanotify` group (class `NOTIF`, `FAN_REPORT_DFID_NAME`; Linux 5.9 or later) opened while root (`CAP_SYS_ADMIN`), read by a `log-tap` thread after the drop. It marks the log directory, not an inode, for `FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE_SELF | FAN_MOVE_SELF | FAN_EVENT_ON_CHILD | FAN_ONDIR`; not `FAN_MODIFY` (the daemon's own writes). Daemon and keeper pids are skipped; other events become a `LogTamper` frame (section 6) with pid, `comm` (`/proc/<pid>/comm`, else the pid's last recorded exec; 64 bytes), operation mask and entry name (255 bytes, validated), plus a stderr `Warning: log tamper: ...`. Queue overflow is the `overflow` op with pid 0. Identical `(pid, ops, name)` within 1 s is reported once; at most 20 frames per second, the excess counted at shutdown. Best-effort: when it cannot start (`[log] dir = ""`, refused unprivileged start, missing directory, no support) the daemon prints `eyelidd: log tap disabled: <reason>` and continues. It cannot see failed attempts under `+a`, nor root clearing the flag and killing the daemon without a trace.
7. **Hash chain (`eyelid-logfmt`):** every frame ends with a 16-byte link `s_n = BLAKE3 derive_key("eyelid-logfmt v1 chain")(s_(n-1) ‖ header_n ‖ payload_n)[..16]`; a segment starts from `SegmentStart.prev_link` (zeros without one), so the chain spans segments and runs. Unkeyed: any reader checks it. A mismatch with a decodable payload is a `ChainBreak` (the reader re-adopts the stored link, so one edit gives one anomaly); resync after undecodable frames is `Corrupt`; matching link with undecodable payload is `Undecodable`; seq not previous+1 is `SeqGap`. `HistoryVerifier` also checks segment index order, that each `SegmentStart` names the previous file and its last frame, and that every missing index older than the oldest present segment has a `Retire` frame (a gap inside the retained range is always an anomaly). Root can recompute the chain; control 8 prevents it.
8. **Forward-secure seals (`eyelid-logfmt`, `eyelid-daemon/src/seal_store.rs`):** `eyelid-log setup-keys` (root) generates a 32-byte seed and writes the first key to `/var/lib/eyelid/seal.key` (`0600`); the seed is never stored on the host. Keys ratchet one-way every epoch (default 15 minutes): `K_(e+1) = derive_key("eyelid-logfmt v1 seal ratchet", K_e)`. `Heartbeat`, `Shutdown` and `SegmentEnd` carry `mac = keyed_hash(K_e, s_(n-1) ‖ header ‖ payload[..len-32])`, authenticating every frame before it as far back as the chain is unbroken. After sealing at an epoch boundary the daemon ratchets and overwrites the old key in the state file (8192 bytes: two 160-byte slots at offsets 0 and 4096 in separate blocks, written alternately with `fdatasync`, so a torn write leaves one valid slot; slot layout in section 6). Root reading the file at time t gets only the current key and cannot forge earlier epochs. A verifier with the seed derives every key, checks each seal, reports seals later than their frames' epoch as `SealLate`, and checks the `run` counter and segment index rollback recorded in the state. Without a key the daemon runs unsealed and `verify` reports `unsealed`. `eyelid-log verify --key-file PATH|-` takes the seed from a file or stdin, never argv; repeatable for re-keyed histories (a new `setup-keys` starts a new lineage); a seed matching none of a run's fingerprints is an error. [INFERENCE] The overwritten key may survive physically on journaling filesystems and SSDs (journald FSS shares this). Sealing requires `heartbeat_secs` between 1 and the epoch length. With a seal key, the daemon reads the seal state before opening its own segment: `last_segment` above the newest segment present is the critical `log_history_missing` alert, and the saved manifest and hardware baseline fingerprints are the baseline when no segment holds a notice for the path.

### 10.5 Off-host shipping

Not implemented (syslog, network sink); `eyelid-notify` adapters are the only off-host path.

## 11. Known Limitations

- **Linear eviction scans.** Bounded caches (exe hash cache, `hash_cache_capacity` 4,096; `DomainCache` 16,384; the `eyelid-top` model) find the oldest entry by a linear scan once full; the hasher scans only on a miss that already hashes a file. Revisit if a cap is raised substantially.
- **Verifier-clock epoch cap.** Seals more than 2 epochs past their frame's epoch or the verifier's clock (read once per decoder) are `Invalid`: a host clock a few minutes ahead of the verifier (1-minute epochs), or a long live scan, fails recent seals.
- **Segments vanishing during `verify`.** A middle segment deleted just before the verifier reaches it counts as retired (warning only); the next `verify` reports `MissingSegment`.
- **Clock steps and suspend.** A backward wall-clock step over 60 s gives `Backdated` errors (in unsealed runs the `Boot` timestamp stays the floor for the run); a step over 2 epochs, or a crash within one heartbeat after a long suspend, gives `Invalid` seals or an "unsealed tail" error.
- **Keeper start timeout.** A timed-out `open(Start)` is fatal; segments the keeper deleted by then have no `Retire` frame (`UnaccountedStart` until the next retention). A slow disk can exceed the 5 s reply timeout and cause a respawn loop that leaves an empty segment per attempt.
- **Seal key copies on the stack.** `SealKey` is moved by value, leaving unwiped copies on the daemon's stack; buffers holding slot bytes are wiped.
- **Unprivileged tamper tap.** In an unprivileged dev run fanotify reports pid 0, so the keeper's creates and renames appear as `log_tamper` from `pid 0 ?`.
- **Tamper actor name is best-effort.** An actor that already exited is named from its exec record (eBPF taps only); one whose exec the taps never saw (started before the daemon, fork without exec), or whose tamper event is read before the tap thread handled its exec, is logged as `pid N ?`.
- **Fileless execs need the exec probe's exe link check.** The `sched_process_exec` probe flags an exe whose inode has no links, so a short-lived memfd binary is caught without the helper. On a kernel whose BTF lacks one of the fields it reads, and with `--no-bpf`, `fileless_exec` matches only the path the exe helper reads from `/proc/<pid>/exe`; a process that exits first is logged under its exec filename (`/dev/fd/N`) and no rule matches.
- **Daemon in its own PID namespace.** The taps report init-namespace pids but the exe helper resolves `/proc/<pid>/exe` in the daemon's namespace: such a daemon cannot hash executables and `hash_mismatch` never fires.
- **Container binaries are verified only for audited layers on overlayfs.** A layer nobody ran `eyelidd manifest image` on (new pull or build, a layer behind the one audited) and any file not in an overlayfs lower layer give only `foreign_exec` (medium). Runtimes without overlayfs (vfs, btrfs, zfs, fuse-overlayfs, composefs) never report a layer nor `foreign_exec_dropped`. A nested overlayfs mount (not at the container's `/`) reports no layer. Without the exe helper (`--no-bpf`, helper lost) no foreign detection runs.
- **Watchdog scope.** The systemd watchdog proves the main loop, BPF tap thread, DNS observer, device thread, log tamper tap and resolver tap make progress, not that events still arrive; a tap that stopped delivering events (a lost mark, a full kernel queue) keeps its thread looping and is not noticed. The log tamper tap and resolver tap threads are covered the same way, by a counter bumped per poll pass.
- **A run killed before its first heartbeat** has no sealed trailer and is reported `sealed no` (warning) although its `Boot` carried seal info; only the unclean stop that follows tells it from a stripped run.
- **`eyelid-top` history is bounded** by `--history-mb`; a longer boot is shown truncated, and a merge that dropped buffered live device frames or live exits and closes is shown approximate.
- **`eyelid-top --replay-mb 0`** can count one spurious anomaly when opened while a frame spanning a page boundary is half written (display only).
- **rpm manifest annotations are not re-verified.** The unprivileged daemon cannot read the rpm database, so an rpm-basis refresh is logged medium with `reverified=unavailable`.
- **Start-time baselines need a notice or a seal key.** Manifest and hardware baseline are compared with the last logged fingerprint, read from the newest segment that has a notice for the path, else from the seal state. Without a seal key and without any notice (first start, log wiped together with an offline edit) there is no baseline and no alert; root rewriting the seal state (fingerprints, `last_segment`) together with the log defeats both checks. The seal state keeps one fingerprint per kind, tagged with a hash of its path: a changed configured path starts without a baseline.
- **Alerts after a root compromise can be suppressed.** Alerts are ordinary records: root can stop the daemon or its output; only earlier sealed frames and an off-host copy are safe.
- **USB ids and serials are device-controlled.** A clone with the same ids, serial and interfaces is indistinguishable; a device without serial is identified by its port and looks unknown when moved. Only an interface difference from the baseline is detected (`usb_identity_mismatch`).
- **Devices present before the daemon started** are found by the startup scan and periodic rescans, not by uevents; their alerts carry the scan time, not the plug time.
- **Alerts arrive after the device is active.** A uevent follows the kernel binding the device, so a BadUSB device may already have typed. Hardware blocking is planned.
- **Containers and network namespaces.** Kernel uevents reach the initial network namespace only; a daemon with its own gets no device events and relies on the periodic rescan. Events lost to `ENOBUFS` are recovered by a full rescan, not replayed.
- **Root-only attributes without the helper.** With `--no-bpf`, or a lost or denying helper, DMI and disk VPD serials are read only by the startup scan; an identical replacement disk at the same devpath with an unreadable serial passes as the old one.
- **Duplicate identities.** Two devices of one class with the same key (cloned USB serials) are both inventoried, the later with a `#<sysfs name>` suffix, which changes with the port.
- **Network interfaces behind identical USB adapters.** Without a serial, or with a cloned one, a USB interface's parent does not single out its adapter; `eyelid-top` names it after the first USB device with those ids (or that key).
- **Late DNS responses pair only on the same (client, server, id) and question.** On a routing host a late response to a NAT copy stays unsolicited.
- **Conflicting responses from rotating upstreams.** A client resending with the same id and port, answered by a resolver that re-resolves against a rotating upstream set, raises a `dns_conflicting_response` false positive. Not seen in practice; most stub resolvers change the id on retry.
- **Resolver rules ride on the DNS capture.** With `[dns] observe = false` (`--no-observe`) the resolver files are not watched. A host routing other machines' traffic sees their queries, and their resolvers are unlisted unless allowed.
- **Resolver writer missed.** The resolver tap follows directories that appear later, symlinks that are retargeted and a `resolv_conf` list changed by `SIGHUP`, by re-marking (the resolver tap thread in section 3), but a write that lands before the new mark is unattributed: the first write after a directory is created or recreated (`/run/systemd/resolve` after a resolved restart) may race it, and so may a write within the second between re-marks. The tap sees writes through the mounts and namespaces it marked: a writer in another mount namespace and a bind-mounted file are not seen; the tap opens only when the rule is enabled at start (restart after enabling it by `SIGHUP`). A writer that exited before its exec was seen (started before the daemon, not in `/proc` any more) has no executable. A change without a record is an unknown writer: with `writers` set that is `writer_severity`. Entries match by name in every watched directory, so a same-named file elsewhere among them is attributed too.
