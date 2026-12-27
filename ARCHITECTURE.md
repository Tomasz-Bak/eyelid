# Eyelid Architecture

## 1. Overview

Eyelid is a lightweight, high-performance Linux system telemetry and DNS observation suite composed of `eyelidd` and `eyelid-top`, the offline analysis tool `eyelid-log`, the alert notifier `eyelid-notify` and the optional early-boot loader `eyelid-init`. `eyelidd` evaluates detection rules (hash mismatch against an integrity manifest, fileless or writable-directory exec, service shells, privilege changes, shell connects, new listeners, DNS blocklist, conflicting DNS responses, unlisted DNS resolvers, DNS resolver changes) and writes a hash-chained, forward-secure sealed binary log. It also inventories the hardware (USB, PCI, DMI, disks, network interfaces, CPU), watches kernel device events, compares both with an audited baseline and alerts on new, changed or suspicious devices (BadUSB-style keyboards, spoofed USB identities, implant PCI devices, swapped firmware). Hardware blocking (USBGuard-style) is planned for a future release; eyelid currently only logs and alerts. The daemon `eyelidd` combines kernel-level process and socket tracing via eBPF with a passive DNS observer that reads plaintext DNS off the wire and detects encrypted DNS from connection metadata. It never sits in the DNS path: nothing is forwarded, answered, blocked or reconfigured. Socket lifecycle events and DNS exchanges are correlated in real time to attribute network traffic to specific process identities and cryptographic binary hashes. The companion tool `eyelid-top` provides an interactive terminal dashboard (six tabs: Alerts, Hardware, Processes, Connections, DNS, Events) that follows the sealed log for live alert, device, process, connection and DNS inspection, reads back the current system boot (every daemon run since the machine started) to fill every tab with what precedes its replay window, and exports alerts. `eyelid-log` reads the sealed binary log after the fact, verifies its integrity to filter records, summarize them and reconstruct per-process history.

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

| Crate | Responsibility | Key Public Types / Functions | External Dependencies |
|---|---|---|---|
| `eyelid-common` | Shared event schemas, device types (`DeviceClass`, `DeviceAction`, `DeviceItem`, `DeviceEvent`, `HwInventory`), detection alerts, protocol constants, time (incl. RFC 3339 UTC formatting), hex encoding helpers, `conf` (TOML-subset line helpers shared by `eyelid.toml`, `rules.toml` and `notify.toml`) and `journal` (syslog-priority stderr macros) | `ProcessEvent`, `ProcessExitEvent`, `SocketEvent`, `DnsEvent`, `EncryptedDnsEvent`, `TelemetryRecord`, `EventType`, `DnsAction`, `Alert`, `Severity`, `proto::*`, `util::*` | none |
| `eyelid-hw` | Hardware inventory and device monitoring: sysfs/proc scanners for the classes usb, pci, dmi, block, net and cpu (`HostRoot`, injectable roots for tests), the root-only attribute allowlist and `PrivReader` trait, the kernel uevent netlink socket and parser (`UeventSocket`, `uevent::parse`, `classify`), the canonical BLAKE3 inventory digest, the audited baseline file (`Baseline`, parser/renderer, annotations, tombstones, `compare`, `diff_baselines`) and the device detection rules (`hardware_change`, `hardware_baseline_change`, `usb_*`) | `HostRoot`, `PrivReader`, `DirectReader`, `is_privileged_attr`, `UeventSocket`, `Uevent`, `Recv`, `class_digest`, `Baseline`, `Annotation`, `ItemDiff`, `BaselineChange`, `DeviceRules`, `UsbMatch`, `inventory_alerts`, `usb_alerts`, `baseline_change_alerts` | `libc`, `blake3` (plus workspace crate `eyelid-common`) |
| `eyelid-dns` | Passive DNS observer: `AF_PACKET` capture with a locked kernel filter, IP/UDP and RFC 1035 decoding, query/response pairing (with a late window for replies after the timeout and detection of conflicting second responses), and query PID resolver hooks | `PacketSocket`, `Observer`, `observer::run`, `DnsSink`, `Conflict`, `PidResolver`, `packet::*`, `wire::*`, `DEFAULT_RESPONSE_TIMEOUT_MS`, `DEFAULT_LATE_WINDOW_MS` | `libc` |
| `eyelid-bpf` | Custom ELF64/BTF loader, tracepoint attachment through BPF links, pinning and adoption of the taps in the BPF filesystem, kernel ringbuf consumer, lost-event counter, and event decoder | `Taps` (`open`, `pin_detached`, `unpin`, `poll`, `take_dropped`), `Origin`, `PinOutcome`, `PIN_DIR`, `decode_event` | `libc` |
| `eyelid-init` | Early-boot loader (`eyelid-init`): as PID 1 mounts the pseudo filesystems it needs, attaches and pins the taps from a child, then execs the real init; `--load`/`--unload` outside PID 1 | binary only | `libc` |
| `eyelid-telemetry` | Process binary BLAKE3 hashing with inode cache, concurrent socket tracking table, domain cache, whitelist filtering, detection rules (eleven rules, including the integrity manifest and the four DNS rules, with the resolver-file watch of `dns_unlisted_resolver` and `dns_resolver_change`), encrypted-DNS classification, the exe-helper client, server and wire protocol (`helper`, including the privileged sysfs attribute read; `HelperClient` implements `eyelid_hw::sysfs::PrivReader`), and the event processor | `Blake3Hasher`, `DEFAULT_HASH_CACHE_CAPACITY`, `SocketTable`, `SocketEntry`, `DomainCache`, `DEFAULT_DOMAIN_CACHE_CAPACITY`, `Whitelist`, `Blocklist`, `DnsRuleChecker`, `DnsFinding`, `IpNet`, `Manifest`, `ManifestDoc`, `ManifestChange`, `Rules`, `Ruleset`, `HelperClient`, `TapProcessor` | `libc`, `blake3` |
| `eyelid-daemon` | Coordinator daemon (`eyelidd`): CLI and TOML configuration, privilege phases and capability confinement, signal handling, the forked exe helper and log keeper, fanotify log tap, orphaned-output guard, seal state, boot `/proc` snapshot, systemd `sd_notify`/watchdog, PID file, the device monitoring thread and hardware baseline handling (`devices`), the `eyelidd manifest` maintenance command with package-database verification, and the `eyelidd hardware` baseline command (`hardware_admin`) | `Coordinator`, `DaemonConfig`, `OutputFormat` (`ansi`, `binary`), `SealStore`, `PidFile`, `log_keeper`, `ConfigError`, `privileges::{drop_privileges, drop_capabilities, confine_with_caps}`, `sd_notify::{Notifier, Watchdog}`, `manifest_admin::run`, `hardware_admin::run`, `devices` | `libc`, `md-5`, `sha2` (plus workspace crates `eyelid-common`, `eyelid-dns`, `eyelid-bpf`, `eyelid-telemetry`, `eyelid-logfmt`, `eyelid-hw`) |
| `eyelid-tui` | Terminal UI framework (library): the terminal backend (raw mode, window size, signals, `poll`, `isatty`; the only `unsafe` of the UI), key decoding, a styled cell `Buffer` whose write path sanitizes text and flushes diffs, layout, widgets (keyed-selection `Table`, `Pager`, `Popup`, `LineEdit`, `TabBar`, `StatusLine`), the `app` event loop (`App`, `run`, `render_once`) and `worker::Job` for background work | `app::{App, Control, run, render_once}`, `buffer::{Buffer, Rect}`, `text::sanitize`, `widgets::*`, `worker::Job`, `term` | `libc` (no workspace crates) |
| `eyelid-top` | Dashboard (`eyelid-top`), no `unsafe`: tabs Alerts, Hardware, Processes, Connections, DNS and Events, history backfill of the current system boot (across daemon restarts), hardware comparison with the baseline file, drill-down reports, alert export, and the headless `--snapshot` and `--export-alerts` modes | `app::Top`, `model::{Model, HistoryFold, BaselineView}`, `tabs::*`, `export`, `jobs`, `headless` | none (workspace crates `eyelid-tui`, `eyelid-log`, `eyelid-hw`, `eyelid-logfmt`, `eyelid-common`) |
| `eyelid-logfmt` | Binary log format (version 1): frame encoder and total, sans-IO stream decoder, BLAKE3 hash chain, forward-secure seals, segment listing, cross-segment history verification, and a live follower of `current.elog` across rotations. Frame kinds 15 (`DeviceEvent`) and 16 (`HwInventory`), `split_inventory` and the one-line `render` functions for them | `FrameEncoder`, `StreamDecoder`, `FrameReader`, `FrameKind`, `KindMask`, `Anomaly`, `HistoryVerifier`, `SealKey`, `follow::{LogSource, ReplayStart}`, `notification::{Notification, Provenance, SCHEMA_VERSION}`, `json::{parse, Value}` (strict RFC 8259 parser), `reader::SegmentTracker`, `segment_name`, `list_segments`, `tail_link`, `DEFAULT_LOG_DIR`, `DEFAULT_SEAL_KEY_PATH` | `libc`, `blake3` (plus workspace crate `eyelid-common`) |
| `eyelid-log` | Log reader library and `eyelid-log` CLI: filter, summary, process timeline, point-in-time report (`timeline --at`, with the devices near T), device frames in `filter` and `summary`, `hardware` (reassembled inventory, digest re-check), `verify` (chain, seals, segment history), `verify-json` (checks notification JSON lines against the log, `verify_json`), `setup-keys` (create the seal state), `alerts` (export as JSON lines or CSV with `segment,seq,link` provenance columns, `export`) and `backfill` (plan and scan the segments of the current system boot, every daemon run with the newest run's kernel boot id, up to a cutoff, used by `eyelid-top`) | `filter::Filter`, `summary::SummaryBuilder`, `timeline::TimelineBuilder`, `report::ReportBuilder`, `hardware`, `backfill::{plan, scan, Cutoff}`, `export::{ExportWriter, ExportFile, Format}` | `libc` (plus workspace crates `eyelid-common`, `eyelid-logfmt`, `eyelid-hw`) |
| `eyelid-notify` | Notifier (`eyelid-notify`): follows the log, turns `Alert`, `LogTamper` and `Notice` frames and decoder anomalies into notifications, writes them to stderr (syslog) and fans them out as JSON on stdin to the adapter programs of `notify.toml` | binary only | `libc` (plus workspace crates `eyelid-common`, `eyelid-logfmt`) |

External dependencies are `libc` and `blake3` everywhere (`eyelid-top` has none of its own; its terminal access is `eyelid-tui`'s `libc`), plus `md-5` and `sha2` in `eyelid-daemon` only (`pkgdb`, which verifies package-database digests for `eyelidd manifest`).

## 3. Runtime Process Model

The `eyelidd` daemon is managed under OpenRC using `supervise-daemon`, or under systemd as a `Type=notify` service (section 3.2). Its execution lifecycle transitions through distinct privilege phases:

1. **Root Initialization Phase (EUID 0):**
   - The daemon starts with root privileges to acquire privileged resources.
   - When the DNS observer is enabled, opens the `AF_PACKET` DNS capture socket (needs `CAP_NET_RAW`), attaches its kernel filter and locks it with `SO_LOCK_FILTER`.
   - Forks the exe helper (phase 3; `load_taps` does this first, while the process is still single-threaded and before any BPF object exists), then calls `Taps::open`. If `/sys/fs/bpf/eyelid` holds a complete set pinned by the same build (section 3.1), it is adopted: the daemon opens the pinned ring buffer, counter and links and skips the rest of this list. Otherwise (nothing pinned, or a set that is incomplete or from another build, which is removed and reported in a `notice`) it loads a new set:
   - Reads kernel BTF from `/sys/kernel/btf/vmlinux` to determine dynamic field offsets within kernel structures (`task_struct`).
   - Creates the eBPF maps: `ringbuf` (8 MiB ring buffer), `drops` (events lost to a full ring buffer), `meta` (userspace only, section 3.1), `task_offsets`, `sk_pids` (socket-to-PID map), `listen_pids` (listening socket tracker), and `seed_pids` (pre-existing sockets).
   - Loads the eBPF tracepoint programs and attaches each through a BPF link on a tracepoint perf event (`BPF_LINK_CREATE`, `BPF_PERF_EVENT`, Linux 5.15+; older kernels fall back to `PERF_EVENT_IOC_SET_BPF`, which cannot be pinned):
     - `sched:sched_process_exec` (process start)
     - `sched:sched_process_exit` (process termination)
     - `sock:inet_sock_set_state` (TCP socket state transitions)
     - `fib:fib_table_lookup` and `fib6:fib6_table_lookup` (optional FIB routing lookups for UDP DNS (53) and DNS-over-QUIC (853) client attribution)
   - Seeds active sockets by scanning `/proc/net/tcp` and `/proc/net/tcp6`, mapping current socket inodes to existing system processes into `seed_pids` (section 5, item 3).
   - Pins the set (section 3.1), so it keeps recording after the daemon exits. Failing to pin is a warning: the taps then live only as long as the daemon.
   - Unless `[devices] monitor = false` (`--no-devices`), loads the hardware baseline (only when a device rule is enabled), opens the kernel uevent socket (`NETLINK_KOBJECT_UEVENT`, group 1; no capability needed) and scans all six device classes (usb, pci, dmi, block, net, cpu) while still root (DMI is read only here and never rescanned at runtime), because DMI serials/UUID and SCSI `vpd_pg80`/`vpd_pg83` are root-only sysfs attributes. A socket failure is a startup notice and the periodic rescan still runs; an unreadable or invalid baseline disables the device rules with the notice `device rules disabled: <why>`.
   - Both the taps and the exe helper require starting as root with `--user`; `--no-bpf` skips them (and there is then no exe helper at all).
   - Opens the log directory (`O_DIRECTORY | O_NOFOLLOW`), forks the log keeper (phase 4) and opens the log tap: a `fanotify` group with a directory mark on `[log] dir` (best-effort; skipped with one `eyelidd: log tap disabled: <reason>` line when unavailable). The tap is opened here because `fanotify_init` needs `CAP_SYS_ADMIN`; the descriptor is used after the privilege drop. Both forks and the tap come before the seal key is opened, so neither child process inherits the key descriptor.
   - Only then opens the seal state `[daemon] seal_key` (`/var/lib/eyelid/seal.key`, `O_NOFOLLOW`, must be `root`-owned with no group or other access) and takes an exclusive non-blocking `flock` on it for the life of the daemon; a missing or unusable file, or a key already held by another `eyelidd`, is a startup notice and the run is unsealed (two daemons must never share one seal state). `heartbeat_secs = 0` with a seal key present is a startup error (sealing needs heartbeats; remove the key or set a non-zero interval), and `heartbeat_secs` must not exceed the seal epoch length. Stdout mode (`[log] dir = ""`) is never sealed.

2. **Privilege Dropping Phase:**
   - Once sockets are bound and BPF programs are attached, `privileges::drop_privileges` is invoked. It is a no-op when not root; `--group` without `--user` is an error, and `--user` alone uses the user name as the group.
   - Replaces the supplementary groups with the target primary group (`libc::setgroups(1, &gid)`).
   - Permanently drops group and user credentials via `libc::setgid(target_gid)` and `libc::setuid(target_uid)`.
   - Sets the `PR_SET_NO_NEW_PRIVS` bit via `prctl` to prevent subsequent privilege escalation.
   - Started unprivileged with file or ambient capabilities, `Coordinator::run` calls `privileges::drop_capabilities` instead (no credential change, so no `setgroups`/`NO_NEW_PRIVS` step).
   - Two separate processes, the **exe helper** and the **log keeper**, are forked from `Coordinator::new` *before* this drop (while root and still single-threaded) and are the only things that keep privileges (see phases 3 and 4). The log stream is built after the drop; its first act is to ask the keeper for the first segment.

3. **Exe Helper Process (`exe_helper::spawn`, `eyelid_telemetry::helper`):**
   - Forked as a separate process, never a privileged thread: the DNS observer parses untrusted packets in the daemon's address space.
   - Closes every inherited descriptor except its socketpair end (so the pidfile `flock`, DNS socket, BPF fds and the seal key cannot outlive the daemon), points stdin/stdout at `/dev/null`, sets `PR_SET_PDEATHSIG(SIGKILL)` and exits on socket EOF.
   - Drops to the daemon's `--user`/`--group` but keeps exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (`PR_SET_KEEPCAPS` + `capset`; bounding and ambient sets cleared; `NO_NEW_PRIVS`; non-dumpable so the same-uid daemon cannot ptrace it). It verifies `CapEff`/`CapPrm` from `/proc/self/status` before serving.
   - Protocol: every request starts with a tag byte (1 = resolve, 2 = `ReadSysAttr`). A resolve request is a fixed layout (`pid` u32, `comm` 16 bytes) and response (`status` 1 byte, BLAKE3 32 bytes, path length u16, path, at most 4096 bytes) over a `SOCK_SEQPACKET` socketpair. The helper keeps its own inode hash cache (`Blake3Hasher`, sized by `hash_cache_capacity`), separate from the daemon's path-hash fallback cache. The helper opens `/proc/<pid>/exe`, checks the PID's comm still matches the exec event (guards PID reuse and a second exec), reads the path from the open descriptor and hashes that descriptor, so the digest belongs to the file that actually ran. This resolves relative execs, `/proc/self/exe` re-execs, memfd/fexecve, mode-0111 binaries and other mount namespaces.
   - `ReadSysAttr(path)`: after the privilege drop the device thread cannot read the root-only sysfs attributes itself, so it asks the helper (which already holds `CAP_DAC_READ_SEARCH`). Its request is the tag, a `u16` length 1..=4096 and the path; the reply is a status byte (ok, denied, error), a `u16` length and up to 4096 data bytes. The helper accepts only an absolute path without `..`, canonicalizes the parent directory, re-checks `eyelid_hw::sysfs::is_privileged_attr` (an allowlist of canonical paths: `/sys/devices/virtual/dmi/id/{product_serial,product_uuid,board_serial,chassis_serial}` and `/sys/devices/**/<H:C:T:L>/vpd_pg80|vpd_pg83`), opens the final component `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, reads at most 4096 bytes and answers ok, denied or error. A denied or failed read does not disconnect the helper. `HelperClient` is cloneable; attribute reads use a separate `SOCK_SEQPACKET` socketpair channel with a 2 s reply timeout, so a slow or failed attribute read never disables exe hashing, and the tap and device threads share one helper. With `--no-bpf` there is no helper; the device thread then reads root-only attributes as nothing (those attributes are simply absent after the startup scan).
   - `TapProcessor` resolution order: helper result, else hash by absolute non-pseudo path (the pre-helper behavior), else unresolved (never trusted). If the helper dies, times out (5 s) or breaks the protocol, the daemon logs once, emits a `notice` record and degrades to the path-hash fallback.

4. **Log Keeper Process (`log_keeper::spawn`):**
   - Forked after the exe helper and the log directory fd, but before the seal key is opened, while root and single-threaded, as a separate process: rotating an append-only file means setting and clearing the inode flag (`FS_IOC_SETFLAGS`), which needs `CAP_LINUX_IMMUTABLE`, and the daemon parses untrusted DNS packets, so it never holds that capability.
   - Same scaffolding as the exe helper: descriptors closed except its socketpair end and the log directory fd, stdio on `/dev/null`, `PR_SET_PDEATHSIG(SIGKILL)`, exit on socket EOF, non-dumpable, drops to `--user`/`--group` and keeps exactly `CAP_LINUX_IMMUTABLE` (`privileges::confine_with_caps`).
   - Works only relative to the directory fd (`openat`, `unlinkat`, `symlinkat`, `renameat`), so replacing the directory path cannot redirect it. Protocol: `Open { Start | Size | Age }` over a `SOCK_SEQPACKET` socketpair; the answer carries the new segment fd (`SCM_RIGHTS`), the previous segment's tail link, and the segments retired by retention. The keeper checks the request itself (`Size`/`Age` only when its own `fstat` shows the limit reached) and never trusts the daemon's claim.
   - Creates `eyelidd-<index>.elog` (`O_APPEND | O_CREAT | O_EXCL | O_NOFOLLOW`, `0640`), sets `+a`, swaps the `current.elog` symlink, then enforces retention (oldest first against `retain_bytes`/`retain_age`, never younger than `retain_min_age`). Segments are never renamed, truncated or reopened for writing.
   - When the daemon is not root (development runs) the keeper runs as the same user without the capability; segments are then created without `+a` and a notice says so. When the daemon runs as root without `--user`, the keeper keeps `CAP_DAC_OVERRIDE | CAP_FOWNER` as well (it must still manage files owned by other accounts); with a `--user` drop it keeps only `CAP_LINUX_IMMUTABLE`. If the keeper dies, rotation stops for the run and a notice is written: keeping the evidence wins over disk space.

5. **Thread Architecture:**
   - **Main Coordinator Tick:** Periodically checks shutdown signals (`SIGINT`, `SIGTERM`), processes hot-reloads on `SIGHUP` (reloading the whitelist, the detection rules, their manifest, the DNS blocklist and the hardware baseline), evicts expired socket entries from `SocketTable` every 5 seconds, checks every 5 seconds that the writer's segment is still the file at its path (`log_guard`, section 10.4), rotates the segment when `segment_max_age` has passed, and writes a sealed `heartbeat` frame every `heartbeat_secs` seconds.
   - **DNS Observer thread:** `eyelid_dns::observer::run` reads the `AF_PACKET` capture socket (kernel-filtered to UDP port 53, filter locked), decodes each datagram (`packet::decode_udp`, `wire::*`), pairs responses with queries by `(client, server, transaction id)` and emits one `DnsEvent` per exchange. Unanswered queries are reported after `response_timeout_ms` (and at shutdown); the pending table is bounded (4096) and evicts oldest first. The `SocketTable` attributes the client port, and kernel packet drops are polled every 5 s and reported as a `notice`. Unanswered queries are kept for `late_window_ms` more: a response that repeats the question then pairs with it as a late answer (a second event of the query) instead of being unsolicited. Completed exchanges are remembered for `response_timeout_ms` with their response (question, rcode, sorted answers): a later response that asks the same question but answers differently is a `Conflict` (once per exchange), copies are dropped. Findings go to a `DnsSink`; the daemon's sink checks each event against `dns_blocklist` and `dns_unlisted_resolver`, each conflict against `dns_conflicting_response` (an `alert` frame follows the `dns_query` it judged; a conflict writes only its alert), and once a second re-reads the resolver files when their stat changed (`DNS resolvers ...` notices, `dns_resolver_change`); answers of paired exchanges populate `DomainCache` (with taps on). Events whose client is not yet in the `SocketTable` are held up to 250 ms; NAT copies of a query within 2 s are merged; malformed datagrams are rate-limited per flow and counted in a periodic notice. The observer never sends a packet.
   - **BPF Tap Thread:** Continuously drains events from the 8 MiB kernel ring buffer with `Taps::poll` (`epoll_wait`, 100 ms timeout, then a drain of the mapped ring buffer), passes raw events through `decode_event`, and feeds them into `TapProcessor`, which hashes binaries, applies whitelist suppression, evaluates the exec and socket detection rules, derives encrypted-DNS records and maintains the socket and domain tables (the coordinator emits the resulting alerts through `handle_tap_record`).
   - **Boot Snapshot (BPF tap thread, before its poll loop):** with BPF taps enabled, the tap thread first scans `/proc` and emits one `snapshot` `process_exec` per running user-space process that started before the taps attached (all of them for a freshly loaded set; section 3.1) through `TapProcessor`, then starts draining the ring buffer. The DNS observer thread blocks on a channel until the snapshot is out, so no live event precedes it. The `Boot` frame is written earlier, from the main thread, right after the privilege drop. A clean stop ends with a sealed `Shutdown` frame after both threads have joined. See "Boot and Shutdown Frames".
   - **Device thread (`devices`):** blocks in `UeventSocket::recv` (100 ms timeout) and accepts only datagrams whose sender `nl_pid` is 0 (the kernel; a user-space process can multicast to the group, so every other sender, and any truncated datagram, is dropped). Uevents are parsed (`uevent::parse`) and classified; devices whose devpath starts with `/devices/virtual/` are ignored. On a `usb_device` bind the item is read from sysfs (`HostRoot::item_at`) and the `usb_*` rules run; an add or bind of a `usb_interface` re-reads the owning USB device (interfaces appear after the device) and writes a `Change` event if it differs, re-evaluating the rules except `usb_identity_mismatch`. Other classes rescan the class and run `hardware_change` on the diff. Each event is written as a `DeviceEvent` frame, removals carry the cached item (map of at most 4096 devpaths). An `ENOBUFS` overflow writes a notice (`device event buffer overflowed (events lost); rescanning the hardware inventory`) and rescans everything. Every `[devices] rescan_secs` (default 600) a full rescan runs; differences are logged as `Rescan` (added or changed) or `Remove` events, and an inventory is rewritten only when a class digest changed. Alerts are deduplicated per `(rule, key)` for 600 s (table of 4096, cleared when full). The thread takes part in the watchdog check and stops on the shutdown flag.
   - **Log Tamper Tap (`log-tap` thread):** the thread reads the `fanotify` descriptor opened during root initialization, polls it with a 200 ms timeout so shutdown stays prompt, and writes a `LogTamper` frame for each event that is not the daemon's own (coalesced and rate-limited). It is joined before the `Shutdown` frame. See section 10.4, control 6, and "LogTamper Frame".

### 3.1 Pinned Taps and Early Boot

The taps are kept in the BPF filesystem under `/sys/fs/bpf/eyelid` (`eyelid_bpf::PIN_DIR`): the `ringbuf` and `drops` maps, one `link_<tracepoint>` per attached program, and `meta`, pinned last so its presence marks a complete set. `meta` holds the ABI hash of the build that loaded the programs (FNV-1a over both BPF objects and the ring buffer size), the `CLOCK_BOOTTIME` time at which they attached, and the number of drops already reported. A pinned link keeps its program attached without any process; removing the pins detaches the programs once no process holds the links.

- **`eyelid-init`** (`init=/usr/local/sbin/eyelid-init`) runs as PID 1 right after the root filesystem is mounted. It mounts `proc`, `sysfs`, `tracefs` and the BPF filesystem (mode 0700; the pseudo filesystems are mounted `nosuid,nodev,noexec,relatime`, tracefs on `/sys/kernel/tracing`) when absent (OpenRC's `sysfs` service later finds them mounted and skips them), forks a child that calls `Taps::pin_detached` and exits, waits for it for at most 10 s (killing it after that), and execs the real init (`eyelid_real_init` from the kernel command line, else `/sbin/init`, `/etc/init`, `/bin/init`, `/bin/sh`) with PID 1's arguments. Every failure is written to `/dev/kmsg` (levels 3 and 6) and the boot continues; the loader never runs in PID 1 itself, so a crash cannot take init down.
- **Installed by `install.sh --early-boot`** as `/usr/local/sbin/eyelid-init` and kept in step with `eyelidd` by every later install (section 8); the `init=` kernel parameter stays manual. The pin set holds no socket-attribution maps (`sk_pids`, `listen_pids`, `seed_pids`, `task_offsets`): `pin.rs` pins only `ringbuf`, `drops`, `link_*` and `meta`, and those maps stay alive through the pinned program links.
- **Adoption**: `eyelidd` drains the backlog the kernel buffered since the taps attached (records keep their `CLOCK_BOOTTIME` timestamps, converted with the current `REALTIME - BOOTTIME` offset, so the wall clock set later by `hwclock`/NTP applies to them too). The boot snapshot is limited to processes that started before the attach time, with one clock tick of slack (section 3, item 5, Boot Snapshot); later ones are in the backlog.
- **Losses**: every program counts a failed `bpf_ringbuf_reserve` in `drops`. The tap thread reads it right after the first drain and then every 5 s, and emits `eBPF ring buffer was full: N events lost` for the part not yet reported, which it records in `meta`. On kernels before 6.5 the lookup is refused after the privilege drop; the daemon then warns once and stops checking.

### 3.2 Service Manager Integration

The daemon runs in the foreground under both init systems. Under systemd it also talks to the service manager (`sd_notify.rs`, no libsystemd):

- **Notifications:** `$NOTIFY_SOCKET` (a path or an `@` abstract name) is connected in `Coordinator::new`, while still root. `READY=1` with a `STATUS=` line (active taps, sealing) is sent from `Coordinator::run` after the boot frames are written and the worker threads are spawned, just before the main loop; `RELOADING=1` with `MONOTONIC_USEC` before a `SIGHUP` reload and `READY=1` after it; `STOPPING=1` when the loop exits. Without the variable every call is a no-op; send errors are ignored. Only the main process sends (`NotifyAccess=main`); the forked helpers never do.
- **Watchdog:** with `WATCHDOG_USEC` set (and `WATCHDOG_PID`, when set, equal to the daemon's pid) the main loop sends `WATCHDOG=1` about every half interval, but only when every started worker thread advanced its liveness counter since the previous ping. The tap thread bumps its counter on every poll (100 ms timeout) and for each boot snapshot record; the DNS observer on every pass (50 ms wait) and while it waits for the snapshot; the device thread on every receive pass (100 ms), and the `STATUS=` line carries `; devices: on` while it runs. A hung main loop, a blocked log writer (the heartbeat runs on the main loop) or a stuck worker therefore stops the pings. The log tamper tap thread is not part of the check.
- **Journal priorities:** `eyelid_common::journal` prefixes each stderr line with its syslog level (`<2>`..`<6>`) when stderr is the stream named by `JOURNAL_STREAM`, and writes it unchanged otherwise (OpenRC's `logger`, a terminal). `eyelid-notify` uses the notification severity as the level.
- **Units:** `init/systemd/eyelidd.service` (`KillMode=mixed` so only the main process gets `SIGTERM` and can write its sealed `Shutdown` frame; restart limits matching the OpenRC respawn settings; a sandbox that limits what the daemon can change but not what it can observe, with the options it deliberately omits listed in the file) and `eyelid-notify.service` (`User=eyelid-notify`, `Group=eyelid`, no capabilities). The user unit `eyelid-notify-desktop.service` runs a per-user notifier in a graphical session.

## 4. Data Flow

```mermaid
flowchart LR
    subgraph Kernel [Linux Kernel Space]
        TP[Kernel Tracepoints<br/>sched_process_exec<br/>sched_process_exit<br/>inet_sock_set_state]
        FIB[FIB Lookups<br/>fib_table_lookup<br/>fib6_table_lookup]
        RB[(BPF Ringbuf<br/>8 MiB)]
        MAPS[(BPF Maps<br/>sk_pids, listen_pids,<br/>seed_pids)]
    end

    subgraph Eyelidd [eyelidd Daemon]
        Taps[Taps::poll / decode_event]
        Proc[TapProcessor]
        Hash[BLAKE3 Hash Cache]
        WL[Whitelist]
        ST[SocketTable]
        DC[DomainCache]
        Obs[Observer<br/>AF_PACKET capture + pairing]
        Snap["/proc snapshot<br/>boot + snapshot execs"]
        Tap["log-tap thread<br/>fanotify on the log directory"]
        Keeper["log keeper process<br/>CAP_LINUX_IMMUTABLE only"]
        Helper["exe helper process<br/>CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH"]
        Coord["coordinator: manifest_change,<br/>hardware_baseline_change,<br/>reload, startup alerts"]
        Dev["device thread<br/>uevents (sender nl_pid 0), rescans,<br/>usb_* and hardware_change rules"]
    end

    subgraph Storage [Telemetry Distribution]
        STDOUT[Stream: ANSI / binary frames]
        LOGFILE["/var/log/eyelid/<br/>eyelidd-*.elog + current.elog"]
        TUI[eyelid-top Dashboard]
        LOGCLI[eyelid-log CLI<br/>filter / summary / timeline --at / verify]
    end

    subgraph Hardware [Hardware sources]
        UEV[(kernel uevents<br/>NETLINK_KOBJECT_UEVENT)]
        SYS[("/sys and /proc<br/>usb pci dmi block net cpu")]
        BASE[("/etc/eyelid/hardware.toml<br/>audited baseline")]
    end

    subgraph Network [DNS on the wire]
        Wire[Plaintext DNS datagrams<br/>queries and responses]
    end

    TP --> RB
    TP --> MAPS
    FIB --> RB
    RB --> Taps
    Taps --> Proc
    Snap -->|snapshot execs| Proc
    Proc --> Hash
    Proc --> WL
    Proc --> ST
    Proc --> DC
    Proc <-->|pid, comm / BLAKE3, path| Helper
    Proc -->|exec/socket rule alerts| STDOUT

    Wire -->|copy of UDP port 53| Obs
    Obs -->|Lookup PID| ST
    Obs -->|Answers| DC
    Obs --> STDOUT
    Obs -->|DNS rule alerts, resolver notices| STDOUT
    Coord --> STDOUT

    UEV -->|device events| Dev
    SYS -->|scan: root phase,<br/>later via ReadSysAttr| Dev
    BASE -->|compare| Dev
    BASE -->|diff at reload| Coord
    Dev <-->|ReadSysAttr: allowlisted<br/>root-only attributes| Helper
    Dev -->|device_event, hw_inventory,<br/>device rule alerts| STDOUT

    STDOUT --> LOGFILE
    STDOUT <-->|open / rotate / retire<br/>segment fd via SCM_RIGHTS| Keeper
    Keeper -->|create, chattr +a,<br/>current.elog, retention| LOGFILE
    Tap -->|log_tamper| STDOUT
    LOGFILE -->|Follow current.elog| NOTIFY[eyelid-notify<br/>stderr/syslog + adapters]
    LOGFILE -.->|close_write, attrib, create,<br/>delete, moved, dir gone| Tap
    LOGFILE -->|Tail current.elog + backfill of the system boot| TUI
    LOGFILE -->|Read / report| LOGCLI
```

Device frames (`device_event`, `hw_inventory`) and the alerts of the device rules come from the device thread; `hardware_baseline_change` alerts come from the coordinator at start and on reload.

The whitelist suppresses only exec and exit records; the detection rules are still evaluated on trusted binaries (a whitelisted exec can still raise an alert). Routing records for UDP/53 and /853 (FIB events) are bookkeeping and are suppressed after they update the `SocketTable`. Manifest alerts (`manifest_change`, the `hash_mismatch` disabled alert, the start-up baseline alert) come from the coordinator at start and on reload, not from `TapProcessor`; the DNS rule alerts (`dns_blocklist`, `dns_conflicting_response`, `dns_unlisted_resolver`, `dns_resolver_change`) and the `DNS resolvers` notices come from the observer thread.

### 4.1 `eyelid-top` data flow

`eyelid-top` reads the log; it never writes to it, to the baseline or to anything else except an export file the user names.

1. **Replay and live tail.** `LogSource::open_file` replays the last `--replay-mb` of `current.elog` into the `Model`, then the tail is polled on every tick (and on readiness of its file descriptor). `LogSource::replay_start()` reports the segment and byte offset of the first frame the source delivered; with the segment directory that is the **cutoff**: everything before it was not seen by the live path, everything from it on was.
2. **Backfill.** Unless `--no-history` (or the input is stdin), the model starts buffering live device frames (and remembering live exits, connection closes and run snapshots for the record merge) and a `Job` (a worker thread with a cancel flag and progress) runs `eyelid_log::backfill::plan` for the current system boot up to the cutoff segment (a daemon run starts at the segment whose second frame is `Boot`; the walk continues into earlier runs whose `Boot` carries the same kernel `boot_id`, and stops at another boot id or a `Boot` without one; segments whose run start is retired, damaged or over budget are left out and reported as truncated; `--history-mb` drops the oldest segments) and `backfill::scan`, which delivers only frames that start before the cutoff offset. The scan folds alerts, the hardware state and the process, connection, DNS and event state (`HistoryFold`) with the same code as the live model; a `Boot` followed by `/proc` snapshot records drops the known processes that started no later than the latest snapshot entry and are not in it (they exited while no daemon read the taps). At the merge the live part wins: the history's processes and connections are kept unless the live part saw them exit or close or a live run snapshot drops them, and the DNS and event rings get the history's newest rows in front, numbered below the live rows so selections hold.
3. **Merge at the cutoff.** When the scan completes, `Model::merge_history` merges the alerts in time order, takes the folded hardware state and re-applies the buffered live frames on top, and lays the live processes, connections, DNS queries and events over the folded ones (history processes and connections the live part saw exit or close, or a live run snapshot dropped, are left out). The cutoff guarantees that no frame is in both parts. The merge reports when it could not be exact (buffered device frames lost to the cap, hardware frames seen before buffering began, or live exits and closes lost to their cap) and the header then says `history approximate`.
4. **Hardware view.** Items are compared with the baseline file (`BaselineView`, re-read when its stat changes) and, separately, with the baseline the daemon announced in its `Notice` (`hardware baseline <path>: N entries, fingerprint F`). The file-side status is informational; a different daemon fingerprint is shown as a warning because the daemon's alerts are authoritative.
5. **Drill-downs.** Reports, timelines and summaries are further `Job`s over the current system boot with the same plan/scan and a cutoff at the end of the live segment; the popup shows progress and Esc cancels.
6. **Headless modes** (`--snapshot`, `--export-alerts`) run steps 1-3 synchronously and then render one frame with `render_once` or write the export through `eyelid_log::export` (`ExportFile`: mode 0600, `O_NOFOLLOW`; a temporary file renamed over the target with `--force`; removed on failure).

### 4.2 The TUI framework: unsafe boundary and write path

`eyelid-tui` holds everything the dashboard needs from the terminal, so that `eyelid-top` itself is `#![forbid(unsafe_code)]` and has no direct `libc` dependency.

- **Unsafe boundary.** All `unsafe` code of the UI is in the `term` module (termios raw mode, `TIOCGWINSZ`, signal handlers for `SIGWINCH`, `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT`, `poll`, `isatty`). Every other module begins with `#![forbid(unsafe_code)]`. The terminal is restored on every exit path, including panics (a panic hook, since release builds abort).
- **Sanitizing write path.** Text from the log (comm, paths, domains, device strings) reaches the screen only through `Buffer`. Writing text always passes `text::sanitize`: control, C1, bidirectional and zero-width characters are replaced and every character takes one column, so untrusted text cannot move the cursor, change styles or spoof the layout. Only the framework's own glyphs (borders, arrows, bars) use an internal unsanitized path. The diff flush then emits only changed cells.
- **Event loop.** `app::run` polls the terminal and the file descriptors the `App` names (the log tail, job wake pipes) with the tick timeout; `render_once` renders into a `Buffer` without a terminal, which is how `--snapshot` and the view tests work.

## 5. Socket PID Attribution

Attributing ephemeral socket operations and DNS queries back to process identities requires multi-stage kernel and userspace correlation:

1. **Active Outbound Sockets (`sk_pids`):**
   When a process creates an outbound TCP connection, the kernel triggers `sock:inet_sock_set_state`. On `TCP_SYN_SENT`, the eBPF probe records the current process PID (`bpf_get_current_pid_tgid()`) keyed by the socket address (`ctx->skaddr`, the kernel `struct sock` pointer as `u64`) in the `sk_pids` BPF map. The same program records on `TCP_LISTEN` and removes the entry on `TCP_CLOSE`.

2. **Accepted Inbound Sockets (`listen_pids`):**
   A listening socket registers its PID in `sk_pids` and in `listen_pids`, keyed by `(protocol << 16) | local_port`. When an unknown child socket first appears in `TCP_SYN_RECV` (softirq context), it inherits the listening port's owner, which is stored in `sk_pids` under the child's socket address.

3. **Pre-existing Sockets (`seed_pids`):**
   At daemon startup, pre-existing connections cannot be observed retroactively by tracepoints. The daemon reads `/proc/net/tcp` and `/proc/net/tcp6` alongside `/proc/<pid>/fd/*` socket inodes, seeding known socket owners into `seed_pids`. Only TCP sockets are seeded, and only when a new tap set is loaded (not when adopting a pinned one). Listening sockets are also entered in `listen_pids`. A `seed_pids` entry (keyed by the 40-byte tuple of family, protocol, ports and addresses) is consumed on the socket's first state change; where several processes share a socket the lowest PID is used.

4. **UDP DNS Client Attribution (FIB Tracepoints):**
   Unlike TCP, UDP is connectionless. When an application sends a UDP datagram to port 53 (DNS) or port 853 (DNS over QUIC), `fib:fib_table_lookup` and `fib6:fib6_table_lookup` tracepoints intercept the kernel routing lookup. The event carries the calling PID and the socket's source port. Only locally originated lookups (`iif` = loopback ifindex) are reported; the event is shaped as an established UDP socket event, which is how it reaches the `SocketTable`. `TapProcessor` records the source port in the `SocketTable`, suppresses the raw event (it is bookkeeping, not a connection) and, for port 853, derives an `encrypted_dns` record.

5. **Userspace `SocketTable`:**
   Userspace maintains an in-memory `SocketTable` indexed by `(protocol, family, port)` and `pid`, so IPv4 and IPv6 sockets sharing a port number stay apart. When the observer finishes a query/response exchange, it looks up the client's source port, in the family of the DNS server's address (UDP entries come from the `fib`/`fib6` lookups, which report the family on the wire), to attribute the exchange to a PID and process command name (`comm`). The lookup requires the entry's last routed destination to equal the DNS server. If the client is unknown and FIB probes are attached, the event is held up to 250 ms for the tap thread to publish it; after that, or without FIB probes, the event carries no PID. Entries are removed on process exit and `TCP_CLOSE`, and evicted after `stale_socket_timeout_secs` (default 120 s) without refresh.

6. **Encrypted DNS Detection (`TapProcessor`):**
   ESTABLISHED TCP events and UDP/853 routing events are classified by `eyelid_telemetry::encrypted_dns::classify`: port 853 is DoT (TCP) or DoQ (UDP); port 443 to a built-in list of public DoH resolvers, matched by address or by the hostname the address was resolved from (`DomainCache`), is DoH. Detections are queued in the processor (`take_derived`) and emitted right after the event that caused them; the same `(pid, protocol, address, port)` is reported at most once per 30 s.

## 6. Log Format

The daemon writes a framed binary log, version 1 (`eyelid-logfmt`). All integers are little-endian. There is no JSON output.

- A **segment** is one file. It always begins with a `SegmentStart` frame (seq 0) and ends with `SegmentEnd` (rotation), `Shutdown` (clean stop), or nothing (crash). Each file carries its own chain anchor; there is no separate file header.
- The **history** is the segments of the log directory in index order. The chain runs unbroken across segments and daemon runs.
- A **run** is the frames from one `Boot` to its `Shutdown`. A run may span several segments. Every run starts in a fresh segment: the daemon never appends to a segment it did not create in this run.
- In stdout mode (`[log] dir = ""`), the stream is one segment with index 0 and no predecessor. It is never sealed.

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

The overhead is 40 bytes per frame. `timestamp_ns` lives only in the header; payloads omit it.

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

Kinds 0-4 are the telemetry records; the others are out-of-band. Kinds 15 and 16 were added in 0.2.0: the log format stays version 1, but a 0.1.x reader rejects a log that contains them (an unknown kind byte makes the header invalid). `eyelid-top` ignores `Shutdown`, `Heartbeat` and the segment frames; a `Boot` starts a run whose `/proc` snapshot drops the processes it shows gone (it counts `Reload` frames; kinds 15 and 16 feed its Hardware tab; `Alert` and `LogTamper` frames feed its Alerts tab).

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

Decoding is total: every read is bounds-checked and returns an error instead of panicking, and bytes left over after the last field are an error.

### Payloads

Field order is normative. Optional fields are written in brackets.

| Kind | Fields | `flags` bits |
|---|---|---|
| `ProcessExec` | `pid u32, ppid u32, uid u32, gid u32, flags u8, comm str, filename str, [exe_hash [u8;32]], [exe_path str]` | 0 exe_hash, 1 exe_path (only when it differs from `filename`), 2 snapshot |
| `ProcessExit` | `pid u32, exit_code i32, flags u8, [duration_ms u64]` | 0 duration_ms |
| `SocketState` | `pid u32, protocol u8, family u8, old_state u8, new_state u8, saddr ip, sport u16, daddr ip, dport u16, flags u8, [remote_domain str]` | 0 remote_domain |
| `DnsQuery` | `client sockaddr, server sockaddr, flags u8, [client_pid u32], [client_comm str], domain str, qtype u16, action u8, [rcode u8], latency_us u64, answer_count u16, answers ip x count` | 0 client_pid, 1 client_comm, 2 rcode (absent when no response arrived within `response_timeout_ms`), 3 truncated, 4 unsolicited |
| `EncryptedDns` | `pid u32, kind u8, protocol u8, daddr ip, dport u16, basis u8, flags u8, [comm str], [remote_domain str]` | 0 comm, 1 remote_domain |
| `Boot` | `daemon_pid u32, version str, flags u8, [boot_id [u8;16]], [boot_time_ns u64], [seal_info]` | 0 bpf, 1 observe, 2 boot_id, 3 boot_time_ns, 4 seal_info |
| `Shutdown` | `flags u8, [boot_id [u8;16]], seal_trailer` | 0 boot_id |
| `Heartbeat` | `beat u64, seal_trailer` | none |
| `Notice` | `level u8, message str` | level 1 = warning, others rejected |
| `Reload` | `target str, rules u32, elapsed_ms u32 (saturating), path str` | none |
| `LogTamper` | `pid u32, ops u8, flags u8, [comm str], path str` | 0 comm |
| `SegmentStart` | `segment u64, flags u8, [prev_segment u64, prev_link [u8;16], prev_seq u64]` | 0 prev, 1 prev_truncated, 2 prev_unreadable |
| `SegmentEnd` | `next_segment u64, seal_trailer` | none |
| `Retire` | `segment u64, bytes u64, last_ts u64, reason u8` | reason 0 = retain_bytes, 1 = retain_age |
| `DeviceEvent` | `action u8, class u8, flags u8, devpath str(<=1024), [item]` | 0 item (the item's class must equal `class`) |
| `HwInventory` | `class u8, part u16, parts u16, digest [u8;32], item_count u16, item x count` | none |
| `Alert` | `rule str(<=64), severity u8, flags u8, [pid u32], [comm str(<=4096)], summary str(<=4096), detail_count u8 (<=8), (key str(<=64), value str(<=4096)) x count` | 0 pid, 1 comm; severity 1 = low, 2 = medium, 3 = high, 4 = critical, others rejected |

`item` = `class u8, key str(<=256), attr_count u8 (<=24), (name str(<=32), value str(<=512)) x count`; attributes are sorted by name, and the encoder truncates at char boundaries and drops attributes past 24. Enumerations: `DeviceEvent.action` 0 = add, 1 = remove, 2 = change, 3 = bind, 4 = unbind, 5 = move, 6 = rescan; `class` (both frames) 0 = usb, 1 = pci, 2 = dmi, 3 = block, 4 = net, 5 = cpu; `DnsQuery.action` 0 = observed, 1 = malformed; `EncryptedDns.kind` 0 = dot, 1 = doq, 2 = doh; `EncryptedDns.basis` 0 = port, 1 = known_address, 2 = known_hostname. `answer_count` is `u16` because a 4 KiB EDNS response can exceed 255 A records (at most 1500 answers are written). `client_pid`/`client_comm` come from the eBPF taps and are absent without them (`--no-bpf`) or when the socket was not seen. A `ProcessExec` with the snapshot bit is synthesized at daemon start for a process that was already running; its timestamp is the process start time.

`seal_info` (in `Boot`) = `run u64, prev_segment u64, epoch_len_s u32, epoch_start_ns u64, fingerprint [u8;16]` (60 <= `epoch_len_s` <= 86400, otherwise the frame is undecodable). `prev_segment` is the last segment index the seal state recorded before this run (0 when none). `seal_trailer` (only on `Heartbeat`, `Shutdown`, `SegmentEnd`; always the last field) = `sealed u8 (0|1), [epoch u64, mac [u8;32]]`.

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

`SIGHUP` emits a `Reload` frame per reloaded file: `target "whitelist"`, `"rules"` (enabled-rule count, rules path) and `"manifest"` (entry count, manifest path, only when a manifest is loaded), `"hardware"` (baseline entry count, baseline path, only when device rules are active), each with the elapsed milliseconds. A reload rebuilds the ruleset and the baseline together; when either fails both previous versions stay and a `Notice` is written. A reload that switches the device rules off raises a high alert. In ANSI mode this displays as `[RELOAD]   Whitelist reloaded: 12 rules from '/etc/eyelid/whitelist.txt' (3ms)`. A rules or manifest reload that fails keeps the previous ruleset and writes a `Notice` (`rules reload failed: <why>; previous rules retained`).

### Device Frames

`eyelidd` records the hardware twice: as one `HwInventory` record set per class at every start, and as `DeviceEvent` frames while it runs. Both are bounded by the item limits above; the decoder rejects oversize strings, an unknown enumeration or flag bit, an item whose class differs from the frame's class, and a `part` outside `1..=parts`.

- **Item keys and attributes** are normative in `eyelid_common::device`. Keys: `usb` `<vid>:<pid>:<serial>`, or `<vid>:<pid>@<port>` for a device without serial; `pci` the slot (`0000:00:1f.3`); `dmi` and `cpu` a single item each; `block` `wwn:<wwn>`, else `serial:<model>:<serial>`, else `path:<devpath>`; `net` `mac:<perm_addr>`, else `path:<devpath>`. Attributes: `usb` `vendor_id`, `product_id`, `serial`, `manufacturer`, `product`, `bcd_device`, `port`, `interfaces` (sorted `cc/ss/pp` class triples); `pci` `vendor`, `device`, `subsystem_vendor`, `subsystem_device`, `class`, `revision`, `driver` (the bound driver, absent while unbound; a bind or unbind rescans the class, so a rebind to another driver such as `vfio-pci` is a `hardware_change` at once); `dmi` vendor, product, board and BIOS fields plus the root-only `product_serial`, `product_uuid`, `board_serial`, `chassis_serial`; `block` (whole disks only, no partitions) `model`, `serial`, `wwn`, `size_sectors`, `removable`, `transport`; `net` (physical interfaces) `driver`, `bus`, `parent` (the device the interface was registered on: `pci:<slot>`, `usb:<vid>:<pid>` of the owning USB device, else `<subsystem>:<device name>`), `perm_addr` (the permanent MAC, read with `ETHTOOL_GPERMADDR`; all-zero is absent), `addr_assign_type`; `cpu` `model_name`, `vendor_id_cpu`, `family`, `cpu_model`, `stepping`, `logical_cpus`, `microcode`. An unreadable attribute is left out. Anything below `/devices/virtual/` (loop, dm, veth, bridges) is never inventoried. Two devices that produce the same key are both kept, the later one as `<key>#<sysfs name>`. USB strings come from the device itself and are untrusted.
- **`HwInventory`**: the digest is `eyelid_hw::digest::class_digest` (BLAKE3 `derive_key("eyelid-hw v1 inventory")` over a canonical length-prefixed encoding, items sorted by key, independent of scan order). A class that does not fit in one payload is split by encoded size into parts (`eyelid_logfmt::split_inventory`); an empty class is one part with no items. `eyelid-log hardware` reassembles the parts, checks that all are present and recomputes the digest.
- **`DeviceEvent`**: the item is the identity read from sysfs when the event was handled; a removal carries the cached item from when the device was seen, and has none for a device that was never seen. A rescan difference has an empty `devpath`.
- **ANSI** one-liners: `[DEVICE]   add usb 046d:c52b:XYZ "Logitech USB Receiver" (/devices/...)` and `[HWINV]    usb 12 items digest <16 hex> (part 1/1)`; untrusted strings go through `escape_control`; device-sourced text (USB strings, serials) in alerts, `eyelid-log` and the renderers is escaped with bidirectional and zero-width characters as `\u{…}`, alert detail values included.
- **Device rules** (settings in section 7), all evaluated in the device thread:

| Rule | Severity | Fires when |
|---|---|---|
| `hardware_change` | high; `dmi` differences critical | An item of a listed class (default `pci dmi block net cpu`) is added, removed or changed against the baseline. Removal of removable hardware (block `removable=1` or `transport=usb`, net `bus=usb`) and of USB devices is never reported. Details: `class`, `key`, `change` (`added`, `removed`, `changed`), `changed_attrs`, `old`, `new` (at most 8) |
| `usb_unknown_device` | medium | A USB device not in the baseline and not allowed |
| `usb_new_hid` | high | An unknown, not allowed USB device with an HID interface (class `03`) |
| `usb_identity_mismatch` | critical | A known USB key whose interfaces differ from the baseline |
| `usb_suspicious_composite` | high | One device with an HID interface and a storage (`08`) or network (`02`, `0a`, `e0`, `ef/04/01`) interface, not allowed; fires even when known |
| `usb_mass_storage` | low (template: disabled) | Any storage (`08`) interface, not allowed |
| `hardware_baseline_change` | medium; critical | Not configurable. At a reload, or at start against the fingerprint of the newest segment, one alert per item added, removed or changed in the baseline file: medium for an annotated change with basis `operator` or `install`, critical for basis `forced`, an unknown basis or a hand edit without a new annotation |

- A USB device is *known* when the baseline has its key. The `usb_*` rules look at the one device only; their details are `key`, `vendor_id`, `product_id`, `serial`, `manufacturer`, `product`, `port`, `interfaces`. Alerts have no `pid` or `comm`.
- **Baseline file** `/etc/eyelid/hardware.toml` (`[hardware_change] baseline`): one `[class."key"]` table per item. `#@ changed=… by=… basis=… reason=…` lines directly above a table annotate the change that created it (basis `install`, `operator` or `forced`); `#@ removed class=… key=…` lines at the end are tombstones. Written only by `eyelidd hardware accept|remove` (root; atomic, `.prev` kept, invoking user recorded). The parser is strict: a malformed `#@` line, an annotation that does not precede a table, or a table deleted without its annotation makes the file unparseable, and the file is then never modified by `eyelidd hardware`. At most 8 MiB and 65,536 items.
- **Startup notice** `hardware baseline <path>: <N> entries, fingerprint <16 hex>` at every start, reload and rotation (the baseline analogue of the manifest notice); a different fingerprint than the newest segment recorded raises the critical `hardware_baseline_change` alert `hardware baseline changed while eyelidd was not running`.
- **Blocking is not implemented.** Eyelid never authorizes or deauthorizes a device; hardware blocking (USBGuard-style `authorized=0`) is planned for a future release. Alerts arrive after the device is already active.

### Alert Frame

A detection rule matched. The rules live in `/etc/eyelid/rules.toml` (`[telemetry] rules`, `--rules`) and are evaluated by `TapProcessor` on every exec (including boot-time snapshot execs) and on TCP socket state changes; the DNS rules are evaluated in the DNS observer. An alert follows the record that raised it, except `dns_conflicting_response` (raised by a second response, which is not logged as a record) and `dns_resolver_change` (raised when the resolver files change). Alerts are not sealed themselves; the next heartbeat seal covers them like any other frame. In ANSI mode one prints as `[<time>] [ALERT]    CRITICAL hash_mismatch PID: <pid> COMM: <comm> <summary>`. They are never written to stderr. `eyelid-log summary` lists them under **Alerts**, `eyelid-top` lists them in its Alerts tab (and exports them), and `eyelid-notify` forwards them. `eyelid_logfmt::notification::Notification` is the one JSON alert object shared by `eyelid-notify` (adapter stdin, `notify-file`), `eyelid-log alerts` and the `eyelid-top` export; its schema is described in "Notification JSON v1" below.

- Every string has a hard bound (table above), so the worst case stays below `MAX_PAYLOAD`; the encoder truncates at a char boundary and drops details past 8, while the decoder rejects longer fields, an empty rule and an unknown severity.
- `hash_mismatch`: the exec'd binary is listed in the integrity manifest (`b3sum` format, same parser as the whitelist) and its digest differs. Lookup tries the helper-resolved path, then the literal `execve` path; only without a helper-resolved path is the literal path canonicalized. Unlisted or unhashable binaries never fire. The same `(path, actual digest)` is reported at most once per 10 minutes (table of 4,096 entries, cleared when full). Details, in order: `path`, `expected`, `actual`, `filename` (only when it differs from `path`), `uid`, `ppid`, `snapshot` (`true` only for snapshot execs, whose alert timestamp is the scan time rather than the process start).
- The manifest may carry `#@ changed=… by=… basis=… reason=…` annotation lines (and `#@ removed path=…` tombstones at the end) written by `eyelidd manifest <diff|refresh|add|remove>`; plain parsers read them as comments. On each successful reload, `Manifest::diff` of the old and new manifest yields one `manifest_change` alert per added, removed or changed literal entry (details `path`, `old`, `new`, `basis`, `by`, `reason`, `changed`, then `reverified=ok|failed: <why>|unavailable: <why>` when a fresh verified annotation was re-checked, or `note=digest changed without a new annotation` / `note=removed without a new tombstone` when none exists; `-` when unknown). The daemon re-verifies dpkg and portage annotations against the package database at reload; rpm annotations are never re-verified (always `reverified=unavailable`). Two other alerts share the rule id with different shapes: `hash_mismatch disabled` (high; detail `path` only) and `manifest changed while eyelidd was not running` (critical; details `path` and the old and new fingerprints as `old`, `new`). Severity: medium only for a new verified basis that the daemon re-verified (or could not re-verify: `reverified=unavailable`); high for a removal that carries a new tombstone (never medium); critical for everything the daemon cannot confirm (forced, no annotation, an annotation reused from an earlier change, a removal without a new tombstone, `reverified=failed`). Disabling `hash_mismatch` raises a high alert and the next enable diffs against the last loaded manifest. A `manifest <path>: <N> entries, fingerprint <16 hex>` notice is written at start, reload and every log rotation; at start the daemon compares the fingerprint with the newest log segment's and raises a critical alert when the manifest changed while it was stopped. `manifest_change` is part of `hash_mismatch` and not configurable. The CLI writes only the configured manifest (a root-owned regular file not writable by group/other), takes a lock on it, runs package tools with a cleared environment, takes `by` from the login uid, then `SUDO_USER`, and rejects reasons with control, bidi or invisible characters. It refuses to write unless it is root, verifies each file against dpkg, portage or rpm (`--force` records `forced`), saves `manifest.b3.prev`, writes via temp file and rename, then reloads the daemon; the daemon never writes the manifest.
- The other rules (`fileless_exec`, `writable_dir_exec`, `service_shell`, `privilege_change`, `shell_connect`, `new_listener`, `dns_blocklist`, `dns_conflicting_response`, `dns_unlisted_resolver`, `dns_resolver_change`; settings in section 7) emit `Alert` frames with the rule name as `rule`. The exec and socket rules dedupe on `(rule, key)` for 600 s (4,096-entry table, cleared when full). Snapshot execs add the detail `snapshot=true`.
- The ruleset is swapped atomically on `SIGHUP` (`Rules`, an `RwLock` read by the tap thread per exec and the DNS thread per exchange). At startup an unreadable or invalid rules file is fatal; an unreadable or empty manifest, or an unreadable DNS blocklist, only disables `hash_mismatch` or `dns_blocklist` with a startup notice. On reload all three are failures that keep the previous ruleset.

### Notice Frame

Operator-visible warnings from the daemon (the exe helper was lost, events lost to a full eBPF ring buffer, pinned taps discarded, sealing disabled, keeper messages) are `Notice` frames. `eyelid-top` turns the header red and shows the message until restart, except for the informational `hardware baseline <path>: ...`, `manifest <path>: ...`, `DNS resolvers: ...` and `DNS resolvers changed: ...` announcements, which never raise the header notice. In ANSI mode this prints as `[WARN]     <message>`, and the daemon also writes `Warning: <message>` to stderr.

### Notification JSON v1

`Notification::to_json` writes one line, fields in this order:

```
{"v":1,"type":T,"rule":R,"severity":S,"time":"YYYY-MM-DDTHH:MM:SS.mmmZ","timestamp_ns":N,
 "host":H,"pid":N|null,"comm":S|null,"summary":S,"details":{"k":"v",...},"src":SRC}
```

- **Versioning.** `v` is `SCHEMA_VERSION` (1). Consumers must check it and ignore keys they do not know. Adding a field keeps `v`; removing, retyping or reordering the meaning of one raises it. The key set is therefore not fixed and `src` is not the last key of every future version.
- **`details`.** An object of string values with unique keys. The second and later occurrence of a key is renamed `key#2`, `key#3`, … in order of appearance (counting on if the new name is taken). The same `unique_detail_keys` rule serves the JSON and the CSV writer. Daemon alerts never carry a duplicate key (checked by `Alert::duplicate_detail_key`, asserted in the encoder and in the rule tests); the renaming covers notices and hand-built objects.
- **Provenance `src`.** `{"segment":N|null,"seq":N,"link":"<32 hex>"}` for notifications built from a log frame (`alert`, `log_tamper`, `notice`): `seq` is the frame's sequence number in its segment (0 is `SegmentStart`), `link` its 16-byte chain link, `segment` the index of the segment the frame was read from (`SegmentTracker` learns it from `SegmentStart`; `null` for stdin before the first one). `link` alone identifies the frame. `null` for `anomaly` notifications, which come from decoder findings and have no frame. CSV exports carry the same three values as the columns `segment,seq,link`.
- **`host`** is the name of the host that produced the line (notifier or exporter). It is not in the log.
- **Strict parser.** `eyelid_logfmt::json::parse` accepts exactly one RFC 8259 value: no trailing data, no duplicate object keys, no raw control characters in strings, lone surrogates rejected, nesting depth at most 64. Numbers keep their literal. It exists so that the checker rejects what `jq` or `JSON::PP` would silently accept.

`eyelid-log verify-json --json FILE|- [--key-file F]... [--strict] [PATH...]` reads such lines (lines up to 1 MiB), parses each strictly, requires `v` 1 and the schema fields, finds the frame named by `src.link` with one scan of the log, rebuilds the notification with `Notification::from_frame` and `to_json` (host from the line) and compares the result structurally with the line (key order ignored, numbers by value), naming the first differing field path. Results per line are `verified (seal valid|unchecked|unsealed|not yet covered)`, `MISMATCH <path>`, `not found`, `invalid: <reason>`, `unverifiable (src is null)` and `SEAL <STATE> (<why>)`, with a summary line `lines N verified V mismatch M not_found F invalid I unverifiable U seal_failed S result ok|failed (host is not covered by the log)`. Exit 0 only when every line is verified (unverifiable lines too, without `--strict`), 1 otherwise (also an unreadable `--json` file or a missing log), 2 on a usage error.

Coverage rule. A notification frame has no seal of its own; the next seal-bearing frame (heartbeat, `SegmentEnd`, `Shutdown`) covers it only if every frame from it up to that seal is chain-linked and the segment boundaries continue (the next file's `SegmentStart` carries the previous segment, seq and link). `not yet covered` is only for frames after the last seal of the last scanned file (the live tail). Otherwise the line fails with a `SEAL` state: `INVALID` (forged or damaged seal), `LATE`, `CHAIN BROKEN` (the chain breaks at or after the frame, before its seal), `NOT COVERED` (no intact seal follows: the tail of a crashed segment, or a next segment that does not continue the previous one), `STRIPPED` (an unsealed trailer in a run whose `Boot` declared sealing) and `UNCHECKED` (the seal does not verify with the given key files; only with `--key-file`). `--strict` additionally fails `UNSEALED`, `UNCHECKED`, `NOT YET COVERED` and unverifiable lines; with any `--key-file`, unchecked fails.

What it proves, against `eyelid-log verify`: `verify-json` shows that a line is exactly what the log frame says (summary, details, rule, time, pid, comm and `src`), so an edited or invented line is caught, and it reports the seal state of the frame. It does not check segment history or the run counter, and counts decoder anomalies met while scanning as a warning on stderr pointing to `verify`. `host` is not covered by anything, and a line whose frame was retired is `not found`. Known limit: in a run whose `Boot` declared no sealing, a forger who rewrites or appends correctly linked frames is indistinguishable from the genuine run; only sealed runs give authenticity, and on unsealed logs `verify-json` proves consistency with the log file as it is.

### Boot and Shutdown Frames

`eyelidd` brackets each run. A run starts in a fresh segment: `SegmentStart` (with the previous run's tail link), `Boot`, one `Retire` frame per segment retired during the open, then startup notices, then startup alerts (a manifest that changed while the daemon was stopped), then the boot snapshot and live events.

- `Boot` is written at the start of `Coordinator::run` after the privilege drop and before any tap or observer thread emits. `boot_time_ns` is the epoch time of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`, `eyelid_bpf::realtime_boot_offset_ns`); `boot_id` is `/proc/sys/kernel/random/boot_id` as 16 bytes, omitted (like `boot_time_ns`) when it cannot be read or parsed. `bpf` / `observe` say which collectors this run has. With sealing on, `seal_info` carries the run counter from the seal state, so `verify` with the seed detects a deleted run.
- `Shutdown` is the last frame of a clean stop (`SIGINT`/`SIGTERM`), written after the observer and tap threads have drained, and sealed. It is absent after a crash, a `SIGKILL` or a tap-thread failure, so a `Boot` with no `Shutdown` before the next `Boot` marks an unclean end.
- Rotation does not restart the daemon: a long run spans several segments, each ending in `SegmentEnd` and the next starting with `SegmentStart`. Events the pinned taps recorded while the daemon was down are drained after `Boot` with their original timestamps (before the `Boot` timestamp).
- In ANSI mode they print as `[BOOT]` / `[SHUTDOWN]` one-liners.

### Heartbeat Frame

In binary mode `eyelidd` writes a liveness frame every `[daemon] heartbeat_secs` seconds (default 60; `0` disables; at most 86400). With a seal key present, `0` is a startup error: sealing needs heartbeats, and `heartbeat_secs` must not exceed the seal epoch length. ANSI mode prints nothing for it.

- `beat` starts at 1 for each run and increases by exactly 1. The first heartbeat is written one interval after `Boot`.
- The heartbeat carries the seal. `eyelid-log` also uses it to find holes: heartbeats more than 2.5 intervals apart inside one run are a coverage gap, a `beat` that is not previous+1 is a jump (missing heartbeats) or a reset. See section 10.4.

**Boot-time snapshot.** Only with BPF taps enabled, right after `Boot` and before live events, the daemon scans `/proc` once and emits one `ProcessExec` per user-space process that was already running when the taps attached (start time at or before the attach time, plus one clock tick), in ascending pid order, with the snapshot flag. Fields come from `/proc/<pid>/stat` (`comm`, `ppid`, start time) and `status` (`uid`, `gid`); `filename` is the `/proc/<pid>/exe` link target, or, when that is unreadable after the privilege drop, a bracketed placeholder `[comm]` with `/` replaced by `_` (`comm` is process-controlled, so the fallback must never look like a path the processor would hash or whitelist). The frame timestamp is the process start time (`starttime` ticks / `CLK_TCK` + `boot_time_ns`), or the `Boot` timestamp when that cannot be computed or lies in the future. Kernel threads (`PF_KTHREAD`, pid 2, ppid 2) and zombie or dead processes are skipped; a process that vanishes mid-scan is skipped silently. The scan runs in the tap thread before it starts polling, and the DNS observer waits for it to finish, so no live event precedes the snapshot. Snapshot records pass through the `TapProcessor` exactly like live execs, so the exe helper adds `exe_hash` / `exe_path` and whitelist suppression applies. Processes that started after the taps attached are not scanned; their execs arrive through the ring-buffer backlog, and only a process that started in the attach clock tick can appear twice. `eyelid-top` adds snapshot execs to its process table but not to its exec counter, event rate or feed.

### Segment Frames

- `SegmentStart` anchors the segment: `prev_segment`, `prev_link` and `prev_seq` name the last whole frame of the previous segment (read by the keeper for a new run, taken from the encoder for a rotation). `prev_truncated` means the previous segment ended in a torn frame; `prev_unreadable` means it has no valid frame and the chain restarts from zeros, which `verify` reports.
- `SegmentEnd` is the last, sealed frame of a rotated segment; a reader finds the next file as `eyelidd-<next_segment:010>.elog`.
- `Retire` is written right after `SegmentStart` (and after `Boot` in a new run; startup notices follow the `Retire` frames), one per segment the keeper deleted during this open, so a seal covers the deletion and `verify` can tell retention from tampering. A `Retire` frame only explains segments older than the oldest segment present; a missing segment inside the retained range stays an anomaly even if a `Retire` names it.

### LogTamper Frame

The `log-tap` thread writes one `LogTamper` frame per reported event (section 10.4, control 6). `eyelid-top` lists it in its Alerts tab as a `log_tamper` row (`log tamper: <ops joined by ,> by pid <pid> (<comm or ?>)`); ANSI mode prints `[TAMPER] pid <n> <comm>: <ops>` (control characters in `comm` replaced by `?`) and the daemon also writes `Warning: log tamper: ...` to stderr. Identical `(pid, ops, path)` within 1 s are reported once, and at most 20 reports per second are emitted; the rest are dropped and counted in a stderr line at shutdown.

- `ops` are the operations that applied to one `fanotify` event (one event may carry several mask bits). `overflow` stands alone: the kernel event queue overflowed, `pid` is 0, `comm` is omitted, `/proc` is never read and events were lost.
- `comm` comes from `/proc/<pid>/comm`; it is omitted when unreadable or the process already exited. It is process-controlled: capped at 64 bytes and decoded lossily, so a hostile name cannot break the frame.
- `path` is the log directory joined with the entry name, or the directory itself.
- The daemon's and the keeper's own pids are skipped; their work is already recorded as `SegmentStart` and `Retire` frames. Any other create, delete, rename, `chattr` or close-after-write is reported, including an operator's.

## 7. Configuration

Configurations are loaded from `/etc/eyelid/eyelid.toml`; `--config` selects another file. A missing default file is skipped but a missing explicit one is an error. Unknown keys in `eyelid.toml` are ignored (forward-compatible); a line without `=` is an error. Command-line options win over the file.

| Section | Key | Type | Default | CLI Flag | Description |
|---|---|---|---|---|---|
| `[daemon]` | `format` | string | `"binary"` (or auto: TTY `ansi`, else `binary`) | `--format <ansi\|binary>` | Telemetry output format |
| `[daemon]` | `pidfile` | string | `None` | `-p, --pidfile <PATH>` | Path to acquire process lock file |
| `[daemon]` | `user` | string | `None` (`"eyelid"` in service) | `--user <NAME\|UID>` | Unprivileged user for privilege dropping (a name wins; a number is used as a UID only if no such name exists) |
| `[daemon]` | `group` | string | `None` (`"eyelid"` in service) | `--group <NAME\|GID>` | Unprivileged group for privilege dropping (same rule as `user`) |
| `[daemon]` | `foreground` | bool | `true` | `-f, --foreground` | Keep daemon running in foreground |
| `[daemon]` | `heartbeat_secs` | integer (u64) | `60` | N/A | Seconds between `Heartbeat` frames; `0` disables them (binary only). `0` with a seal key present is a startup error. With sealing on it must not exceed the seal epoch (default 900 s, set by `setup-keys`; 60 s to 1 d); at most `86400` (larger values are rejected) |
| `[daemon]` | `seal_key` | string | `"/var/lib/eyelid/seal.key"` | `--seal-key <PATH>` | Forward-secure seal state, created by `eyelid-log setup-keys` (control 8). Opened as root at startup; when missing or unusable the run is unsealed and a notice says why |
| `[log]` | `dir` | string | `"/var/log/eyelid"` | `--log-dir <PATH>` | Segment directory; `""` writes binary to stdout (no rotation, no keeper, never sealed). A custom directory must exist and be `eyelid:eyelid` `0750`; only the default is created by the init script |
| `[log]` | `segment_max_bytes` | size | `64 MiB` | N/A | Rotate when the current segment reaches this size; 1 MiB - 1 GiB |
| `[log]` | `segment_max_age` | duration | `1d` | N/A | Rotate when the current segment is older; 1 min - 30 days |
| `[log]` | `retain_bytes` | size | `2 GiB` | N/A | Total size budget for all segments; at least 2 x `segment_max_bytes` |
| `[log]` | `retain_age` | duration | `0` (off) | N/A | Also retire segments whose last frame is older than this; when set it must be at least `retain_min_age` |
| `[log]` | `retain_min_age` | duration | `7d` | N/A | Never retire a segment younger than this, even over budget (a notice is written instead); at most 365d |
| `[log]` | `append_only` | bool | `true` | N/A | Set `+a` on segments (by the keeper) |
| `[dns]` | `observe` | bool | `true` | `--no-observe` (sets to `false`) | Passively observe plaintext DNS (needs `CAP_NET_RAW` or root) |
| `[dns]` | `response_timeout_ms` | integer (u64) | `5000` | N/A | How long a query waits for its response before it is logged unanswered (> 0) |
| `[dns]` | `late_window_ms` | integer (u64) | `30000` | N/A | How long after its timeout an unanswered query still pairs with a response that repeats its question (logged as a second, late event of the query); 0 off, at most 600000 |
| `[telemetry]` | `hash_cache_capacity` | integer (usize) | `4096` | N/A | Max entries in BLAKE3 `(dev, inode, mtime)` cache |
| `[telemetry]` | `stale_socket_timeout_secs` | integer (u64) | `120` | N/A | Stale socket tracking eviction threshold |
| `[telemetry]` | `whitelist` | string | `None` | `-w, --whitelist <PATH>` | Trusted executable hash whitelist path |
| `[telemetry]` | `rules` | string | `None` (`"/etc/eyelid/rules.toml"` in the template) | `--rules <PATH>` | Detection ruleset; without it no rules run. Unreadable or invalid is a startup error |
| `[telemetry]` | `bpf` | bool | `true` | `--no-bpf` (sets to `false`) | Load eBPF kernel probes (requires root) |
| `[devices]` | `monitor` | bool | `true` | `--no-devices` (sets to `false`) | Inventory the hardware at startup, watch kernel device events and rescan periodically; writes `device_event` and `hw_inventory` frames and feeds the device rules. Reads sysfs only; no capability is needed beyond the exe helper's `CAP_DAC_READ_SEARCH` for the root-only attributes |
| `[devices]` | `rescan_secs` | integer (u64) | `600` | N/A | Seconds between full inventory rescans; `0` disables them, otherwise 60 to 86400 (anything else is a startup error) |

Additional CLI flags:
- `--check-caps`: Inspects and prints process capabilities, then exits.
- `--hash <PATH>`: Computes and prints the BLAKE3 hash of one file (one file per option; repeat `--hash` for several files, a glob after a single `--hash` is rejected), formatted for `whitelist.txt` and `manifest.b3`, then exits.
- `manifest <diff|refresh|add|remove> [--manifest PATH] [--reason TEXT] [--force] [--all] [--package PKG] [--verified-only] [--no-reload] [PATH...]` (first argument only): the manifest maintenance subcommand; `diff` is read-only, the others need root. `--reason` (at most 200 characters) is required for refresh, add and remove; `--manifest` only changes the file for `diff` (the others write the configured manifest). See section 6 (Alert Frame) and the `eyelidd(8)` MANIFEST MAINTENANCE section.
- `hardware <show|diff|accept|remove> [--class C]... [--baseline] [--reason TEXT] [--all] [--force] [--no-reload] [ID...]` (first argument only): the hardware baseline subcommand. `show` prints the live inventory as `class:key` followed by `name=value` lines (`--baseline`: the baseline file with its annotations); `diff` compares the live inventory with the baseline; `accept` records live items (IDs are `class:key`, or `--all` for every live difference); `remove` drops IDs and leaves a tombstone. `accept` and `remove` need root and `--reason` (at most 200 characters), write atomically, keep `hardware.toml.prev` and reload the daemon unless `--no-reload`. `diff` needs root (exit 3 otherwise; DMI and disk serials are root-only); `show` as non-root warns that root-only attributes are omitted. `--force` is required to accept a changed known USB identity (different interfaces), to re-accept a USB or DMI key that has a tombstone, to change the `dmi` item, and to `remove dmi:…` (also a DMI removal in `accept --all`; `remove` accepts `--force`); it records basis `forced` (a critical `hardware_baseline_change` on reload). `accept --all` on an absent baseline creates it with basis `install`; any other write on an absent file is refused. A baseline that fails to parse, is a symlink, is not owned by the invoking owner or is group- or world-writable is never modified. Exit status: `show` 0 or 1; `diff` 0 identical, 1 differs, 3 failed (also when not root); `accept`/`remove` 0 or 1 (refused or failed); 2 usage for all. See the `eyelidd(8)` HARDWARE BASELINE section.
- `-c, --config <PATH>`: Path to configuration file.
- `-h, --help`: Displays CLI usage and exits.
- `-V, --version`: Displays version information and exits.

`rules.toml` has one table per rule. Unknown sections or keys, keys outside a section and malformed lines are errors.

| Section | Key | Type | Default | Description |
|---|---|---|---|---|
| `[hash_mismatch]` | `enabled` | bool | `true` when the section is present (an absent section disables the rule) | Evaluate the rule |
| `[hash_mismatch]` | `severity` | string | `"critical"` | `low`, `medium`, `high` or `critical` |
| `[hash_mismatch]` | `manifest` | string | `"/etc/eyelid/manifest.b3"` | Expected digests, `<blake3>  <path>` per line; `#@` annotation comments record who refreshed an entry, when, why and on what basis (not a setting; written by `eyelidd manifest`) |
| `[fileless_exec]` | `enabled`, `severity` | bool, string | `true` when present, `"critical"` | Exec from `/memfd:` or a `(deleted)` binary |
| `[writable_dir_exec]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` | Exec from a writable directory |
| `[writable_dir_exec]` | `dirs` | string list | `"/tmp /var/tmp /dev/shm"` | Absolute directories to watch |
| `[writable_dir_exec]` | `allow_paths` | string list | `""` | Absolute paths (prefix match) that are exempt |
| `[writable_dir_exec]` | `allow_parents` | string list | `""` | Parent comms that are exempt |
| `[service_shell]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` | A service starts a shell |
| `[service_shell]` | `shells` | string list | `"sh bash dash zsh ksh mksh csh tcsh fish busybox python python3 perl ruby php lua nc ncat netcat socat"` | Child comms that alert |
| `[service_shell]` | `services` | string list | `"nginx apache2 httpd lighttpd caddy php-fpm php-fpm8.2 php-fpm8.3 node java tomcat postgres mysqld mariadbd redis-server mongod named dnsmasq vsftpd proftpd smbd exim4 postfix dovecot"` | Parent comms that alert |
| `[privilege_change]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` (template: `false`) | Root exec whose parent last ran as non-root |
| `[privilege_change]` | `allow_parents` | string list | `"sudo sudo-rs su doas pkexec login sshd cron crond atd systemd polkitd"` | Parent comms that are exempt |
| `[shell_connect]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` | Outgoing TCP connect by a shell or network tool |
| `[shell_connect]` | `comms` | string list | `"sh bash dash zsh ksh mksh nc ncat netcat socat telnet"` | Process comms that alert |
| `[shell_connect]` | `ports` | string list (u16) | `""` (any) | Remote ports that alert |
| `[shell_connect]` | `ignore_loopback` | bool | `true` | Skip loopback remotes |
| `[new_listener]` | `enabled`, `severity` | bool, string | `true` when present, `"medium"` (template: `false`) | A process starts listening on TCP |
| `[new_listener]` | `allow_ports` | string list (u16) | `"22 53 80 443"` | Local ports that are exempt |
| `[new_listener]` | `allow_comms` | string list | `"sshd systemd systemd-resolve dnsmasq named nginx apache2 httpd cupsd"` | Comms that are exempt |
| `[new_listener]` | `ignore_loopback` | bool | `true` | Skip loopback binds |
| `[dns_blocklist]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` | A DNS query for a listed domain or subdomain |
| `[dns_blocklist]` | `blocklist` | string | `"/etc/eyelid/blocklist.txt"` | Domain list, one per line, `#` comments; non-empty path. Missing or unreadable disables the rule with a notice; empty is valid |
| `[dns_conflicting_response]` | `enabled`, `severity` | bool, string | `true` when present, `"critical"` | A second response to a completed exchange (same client, server, id, question) with other answers or another rcode, within `response_timeout_ms`; once per exchange, 600 s dedup per server and question |
| `[dns_unlisted_resolver]` | `enabled`, `severity` | bool, string | `true` when present, `"high"` | A query (not an unsolicited response) to a server listed neither in the resolver files (the previous set stays valid 60 s after a change) nor in `allow`; quiet while no file lists a resolver; 600 s dedup per pid and server |
| `[dns_unlisted_resolver]` | `resolv_conf` | string list | `"/etc/resolv.conf /run/systemd/resolve/resolv.conf"` | Absolute paths whose `nameserver` lines are the configured resolvers; missing files list nothing. Re-read when their stat (dev, inode, size, mtime) changes: every second and before judging a query unlisted. Also used by `dns_resolver_change` |
| `[dns_unlisted_resolver]` | `allow` | string list | `""` | Addresses or networks (`ADDR`, `ADDR/PREFIX`, host bits zero), at most 1024; always acceptable; also used by `dns_resolver_change` |
| `[dns_unlisted_resolver]` | `ignore_loopback` | bool | `true` | Skip queries to loopback servers (a local stub) |
| `[dns_resolver_change]` | `enabled`, `severity` | bool, string | `true` when present, `"medium"` | The resolver files changed and now list a server outside `allow` (details `old`, `new`, `added`, `files`); every change is also a `DNS resolvers changed: OLD -> NEW (from FILES)` notice |
| `[hardware_change]` | `enabled` | bool | `true` when the section is present | Evaluate the rule |
| `[hardware_change]` | `severity` | string | `"high"` | `dmi` differences are always `critical` |
| `[hardware_change]` | `classes` | string list | `"pci dmi block net cpu"` | Classes compared with the baseline (`pci dmi block net cpu`; `usb` is rejected as a startup error: USB is judged by the `usb_*` rules) |
| `[hardware_change]` | `baseline` | string | `"/etc/eyelid/hardware.toml"` | Baseline file; also used by the `usb_*` rules, which fall back to the default path when this section is absent. A missing or invalid file disables every device rule with a notice (`device rules disabled: <why>`) |
| `[usb_unknown_device]` | `enabled`, `severity`, `allow` | bool, string, string list | `true` when present, `"medium"`, `""` | A USB device that is neither in the baseline nor allowed |
| `[usb_new_hid]` | `enabled`, `severity`, `allow` | bool, string, string list | `true` when present, `"high"`, `""` | An unknown USB device with an HID interface |
| `[usb_identity_mismatch]` | `enabled`, `severity`, `allow` | bool, string, string list | `true` when present, `"critical"`, `""` | A known USB device whose interfaces changed |
| `[usb_suspicious_composite]` | `enabled`, `severity`, `allow` | bool, string, string list | `true` when present, `"high"`, `""` | HID plus storage or network interfaces on one device |
| `[usb_mass_storage]` | `enabled`, `severity`, `allow` | bool, string, string list | `true` when present, `"low"` (template: `false`) | Any USB mass storage interface |

In the `usb_*` sections `allow` is one quoted string of at most 1024 space-separated `vid:pid` or `vid:pid:serial` entries (4 hex digits for vid and pid) and applies to the rule's own section only. The `hardware_baseline_change` alert has no section: it follows the baseline file (section 6, Device Frames). The shipped template enables every device rule except `usb_mass_storage`; a `rules.toml` that predates the device rules has none of these sections, so the device rules stay off until they are added (the installer prints a hint and never rewrites the file).

Lists are one quoted string of space-separated items. Every rule reports the same key at most once per 600 s (one table of 4,096 entries shared by the exec and socket rules, and one of the same size for the DNS rules, cleared when full). `SIGHUP` rebuilds the whole ruleset (rules, manifest, blocklist) and keeps the previous one on any error.

`eyelid-notify` flags (set through `EYELID_NOTIFY_OPTS` in `/etc/conf.d/eyelid-notify`): `--log PATH` (default `/var/log/eyelid/current.elog`), `--config PATH` (default `/etc/eyelid/notify.toml`, which may be absent), `--check-config`, `--min-severity LEVEL` (default `low`, applies to every output), `--from-start`, `-h`, `-V`. An explicit `--config` must exist.

`notify.toml` lists the adapters: external programs that each receive every notification at or above their severity as one JSON line on stdin. One `[adapter.<name>]` table per adapter (name of letters, digits, `_`, `-`; unique). Unknown sections or keys, keys outside a table and bad values are errors, and the service does not start (`start_pre` runs `--check-config`).

| Key | Type | Default | Description |
|---|---|---|---|
| `command` | string | required | Absolute path; executed directly (no shell, no arguments) with `PATH=/usr/bin:/bin`, `EYELID_TYPE`, `EYELID_RULE`, `EYELID_SEVERITY`, `EYELID_HOST`, `EYELID_PID`, `EYELID_COMM`, `EYELID_SUMMARY` (control characters escaped) and the JSON line on stdin |
| `pass_env` | string | `""` | Space-separated variable names copied from eyelid-notify's environment when set there (e.g. `DBUS_SESSION_BUS_ADDRESS` for a desktop adapter); upper-case names only, never `PATH` or `EYELID_*` |
| `min_severity` | string | `"low"` | `low`, `medium`, `high` or `critical` |
| `timeout_secs` | integer | `10` | 1..3600; the program is killed (SIGKILL) and reaped when it runs longer |

## 8. Installed Artifacts

The system installer (`scripts/install.sh`) installs and configures the following files and directories:

| Path | Mode | Owner:Group | Description |
|---|---|---|---|
| `/usr/local/bin/eyelidd` | `0755` | `root:root` | Main daemon binary |
| `/usr/local/bin/eyelid-top` | `0755` | `root:root` | Terminal dashboard binary |
| `/usr/local/bin/eyelid-log` | `0755` | `root:root` | Log parser CLI |
| `/usr/local/bin/eyelid-notify` | `0755` | `root:root` | Notifier binary |
| `/usr/local/sbin/eyelid-init` | `0755` | `root:root` | Early-boot loader; only with `install.sh --early-boot`, then updated by every install (which refuses without a built `eyelid-init`) and replaced atomically after a `--version` test run. `uninstall.sh` removes it, but refuses while `/proc/cmdline` has `init=/usr/local/sbin/eyelid-init` unless given `--force`. The kernel parameter is never edited |
| `/usr/local/share/man/man8/eyelidd.8` | `0644` | `root:root` | Daemon manual page; overwritten on reinstall, removed by `uninstall.sh` |
| `/usr/local/share/man/man1/eyelid-log.1` | `0644` | `root:root` | Log reader manual page; overwritten on reinstall, removed by `uninstall.sh` |
| `/usr/local/share/man/man1/eyelid-notify.1` | `0644` | `root:root` | Notifier manual page; overwritten on reinstall, removed by `uninstall.sh` |
| `/usr/local/share/man/man1/eyelid-top.1` | `0644` | `root:root` | Dashboard manual page; overwritten on reinstall, removed by `uninstall.sh` |
| `/etc/init.d/eyelid-notify` | `0755` | `root:root` | OpenRC only: notifier runscript (runs as `eyelid-notify:eyelid`) |
| `/etc/conf.d/eyelid-notify` | `0644` | `root:root` | OpenRC only: notifier options (`EYELID_NOTIFY_USER`, `EYELID_NOTIFY_OPTS`); kept on reinstall |
| `/usr/local/lib/systemd/system/eyelidd.service` | `0644` | `root:root` | systemd only: daemon unit; overwritten on reinstall, customized with drop-ins |
| `/usr/local/lib/systemd/system/eyelid-notify.service` | `0644` | `root:root` | systemd only: notifier unit (runs as `eyelid-notify:eyelid`) |
| `/usr/local/lib/systemd/user/eyelid-notify-desktop.service` | `0644` | `root:root` | systemd only: per-user desktop notifier unit; installed, never enabled by the installer; removed by `uninstall.sh --purge` |
| `/usr/local/lib/tmpfiles.d/eyelid.conf` | `0644` | `root:root` | systemd only: creates `/var/log/eyelid`, `/var/log/eyelid-notify` and `/var/lib/eyelid` with the modes below; removed by `uninstall.sh --purge` |
| `/etc/eyelid/` | `0755` | `root:root` | Configuration directory (`install -d`); removed only by `uninstall.sh --purge` |
| `/etc/eyelid/rules.toml` | `0644` | `root:root` | Detection ruleset; installed when absent, kept on uninstall, removed by `--purge` |
| `/etc/eyelid/blocklist.txt` | `0644` | `root:root` | DNS blocklist for `dns_blocklist` (comments only); installed when absent, kept on uninstall, removed by `--purge` |
| `/etc/eyelid/notify.toml` | `0640` | `root:eyelid` | Notification adapters for `eyelid-notify`; installed when absent (template enables `notify-file`); an existing file is kept, with a hint when it lacks `[adapter.file]` |
| `/usr/local/libexec/eyelid/` | `0755` | `root:root` | Directory for adapters and hooks; kept on uninstall when it holds other adapters |
| `/usr/local/libexec/eyelid/notify-file` | `0755` | `root:root` | Shipped alert file adapter: appends each notification as one JSON line to `/var/log/eyelid-notify/alerts.jsonl` (created `0640`), rotates to `.1` at 16 MiB (`NOTIFY_FILE_PATH`, `NOTIFY_FILE_MAX_KB` through `pass_env`), refuses symlinks and non-JSON input |
| `/var/log/eyelid-notify/` | `0750` | `eyelid-notify:eyelid` | Output directory of `notify-file`; created by tmpfiles (systemd, where the unit's only `ReadWritePaths`) or `start_pre` (OpenRC); kept on uninstall, removed by `--purge` |
| `/usr/local/libexec/eyelid/notify-mako` | `0755` | `root:root` | Shipped desktop notification adapter (`notify-send` to mako); for a per-user `eyelid-notify` in the desktop session. The directory is kept on uninstall when it holds other adapters |
| `/etc/eyelid/manifest.b3` | `0644` | `root:root` | Integrity manifest for `hash_mismatch`; generated by the installer from `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin` when absent, never regenerated; later changed only by `eyelidd manifest` (root), which annotates each entry and keeps `manifest.b3.prev` |
| `/etc/eyelid/hardware.toml` | `0644` | `root:root` | Hardware baseline for the device rules; generated by the installer with `eyelidd hardware accept --all --reason "initial baseline by install.sh" --no-reload` when absent (basis `install`), never regenerated; later changed only by `eyelidd hardware accept|remove` (root), which annotates each change and keeps `hardware.toml.prev`. Kept on uninstall, removed by `--purge` |
| `/etc/eyelid/hardware.toml.prev` | `0644` | `root:root` | Previous baseline, saved by `eyelidd hardware` before each write; removed with `/etc/eyelid` by `--purge` |
| `/etc/eyelid/manifest.b3.prev` | `0644` | `root:root` | Previous manifest, saved by `eyelidd manifest` before each write; removed with `/etc/eyelid` by `--purge` |
| `/usr/local/libexec/eyelid/manifest-refresh` | `0755` | `root:root` | Package-manager hook: runs `eyelidd manifest refresh --verified-only` for dpkg (`--all`) or a portage package (`--package CAT/PF`); never fails the package manager |
| `/etc/apt/apt.conf.d/80eyelid-manifest` | `0644` | `root:root` | apt only (when the directory exists): `DPkg::Post-Invoke` calling the hook; removed by `uninstall.sh` |
| `/etc/portage/bashrc` | unchanged | unchanged | Gentoo only (when `/etc/portage` exists): a guarded `# BEGIN/END eyelid manifest refresh` block defining `post_pkg_postinst`; not added when the file already defines that function (the installer prints instructions; a definition in a file bashrc sources is not detected); the block is replaced or removed only when its BEGIN and END markers each appear exactly once, in that order, otherwise the file is left untouched and instructions are printed; the rest of the file is kept |
| `/etc/init.d/eyelidd` | `0755` | `root:root` | OpenRC only: service runscript (`supervise-daemon`) |
| `/etc/conf.d/eyelidd` | `0644` | `root:root` | OpenRC only: daemon environment configuration; kept on reinstall, removed by `--purge` |
| `/run/eyelid-notify.pid` | n/a | n/a | OpenRC only (written by `supervise-daemon`): pidfile of the notifier (`eyelid-notify.initd`); removed by `uninstall.sh --purge` |
| `/etc/eyelid/eyelid.toml` | `0644` | `root:root` | Production daemon configuration file; kept on uninstall, removed by `--purge` |
| `/etc/eyelid/whitelist.txt` | `0644` | `root:root` | Initial trusted binary checksum whitelist; kept on uninstall, removed by `--purge` |
| `/var/lib/eyelid/` | `0700` | `root:root` | Seal state directory (created by the installer and `start_pre`, or by tmpfiles under systemd) |
| `/var/lib/eyelid/seal.key` | `0600` | `root:root` | Forward-secure seal state, created by `eyelid-log setup-keys`; never created by the installer |
| `/var/log/eyelid/` | `0750` | `eyelid:eyelid` | Telemetry log directory; created by tmpfiles (systemd) or `start_pre` (OpenRC), not by `install.sh` |
| `/var/log/eyelid/eyelidd-<index>.elog` | `0640` | `eyelid:eyelid` | Binary log segments, created by the log keeper; append-only (`chattr +a`) unless `[log] append_only = false` |
| `/var/log/eyelid/current.elog` | symlink | `eyelid:eyelid` | Points to the newest segment |
| `/run/eyelidd/` | `0755` | `eyelid:eyelid` | OpenRC only: runtime PID file directory (systemd tracks the main pid itself) |

System user and group:
- Group: `eyelid` (system group).
- User: `eyelid` (system account, primary group `eyelid`, shell `/sbin/nologin`, home `/var/empty`).
- User: `eyelid-notify` (system account, primary group `eyelid` to read the log, shell `/sbin/nologin`, home `/var/empty`). It runs the notifier and its adapters; it cannot write the log or read the seal key.
- Viewers: Users granted access to read the log in `/var/log/eyelid` via `eyelid-top` are added to the `eyelid` group.

Under OpenRC the daemon's stderr goes to syslog (`logger -t eyelidd -p daemon.err`); no error file is kept. The notifier's stderr (one line per notification) goes to syslog as `logger -t eyelid-notify -p daemon.warning`. Under systemd both go to the journal (`SyslogIdentifier=eyelidd`, `eyelid-notify`) with per-line priorities (section 3.2). `eyelid-log setup-keys` is run by an operator and is not part of the installer, because the seed must be shown to a human. `install.sh` installs `eyelid-init` only with `--early-boot` and never edits the kernel command line (section 3.1).

## 9. Design Constraints

1. **Custom Hand-Rolled ELF64/BTF Loader:**
   `eyelid-bpf` avoids heavyweight dependencies like libbpf or Aya. It implements an in-crate ELF64 parser capable of resolving relocation type 1 (`R_BPF_64_64`) against BPF map file descriptors. The kernel programs use Clang CO-RE, and kernel field offsets are resolved dynamically from `/sys/kernel/btf/vmlinux` using an in-crate BTF parser. The loader rejects any relocation other than `R_BPF_64_64` against a known map symbol, which excludes BPF-to-BPF calls and global variables.

2. **Zero Async Runtime:**
   To guarantee minimal memory footprint, zero runtime initialization latency, and deterministic execution, Eyelid contains no async runtime (no `tokio` or `async-std`). Sockets are operated in synchronous blocking or polled mode using standard library threads and `libc::poll`/`epoll`.

3. **Minimal Dependencies:**
   The workspace relies on four external crates: `libc` (POSIX bindings) and `blake3` (cryptographic hashing, also the log chain and seals) everywhere, plus `md-5` and `sha2` in `eyelid-daemon` only (package-database digest verification for `eyelidd manifest`). Serialization of the log is hand-written in `eyelid-logfmt`. All DNS wire parsing and response formatting conform strictly to RFC 1035 without third-party DNS crates.

4. **Bounded In-Memory Tables:**
   To operate reliably on constrained or long-running systems without risk of memory leaks or resource exhaustion, all data structures are strictly bounded:
   - Kernel eBPF ring buffer: fixed at 8 MiB (`RINGBUF_BYTES`).
   - Process binary hash cache: bounded by `hash_cache_capacity` (default 4,096 entries).
   - Domain cache: bounded at 16,384 entries.
   - Live process tracker: bounded at 65,536 entries.
   - Detection rule dedup tables: 4,096 entries each.
   - Device thread: cached device paths 4,096 entries, alert dedup table 4,096 entries (cleared when full); the baseline file at most 8 MiB and 65,536 items; `allow` lists at most 1,024 entries.
   - Log decoder: rejects any frame longer than `MAX_FRAME` (65,576 bytes) at its header.
   - `eyelid-top` model: 32,768 processes, 16,384 connections, 1,000 recent DNS exchanges, 4,096 domains, 5,000 events, 10,000 alerts, 256 device events, 4,096 items per hardware class and 8,192 buffered live hardware frames while history loads; at capacity the oldest entry is dropped first (hardware items: absent ones first).

5. **Offline Tools Are Not Bounded:**
   The bounds above describe the daemon. `eyelid-log` is an offline, single-pass reader: it streams the log frame by frame, but `report` keeps a compact index entry per process lifetime (tens of MB for a log with hundreds of thousands of processes), and `summary` keeps counters whose size follows the number of distinct keys. Memory grows with the log, not with a configured cap.

## 10. Log Integrity and Threat Model

Status: controls 1 to 8 are implemented. The root-only behaviour (append-only segments, keeper rotation and retention, fanotify tap, seal state, capability sets, re-keying, `verify` on a real four-run history) is exercised by the `daemon` stage of `scripts/docker-test.sh` in a privileged container. The `install` stage covers `install.sh` (fresh install, re-install, refused installs) and `uninstall.sh` under OpenRC in a container. The `systemd` stage covers `install.sh --init systemd`, readiness, the watchdog, journal priorities, the sandbox and a `log_tamper` notification reaching the notifier hooks. The `install` stage does not check that `error_logger` reaches a syslog daemon (none runs there), and the service has not been run on a real OpenRC host.

### 10.1 Assets and trust boundaries

- **Asset:** the binary log is the only durable record of what ran and who connected where. `eyelid-top` and `eyelid-log` treat it as ground truth.
- **Writer path (as built):** the daemon writes frames itself. The log keeper, a separate process with only `CAP_LINUX_IMMUTABLE` (a root dev run without `--user` also keeps `CAP_DAC_OVERRIDE` and `CAP_FOWNER`), creates each segment and hands the descriptor over; the daemon never creates, renames or reopens a segment and never holds the capability. Writes go out as one `write(2)` per frame under a lock, so file order is chain order.
- **Readers:** members of group `eyelid` (mode `0640`, directory `0750`). Readers are trusted not to write: they cannot, but nothing detects it if root does.
- **Rotation:** by the daemon through the keeper, without a restart (section 3, phase 4). A run may span several segments; each starts with `SegmentStart` and a rotated one ends with a sealed `SegmentEnd`.
- **Seal state:** `/var/lib/eyelid/seal.key`, readable by root only. The daemon opens it while still root and keeps the descriptor after the drop; the `eyelid` user cannot open it by path. The seed from which every key derives is printed once by `setup-keys` and must live off-host.

### 10.2 Observed incident

On 2026-11-19 the live log ends at 19:10:04Z with a `vim` exec by uid 0, and the next daemon start is logged at 2026-11-20T04:01:40Z, a gap of about 9 hours with the daemon apparently running. The file was edited by hand as root. The mechanism is unproven. [INFERENCE] An editor that saves by rename-and-rewrite would leave the supervisor's descriptor pointing at an unlinked inode, so later records are written to a file that no longer has a name and disappear when the service restarts. Root bypasses file permissions, so no mode or ownership setting would have prevented this.

### 10.3 Threats

| Threat | Actor | Effect | Detected |
|---|---|---|---|
| In-place edit that keeps the line count and seq | root | History rewritten | Any reader: a `ChainBreak` at the edited frame. With the seed: the seal covering it fails, even if root recomputed the chain |
| Delete or insert frames | root | History rewritten | A `SeqGap` and a `ChainBreak` at the exact offset |
| Delete a whole run (`Boot` to `Shutdown`) | root | History rewritten | With the seed: a gap in the `run` counter that `Boot` carries from the seal state |
| Backdate forged frames after compromise | root | Fabricated history | With the seed: a seal epoch later than the epoch of the frame timestamps is reported as "sealed late" |
| Root at time t rewrites history | root | History rewritten | Frames covered by a seal from an epoch before t cannot be forged without the seed, which lives off-host |
| Truncate the unsealed tail | root | Last events lost | Unchanged: `Boot` without `Shutdown`; at most one heartbeat interval is exposed |
| Delete the seal key | root | Later runs unsealed | `verify` reports the runs as `unsealed` |
| Delete, replace or rename a log file | root, or an operator | Evidence lost or swapped | Segments are never renamed or reopened. Any create, delete, rename, `chattr` or close-after-write in the directory not done by the daemon or keeper is a `LogTamper` frame (control 6). A missing segment with no `Retire` frame for it is a `verify` anomaly. With the seed, a reused or lower segment index is caught as well |
| Flood the log so retention deletes history | compromised daemon | Old segments retired | Needs write access to the stream, i.e. a compromised daemon, which is out of scope. Even then, retention never deletes a segment younger than `retain_min_age` (default 7 days) |
| Stop or kill the daemon | root | Coverage gap | Partly: a `Boot` without a preceding `Shutdown` marks an unclean end; missing heartbeats show the gap (controls 2, 4). Process and socket events of the downtime are still recorded by the pinned taps and drained at the next start (section 3.1); DNS observation has no such buffer. Removing the pins as well detaches the taps; the next start then loads a new set (nothing pinned is indistinguishable from a first start) |
| Compromised daemon | the `eyelid` user | Can write arbitrary frames, or stop heartbeating and resume | No. Out of scope for local controls: the process that writes the log is the one being trusted. It cannot clear `+a` and cannot open `seal.key` by path. It does hold the current epoch's key (descriptor and memory), so it can still produce validly sealed frames for the current epoch; earlier epochs stay unforgeable |
| Replace or patch a system binary | root, or a package compromise | Trojaned program runs | When the binary is listed in the integrity manifest: a `hash_mismatch` `Alert` on its next exec (and at daemon start if it is already running), forwarded off the log by `eyelid-notify`. Not detected if the manifest is regenerated from the trojaned file, or if the binary is never executed |
| Refresh the manifest to bless a trojaned binary | root, or a package compromise | The new digest is trusted and `hash_mismatch` stays silent | Not prevented. Every change to the manifest is logged: the daemon diffs the old and new manifest at each reload and writes a `manifest_change` `Alert` per entry, with the annotation (`by`, `basis`, `reason`, `changed`, `reverified`: `ok`, `failed` or `unavailable`). Medium for a refresh or add whose `dpkg:`/`rpm:`/`portage:` annotation is new and verified, whether the daemon re-verifies it (`reverified=ok`) or cannot (`unavailable`: rpm, an unreadable file, no package database); a removal with a new tombstone is high; critical: `--force` (unverified basis), a digest changed without a new annotation (hand edit), a reused annotation, a removal without a new tombstone, failed re-verification. Disabling `hash_mismatch` or dropping its manifest at a reload is a high alert (a later re-enable is diffed against the last loaded manifest), and a manifest changed while the daemon was stopped is a critical alert at the next start (fingerprint baseline from the newest log segment). The package-database check is only a consistency check: root can edit the database and the binary together, so a verified basis is not proof. Like every record, `manifest_change` alerts written after an attacker gained root can be suppressed from then on; only earlier sealed alerts and the off-host copy are safe. |
| BadUSB keystroke injection (a "keyboard" that is really an attack tool, or a stick that also enumerates a keyboard) | anyone with physical access | Commands typed as the logged-in user | A device with an HID interface that is not in the baseline raises `usb_new_hid` (high); one that is also storage or network raises `usb_suspicious_composite` (high) even when known; `usb_unknown_device` (medium) covers every other new USB device. Detection only: the device is active when the alert is written (see 11, hardware blocking is planned) |
| Spoofed USB identity (an attack tool that reports the vendor, product and serial of a trusted keyboard) | anyone with physical access | Passes as a known device | Caught only when its interface list differs from the baseline: `usb_identity_mismatch` (critical). A byte-identical clone is indistinguishable, because the ids and the serial are chosen by the device |
| Implant PCI or network device (DMA implant, rogue NIC) | physical access, or a compromised host | New hardware with bus access | `hardware_change` (high): an added, removed or changed PCI device, disk or network interface against the baseline, from the startup scan, uevents and the periodic rescan |
| Firmware swap (changed BIOS, board serial, CPU microcode, PCI revision) | physical access or a root-level flash | Persistent compromise below the OS | `hardware_change` on the `dmi` item is critical (BIOS version and date, serials, UUID) and on `cpu` (microcode) and PCI attributes (revision, ids) high. Not detected when the replacement reports the same values |
| Bless a hostile device by accepting it into the baseline (`eyelidd hardware accept --force`, or editing `hardware.toml`) | root, or an operator under pressure | The device is trusted from then on | Not prevented. Every baseline change is alerted at the next reload as `hardware_baseline_change` with the annotation (`by`, `basis`, `reason`): medium for `install`/`operator`, critical for `--force` (basis `forced`) and for a hand edit without a new annotation. `accept` refuses a changed USB identity and any `dmi` change without `--force`. A baseline changed while the daemon was stopped is a critical alert at the next start. The baseline file is part of the audit trail only as far as the log is |
| Poison fields (`comm`, future exec args) | any local process | Terminal escape injection, misleading joins, log bloat | Mitigated: `comm` is length-bounded by the kernel; `eyelid-top`, `eyelid-log` text output and the notifier summaries escape control characters (control 5). Exec arguments are not logged |

Out of scope: an attacker who controls root and wants to hide completely. They can stop the daemon, and local controls cannot prove otherwise. Sealing narrows what root can rewrite after the fact to the frames of the current epoch and later, and only while the seed stays off-host. The goal is tamper-evidence and loud failure for accidents and casual tampering, not prevention. Prevention needs shipping the stream off-host.

### 10.4 Controls

1. **Orphaned-output check (implemented, `eyelid-daemon/src/log_guard.rs`):** the main tick runs it once after the `Boot` frame and then every 5 seconds, and only in directory mode. It compares the writer's current segment descriptor with `dir/eyelidd-<segment>.elog`: it reports a problem when `fstat` shows `st_nlink == 0` or `/proc/self/fd/<fd>` reads with a ` (deleted)` suffix, or when `stat` of that path fails with `ENOENT` or its `(dev, ino)` differs from the descriptor's. Other `stat` errors (for example permission denied) give no verdict. The unprivileged daemon needs no new capabilities and never reopens the path; it only compares. On the healthy-to-broken transition it emits one `Notice` (stderr `Warning: ...` plus a frame, so `eyelid-top` turns red) naming the failed check and saying that records go to a file that is no longer the log. When the path matches again it emits one notice that the output recovered. No notice repeats while the state is unchanged. After the segment was unlinked or replaced the notice itself lands in the orphaned file, so the stderr line (syslog) is what a supervisor shows.
2. **Heartbeat frames (implemented):** `eyelidd` writes a `Heartbeat` every `[daemon] heartbeat_secs` seconds (default 60, `0` disables, binary only) with a `beat` that starts at 1 for each daemon run and grows by exactly 1. Scheduling uses the monotonic clock, and the first heartbeat comes one interval after the `Boot` frame. A reader treats missing heartbeats while a `Boot` is open as a coverage gap, and a `beat` jump or reset inside one daemon run as deletion or truncation (control 4). The heartbeat also carries the seal (control 8). Cost: one small frame per interval (about 1,440 a day at the default).
3. **Append-only flag (implemented, `eyelid-daemon/src/log_keeper.rs`):** the log keeper opens each segment with `O_APPEND` and sets `FS_APPEND_FL` right after creation (`[log] append_only`, default `true`). The kernel then refuses truncate, rename, delete and in-place writes, even for root, until `chattr -a`. Only the keeper holds `CAP_LINUX_IMMUTABLE`, and it clears the flag only to delete a segment retired by the retention policy, so a compromised daemon cannot clear it. The init scripts do not touch the flag. If setting it fails (unsupported filesystem), a `Notice` is written and the segment is used without it. Root can still clear the flag, so this turns a silent accident into a deliberate step and the tap (control 6) names who did it. Verified in the `daemon` stage in a privileged container (flag set, tamper events named by pid and `comm`); not on a bare-metal host.
4. **Reader-side gap report (implemented):** `eyelid-log summary` has a *Coverage gaps* section and `report` notes a log coverage gap at T. Within one daemon run (a `Boot` to the next `Boot`/`Shutdown`), heartbeats are expected about one interval apart. The interval is the median delta of the run's heartbeats when there are at least 3, else 60 s. A delta (or boot-to-first-heartbeat delta) greater than 2.5x the interval is a coverage gap. A `beat` that is not previous+1 is a *beat jump* (`beat > prev+1`: heartbeats, and so possibly records, are missing) or a *beat reset* (`beat <= prev`: the file was replaced, or the daemon restarted without a `Boot` frame). Heartbeats before any `Boot` frame form an implicit run. `report` already notes `daemon not running at T`; this extends it to gaps where the daemon was up but the log was not. `summary` also lists frame-level anomalies (control 7) in an Integrity section.
5. **Rendering safety (implemented, `eyelid-common/src/util.rs`):** `escape_control` replaces control characters (U+0000..001F, U+007F..009F) with `\xNN` in `format_plain`/`format_ansi`, the `eyelid-log` text, summary and report renderers, and the notifier summary. Process-controlled strings (`comm`, paths, DNS names) therefore cannot inject terminal escapes or fake lines. Alert free text additionally rejects deceptive characters (`is_deceptive_char`: bidirectional overrides, zero-width characters, line separators). A prerequisite for ever logging exec arguments.
6. **Log tamper tap (implemented, `eyelid-daemon/src/log_tap.rs`):** `Coordinator::new` opens a `fanotify` group (class `NOTIF`, `FAN_REPORT_DFID_NAME`, close-on-exec, non-blocking; Linux 5.9 or later) and marks the log directory, not one inode, for `FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE_SELF | FAN_MOVE_SELF | FAN_EVENT_ON_CHILD | FAN_ONDIR`. One mark covers present and future segments without re-marking after the privilege drop. This happens while still root (`fanotify_init` is documented to need `CAP_SYS_ADMIN`) and the descriptor survives the privilege drop like the BPF and packet descriptors; a `log-tap` thread reads it after the drop and stops on the shared shutdown flag. `FAN_MODIFY` is deliberately not subscribed: the daemon's own writes would fire on every frame. For each event the pids of the daemon and the keeper are skipped; the rest become a `LogTamper` frame (section 6) with the acting pid, its `comm` from `/proc/<pid>/comm` (best effort, capped at 64 bytes), the operation mask, and the entry name taken from the event's name record (bounded to 255 bytes and validated). Plus a stderr `Warning: log tamper: ...`. A queue overflow becomes the `overflow` op with pid 0: events were lost. The same `(pid, ops, name)` within 1 s is reported once, and at most 20 frames are written per second; the excess is dropped and counted in a stderr line at shutdown. The tap is best-effort: with `[log] dir = ""`, an unprivileged start where the kernel refuses, a directory that does not exist yet, or a kernel or filesystem without support, the daemon starts anyway and prints one `eyelidd: log tap disabled: <reason>` line. The daemon is the writer, so its own writes are never reported, and rotation by the keeper is not either. It cannot see failed attempts under `+a` and cannot see root clearing the flag and then killing the daemon without leaving a trace; what it can show is who touched the directory. Verified in the `daemon` stage in a privileged container (tamper events named by pid and `comm`, never the daemon or keeper); not on a bare-metal host.
7. **Hash chain (implemented, `eyelid-logfmt`):** every frame ends with a 16-byte link `s_n = BLAKE3 derive_key("eyelid-logfmt v1 chain")(s_(n-1) ‖ header_n ‖ payload_n)[..16]`. The first state of a segment is `SegmentStart.prev_link` (zeros without one), so the chain runs unbroken across segments and runs. It is unkeyed: any reader can check it with no secret. A link mismatch with a decodable payload is a `ChainBreak` at that offset; the reader re-adopts the stored link and continues, so one edited frame produces one anomaly. Undecodable frames resync to the next magic (`Corrupt`), a frame whose link matches but whose payload does not decode is `Undecodable`, and a seq that is not previous+1 is a `SeqGap`. Across segments, `HistoryVerifier` checks index order, that each `SegmentStart` names the previous file and its last frame, and that every missing index older than the oldest present segment has a `Retire` frame (a gap inside the retained range is always an anomaly). The chain alone does not stop root from recomputing it after an edit; control 8 does.
8. **Forward-secure seals (implemented, `eyelid-logfmt`, `eyelid-daemon/src/seal_store.rs`):** `eyelid-log setup-keys` (root) generates a 32-byte seed and writes the first key to `/var/lib/eyelid/seal.key` (`0600`). The seed is printed once and never stored on the host. Keys ratchet by a one-way function every epoch (default 15 minutes): `K_(e+1) = derive_key("eyelid-logfmt v1 seal ratchet", K_e)`. `Heartbeat`, `Shutdown` and `SegmentEnd` carry `mac = keyed_hash(K_e, s_(n-1) ‖ header ‖ payload[..len-32])`, so a seal authenticates every frame before it as far back as the chain is unbroken. After sealing at an epoch boundary the daemon ratchets and overwrites the old key in the state file (the 8192-byte state file holds two 128-byte slots, at offsets 0 and 4096 in separate blocks, written alternately with `fdatasync`, so a crash or torn write leaves one valid slot). Root who reads the file at time t gets only the current key and cannot forge frames sealed in earlier epochs. A verifier holding the seed derives every key, checks each seal, reports seals made later than their frames' epoch as `SealLate` (frames forged after compromise and backdated), and checks the `run` counter and segment index rollback recorded in the state. Without a key the daemon runs unsealed (chain only) and `verify` reports `unsealed`; `eyelid-log verify` takes the seed from `--key-file PATH|-`, never argv; the option is repeatable for histories that were re-keyed (a new `setup-keys` starts a new key lineage), and a seed that matches none of a run's fingerprints is an error, not a silent pass. [INFERENCE] On journaling filesystems and SSDs the overwritten key may survive physically; journald FSS has the same limitation. Sealing requires `heartbeat_secs` between 1 and the epoch length.

### 10.5 Off-host shipping

Shipping the stream off-host (syslog, a network sink) is not implemented; `eyelid-notify` adapters are the only off-host path.

## 11. Known Limitations

- **Linear eviction scans.** Bounded caches (`Blake3Hasher` inode cache, `hash_cache_capacity`, default 4,096 entries; `DomainCache`, 16,384; the `eyelid-top` model) find the oldest entry with a `min_by_key` scan once at capacity. Accepted: the hasher scan runs only on a miss that already hashes a file. Revisit with a measurement if a cap is raised substantially (an LRU queue, or batch-evicting the oldest quarter as `TapProcessor` does).
- **Verifier-clock epoch cap.** Seals more than 2 epochs past the epoch of their own frame's timestamp or of the verifier's clock (read once per decoder) are `Invalid` without derivation. With 1-minute epochs a host clock about 3 minutes ahead of the verifying machine, or a live scan lasting minutes (the clock is read once), fails recent seals. The per-seed budget already bounds the cost, so the cap could go or the clock be re-read per file.
- **Segments vanishing during `verify`.** `note_vanished` treats any listed segment that is gone when opened as retired, so deleting a middle segment just before the verifier reaches it yields only a warning on that pass (the next `verify` reports `MissingSegment`). Fix: accept a vanished index only when every lower listed index is gone too.
- **Clock steps and suspend.** A backward wall-clock step of more than 60 s (NTP correction, RTC in local time) produces `Backdated` errors; in unsealed runs the `Boot` timestamp stays the floor for the whole run, so a clock that was fast at start keeps failing until it catches up. A step of more than 2 epochs, or a crash within one heartbeat after a long suspend, gives `Invalid` seals or an "unsealed tail" error. Fix: a heartbeat on every detected realtime/monotonic jump, or downgrading these findings when an unclean stop follows.
- **Keeper start timeout.** A timed-out `open(Start)` is fatal, and any segments the keeper deleted by then have no `Retire` frame (`UnaccountedStart` until the next retention). The keeper's directory fsyncs count against the 5 s reply timeout, so a slow disk can turn into a respawn loop that leaves an empty segment per attempt (reported as an unclean stop).
- **Seal key copies on the stack.** `SealKey` is moved by value (`begin_run` result, `FrameEncoder::new`), leaving unwiped copies in the daemon's stack; buffers holding slot bytes are wiped.
- **Unprivileged tamper tap.** In an unprivileged dev run the kernel reports pid 0 for fanotify events, so the keeper's own creates and renames are not filtered and show up as `log_tamper` frames from `pid 0 ?`. Root runs report real pids and skip the daemon and keeper.
- **Tamper actor name is best-effort.** The tap reads `/proc/<pid>/comm` when the event arrives; an actor that has already exited (`touch`, `rm`) is logged as `pid N ?`. Fix: resolve the comm through the exe helper or a BPF hook on the event, or keep a short pid-to-comm history from exec records.
- **Daemon in its own PID namespace.** The BPF taps report init-namespace pids, but the exe helper resolves `/proc/<pid>/exe` in the daemon's own namespace. A daemon run inside a container with a private PID namespace (for example under a containerized systemd) therefore cannot hash executables, and `hash_mismatch` never fires there. On a host, where the service runs in the init namespace, this does not apply.
- **Watchdog scope.** The systemd watchdog proves that the main loop, the BPF tap thread and the DNS observer are making progress, not that events still arrive: a ring buffer the kernel stopped filling while `epoll_wait` keeps returning, or a quiet network, looks the same as a healthy idle host. The log tamper tap thread is not covered.
- **A run killed before its first heartbeat** has no sealed trailer and is reported `sealed no` (a warning) although its `Boot` carried seal info; it is distinguishable from a stripped run only by the unclean stop that follows.
- **`eyelid-top` history is bounded.** The backfill reads at most `--history-mb` (default 256 MiB) of the current system boot; a longer one is shown as truncated, and a merge that had to drop buffered live device frames or live exits and closes is shown as approximate.
- **`eyelid-top --replay-mb 0`** can count one spurious anomaly when it opens while a frame spanning a page boundary is half written (display only).
- **rpm manifest annotations are not re-verified.** The unprivileged daemon cannot read the rpm database without running `rpm`, so an rpm-basis refresh is logged medium with `reverified=unavailable`; the package check never proves anything against root.
- **Manifest baseline reads only the newest segment.** At start the fingerprint baseline comes from the newest segment's notice. With no segment, or no notice for that path (a first start, or a log wiped together with a manifest edit), there is no baseline and no alert.
- **Alerts after a root compromise can be suppressed.** `manifest_change` and every other alert are ordinary records: once an attacker has root they can stop the daemon or its output; only earlier sealed frames and an off-host copy are safe.
- **USB ids and serials are device-controlled.** `vendor_id`, `product_id`, `serial`, strings and descriptors come from the device; a clone with the same ids, serial and interfaces is indistinguishable from the original, and a device without serial is identified by its port (it looks "unknown" when moved). Only an interface difference from the baseline is detected (`usb_identity_mismatch`).
- **Devices present before the daemon started** are found by the startup scan, not by uevents: the `HwInventory` frames, `hardware_change` against the baseline and the `usb_*` rules over the USB devices already plugged in (and later by periodic rescans). Their alerts are stamped with the scan time, not the plug time.
- **Alerts arrive after the device is active.** A uevent is delivered after the kernel has bound the device, so a BadUSB device may already have typed. Eyelid only logs and alerts; hardware blocking (USBGuard-style `authorized=0`) is planned for a future release.
- **Containers and network namespaces.** The uevent socket is bound in the network namespace of the daemon; kernel uevents are delivered to the initial namespace only, so a daemon in a container with its own network namespace gets no device events and relies on the periodic rescan (a container's `/sys` is often read-only or partial as well). Events after a socket overflow (`ENOBUFS`) are recovered by a full rescan, not replayed.
- **Root-only attributes without the helper.** With `--no-bpf` there is no exe helper, and a helper may be lost or deny a read; DMI serials and disk VPD serials are then read only by the startup scan (while root). A disk seen again at the same devpath keeps the serial of the earlier sighting when model, size, removable and transport match, so an identical replacement disk whose serial cannot be read is treated as the old one; other devices that appear later lack the attributes.
- **Duplicate identities.** Two devices of one class with the same key (cloned USB serials) are both inventoried, the later one with a `#<sysfs name>` suffix, which changes when the port changes.
- **Short-lived DNS clients.** A client such as `dig` can exit, and its `ProcessExit` remove the `SocketTable` entry, before a parked DNS event's attribution retry runs, so the exchange is logged without a PID. The 250 ms grace covers a socket learned late, not one removed early; a fix would keep removed UDP entries for a short tombstone period.
- **A late DNS answer is a second event.** A query unanswered after `response_timeout_ms` is logged without `rcode`; a response that arrives within `late_window_ms` is logged as another `dns_query` of the same query (its timestamp, a latency beyond the timeout). The record format has no late flag, so counts of DNS exchanges (`eyelid-log summary`, the eyelid-top DNS tab) include both, and only the latency tells the late one apart.
- **Late pairing needs the exact exchange.** A late response pairs only with the expired query of the same (client, server, id) that asked the same question. On a host that routes other machines' DNS, a late response to a NAT copy of a query is still unsolicited.
- **Conflicting responses from rotating upstreams.** A client that resends a query with the same id and port, answered by a resolver that re-resolves the resend against a rotating upstream set, yields two genuine but different responses within `response_timeout_ms`: a `dns_conflicting_response` false positive. Not seen in practice; most stub resolvers change the id on retry.
- **Resolver notices reach the notifier.** Every change of the resolver files is a `DNS resolvers changed: ...` notice, and `eyelid-notify` forwards every notice as a medium `daemon_notice` (its adapters filter by severity only), so each VPN reconnect sends one or two notifications even when its resolvers are allowed. `eyelid-top` keeps them out of its header.
- **The resolver rules ride on the DNS capture.** `dns_unlisted_resolver` and `dns_resolver_change` are evaluated by the DNS observer thread, so with `[dns] observe = false` (or `--no-observe`) the resolver files are not watched at all. A host that routes other machines' traffic sees their queries too, and their resolvers are unlisted unless allowed.
- **Fork-only processes after a restart with adopted taps.** The taps record execs, not forks. A process that forked without exec (browser and VPN zygotes, daemonised services such as `dhcpcd`, `supervise-daemon`) is known only from a run's `/proc` snapshot, and a run that adopts pinned taps snapshots only the processes that predate them. After such a restart, `eyelid-top` and the reports do not know those processes (on a desktop about a third of the user-space processes).
- **Dead processes after a restart with new taps.** A run's snapshot proves a known process gone only if it started no later than the newest snapshot entry. With freshly loaded taps (no exits logged while no daemon ran), a process that started after every live one and died during the downtime stays listed in `eyelid-top` until its pid is reused.
- **`eyelid-top` counters are live.** The header counters (`exec`, `exit`, `sock`, `dns`, `enc-dns`) count what the followed log delivered since start, while the tabs include the history of the boot; `procs` and `conns` count the merged tables.
- **Network interfaces behind identical USB adapters.** `eyelid-top` names a USB network interface after the first USB device with its parent's `vid:pid`; with two identical adapters both interfaces may carry the strings of the same one (the `parent` attribute itself is exact).
