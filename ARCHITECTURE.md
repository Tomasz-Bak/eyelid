# Eyelid Architecture

## 1. Overview

Eyelid is a lightweight, high-performance Linux system telemetry and DNS observation suite composed of two primary binaries, `eyelidd` and `eyelid-top`, plus the offline analysis tool `eyelid-log`. The daemon `eyelidd` combines kernel-level process and socket tracing via eBPF with a passive DNS observer that reads plaintext DNS off the wire and detects encrypted DNS from connection metadata. It never sits in the DNS path: nothing is forwarded, answered, blocked or reconfigured. Socket lifecycle events and DNS exchanges are correlated in real time to attribute network traffic to specific process identities and cryptographic binary hashes. The companion tool `eyelid-top` provides an interactive terminal dashboard that ingests the streaming telemetry for live process, connection, and DNS inspection. `eyelid-log` reads the NDJSON log after the fact to filter records, summarize them and reconstruct per-process history.

## 2. Crate Map

### Dependency Graph

```mermaid
graph TD
    daemon[eyelid-daemon] --> bpf[eyelid-bpf]
    init[eyelid-init] --> bpf
    daemon --> telemetry[eyelid-telemetry]
    daemon --> dns[eyelid-dns]
    daemon --> common[eyelid-common]
    telemetry --> dns
    telemetry --> common
    bpf --> common
    dns --> common
    tui[eyelid-tui] --> common
    log[eyelid-log] --> common
```

### Workspace Crates

| Crate | Responsibility | Key Public Types / Functions | External Dependencies |
|---|---|---|---|
| `eyelid-common` | Shared event schemas, protocol constants, time, and hex encoding helpers | `ProcessEvent`, `ProcessExitEvent`, `SocketEvent`, `DnsEvent`, `EncryptedDnsEvent`, `TelemetryRecord`, `EventType`, `DnsAction`, `proto::*`, `util::*` | `serde` |
| `eyelid-dns` | Passive DNS observer: `AF_PACKET` capture with a locked kernel filter, IP/UDP and RFC 1035 decoding, query/response pairing, and query PID resolver hooks | `PacketSocket`, `Observer`, `observer::run`, `PidResolver`, `packet::*`, `wire::*`, `DEFAULT_RESPONSE_TIMEOUT_MS` | `libc` |
| `eyelid-bpf` | Custom ELF64/BTF loader, tracepoint attachment through BPF links, pinning and adoption of the taps in the BPF filesystem, kernel ringbuf consumer, lost-event counter, and event decoder | `Taps` (`open`, `pin_detached`, `unpin`, `poll`, `take_dropped`), `Origin`, `PinOutcome`, `PIN_DIR`, `decode_event` | `libc` |
| `eyelid-init` | Early-boot loader (`eyelid-init`): as PID 1 mounts the pseudo filesystems it needs, attaches and pins the taps from a child, then execs the real init; `--load`/`--unload` outside PID 1 | binary only | `libc` |
| `eyelid-telemetry` | Process binary BLAKE3 hashing with inode cache, concurrent socket tracking table, domain cache, whitelist filtering, and event processor | `Blake3Hasher`, `DEFAULT_HASH_CACHE_CAPACITY`, `SocketTable`, `DomainCache`, `DEFAULT_DOMAIN_CACHE_CAPACITY`, `Whitelist`, `TapProcessor` | `libc`, `blake3` |
| `eyelid-daemon` | Central coordinator daemon runtime, OpenRC lifecycle management, CLI and TOML configuration, Linux privilege dropping, signal handling, and output formatting (`eyelidd`) | `Coordinator`, `DaemonConfig`, `OutputFormat`, `ConfigError`, `privileges::drop_privileges`, `privileges::drop_capabilities` | `libc`, `serde_json` |
| `eyelid-tui` | Terminal user interface dashboard (`eyelid-top`) for real-time telemetry monitoring | `LogSource`, `Model`, `Term`, `View`, `Tab` | `libc`, `serde_json` |
| `eyelid-log` | NDJSON log parser library and `eyelid-log` CLI: filter, summary, process timeline, point-in-time report | `reader::parse_line`, `filter::Filter`, `summary::SummaryBuilder`, `timeline::TimelineBuilder`, `report::ReportBuilder` | `libc`, `serde`, `serde_json` (plus workspace crate `eyelid-common`) |

Across the entire workspace, external dependencies are strictly confined to four trusted crates: `libc`, `serde`, `serde_json`, and `blake3`.

## 3. Runtime Process Model

The `eyelidd` daemon is managed under OpenRC using `supervise-daemon`. Its execution lifecycle transitions through distinct privilege phases:

1. **Root Initialization Phase (EUID 0):**
   - The daemon starts with root privileges to acquire privileged resources.
   - Opens the `AF_PACKET` DNS capture socket (needs `CAP_NET_RAW`), attaches its kernel filter and locks it with `SO_LOCK_FILTER`.
   - Calls `Taps::open`. If `/sys/fs/bpf/eyelid` holds a complete set pinned by the same build (section 3.1), it is adopted: the daemon opens the pinned ring buffer, counter and links and skips the rest of this list. Otherwise (nothing pinned, or a set that is incomplete or from another build, which is removed and reported in a `notice`) it loads a new set:
   - Reads kernel BTF from `/sys/kernel/btf/vmlinux` to determine dynamic field offsets within kernel structures (`task_struct`).
   - Creates the eBPF maps: `ringbuf` (8 MiB ring buffer), `drops` (events lost to a full ring buffer), `meta` (userspace only, section 3.1), `task_offsets`, `sk_pids` (socket-to-PID map), `listen_pids` (listening socket tracker), and `seed_pids` (pre-existing sockets).
   - Loads the eBPF tracepoint programs and attaches each through a BPF link on a tracepoint perf event (`BPF_LINK_CREATE`, `BPF_PERF_EVENT`, Linux 5.15+; older kernels fall back to `PERF_EVENT_IOC_SET_BPF`, which cannot be pinned):
     - `sched:sched_process_exec` (process start)
     - `sched:sched_process_exit` (process termination)
     - `sock:inet_sock_set_state` (TCP socket state transitions)
     - `fib:fib_table_lookup` and `fib6:fib6_table_lookup` (optional FIB routing lookups for UDP DNS (53) and DNS-over-QUIC (853) client attribution)
   - Seeds active sockets by scanning `/proc/net/tcp` and `/proc/net/tcp6`, mapping current socket inodes to existing system processes into `seed_pids`.
   - Pins the set (section 3.1), so it keeps recording after the daemon exits. Failing to pin is a warning: the taps then live only as long as the daemon.
   - Opens the log tap: a `fanotify` group with an inode mark on `[daemon] log_path` (best-effort; skipped with one `eyelidd: log tap disabled: <reason>` line when unavailable). Done here because `fanotify_init` needs `CAP_SYS_ADMIN`; the descriptor is used after the privilege drop.

2. **Privilege Dropping Phase:**
   - Once sockets are bound and BPF programs are attached, `privileges::drop_privileges` is invoked.
   - Clears supplementary groups with `libc::setgroups(0, NULL)`.
   - Permanently drops group and user credentials via `libc::setgid(target_gid)` and `libc::setuid(target_uid)`.
   - Sets the `PR_SET_NO_NEW_PRIVS` bit via `prctl` to prevent subsequent privilege escalation.
   - A separate process, the **exe helper**, is forked from `Coordinator::new` *before* this drop (while root and still single-threaded) and is the only thing that keeps privileges (see phase 3).

3. **Exe Helper Process (`exe_helper::spawn`, `eyelid_telemetry::helper`):**
   - Forked as a separate process, never a privileged thread: the DNS observer parses untrusted packets in the daemon's address space.
   - Closes every inherited descriptor except its socketpair end (so the pidfile `flock`, DNS socket and BPF fds cannot outlive the daemon), points stdin/stdout at `/dev/null`, sets `PR_SET_PDEATHSIG(SIGKILL)` and exits on socket EOF.
   - Drops to the daemon's `--user`/`--group` but keeps exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (`PR_SET_KEEPCAPS` + `capset`; bounding and ambient sets cleared; `NO_NEW_PRIVS`; non-dumpable so the same-uid daemon cannot ptrace it). It verifies `CapEff`/`CapPrm` from `/proc/self/status` before serving.
   - Protocol: fixed-layout request (`pid`, `comm`) and response (`status`, BLAKE3, path) over a `SOCK_SEQPACKET` socketpair. The helper opens `/proc/<pid>/exe`, checks the PID's comm still matches the exec event (guards PID reuse and a second exec), reads the path from the open descriptor and hashes that descriptor, so the digest belongs to the file that actually ran. This resolves relative execs, `/proc/self/exe` re-execs, memfd/fexecve, mode-0111 binaries and other mount namespaces.
   - `TapProcessor` resolution order: helper result, else hash by absolute non-pseudo path (the pre-helper behavior), else unresolved (never trusted). If the helper dies, times out (5 s) or breaks the protocol, the daemon logs once, emits a `notice` record and degrades to the path-hash fallback.

4. **Thread Architecture:**
   - **Main Coordinator Tick:** Periodically checks shutdown signals (`SIGINT`, `SIGTERM`), processes hot-reloads on `SIGHUP` (reloading the whitelist), evicts expired socket entries from `SocketTable` every 5 seconds, checks every 5 seconds that stdout still reaches its log file (`log_guard`, section 10.4), and writes a `heartbeat` line every `heartbeat_secs` seconds.
   - **DNS Observer (`dns-observer` thread):** `eyelid_dns::observer::run` reads the `AF_PACKET` capture socket (kernel-filtered to UDP port 53, filter locked), decodes each datagram (`packet::decode_udp`, `wire::*`), pairs responses with queries by `(client, server, transaction id)` and emits one `DnsEvent` per exchange. Unanswered queries are reported after `response_timeout_ms` (and at shutdown); the pending table is bounded (4096) and evicts oldest first. The `SocketTable` attributes the client port, and kernel packet drops are polled every 5 s and reported as a `notice`. The observer never sends a packet.
   - **BPF Tap Poller Thread (`taps-poller`):** Continuously drains events from the 8 MiB kernel ring buffer using `libc::poll` and `RingBuf::drain`, passes raw events through `decode_event`, and feeds them into `TapProcessor` for binary hashing, whitelist suppression, and socket table maintenance.
   - **Boot Snapshot (`taps-poller`, before its poll loop):** with BPF taps enabled, the tap thread first scans `/proc` and emits one `snapshot` `process_exec` per running user-space process that started before the taps attached (all of them for a freshly loaded set; section 3.1) through `TapProcessor`, then starts draining the ring buffer. The DNS observer thread blocks on a channel until the snapshot is out, so no live event precedes it. The `boot` line is written earlier, from the main thread, right after the privilege drop. A clean stop ends with a `shutdown` line after both threads have joined. See "Out-of-Band Boot and Shutdown Records".
   - **Log Tamper Tap (`log-tap` thread):** with `[daemon] log_path` set, the thread reads the `fanotify` descriptor opened during root initialization, polls it with a 200 ms timeout so shutdown stays prompt, and writes a `log_tamper` line for each event that is not the daemon's own (coalesced and rate-limited). It is joined before the `shutdown` line. See section 10.4, control 6, and "Out-of-Band Log Tamper Record".

### 3.1 Pinned Taps and Early Boot

The taps are kept in the BPF filesystem under `/sys/fs/bpf/eyelid` (`eyelid_bpf::PIN_DIR`): the `ringbuf` and `drops` maps, one `link_<tracepoint>` per attached program, and `meta`, pinned last so its presence marks a complete set. `meta` holds the ABI hash of the build that loaded the programs (FNV-1a over both BPF objects and the ring buffer size), the `CLOCK_BOOTTIME` time at which they attached, and the number of drops already reported. A pinned link keeps its program attached without any process; removing the pins detaches the programs once no process holds the links.

- **`eyelid-init`** (`init=/usr/local/sbin/eyelid-init`) runs as PID 1 right after the root filesystem is mounted. It mounts `proc`, `sysfs`, `tracefs` and the BPF filesystem (mode 0700) when absent (OpenRC's `sysfs` service later finds them mounted and skips them), forks a child that calls `Taps::pin_detached` and exits, waits for it for at most 10 s (killing it after that), and execs the real init (`eyelid_real_init` from the kernel command line, else `/sbin/init`, `/etc/init`, `/bin/init`, `/bin/sh`) with PID 1's arguments. Every failure is written to `/dev/kmsg` and the boot continues; the loader never runs in PID 1 itself, so a crash cannot take init down.
- **Adoption**: `eyelidd` drains the backlog the kernel buffered since the taps attached (records keep their `CLOCK_BOOTTIME` timestamps, converted with the current `REALTIME - BOOTTIME` offset, so the wall clock set later by `hwclock`/NTP applies to them too). The boot snapshot is limited to processes that started before the attach time, with one clock tick of slack (section 3, phase 4); later ones are in the backlog.
- **Losses**: every program counts a failed `bpf_ringbuf_reserve` in `drops`. The tap thread reads it right after the first drain and then every 5 s, and emits `eBPF ring buffer was full: N events lost` for the part not yet reported, which it records in `meta`. On kernels before 6.5 the lookup is refused after the privilege drop; the daemon then warns once and stops checking.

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
        Tap["log-tap thread<br/>fanotify on the log inode"]
    end

    subgraph Storage [Telemetry Distribution]
        STDOUT[stdout: NDJSON / ANSI]
        LOGFILE[/var/log/eyelid/eyelidd.ndjson]
        TUI[eyelid-top Dashboard]
        LOGCLI[eyelid-log CLI<br/>filter / summary / timeline / report]
    end

    subgraph Network [DNS on the wire]
        Wire[Plaintext DNS datagrams<br/>queries and responses]
    end

    TP --> RB
    FIB --> MAPS
    RB --> Taps
    Taps --> Proc
    Snap -->|snapshot execs| Proc
    Proc --> Hash
    Proc --> WL
    Proc --> ST
    Proc --> DC
    Proc --> STDOUT

    Wire -->|copy of UDP port 53| Obs
    Obs -->|Lookup PID| ST
    Obs -->|Answers| DC
    Obs --> STDOUT

    STDOUT --> LOGFILE
    Tap -->|log_tamper| STDOUT
    LOGFILE -.->|close_write, attrib,<br/>move_self, delete_self| Tap
    LOGFILE -->|Tail / Read| TUI
    LOGFILE -->|Read / report| LOGCLI
```

## 5. Socket PID Attribution

Attributing ephemeral socket operations and DNS queries back to process identities requires multi-stage kernel and userspace correlation:

1. **Active Outbound Sockets (`sk_pids`):**
   When a process creates an outbound TCP connection, the kernel triggers `sock:inet_sock_set_state`. On `TCP_SYN_SENT`, the eBPF probe records the current process PID (`bpf_get_current_pid_tgid()`) keyed by the socket cookie (`bpf_get_socket_cookie()`) in the `sk_pids` BPF map.

2. **Accepted Inbound Sockets (`listen_pids`):**
   Listening sockets register their PID in `listen_pids` when entering `TCP_LISTEN`. When a child connection arrives and transitions from `TCP_SYN_RECV` to `TCP_ESTABLISHED`, the kernel probe propagates the listener's PID from `listen_pids` to the new socket cookie in `sk_pids`.

3. **Pre-existing Sockets (`seed_pids`):**
   At daemon startup, pre-existing connections cannot be observed retroactively by tracepoints. The daemon reads `/proc/net/tcp` and `/proc/net/tcp6` alongside `/proc/<pid>/fd/*` socket inodes, seeding known socket owners into `seed_pids`.

4. **UDP DNS Client Attribution (FIB Tracepoints):**
   Unlike TCP, UDP is connectionless. When an application sends a UDP datagram to port 53 (DNS) or port 853 (DNS over QUIC), `fib:fib_table_lookup` and `fib6:fib6_table_lookup` tracepoints intercept the kernel routing lookup. The event carries the calling PID and the socket's source port. `TapProcessor` records the source port in the `SocketTable`, suppresses the raw event (it is bookkeeping, not a connection) and, for port 853, derives an `encrypted_dns` record.

5. **Userspace `SocketTable`:**
   Userspace maintains an in-memory `SocketTable` indexed by `(protocol, port)` and `pid`. When the observer finishes a query/response exchange, it looks up the client's source port to attribute the exchange to a PID and process command name (`comm`). The lookup happens when the response arrives (or the query times out), which gives the tap thread time to publish the routing event. If no active entry exists, the event carries no PID.

6. **Encrypted DNS Detection (`TapProcessor`):**
   ESTABLISHED TCP events and UDP/853 routing events are classified by `eyelid_telemetry::encrypted_dns::classify`: port 853 is DoT (TCP) or DoQ (UDP); port 443 to a built-in list of public DoH resolvers, matched by address or by the hostname the address was resolved from (`DomainCache`), is DoH. Detections are queued in the processor (`take_derived`) and emitted right after the event that caused them; the same `(pid, protocol, address, port)` is reported at most once per 30 s.

## 6. Event Schema

### TelemetryRecord Root Container

All streaming events serialize into a unified NDJSON structure:

```json
{"event_type": "<type>", "data": { ... }}
```

The supported `event_type` variants are:

- `process_exec`: Emitted on binary execution (`sched:sched_process_exec`).
  ```json
  {
    "event_type": "process_exec",
    "data": {
      "timestamp_ns": 1700000000000000000,
      "pid": 1234,
      "ppid": 1000,
      "comm": "curl",
      "filename": "/usr/bin/curl",
      "exe_hash": "a1b2c3d4e5f6... (64 hex lowercase)",
      "exe_path": "/opt/app/bin/curl (optional: resolved absolute path, present only when it differs from filename)",
      "uid": 1000,
      "gid": 1000
    }
  }
  ```
  `"snapshot": true` appears only on records synthesized at daemon start for processes that were already running (see "Boot and Shutdown Records"); there `timestamp_ns` is the process start time. Live execs never carry the key.
- `process_exit`: Emitted on process termination (`sched:sched_process_exit`).
  ```json
  {
    "event_type": "process_exit",
    "data": {
      "timestamp_ns": 1700000000500000000,
      "pid": 1234,
      "exit_code": 0,
      "duration_ms": 500
    }
  }
  ```
- `socket_state`: Emitted on TCP state transitions (`sock:inet_sock_set_state`).
  ```json
  {
    "event_type": "socket_state",
    "data": {
      "timestamp_ns": 1700000000100000000,
      "pid": 1234,
      "protocol": 6,
      "family": 2,
      "old_state": 2,
      "new_state": 1,
      "saddr": "192.168.1.50",
      "sport": 54321,
      "daddr": "93.184.216.34",
      "dport": 443
    }
  }
  ```
- `dns_query`: One observed plaintext DNS exchange (query paired with its response).
  ```json
  {
    "event_type": "dns_query",
    "data": {
      "timestamp_ns": 1700000000050000000,
      "client_pid": 1234,
      "client_comm": "curl",
      "client_addr": "127.0.0.1:54321",
      "server_addr": "192.168.1.1:53",
      "domain": "example.com",
      "qtype": 1,
      "action": "observed",
      (action is "observed" or "malformed"; "listed" in logs from older versions reads as "observed")
      "rcode": 0,
      (rcode is the DNS response code; absent when no response arrived within response_timeout_ms)
      "latency_us": 12000,
      "answers": ["93.184.216.34"]
    }
  }
  ```
  `timestamp_ns` is when the query was seen. `client_pid`/`client_comm` come from the eBPF taps and are absent without them (`--no-bpf`) or when the socket was not seen.
- `encrypted_dns`: A connection that looks like encrypted DNS (see README "Encrypted DNS"). The payload is not readable, so only the endpoint and the reason are recorded.
  ```json
  {
    "event_type": "encrypted_dns",
    "data": {
      "timestamp_ns": 1700000000060000000,
      "pid": 1234,
      "comm": "stubby",
      "kind": "dot",
      "protocol": 6,
      "daddr": "9.9.9.9",
      "dport": 853,
      "basis": "port",
      "remote_domain": "dns.quad9.net (optional: name the address was resolved from)"
    }
  }
  ```
  `kind` is `dot`, `doq` or `doh`; `basis` is `port`, `known_address` or `known_hostname`.

### Out-of-Band Reload Record

Dynamic reloads triggered by `SIGHUP` emit an unnested reload confirmation record:

```json
{
  "event_type": "reload",
  "target": "whitelist",
  "status": "success",
  "rules": 12,
  "path": "/etc/eyelid/whitelist.txt",
  "elapsed_ms": 3
}
```

In interactive ANSI mode, this displays as:
`[RELOAD]   Whitelist reloaded: 12 rules from '/etc/eyelid/whitelist.txt' (3ms)`.

### Out-of-Band Notice Record

Operator-visible warnings from the daemon (the exe helper was lost, events lost to a full eBPF ring buffer, pinned taps discarded) are emitted as an unnested record. `eyelid-top` turns the header red and shows the message until restart.

```json
{"event_type": "notice", "level": "warning", "message": "exe helper lost: falling back to path-based hashing; relative and fd-based execs are now unresolved"}
```

In ANSI mode this prints as `[WARN]     <message>`, and the daemon also writes `Warning: <message>` to stderr.

### Out-of-Band Boot and Shutdown Records

`eyelidd` brackets each run in the NDJSON stream. Both lines are unnested like `notice` and `reload`, and `eyelid-top` ignores them (they are not counted as skipped).

```json
{"event_type":"boot","timestamp_ns":1795107000123456789,"boot_id":"0f1e2d3c-aaaa-bbbb-cccc-1234567890ab","boot_time_ns":1794000000000000000,"daemon_pid":4242,"version":"0.1.0","bpf":true,"observe":true}
{"event_type":"shutdown","timestamp_ns":1795107999000000000,"boot_id":"0f1e2d3c-aaaa-bbbb-cccc-1234567890ab"}
```

- `boot` is the first stream line, written at the start of `Coordinator::run` after the privilege drop and before any tap or observer thread emits. `boot_time_ns` is the epoch time of system boot (`CLOCK_REALTIME - CLOCK_BOOTTIME`, `eyelid_bpf::realtime_boot_offset_ns`); `boot_id` is `/proc/sys/kernel/random/boot_id`, trimmed. Each of the two fields is omitted, not an error, when it cannot be read. `bpf` / `observe` say which collectors this run has.
- `shutdown` is the last line of a clean stop (`SIGINT`/`SIGTERM`), written after the observer and tap threads have drained. It is absent after a crash, a `SIGKILL` or a tap-thread failure, so a `boot` with no `shutdown` before the next `boot` marks an unclean end.
- `boot` is written once per daemon start. Rotation restarts the daemon (`init/logrotate/eyelidd`, section 10.4 control 3), so each rotated file normally ends with `shutdown` and the next starts with `boot`, the snapshot, and the events the pinned taps recorded while the daemon was restarting (timestamped before the `boot` line). A file that was truncated or edited, or one rotated with an older `copytruncate` configuration, may lack a `boot` line; `eyelid-log` then falls back to its pid-drop boot heuristic, and reading the rotated files in order (`zcat … | eyelid-log … -`) keeps the markers.
- In ANSI mode they print as `[BOOT]` / `[SHUTDOWN]` one-liners.

### Out-of-Band Heartbeat Record

In NDJSON mode `eyelidd` writes a liveness line every `[daemon] heartbeat_secs` seconds (default 60; `0` disables). It is unnested like `boot` and `shutdown`; `eyelid-top` ignores it and ANSI mode prints nothing for it.

```json
{"event_type":"heartbeat","timestamp_ns":1795107060123456789,"boot_id":"0f1e2d3c-aaaa-bbbb-cccc-1234567890ab","seq":1}
```

- `seq` starts at 1 for each daemon run (each `boot` line) and increases by exactly 1 per heartbeat. The first heartbeat is written one interval after the `boot` line, not at start. `boot_id` is omitted when it cannot be read.
- `eyelid-log` uses the line to find where the log has holes: heartbeats more than 2.5 intervals apart inside one run are a coverage gap, a `seq` that is not previous+1 is a jump (missing heartbeats) or a reset (file truncated or replaced, or a restart without a `boot` line). See section 10.4.

**Boot-time snapshot.** Only with BPF taps enabled, right after the `boot` line and before live events, the daemon scans `/proc` once and emits one `process_exec` per already-running user-space process, in ascending pid order, with `"snapshot":true`. Fields come from `/proc/<pid>/stat` (`comm`, `ppid`, start time) and `status` (`uid`, `gid`); `filename` is the `/proc/<pid>/exe` link target, or, when that is unreadable after the privilege drop, a bracketed placeholder `[comm]` with `/` replaced by `_` (`comm` is process-controlled, so the fallback must never look like a path the processor would hash or whitelist). `timestamp_ns` is the process start time (`starttime` ticks / `CLK_TCK` + `boot_time_ns`), or the `boot` line's timestamp when that cannot be computed or lies in the future. Kernel threads and zombies are skipped; a process that vanishes mid-scan is skipped silently. The scan runs in the tap thread before it starts polling, and the DNS observer waits for it to finish, so no live event precedes the snapshot. Snapshot records pass through the `TapProcessor` exactly like live execs, so the exe helper adds `exe_hash` / `exe_path` and whitelist suppression applies. The count is not in the `boot` line (count the records). A process that execs between tap attachment and the scan can appear both as a snapshot and as a live exec. `eyelid-top` adds snapshot execs to its process table but not to its exec counter, event rate or feed.

### Out-of-Band Log Tamper Record

In NDJSON mode the `log-tap` thread writes one line per reported tamper event (section 10.4, control 6). It is unnested like `boot` and `heartbeat`. `eyelid-top` turns its header red with `log tamper: <ops joined by ,> by pid <pid> (<comm or ?>)`; ANSI mode prints `[TAMPER] pid <n> <comm>: <ops>` (control characters in `comm` replaced by `?`) and the daemon also writes `Warning: log tamper: ...` to stderr.

```json
{"event_type":"log_tamper","timestamp_ns":1795107300123456789,"pid":812,"comm":"chattr","ops":["attrib"],"path":"/var/log/eyelid/eyelidd.ndjson"}
{"event_type":"log_tamper","timestamp_ns":1795107300223456789,"pid":0,"ops":["overflow"],"path":"/var/log/eyelid/eyelidd.ndjson"}
```

- `ops` is a non-empty array of the operations that applied to one `fanotify` event (one event may carry several mask bits): `close_write` (a process other than the daemon closed the log after writing to it), `attrib` (attributes changed, e.g. `chattr`), `move_self` (renamed) and `delete_self` (unlinked), always in that order. `overflow` stands alone: the kernel event queue overflowed, `pid` is 0, `comm` is omitted and events were lost.
- `comm` comes from `/proc/<pid>/comm`; it is omitted when unreadable or the process already exited. It is process-controlled: it is capped at 64 bytes, decoded lossily and written as an escaped JSON string, so a hostile name cannot break the line.
- `path` is the configured `[daemon] log_path`.
- Legitimate rotation produces these too (`logrotate` renames the file and runs `chattr`, `comm` `logrotate` / `chattr`); the reader shows `comm` and pid so a human can tell.

## 7. Configuration

Configurations are loaded from `/etc/eyelid/eyelid.toml` and can be overridden by command-line arguments.

| Section | Key | Type | Default | CLI Flag | Description |
|---|---|---|---|---|---|
| `[daemon]` | `format` | string | `"ndjson"` (or auto TTY) | `--format <ansi\|ndjson>` | Telemetry output format |
| `[daemon]` | `pidfile` | string | `None` | `-p, --pidfile <PATH>` | Path to acquire process lock file |
| `[daemon]` | `user` | string | `None` (`"eyelid"` in service) | `--user <NAME\|UID>` | Unprivileged user for privilege dropping (a name wins; a number is used as a UID only if no such name exists) |
| `[daemon]` | `group` | string | `None` (`"eyelid"` in service) | `--group <NAME\|GID>` | Unprivileged group for privilege dropping (same rule as `user`) |
| `[daemon]` | `foreground` | bool | `true` | `-f, --foreground` | Keep daemon running in foreground |
| `[daemon]` | `heartbeat_secs` | integer (u64) | `60` | N/A | Seconds between `heartbeat` stream lines; `0` disables them (NDJSON only); at most `86400` (larger values are rejected) |
| `[daemon]` | `log_path` | string | `None` (`"/var/log/eyelid/eyelidd.ndjson"` in the template) | N/A | Where stdout is expected to be logged. Used to detect that fd 1 no longer refers to the file at this path (orphaned-output check, section 10.4) and as the inode the log tamper tap marks with `fanotify` (control 6, resolved by `fanotify_mark` at startup); the daemon never opens it for reading or writing. Without it the tap is disabled |
| `[dns]` | `observe` | bool | `true` | `--no-observe` (sets to `false`) | Passively observe plaintext DNS (needs `CAP_NET_RAW` or root) |
| `[dns]` | `response_timeout_ms` | integer (u64) | `5000` | N/A | How long a query waits for its response before it is logged unanswered (> 0) |
| `[telemetry]` | `hash_cache_capacity` | integer (usize) | `4096` | N/A | Max entries in BLAKE3 `(dev, inode, mtime)` cache |
| `[telemetry]` | `stale_socket_timeout_secs` | integer (u64) | `120` | N/A | Stale socket tracking eviction threshold |
| `[telemetry]` | `whitelist` | string | `None` | `-w, --whitelist <PATH>` | Trusted executable hash whitelist path |
| `[telemetry]` | `bpf` | bool | `true` | `--no-bpf` (sets to `false`) | Load eBPF kernel probes (requires root) |

Additional CLI flags:
- `--check-caps`: Inspects and prints process capabilities, then exits.
- `--hash <PATH>`: Computes and prints BLAKE3 hashes for specified paths formatted for `whitelist.txt`, then exits.
- `-c, --config <PATH>`: Path to configuration file.
- `-h, --help`: Displays CLI usage and exits.
- `-V, --version`: Displays version information and exits.

## 8. Installed Artifacts

The system installer (`scripts/install.sh`) installs and configures the following files and directories:

| Path | Mode | Owner:Group | Description |
|---|---|---|---|
| `/usr/local/bin/eyelidd` | `0755` | `root:root` | Main daemon binary |
| `/usr/local/bin/eyelid-top` | `0755` | `root:root` | Terminal dashboard binary |
| `/usr/local/bin/eyelid-log` | `0755` | `root:root` | Log parser CLI |
| `/etc/init.d/eyelidd` | `0755` | `root:root` | OpenRC service runscript (`supervise-daemon`) |
| `/etc/conf.d/eyelidd` | `0644` | `root:root` | OpenRC daemon environment configuration |
| `/etc/eyelid/eyelid.toml` | `0644` | `root:root` | Production daemon configuration file |
| `/etc/eyelid/whitelist.txt` | `0644` | `root:root` | Initial trusted binary checksum whitelist |
| `/etc/logrotate.d/eyelidd` | `0644` | `root:root` | Log rotation: NDJSON log rotated by daemon restart with `chattr -a`/`+a` around it; `eyelidd.err` by `copytruncate` |
| `/var/log/eyelid/` | `0750` | `eyelid:eyelid` | Telemetry log directory |
| `/var/log/eyelid/eyelidd.ndjson` | `0640` | `eyelid:eyelid` | Streaming NDJSON telemetry output; append-only (`chattr +a`, set by the init script unless `EYELID_APPEND_ONLY=no`) |
| `/var/log/eyelid/eyelidd.err` | `0640` | `eyelid:eyelid` | Daemon standard error and diagnostic log |
| `/run/eyelidd/` | `0755` | `eyelid:eyelid` | Runtime PID file directory |

System user and group:
- Group: `eyelid` (system group).
- User: `eyelid` (system account, primary group `eyelid`, shell `/sbin/nologin`, home `/var/empty`).
- Viewers: Users granted access to read `/var/log/eyelid/eyelidd.ndjson` via `eyelid-top` are added to the `eyelid` group.

## 9. Design Constraints

1. **Custom Hand-Rolled ELF64/BTF Loader:**
   `eyelid-bpf` avoids heavyweight dependencies like libbpf or Aya. It implements an in-crate ELF64 parser capable of resolving relocation type 1 (`R_BPF_64_64`) against BPF map file descriptors. The kernel programs use Clang CO-RE, and kernel field offsets are resolved dynamically from `/sys/kernel/btf/vmlinux` using an in-crate BTF parser. The loader deliberately disallows BPF-to-BPF calls, global variables, and non-map relocations.

2. **Zero Async Runtime:**
   To guarantee minimal memory footprint, zero runtime initialization latency, and deterministic execution, Eyelid contains no async runtime (no `tokio` or `async-std`). Sockets are operated in synchronous blocking or polled mode using standard library threads and POSIX `libc::poll`.

3. **Minimal Dependencies:**
   The workspace relies exclusively on four external crates: `libc` (POSIX bindings), `serde` and `serde_json` (event serialization), and `blake3` (cryptographic hashing). All DNS wire parsing and response formatting conform strictly to RFC 1035 without third-party DNS crates.

4. **Bounded In-Memory Tables:**
   To operate reliably on constrained or long-running systems without risk of memory leaks or resource exhaustion, all data structures are strictly bounded:
   - Kernel eBPF ring buffer: fixed at 8 MiB (`RINGBUF_BYTES`).
   - Process binary hash cache: bounded by `hash_cache_capacity` (default 4,096 entries).
   - Domain cache: bounded at 16,384 entries.
   - Live process tracker: bounded at 65,536 entries.
   - Whitelist trusted PIDs: bounded at 16,384 entries.
   - TUI line buffer: capped at 1 MiB (`MAX_LINE_BYTES`), with table rows bounded per view.
5. **Offline Tools Are Not Bounded:**
   The bounds above describe the daemon. `eyelid-log` is an offline, single-pass reader: it streams the log line by line, but `report` keeps a compact index entry per process lifetime (about 590k entries, tens of MB, for a 415 MB log), and `summary` keeps counters whose size follows the number of distinct keys. Memory grows with the log, not with a configured cap.

## 10. Log Integrity and Threat Model

Status: controls 1, 2, 3, 4 and 6 are implemented; 5 (rendering safety) remains a proposal. Nothing here has been verified against a real root run of the installed service (append-only flag, logrotate restart, fanotify tap).

### 10.1 Assets and trust boundaries

- **Asset:** the NDJSON log is the only durable record of what ran and who connected where. `eyelid-top` and `eyelid-log` treat it as ground truth.
- **Writer path (as built):** `eyelidd` writes records to stdout. `supervise-daemon` opens `/var/log/eyelid/eyelidd.ndjson` (`output_log` in `init/openrc/eyelidd.initd`) as root and hands the descriptor to the daemon. The daemon, running as `eyelid` after the privilege drop, never opens the path; it learns it only from the optional `[daemon] log_path`, which it uses to compare identities (control 1).
- **Readers:** members of group `eyelid` (mode `0640`, directory `0750`). Readers are trusted not to write: they cannot, but nothing detects it if root does.
- **Rotation:** by daemon restart, not `copytruncate`. `logrotate` runs as root with `create`, clears `chattr -a` before, restarts `eyelidd` and sets `chattr +a` on the rotated file after (control 3), so each file is a sequence of complete daemon runs. `eyelidd.err` still uses `copytruncate`.

### 10.2 Observed incident

On 2026-11-19 the live log ends at 19:10:04Z with a `vim` exec by uid 0, and the next daemon start is logged at 2026-11-20T04:01:40Z, a gap of about 9 hours with the daemon apparently running. The file was edited by hand as root. The mechanism is unproven. [INFERENCE] An editor that saves by rename-and-rewrite would leave the supervisor's descriptor pointing at an unlinked inode, so later records are written to a file that no longer has a name and disappear when the service restarts. Root bypasses file permissions, so no mode or ownership setting would have prevented this.

### 10.3 Threats

| Threat | Actor | Effect | Currently detected |
|---|---|---|---|
| Replace or rename the log file | root, or an operator editing it | Daemon keeps writing to an unlinked inode; records lost silently | Yes: orphaned-output notice (control 1); heartbeat `seq` reset or gap in the reader (controls 2, 4) |
| Truncate or edit records in place | root | History rewritten | Partly: truncation shows as a `seq` reset or coverage gap (controls 2, 4); in-place edits that keep the line count and `seq` are not detected |
| Delete the file | root | Same as replace | Yes: orphaned-output notice (control 1) |
| Close after writing, `chattr`, rename or unlink the log | root, or an operator | Edit or replace the file; under `+a` only after clearing the flag | Yes, when the event reaches the inode: `log_tamper` names pid and `comm` (control 6). Failed attempts under `+a` are not seen |
| Stop or kill the daemon | root | Coverage gap | Partly: a `boot` without a preceding `shutdown` marks an unclean end; missing heartbeats show the gap (control 2, 4). Process and socket events of the downtime are still recorded by the pinned taps and drained at the next start (section 3.1); DNS observation has no such buffer. Removing the pins as well detaches the taps; the next start then loads a new set (nothing pinned is indistinguishable from a first start) |
| Compromised daemon | the `eyelid` user (daemon running as `eyelid`, owns the log file) | Can rewrite its own log, or stop heartbeating and resume | No. Out of scope for local controls: the process that writes the log is the one being trusted |
| Poison fields (`comm`, future exec args) | any local process | Terminal escape injection, misleading joins, log bloat | Partly: `comm` is length-bounded by the kernel; rendering is not escaped |

Out of scope: an attacker who controls root and wants to hide completely. They can stop the daemon, and local controls cannot prove otherwise. The goal here is tamper-evidence and loud failure for accidents and casual tampering, not prevention. Prevention needs shipping the stream off-host.

### 10.4 Controls

1. **Orphaned-output check (implemented, `eyelid-daemon/src/log_guard.rs`):** the main tick runs it once after the `boot` line and then every 5 seconds, and only when fd 1 is a regular file (it is skipped for a tty or pipe). It reports a problem when `fstat(1)` shows `st_nlink == 0` or `/proc/self/fd/1` reads with a ` (deleted)` suffix, or, when `[daemon] log_path` is configured, when `stat(log_path)` fails with `ENOENT` or its `(dev, ino)` differs from `fstat(1)`. Other `stat` errors (for example permission denied) give no verdict. The unprivileged daemon needs no new capabilities, and it never opens `log_path`; it only compares. On the healthy-to-broken transition it emits one `notice` (stderr `Warning: ...` plus a stream line, so `eyelid-top` turns red) naming the failed check and saying that records go to a file that is no longer the log. When `log_path` matches fd 1 again it emits one notice that the output recovered. No notice repeats while the state is unchanged. After the file was unlinked or replaced the notice itself lands in the orphaned file, so the stderr line is what a supervisor log shows.
2. **Heartbeat records (implemented):** `eyelidd` writes a `heartbeat` out-of-band line every `[daemon] heartbeat_secs` seconds (default 60, `0` disables, NDJSON only) with a `seq` that starts at 1 for each daemon run and grows by exactly 1, and the `boot_id`. Scheduling uses the monotonic clock, and the first heartbeat comes one interval after the `boot` line. A reader treats missing heartbeats while a `boot` is open as a coverage gap, and a `seq` jump or reset inside one daemon run as deletion or truncation (control 4). Cost: one small line per interval (about 1,440 a day at the default).
3. **Append-only flag (implemented, `init/openrc/eyelidd.initd`, `init/logrotate/eyelidd`):** `start_pre` runs `chattr +a` on `/var/log/eyelid/eyelidd.ndjson` (knob `EYELID_APPEND_ONLY` in `/etc/conf.d/eyelidd`, default `yes`; `no` clears the flag again). `supervise-daemon` opens the log with `O_APPEND`, which an append-only file requires. Rotation is by daemon restart: `logrotate` runs as root with `create`, `prerotate` runs `chattr -a` on the live file and the previous rotation, `postrotate` runs `rc-service eyelidd restart` and then `chattr +a` on the rotated file. Every log file therefore ends with the old run's `shutdown` and starts with `boot` and the snapshot lines of the new run. `copytruncate` is kept only for `eyelidd.err`, which is not append-only. Root can still clear the flag, so this turns a silent accident into a deliberate step and the tap (control 6) names who did it. At startup the daemon also checks fd 1: if the file has the append-only flag (`FS_IOC_GETFLAGS`) but the descriptor lacks `O_APPEND` (`fcntl(F_GETFL)`), it prints `eyelidd: error: log is append-only but stdout was not opened with O_APPEND; writes will fail` to stderr. It cannot fix that and does not exit. Status: [INFERENCE] the scripts and the flag handling have not been exercised against a real root-run install with logrotate.
4. **Reader-side gap report (implemented):** `eyelid-log summary` has a *Coverage gaps* section and `report` notes a log coverage gap at T. Within one daemon run (a `boot` line to the next `boot`/`shutdown`), heartbeats are expected about one interval apart. The interval is the median delta of the run's heartbeats when there are at least 3, else 60 s. A delta (or boot-to-first-heartbeat delta) greater than 2.5x the interval is a coverage gap. A `seq` that is not previous+1 is a *seq jump* (`seq > prev+1`: heartbeats, and so possibly records, are missing) or a *seq reset* (`seq <= prev`: the file was truncated or replaced, or the daemon restarted without a `boot` line). Heartbeats before any `boot` line form an implicit run. `report` already notes `daemon not running at T`; this extends it to gaps where the daemon was up but the log was not.
5. **Rendering safety:** escape control characters in `format_plain`/`format_ansi` so process-controlled strings cannot inject escape sequences into a terminal. Prerequisite for logging exec arguments.
6. **Log tamper tap (implemented, `eyelid-daemon/src/log_tap.rs`):** `Coordinator::new` opens a `fanotify` group (class `NOTIF`, `FAN_REPORT_FID`, close-on-exec, non-blocking) and marks the inode of `[daemon] log_path` for `FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_MOVE_SELF | FAN_DELETE_SELF`. This happens while still root (`fanotify_init` is documented to need `CAP_SYS_ADMIN`) and the descriptor survives the privilege drop like the BPF and packet descriptors; a `log-tap` thread reads it after the drop and stops on the shared shutdown flag. `FAN_MODIFY` is deliberately not subscribed: the daemon's own writes would fire on every record. For each event the daemon's own pid is skipped; the rest become a `log_tamper` stream line (section 6) with the acting pid, its `comm` from `/proc/<pid>/comm` (best effort, capped at 64 bytes, kept as an escaped JSON string) and the operation names, plus a stderr `Warning: log tamper: ...`. A queue overflow becomes `ops:["overflow"]` with pid 0: events were lost. The same `(pid, ops)` within 1 s is reported once, and at most 20 lines are written per second; the excess is dropped and counted in a stderr line at shutdown. The tap is best-effort: with `log_path` unset, an unprivileged start where the kernel refuses, a log that does not exist yet, or a kernel or filesystem without support, the daemon starts anyway and prints one `eyelidd: log tap disabled: <reason>` line. Legitimate rotation also fires it (`logrotate` renames the file and runs `chattr`), so the reader shows `comm` and pid and a human decides. What it cannot see: attempts that fail under `chattr +a` (a refused write, rename or unlink never reaches the inode), writes made through a descriptor that stays open (`close_write` comes only when it closes), and anything root does after clearing the flag and killing the daemon (the tap dies with it). Status: unit-tested for the parser, mask mapping, coalescing and line format; an integration test against a real `fanotify` group passed as a non-root user on one kernel (6.18) but nothing has been verified end to end under a real root start with `chattr +a` and `logrotate`. [INFERENCE] The behavior of a long-running tap across a real rotation (the rotated file's inode keeps its mark, the new file after the restart gets a new one) follows from how inode marks work and is not observed.

### 10.5 Open questions

- Should the daemon open the log itself (so it knows the path and can reopen after rotation) instead of relying on `supervise-daemon` redirection? That would remove the restart-per-rotation scheme and the dependence on how the supervisor opens the file (the append-mode check at startup exists because the daemon cannot verify that), but it needs the file opened before the privilege drop and a reopen signal. Still open.
- Heartbeat interval versus log growth: at 30 s that is about 2,900 small lines a day.
- Is tamper-evidence enough, or is off-host shipping (syslog, a network sink) in scope for the project?

## 11. Known Limitations

- **Linear eviction scans.** Bounded caches (`Blake3Hasher` inode cache, 4,096 entries; `DomainCache`, 16,384; the `eyelid-top` model) find the oldest entry with a `min_by_key` scan once at capacity. Accepted: the hasher scan runs only on a miss that already hashes a file. Revisit with a measurement if a cap is raised substantially (an LRU queue, or batch-evicting the oldest quarter as `TapProcessor` does).
- **`SocketTable` keys by port alone.** `by_endpoint` is `HashMap<(protocol, port), SocketEntry>`, so an IPv4 and an IPv6 socket of the same protocol on the same port overwrite each other and one loses attribution. Rare with ephemeral ports; the fix is keying by address family too.
- **Short-lived DNS clients.** A client such as `dig` can exit, and its `ProcessExit` remove the `SocketTable` entry, before a parked DNS event's attribution retry runs, so the exchange is logged without a PID. The 250 ms grace covers a socket learned late, not one removed early; a fix would keep removed UDP entries for a short tombstone period.
