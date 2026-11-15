# Eyelid Architecture

## 1. Overview

Eyelid is a lightweight, high-performance Linux system telemetry and DNS filtering suite composed of two primary binaries: `eyelidd` and `eyelid-top`. The daemon `eyelidd` combines kernel-level process and socket tracing via eBPF with an embedded zero-dependency UDP DNS proxy and policy enforcement engine. Socket lifecycle events and DNS queries are correlated in real time to attribute network traffic to specific process identities and cryptographic binary hashes. The companion tool `eyelid-top` provides an interactive terminal dashboard that ingests the streaming telemetry for live process, connection, and DNS inspection.

## 2. Crate Map

### Dependency Graph

```mermaid
graph TD
    daemon[eyelid-daemon] --> bpf[eyelid-bpf]
    daemon --> telemetry[eyelid-telemetry]
    daemon --> dns[eyelid-dns]
    daemon --> common[eyelid-common]
    telemetry --> dns
    telemetry --> common
    bpf --> common
    dns --> common
    tui[eyelid-tui] --> common
```

### Workspace Crates

| Crate | Responsibility | Key Public Types / Functions | External Dependencies |
|---|---|---|---|
| `eyelid-common` | Shared event schemas, protocol constants, time, and hex encoding helpers | `ProcessEvent`, `ProcessExitEvent`, `SocketEvent`, `DnsEvent`, `TelemetryRecord`, `EventType`, `DnsAction`, `proto::*`, `util::*` | `serde` (`serde_json` for dev/tests) |
| `eyelid-dns` | Embedded RFC 1035 UDP DNS proxy, blocklist engine, packet parsing/assembly, and query PID resolver hooks | `DnsProxy`, `DnsProxyConfig`, `Blocklist`, `PidResolver`, `wire::*`, `DEFAULT_UPSTREAM_TIMEOUT_MS` | None (only `eyelid-common`) |
| `eyelid-bpf` | Custom ELF64/BTF loader, tracepoint attachers via perf event ioctls, kernel ringbuf consumer, and event decoder | `Taps`, `TapsConfig`, `RingBuf`, `decode_event`, `RawBpfEvent` | `libc` |
| `eyelid-telemetry` | Process binary BLAKE3 hashing with inode cache, concurrent socket tracking table, domain cache, whitelist filtering, and event processor | `Blake3Hasher`, `DEFAULT_HASH_CACHE_CAPACITY`, `SocketTable`, `DomainCache`, `DEFAULT_DOMAIN_CACHE_CAPACITY`, `Whitelist`, `TapProcessor` | `libc`, `blake3` |
| `eyelid-daemon` | Central coordinator daemon runtime, OpenRC lifecycle management, CLI and TOML configuration, Linux privilege dropping, signal handling, and output formatting (`eyelidd`) | `Coordinator`, `DaemonConfig`, `OutputFormat`, `ConfigError`, `privileges::drop_privileges`, `privileges::is_privileged_port` | `libc`, `serde_json` |
| `eyelid-tui` | Terminal user interface dashboard (`eyelid-top`) for real-time telemetry monitoring | `LogSource`, `Model`, `Term`, `View`, `Tab` | `libc`, `serde_json` |

Across the entire workspace, external dependencies are strictly confined to four trusted crates: `libc`, `serde`, `serde_json`, and `blake3`.

## 3. Runtime Process Model

The `eyelidd` daemon is managed under OpenRC using `supervise-daemon`. Its execution lifecycle transitions through distinct privilege phases:

1. **Root Initialization Phase (EUID 0):**
   - The daemon starts with root privileges to acquire privileged resources.
   - Binds the UDP listener socket on port 53 (or configured address).
   - Instantiates `Taps::load`, which reads kernel BTF from `/sys/kernel/btf/vmlinux` to determine dynamic field offsets within kernel structures (`task_struct`, `sock`).
   - Creates the five eBPF maps: `ringbuf` (8 MiB ring buffer), `task_offsets`, `sk_pids` (socket-to-PID map), `listen_pids` (listening socket tracker), and `seed_pids` (pre-existing sockets).
   - Loads and attaches eBPF tracepoint programs via perf event file descriptors (`PERF_EVENT_IOC_SET_BPF`):
     - `sched:sched_process_exec` (process start)
     - `sched:sched_process_exit` (process termination)
     - `sock:inet_sock_set_state` (TCP socket state transitions)
     - `fib:fib_table_lookup` and `fib6:fib6_table_lookup` (optional FIB routing lookups for UDP DNS client attribution)
   - Seeds active sockets by scanning `/proc/net/tcp` and `/proc/net/tcp6`, mapping current socket inodes to existing system processes into `seed_pids`.

2. **Privilege Dropping Phase:**
   - Once sockets are bound and BPF programs are attached, `privileges::drop_privileges` is invoked.
   - Clears supplementary groups with `libc::setgroups(0, NULL)`.
   - Permanently drops group and user credentials via `libc::setgid(target_gid)` and `libc::setuid(target_uid)`.
   - Sets the `PR_SET_NO_NEW_PRIVS` bit via `prctl` to prevent subsequent privilege escalation.
   - A separate process, the **exe helper**, is forked from `Coordinator::new` *before* this drop (while root and still single-threaded) and is the only thing that keeps privileges (see phase 3).

3. **Exe Helper Process (`exe_helper::spawn`, `eyelid_telemetry::helper`):**
   - Forked as a separate process, never a privileged thread: the DNS proxy parses untrusted packets in the daemon's address space.
   - Closes every inherited descriptor except its socketpair end (so the pidfile `flock`, DNS socket and BPF fds cannot outlive the daemon), points stdin/stdout at `/dev/null`, sets `PR_SET_PDEATHSIG(SIGKILL)` and exits on socket EOF.
   - Drops to the daemon's `--user`/`--group` but keeps exactly `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` (`PR_SET_KEEPCAPS` + `capset`; bounding and ambient sets cleared; `NO_NEW_PRIVS`; non-dumpable so the same-uid daemon cannot ptrace it). It verifies `CapEff`/`CapPrm` from `/proc/self/status` before serving.
   - Protocol: fixed-layout request (`pid`, `comm`) and response (`status`, BLAKE3, path) over a `SOCK_SEQPACKET` socketpair. The helper opens `/proc/<pid>/exe`, checks the PID's comm still matches the exec event (guards PID reuse and a second exec), reads the path from the open descriptor and hashes that descriptor, so the digest belongs to the file that actually ran. This resolves relative execs, `/proc/self/exe` re-execs, memfd/fexecve, mode-0111 binaries and other mount namespaces.
   - `TapProcessor` resolution order: helper result, else hash by absolute non-pseudo path (the pre-helper behavior), else unresolved (never trusted). If the helper dies, times out (5 s) or breaks the protocol, the daemon logs once, emits a `notice` record and degrades to the path-hash fallback.

4. **Resolver Guard Process (`resolv_guard::spawn`, opt-in `--guard-resolver`):**
   - Needs a root start and the DNS listener on port 53 (`resolv.conf` cannot name a port). Forked from `Coordinator::new` while root and single-threaded, like the exe helper, because rewriting a root-owned file needs privilege the daemon gives up.
   - Stays uid 0 so it owns the files it replaces, but drops every capability (bounding, effective, permitted, inheritable, ambient), sets `NO_NEW_PRIVS` and is non-dumpable; it verifies `CapEff`/`CapPrm` are zero before serving.
   - Policy is strict: the file names exactly one nameserver, the daemon's listener. `search`, `domain`, `options` and comments are kept. Nameservers another program wrote are reported in a `resolver_change` record and remembered, not lost: each replaced line is also kept in the file as a comment, `# eyelid-replaced <generation>: nameserver <addr>` (newest generation first, at most 16, no new generation when it would repeat the latest). If the guard crashes and loses its memory, the next guard reads the newest generation back from the file, and shutdown removes the comments again.
   - Watches the directory with inotify (writers replace the file by rename) with a 100 ms debounce and a 5 s periodic recheck, replaces the file atomically with owner and mode preserved (in place when a rename is refused, as for a bind mount), never follows or modifies a symlink, and reports repeated rewrites as `contested`.
   - Unlike the exe helper it is not tied to the daemon's signals. It exits only when the daemon's socket closes, cleanly or by crash, and first restores the most recently captured nameservers so a dead daemon never leaves the host without DNS. The daemon waits (up to 5 s) for that restore on shutdown.

5. **Thread Architecture:**
   - **Main Coordinator Tick:** Periodically checks shutdown signals (`SIGINT`, `SIGTERM`), processes hot-reloads on `SIGHUP` (atomically reloading blocklists and whitelists), and evicts expired socket entries from `SocketTable` every 5 seconds.
   - **DNS Proxy (`dns-proxy` receive thread + `workers` forwarding threads):** `DnsProxy::run_with_shutdown` receives UDP DNS queries on port 53, evaluates blocklist rules, queries the socket table for client PID correlation and answers blocked queries itself, so they never wait on the upstream. Permitted queries go through a bounded queue (16 per worker) to the forwarding workers, each of which forwards over its own socket and random source port and emits the `DnsEvent`. A full queue answers SERVFAIL immediately and emits an `overloaded` event.
   - **BPF Tap Poller Thread (`taps-poller`):** Continuously drains events from the 8 MiB kernel ring buffer using `libc::poll` and `RingBuf::drain`, passes raw events through `decode_event`, and feeds them into `TapProcessor` for binary hashing, whitelist suppression, and socket table maintenance.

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
        Proxy[DnsProxy]
        BL[Blocklist]
    end

    subgraph Storage [Telemetry Distribution]
        STDOUT[stdout: NDJSON / ANSI]
        LOGFILE[/var/log/eyelid/eyelidd.ndjson]
        TUI[eyelid-top Dashboard]
    end

    subgraph Network [DNS Resolution]
        Client[DNS Client UDP]
        Upstream[Upstream DNS Resolver]
    end

    TP --> RB
    FIB --> MAPS
    RB --> Taps
    Taps --> Proc
    Proc --> Hash
    Proc --> WL
    Proc --> ST
    Proc --> DC
    Proc --> STDOUT

    Client -->|UDP Query| Proxy
    Proxy --> BL
    Proxy -->|Lookup PID| ST
    Proxy -->|Forward| Upstream
    Upstream -->|Response| Proxy
    Proxy -->|Update| DC
    Proxy --> STDOUT

    STDOUT --> LOGFILE
    LOGFILE -->|Tail / Read| TUI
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
   Unlike TCP, UDP is connectionless. When an application initiates a UDP DNS query, `fib:fib_table_lookup` and `fib6:fib6_table_lookup` tracepoints intercept kernel routing table lookups for destination port 53. If the packet source port is observed, the query's ephemeral port is recorded alongside the calling PID.

5. **Userspace `SocketTable`:**
   Userspace maintains an in-memory `SocketTable` indexed by `(protocol, port)` and `pid`. When `DnsProxy` receives a packet on port 53, it inspects the client's source port and queries `SocketTable` to attribute the query to a PID and process command name (`comm`). If no active entry exists, a fallback lookup to `/proc/<pid>/comm` is attempted.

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
- `dns_query`: Emitted on processed DNS queries.
  ```json
  {
    "event_type": "dns_query",
    "data": {
      "timestamp_ns": 1700000000050000000,
      "client_pid": 1234,
      "client_comm": "curl",
      "client_addr": "127.0.0.1:54321",
      "domain": "example.com",
      "qtype": 1,
      "action": "allowed",
      (action is one of "allowed", "blocked_nx_domain", "blocked_sinkhole", "malformed", "overloaded")
      "latency_us": 12000,
      "answers": ["93.184.216.34"]
    }
  }
  ```

### Out-of-Band Reload Record

Dynamic reloads triggered by `SIGHUP` emit an unnested reload confirmation record:

```json
{
  "event_type": "reload",
  "target": "blocklist",
  "status": "success",
  "rules": 45000,
  "path": "/etc/eyelid/blocklist.txt",
  "elapsed_ms": 42
}
```

In interactive ANSI mode, this displays as:
`[RELOAD]   Blocklist reloaded: 45000 rules from '/etc/eyelid/blocklist.txt' (42ms)`.

### Out-of-Band Notice Record

Operator-visible warnings from the daemon (currently: the exe helper was lost) are emitted as an unnested record. `eyelid-top` turns the header red and shows the message until restart.

```json
{"event_type": "notice", "level": "warning", "message": "exe helper lost: falling back to path-based hashing; relative and fd-based execs are now unresolved"}
```

In ANSI mode this prints as `[WARN]     <message>`, and the daemon also writes `Warning: <message>` to stderr.

### Out-of-Band Resolver Record

With `--guard-resolver`, every action the guard takes on `resolv.conf` is emitted as an unnested record. `found` lists the nameservers present when the guard looked (for a revert, the ones the other program set), `wrote` what the guard wrote, and `error` appears only for `failed` and `contested`.

```json
{"event_type": "resolver_change", "timestamp_ns": 1700000000000000000, "action": "reverted", "found": ["10.8.0.1"], "wrote": ["127.0.0.1"]}
```

`action` is one of `enforced` (first takeover), `reverted` (a foreign change was undone), `restored` (shutdown put the last captured nameservers back), `failed` (unreadable, unwritable, or a symlink left alone) or `contested` (rewritten five or more times in 10 s). `eyelid-top` counts these as `resolv N` in its counters line and raises the red header notice for `failed` and `contested`. In ANSI mode this prints as `[RESOLV]   resolv.conf <action>: ...`, and failures also go to stderr as `Warning: ...`.

## 7. Configuration

Configurations are loaded from `/etc/eyelid/eyelid.toml` and can be overridden by command-line arguments.

| Section | Key | Type | Default | CLI Flag | Description |
|---|---|---|---|---|---|
| `[daemon]` | `format` | string | `"ndjson"` (or auto TTY) | `--format <ansi\|ndjson>` | Telemetry output format |
| `[daemon]` | `pidfile` | string | `None` | `-p, --pidfile <PATH>` | Path to acquire process lock file |
| `[daemon]` | `user` | string | `None` (`"eyelid"` in service) | `--user <NAME\|UID>` | Unprivileged user for privilege dropping (a name wins; a number is used as a UID only if no such name exists) |
| `[daemon]` | `group` | string | `None` (`"eyelid"` in service) | `--group <NAME\|GID>` | Unprivileged group for privilege dropping (same rule as `user`) |
| `[daemon]` | `foreground` | bool | `true` | `-f, --foreground` | Keep daemon running in foreground |
| `[dns]` | `listen` | socket address | `"127.0.0.1:53"` | `-l, --listen <ADDR>` | DNS proxy listen address and port |
| `[dns]` | `upstream` | socket address | `"1.1.1.1:53"` | `-u, --upstream <ADDR>` | Upstream DNS server address and port |
| `[dns]` | `blocklist` | string | `None` | `-b, --blocklist <PATH>` | Domain blocklist or hosts file path |
| `[dns]` | `action` | string | `"nxdomain"` | `-a, --action <ACTION>` | Enforcement action (`nxdomain` or `sinkhole`) |
| `[dns]` | `timeout_ms` | integer (u64) | `2000` | N/A | Upstream query timeout in milliseconds (> 0) |
| `[dns]` | `workers` | integer (usize) | `4` | `--workers <N>` | DNS forwarding worker threads, 1-64. Blocked-domain answers never wait on them |
| `[resolver]` | `guard` | bool | `false` | `--guard-resolver` | Keep `resolv.conf` pointing at this daemon (root start, DNS listener on port 53) |
| `[resolver]` | `path` | string | `"/etc/resolv.conf"` | N/A | File the resolver guard maintains |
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
| `/etc/init.d/eyelidd` | `0755` | `root:root` | OpenRC service runscript (`supervise-daemon`) |
| `/etc/conf.d/eyelidd` | `0644` | `root:root` | OpenRC daemon environment configuration |
| `/etc/eyelid/eyelid.toml` | `0644` | `root:root` | Production daemon configuration file |
| `/etc/eyelid/blocklist.txt` | `0644` | `root:root` | Initial domain blocklist rules |
| `/etc/eyelid/whitelist.txt` | `0644` | `root:root` | Initial trusted binary checksum whitelist |
| `/etc/logrotate.d/eyelidd` | `0644` | `root:root` | Log rotation policy for NDJSON logs |
| `/var/log/eyelid/` | `0750` | `eyelid:eyelid` | Telemetry log directory |
| `/var/log/eyelid/eyelidd.ndjson` | `0640` | `eyelid:eyelid` | Streaming NDJSON telemetry output |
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
