# Eyelid

A lightweight, high-performance Linux system telemetry and DNS observation daemon.

## Architecture

Eyelid couples kernel-level process and socket tracing via eBPF with a passive DNS observer: plaintext DNS is read off the wire and paired into query/response records, and encrypted DNS (DoT, DoQ, known DoH) is detected from connections. Telemetry records are correlated with process identities and streamed as ANSI badges or NDJSON lines to log collectors and the `eyelid-top` dashboard. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Screenshots

Generated from a synthetic log (`scripts/screenshots.py`): documentation address ranges, `.test` names, fake hashes. The scenario includes a script that downloads and runs `/tmp/.cache/x/upd`, which beacons to a blocklisted name through `8.8.8.8`.

**`eyelid-top` processes**: pid, parent, uid, age, BLAKE3 prefix and path of the binary that actually ran. Processes running at daemon start come from the boot snapshot.

<img src="docs/screenshots/top-processes.svg" alt="eyelid-top processes view">

**Connections**: established TCP connections with the owning process, its parent, and the name the remote address was resolved from.

<img src="docs/screenshots/top-connections.svg" alt="eyelid-top connections view">

**DNS**: every observed exchange (time, blocklist tag, response code, process, resolver, type, latency, name), plus per-domain counts.

<img src="docs/screenshots/top-dns.svg" alt="eyelid-top DNS view">

**Events**: the raw record feed.

<img src="docs/screenshots/top-events.svg" alt="eyelid-top events view">

**`eyelid-log filter`**: every record for one pid.

<img src="docs/screenshots/log-filter.svg" alt="eyelid-log filter output">

**`eyelid-log timeline --pid --at`**: state of one process at a point in time: ancestry, exec chain, siblings, open sockets, events around it.

<img src="docs/screenshots/log-report.svg" alt="eyelid-log point-in-time report">

<details>
<summary><b><code>eyelid-log summary</code></b>: record counts, daemon runs, coverage gaps, tamper events, top execs, domains, DNS clients, response codes, endpoints and encrypted DNS.</summary>

<img src="docs/screenshots/log-summary.svg" alt="eyelid-log summary output">

</details>

## Workspace Layout

```
crates/
├── eyelid-common     # Shared event types (ProcessEvent, SocketEvent, DnsEvent, EncryptedDnsEvent) & NDJSON formats
├── eyelid-dns        # Passive DNS observer: AF_PACKET capture, wire parser, query/response pairing, blocklist tagging
├── eyelid-bpf        # C eBPF kernel probes with build.rs compilation via Clang
├── eyelid-telemetry  # BLAKE3 hasher with inode cache & concurrent SocketTable
├── eyelid-daemon     # Master coordinator engine, standalone eyelidd binary, signals & privilege dropping
├── eyelid-tui        # Terminal dashboard (eyelid-top)
└── eyelid-log        # NDJSON log parser: filter, summary, per-process timeline and point-in-time report (eyelid-log)
init/
├── eyelid.toml       # Production configuration template
├── blocklist.txt     # Domain blocklist rules template
├── whitelist.txt     # Trusted executable hash whitelist template
├── logrotate/
│   └── eyelidd       # Logrotate configuration for daemon NDJSON logs
└── openrc/
    ├── eyelidd.initd # OpenRC supervise-daemon service runscript
    └── eyelidd.confd # OpenRC environment configuration
scripts/
├── install.sh        # System installation and service setup script
├── uninstall.sh      # Service teardown and uninstallation script
└── screenshots.py    # Renders docs/screenshots/*.svg from a synthetic log
```

## Prerequisites

- Linux kernel 5.8+ (for `BPF_MAP_TYPE_RINGBUF` and CO-RE)
- Clang 16+ (Clang 22 tested) with BPF target support (`clang -target bpf`)
- Rust 1.75+ (Edition 2021)

## Building & Testing

```bash
# Check all workspace crates
cargo check --workspace

# Run all unit tests
cargo test --workspace

# Build daemon, TUI and log tool binaries in release mode
cargo build --release -p eyelid-daemon -p eyelid-tui -p eyelid-log
```

### Docker test stages

`scripts/docker-test.sh` runs the privileged parts that `cargo test` cannot (it needs a running Docker daemon: `rc-service docker start`):

```bash
scripts/docker-test.sh               # unit (non-root), taps (root eBPF), e2e (real daemon, privilege drop, exe helper)
scripts/docker-test.sh --coverage    # same, plus an llvm-cov report
scripts/docker-test.sh --mutants     # cargo-mutants mutation testing (about 30 minutes for the whole workspace)
```

Mutation runs are resource-capped because runaway-allocation mutants otherwise grow to the container limit. Defaults and overrides:

| Variable | Default | Effect |
|---|---|---|
| `EYELID_MUTANTS_MEM` | `6g` | Container memory and swap limit |
| `EYELID_MUTANTS_CPUS` | `4` | Container CPUs, and `CARGO_BUILD_JOBS` |
| `EYELID_MUTANTS_AS_BYTES` | `2147483648` | Address-space limit (`prlimit --as`) for test binaries only, so runaway allocation fails fast as a caught mutant |
| `EYELID_MUTANTS_TIMEOUT` | `10` | Minimum per-mutant test timeout in seconds (cargo-mutants scales it from the measured baseline) |
| `EYELID_MUTANTS_ARGS` | empty | Extra `cargo mutants` arguments, e.g. `--file crates/eyelid-tui/src/keys.rs` or `-p eyelid-tui` |

The last full run (2038 mutants, 27 minutes, 1.9 GiB peak) caught 1659, missed 310 and timed out 10. Most misses are in root-only code that the non-root unit stage cannot reach (`eyelid-bpf` `lib.rs`/`sys.rs`) and in terminal and entry-point code (`eyelid-tui` `term.rs`/`main.rs`). The few remaining timeouts are mutants that make an inner loop spin or a read block forever, which is the correct way for them to be detected.

## Standalone Execution (`eyelidd`)

The `eyelidd` binary can be run directly from the command line in standalone mode.

```
Usage: eyelidd [OPTIONS]

Options:
  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]
      --format <ansi|ndjson>    Telemetry output format [default: auto (ansi on TTY, ndjson on pipe)]
  -f, --foreground              Run daemon in foreground [default: true in standalone]
  -b, --blocklist <PATH>        Path to domain blocklist or /etc/hosts file
  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist
      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root
      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root
  -p, --pidfile <PATH>          Path to process lock and PID file
      --check-caps              Inspect and display process capabilities, then exit
      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)
      --no-bpf                  Disable eBPF process/socket taps (DNS observer only; needs CAP_NET_RAW instead of root)
      --no-observe              Disable the passive DNS observer (taps only)
  -h, --help                    Print help information and exit
  -V, --version                 Print version information and exit
```

### Usage Examples

```bash
# Interactive terminal execution with colored ANSI badges (needs root or CAP_NET_RAW):
sudo eyelidd --no-bpf --blocklist /etc/eyelid/blocklist.txt --format ansi

# Piped line-delimited NDJSON streaming to log collectors or files:
sudo eyelidd --no-bpf --format ndjson | jq .

# Root startup with automated privilege dropping to unprivileged credentials:
sudo eyelidd --user eyelid --group eyelid --blocklist /etc/eyelid/blocklist.txt

# Taps only, no DNS observation:
sudo eyelidd --no-observe --user eyelid --group eyelid
```

## Linux Capabilities & Privilege Management

Eyelid supports two execution models:

1. **Root Startup with Automated Privilege Dropping (Default & Production):**
   Loading eBPF kernel probes requires root (EUID 0) at startup. When started as root with `--user` and `--group`, `eyelidd` opens the DNS capture socket, loads all BPF maps and probes, seeds pre-existing socket tables, and then permanently drops privileges via `setgroups`, `setgid`, `setuid`, and `PR_SET_NO_NEW_PRIVS` to the specified unprivileged account. Non-root startup without `--no-bpf` is rejected by `Coordinator::new`.
   Before the drop, `eyelidd` forks a small **exe helper** process (a separate process, never a thread) that keeps only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` under the same `--user`. It opens `/proc/<pid>/exe` for exec events and returns the BLAKE3 digest and absolute path of the binary that actually ran, so relative paths, `/proc/self/exe` re-execs and unreadable binaries are attributed correctly (`exe_path` in NDJSON, shown in `eyelid-top`). It needs those two capabilities in the host namespace (a default container lacks them: use `--cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH` or `--privileged`); if it cannot acquire them, `eyelidd` refuses to start. If it dies later, the daemon warns once (`eyelid-top` header turns red) and falls back to hashing by absolute path.

2. **Unprivileged Execution with File Capabilities (`--no-bpf` only):**
   With `--no-bpf`, kernel probes are disabled and `eyelidd` only observes DNS (no process attribution, no encrypted-DNS detection). That needs just `CAP_NET_RAW`, to open the capture socket:
   ```bash
   sudo setcap cap_net_raw=+ep /usr/local/bin/eyelidd
   ```
   `eyelidd` drops every capability as soon as the socket is open. Process capabilities can be inspected with `eyelidd --check-caps`.

## DNS Observation

`eyelidd` is not in the DNS path. It reads a copy of the plaintext DNS traffic from the wire (an `AF_PACKET` socket on every interface, with a kernel filter for UDP port 53 that is locked with `SO_LOCK_FILTER`), pairs each query with its response and logs one `dns_query` record per exchange: the client, the resolver it went to (`server_addr`), the name, the type, the response code (`rcode`), the latency, the answers and the process that sent it. Because it only watches, stopping or crashing `eyelidd` can never interrupt name resolution, and no resolver setting (`/etc/resolv.conf` or otherwise) is changed.

- Queries to *any* server are seen, including ones that bypass the configured resolver. A query with no response within `response_timeout_ms` is logged without `rcode`.
- The blocklist only tags: a match is logged with `"action":"listed"` and is still answered by whatever resolver was asked. Nothing is blocked.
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

### Upgrading from the DNS proxy

Earlier versions forwarded DNS (`listen`, `upstream`, `action`, `timeout_ms`, `workers`) and could rewrite `/etc/resolv.conf` (`--set-resolver`, `--guard-resolver`). All of that is gone. Old keys in `eyelid.toml` are ignored; the removed command-line flags are rejected. `scripts/install.sh` removes the old `nameserver 127.0.0.1` entry from `/etc/resolv.conf` and `/etc/resolv.conf.head` before it starts the new daemon, because nothing listens there any more.

## POSIX Signals & Dynamic Reload

- **Graceful Shutdown (`SIGINT` / `SIGTERM`):**
  Signals a clean shutdown, reports queries still waiting for a response, flushes telemetry, and empties the PID file (it is left in place on purpose: the `flock` lives on its inode, and unlinking it would let two daemons lock different inodes).
- **Dynamic Blocklist Reload (`SIGHUP`):**
  Triggers a non-disruptive hot-reload of the domain blocklist from disk. Observation continues uninterrupted while new rules are parsed and atomically swapped into memory.

## OpenRC Service Integration

For Gentoo, Alpine, and other OpenRC-based distributions, Eyelid provides first-class `supervise-daemon` service scripts.

Run the automated installation script as root after building:

```bash
# Install binaries, init scripts, default configs, and create system user/group
sudo ./scripts/install.sh [--viewer USER]

# Complete uninstallation and cleanup
sudo ./scripts/uninstall.sh [--purge]
```

### Service Management

```bash
# Verify process capabilities and configuration
rc-service eyelidd checkconfig

# Start service
rc-service eyelidd start

# Hot-reload blocklist without restarting daemon
rc-service eyelidd reload

# Stop service
rc-service eyelidd stop

# Enable service at system startup
rc-update add eyelidd default
```

### Log Integrity

The init script makes the NDJSON log append-only (`chattr +a`; set `EYELID_APPEND_ONLY="no"` in `/etc/conf.d/eyelidd` to disable) and the installed logrotate policy rotates it by restarting the daemon, so every log file starts with `boot` and the process snapshot lines and ends with `shutdown`. With `[daemon] log_path` set, `eyelidd` also watches the log inode with `fanotify` and writes a `log_tamper` line (pid, `comm` and operations: `close_write`, `attrib`, `move_self`, `delete_self`, or `overflow` when events were lost) whenever another process closes, `chattr`s, renames or deletes it; `eyelid-top` turns its header red. Rotation by `logrotate` triggers it too. The tap is best-effort (it is skipped with one `eyelidd: log tap disabled: <reason>` line when the kernel refuses) and cannot see failed attempts under `+a` or root clearing the flag and killing the daemon. See ARCHITECTURE.md section 10.
