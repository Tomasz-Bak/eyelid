# Eyelid

A lightweight, high-performance Linux system telemetry and DNS observation daemon.

## Architecture

Eyelid couples kernel-level process and socket tracing via eBPF with a passive DNS observer: plaintext DNS is read off the wire and paired into query/response records, and encrypted DNS (DoT, DoQ, known DoH) is detected from connections. Telemetry records are correlated with process identities and streamed as ANSI badges or NDJSON lines to log collectors and the `eyelid-top` dashboard. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Workspace Layout

```
crates/
├── eyelid-common     # Shared event types (ProcessEvent, SocketEvent, DnsEvent, EncryptedDnsEvent) & NDJSON formats
├── eyelid-dns        # Passive DNS observer: AF_PACKET capture, wire parser, query/response pairing
├── eyelid-bpf        # C eBPF kernel probes with build.rs compilation via Clang; pinning and adoption of the taps
├── eyelid-init       # Early-boot loader (eyelid-init): attaches and pins the taps as PID 1, then runs the real init
├── eyelid-telemetry  # BLAKE3 hasher with inode cache & concurrent SocketTable
├── eyelid-daemon     # Master coordinator engine, standalone eyelidd binary, signals & privilege dropping
├── eyelid-tui        # Terminal dashboard (eyelid-top)
└── eyelid-log        # NDJSON log parser: filter, summary, per-process timeline and point-in-time report (eyelid-log)
init/
├── eyelid.toml       # Production configuration template
├── whitelist.txt     # Trusted executable hash whitelist template
├── logrotate/
│   └── eyelidd       # Logrotate configuration for daemon NDJSON logs
└── openrc/
    ├── eyelidd.initd # OpenRC supervise-daemon service runscript
    └── eyelidd.confd # OpenRC environment configuration
scripts/
├── install.sh        # System installation and service setup script
└── uninstall.sh      # Service teardown and uninstallation script
```

## Prerequisites

- Linux kernel 5.8+ (for `BPF_MAP_TYPE_RINGBUF` and CO-RE); 5.15+ for pinned taps (BPF links on tracepoints), 6.5+ for the lost-event counter after the privilege drop
- Clang 16+ (Clang 22 tested) with BPF target support (`clang -target bpf`)
- Rust 1.75+ (Edition 2021)

## Building

```bash
# Check all workspace crates
cargo check --workspace

# Build daemon, early-boot loader, TUI and log tool binaries in release mode
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-tui -p eyelid-log
```

## Early Boot Monitoring (`eyelid-init`)

The eBPF taps are pinned in the BPF filesystem (`/sys/fs/bpf/eyelid`), so they keep recording into the kernel ring buffer while no daemon runs. `eyelidd` adopts a pinned set at start and drains what it recorded in the meantime; without one it loads and pins a new set. Daemon restarts (log rotation, crashes, upgrades) therefore no longer lose process and socket events.

`eyelid-init` attaches the taps before the rest of the system starts. Boot with the kernel parameter `init=/usr/local/sbin/eyelid-init` (with an initramfs this is the init it runs after switching to the real root): as PID 1 it mounts `/proc`, `/sys`, tracefs and the BPF filesystem if they are missing, attaches and pins the taps from a child process, and execs `/sbin/init` (or `eyelid_real_init=<path>`) with the same arguments, about 15 ms later. Everything after that — udev and the processes it runs for each device, module loading, mounts, network setup — is in the log once `eyelidd` starts. Loading is fail-open: an error, a crash of the loader child or a load hanging past 10 s is logged to the kernel log and the boot continues without early monitoring.

- The process snapshot written at daemon start then only contains processes older than the taps (kernel-started ones and init); everything later comes from the ring buffer backlog, with its original timestamps, after the `boot` line.
- The ring buffer holds 8 MiB (roughly 25,000 process events). When it fills before the daemon drains it, the kernel counts what it drops and the daemon reports it as a `notice` ("eBPF ring buffer was full: N events lost"); the count survives daemon restarts, so each loss is reported once.
- Pinned taps are tied to the build that loaded them: a daemon from a different build discards them, loads its own and says so in a `notice`, as it does when the set is incomplete (for example after someone removed a pin).
- `eyelid-init --load` attaches and pins the taps on a running system; `eyelid-init --unload` removes the pins (a running `eyelidd` keeps its own until it exits). Pins otherwise last until reboot.

## Standalone Execution (`eyelidd`)

The `eyelidd` binary can be run directly from the command line in standalone mode.

```
Usage: eyelidd [OPTIONS]

Options:
  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]
      --format <ansi|ndjson>    Telemetry output format [default: auto (ansi on TTY, ndjson on pipe)]
  -f, --foreground              Run daemon in foreground [default: true in standalone]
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
sudo eyelidd --no-bpf --format ansi

# Piped line-delimited NDJSON streaming to log collectors or files:
sudo eyelidd --no-bpf --format ndjson | jq .

# Root startup with automated privilege dropping to unprivileged credentials:
sudo eyelidd --user eyelid --group eyelid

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

## POSIX Signals & Dynamic Reload

- **Graceful Shutdown (`SIGINT` / `SIGTERM`):**
  Signals a clean shutdown, reports queries still waiting for a response, flushes telemetry, and empties the PID file (it is left in place on purpose: the `flock` lives on its inode, and unlinking it would let two daemons lock different inodes).
- **Dynamic Whitelist Reload (`SIGHUP`):**
  Re-reads the trusted binary whitelist from disk without restarting. Observation continues uninterrupted; if the file cannot be read, the previous entries are kept.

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

# Hot-reload whitelist without restarting daemon
rc-service eyelidd reload

# Stop service
rc-service eyelidd stop

# Enable service at system startup
rc-update add eyelidd default
```

### Log Integrity

The init script makes the NDJSON log append-only (`chattr +a`; set `EYELID_APPEND_ONLY="no"` in `/etc/conf.d/eyelidd` to disable) and the installed logrotate policy rotates it by restarting the daemon, so every log file starts with `boot` and the process snapshot lines and ends with `shutdown`. With `[daemon] log_path` set, `eyelidd` also watches the log inode with `fanotify` and writes a `log_tamper` line (pid, `comm` and operations: `close_write`, `attrib`, `move_self`, `delete_self`, or `overflow` when events were lost) whenever another process closes, `chattr`s, renames or deletes it; `eyelid-top` turns its header red. Rotation by `logrotate` triggers it too. The tap is best-effort (it is skipped with one `eyelidd: log tap disabled: <reason>` line when the kernel refuses) and cannot see failed attempts under `+a` or root clearing the flag and killing the daemon. See ARCHITECTURE.md section 10.
