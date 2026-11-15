# Eyelid

A lightweight, high-performance Linux system telemetry and DNS filtering daemon.

## Architecture

Eyelid couples kernel-level process and socket tracing via eBPF with an embedded zero-dependency UDP DNS proxy and policy engine. Telemetry records are correlated with process identities and streamed as ANSI badges or NDJSON lines to log collectors and the `eyelid-top` dashboard. See [ARCHITECTURE.md](ARCHITECTURE.md).

## Workspace Layout

```
crates/
├── eyelid-common     # Shared event types (ProcessEvent, SocketEvent, DnsEvent) & NDJSON formats
├── eyelid-dns        # Embedded RFC 1035 UDP DNS proxy library with blocklist & PID correlation hook
├── eyelid-bpf        # C eBPF kernel probes with build.rs compilation via Clang
├── eyelid-telemetry  # BLAKE3 hasher with inode cache & concurrent SocketTable
├── eyelid-daemon     # Master coordinator engine, standalone eyelidd binary, signals & privilege dropping
└── eyelid-tui        # Terminal dashboard (eyelid-top)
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
└── uninstall.sh      # Service teardown and uninstallation script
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

# Build daemon and TUI binaries in release mode
cargo build --release -p eyelid-daemon -p eyelid-tui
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
  -l, --listen <SOCKET_ADDR>    DNS proxy listen socket address [default: 127.0.0.1:53]
  -u, --upstream <SOCKET_ADDR>  Upstream DNS resolver socket address [default: 1.1.1.1:53]
  -b, --blocklist <PATH>        Path to domain blocklist or /etc/hosts file
  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist
  -a, --action <nxdomain|sinkhole>
                                Enforcement policy action for blocked domains [default: nxdomain]
      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root
      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root
  -p, --pidfile <PATH>          Path to process lock and PID file
      --workers <N>             DNS forwarding worker threads, 1-64 [default: 4]
      --guard-resolver          Keep /etc/resolv.conf pointing at this daemon; restore it on exit (needs root start and DNS on port 53)
      --check-caps              Inspect and display process capabilities, then exit
      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)
      --no-bpf                  Disable eBPF process/socket taps (DNS proxy only; no root needed)
  -h, --help                    Print help information and exit
  -V, --version                 Print version information and exit
```

### Usage Examples

```bash
# Interactive terminal execution with colored ANSI badges:
eyelidd --listen 127.0.0.1:53 --blocklist /etc/eyelid/blocklist.txt --format ansi

# Unprivileged local testing on high port without eBPF taps:
eyelidd --no-bpf --listen 127.0.0.1:5353 --format ansi

# Piped line-delimited NDJSON streaming to log collectors or files:
eyelidd --format ndjson | jq .

# Root startup with automated privilege dropping to unprivileged credentials:
sudo eyelidd --user eyelid --group eyelid --blocklist /etc/eyelid/blocklist.txt
```

## Linux Capabilities & Privilege Management

Eyelid supports two execution models:

1. **Root Startup with Automated Privilege Dropping (Default & Production):**
   Loading eBPF kernel probes requires root (EUID 0) at startup. When started as root with `--user` and `--group`, `eyelidd` binds port 53, loads all BPF maps and probes, seeds pre-existing socket tables, and then permanently drops privileges via `setgroups`, `setgid`, `setuid`, and `PR_SET_NO_NEW_PRIVS` to the specified unprivileged account. Non-root startup without `--no-bpf` is rejected by `Coordinator::new`.
   Before the drop, `eyelidd` forks a small **exe helper** process (a separate process, never a thread) that keeps only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` under the same `--user`. It opens `/proc/<pid>/exe` for exec events and returns the BLAKE3 digest and absolute path of the binary that actually ran, so relative paths, `/proc/self/exe` re-execs and unreadable binaries are attributed correctly (`exe_path` in NDJSON, shown in `eyelid-top`). It needs those two capabilities in the host namespace (a default container lacks them: use `--cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH` or `--privileged`); if it cannot acquire them, `eyelidd` refuses to start. If it dies later, the daemon warns once (`eyelid-top` header turns red) and falls back to hashing by absolute path.

2. **Unprivileged Execution with File Capabilities (`--no-bpf` only):**
   When running with `--no-bpf`, kernel probes are disabled and `eyelidd` functions purely as a DNS filtering proxy. To bind privileged port 53 without running as root, grant `CAP_NET_BIND_SERVICE`:
   ```bash
   sudo setcap cap_net_bind_service=+ep /usr/local/bin/eyelidd
   ```
   Process capabilities can be inspected with `eyelidd --check-caps`.

## Resolver Guard (opt-in)

To make `eyelidd` the host's resolver and keep it that way, start it as root with `--guard-resolver` (or `[resolver] guard = true`) while it listens on port 53. A small guard process then keeps `/etc/resolv.conf` naming only the daemon's address, keeps its `search`/`domain`/`options` lines, and watches it for changes. When another program (DHCP client, VPN, NetworkManager) rewrites the file, the guard records what it set as a `resolver_change` record, puts the daemon's address back, and remembers the other nameservers. When the daemon stops, or crashes, the guard puts the last remembered nameservers back, so the host keeps resolving.

- Only a regular file is managed. A symlinked `resolv.conf` (systemd-resolved, NetworkManager) is reported as `failed` and left untouched.
- The nameservers it replaces are kept in the file as `# eyelid-replaced <n>: nameserver <addr>` comments, so they survive even if the guard's own state is lost; a restarted guard restores the newest set from them, and a clean shutdown removes the comments.
- The nameservers another program sets are recorded, not adopted: the proxy keeps forwarding to the configured `upstream` until you change it and reload.
- `eyelid-top` shows a `resolv N` counter and turns its header red if the guard fails or the file is contested.
- The guard process keeps uid 0 with no capabilities. `[resolver] path` points it at another file, which is how the end-to-end tests run it.

## POSIX Signals & Dynamic Reload

- **Graceful Shutdown (`SIGINT` / `SIGTERM`):**
  Signals a clean shutdown, allows in-flight DNS queries to finish, flushes telemetry, and empties the PID file (it is left in place on purpose: the `flock` lives on its inode, and unlinking it would let two daemons lock different inodes).
- **Dynamic Blocklist Reload (`SIGHUP`):**
  Triggers a non-disruptive hot-reload of the domain blocklist from disk. Inbound DNS proxy traffic continues uninterrupted while new rules are parsed and atomically swapped into memory.

## OpenRC Service Integration

For Gentoo, Alpine, and other OpenRC-based distributions, Eyelid provides first-class `supervise-daemon` service scripts.

Run the automated installation script as root after building:

```bash
# Install binaries, init scripts, default configs, and create system user/group
sudo ./scripts/install.sh [--set-resolver] [--viewer USER]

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
