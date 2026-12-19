# Eyelid

A lightweight, high-performance Linux system telemetry and DNS observation daemon.

<details>
<summary><h2>Architecture</h2></summary>

Eyelid couples kernel-level process and socket tracing via eBPF with a passive DNS observer: plaintext DNS is read off the wire and paired into query/response records, and encrypted DNS (DoT, DoQ, known DoH) is detected from connections. Telemetry records are correlated with process identities and streamed as ANSI badges or written to a hash-chained, forward-secure sealed binary log (`eyelid-logfmt`) read by `eyelid-log` and the `eyelid-top` dashboard. See [ARCHITECTURE.md](ARCHITECTURE.md).

</details>

<details>
<summary><h2>Workspace Layout</h2></summary>

```
crates/
├── eyelid-common     # Shared event types (ProcessEvent, SocketEvent, DnsEvent, EncryptedDnsEvent)
├── eyelid-dns        # Passive DNS observer: AF_PACKET capture, wire parser, query/response pairing
├── eyelid-bpf        # C eBPF kernel probes with build.rs compilation via Clang; pinning and adoption of the taps
├── eyelid-init       # Early-boot loader (eyelid-init): attaches and pins the taps as PID 1, then runs the real init
├── eyelid-telemetry  # BLAKE3 hasher with inode cache & concurrent SocketTable
├── eyelid-logfmt     # Binary log format: frames, hash chain, forward-secure seals, segment history
├── eyelid-daemon     # Master coordinator engine, standalone eyelidd binary, signals & privilege dropping
├── eyelid-tui        # Terminal dashboard (eyelid-top)
└── eyelid-log        # Log reader: filter, summary, per-process timeline, point-in-time report, verify, setup-keys (eyelid-log)
init/
├── eyelid.toml       # Production configuration template
├── whitelist.txt     # Trusted executable hash whitelist template
└── openrc/
    ├── eyelidd.initd # OpenRC supervise-daemon service runscript
    └── eyelidd.confd # OpenRC environment configuration
docker/
├── Dockerfile        # Test image (toolchain, dnsmasq, dig, e2fsprogs)
└── stages.sh         # Test stages run inside the container
scripts/
├── docker-test.sh    # Runs the test stages in containers (no root needed on the host)
├── install.sh        # System installation and service setup script
└── uninstall.sh      # Service teardown and uninstallation script
```

</details>

<details>
<summary><h2>Prerequisites</h2></summary>

- Linux kernel 5.8+ (for `BPF_MAP_TYPE_RINGBUF` and CO-RE); 5.15+ for pinned taps (BPF links on tracepoints), 6.5+ for the lost-event counter after the privilege drop
- Clang 16+ (Clang 22 tested) with BPF target support (`clang -target bpf`)
- Rust 1.75+ (Edition 2021)

</details>

<details>
<summary><h2>Building</h2></summary>

```bash
# Check all workspace crates
cargo check --workspace

# Build daemon, early-boot loader, TUI and log tool binaries in release mode
cargo build --release -p eyelid-daemon -p eyelid-init -p eyelid-tui -p eyelid-log
```

</details>

<details>
<summary><h2>Testing</h2></summary>

```bash
cargo test --workspace          # unit tests, no privileges needed
scripts/docker-test.sh          # all stages in containers: unit, daemon, install
scripts/docker-test.sh e2e      # only the privileged stages (daemon, install)
scripts/docker-test.sh install  # only install.sh / uninstall.sh under OpenRC
```

`scripts/docker-test.sh` needs a running Docker daemon (`rc-service docker start`, once, as root) and membership in group `docker`; nothing else runs as root on the host. The `unit` stage builds every target with `-D warnings` and runs the test suite as an unprivileged user. The `daemon` stage runs as root in a `--privileged --pid=host` container and checks what otherwise needs a root install:

- `setup-keys` writes a root-only 0600 seal state and never stores the seed; it refuses to overwrite without `--force`, and `--force` replaces the file without disturbing a running daemon.
- `eyelidd` with eBPF taps drops to uid 1000 with no capabilities; the exe helper keeps only `CAP_DAC_READ_SEARCH | CAP_SYS_PTRACE`, the log keeper only `CAP_LINUX_IMMUTABLE`, and only the daemon holds the seal key open.
- Segments are append-only (root's in-place write and unlink are refused), rotate by age, are retired by `retain_age`, and the seal key ratchets with the old slot wiped.
- The tamper tap names a process that creates and deletes a file in the log directory, and never the daemon or keeper; the helpers die with a `SIGKILL`ed daemon.
- `eyelid-log verify` passes a four-run history spanning a re-key with both seeds, fails with `--strict` on the killed run, with only the new seed, after a one-byte edit and after a middle segment is deleted.

The `install` stage runs `scripts/install.sh` and `scripts/uninstall.sh` as root in a privileged container with OpenRC (Debian's `openrc` package, a stub `localmount` service and `net` declared provided), on release binaries taken from `$CARGO_TARGET_DIR/release`:

- A fresh install with `--viewer` creates the account and group membership, installs binaries, init script and templates, adds the runlevel entry, starts the service as user `eyelid` with an append-only segment, and hints at `setup-keys`; the viewer can read the log.
- After `setup-keys` and `rc-service eyelidd restart` the service seals and its log verifies; `rc-service eyelidd reload` is recorded.
- A re-install keeps the configs and restarts the service; installs refused for an `ansi` format or an invalid config leave configs, binaries and the running service untouched.
- `uninstall.sh` stops the service and removes code but keeps configs, seal key, log and account (a later install picks them up); `--purge` removes everything, append-only segments included.
- An upgrade from the NDJSON + logrotate install restores the legacy configs when validation fails, and otherwise migrates them, removes the logrotate policy and, with `--purge-legacy`, the old append-only NDJSON logs. The legacy files are kept as fixtures in `docker/fixtures/`.

The log directory is a tmpfs (an ext4 loop image when tmpfs lacks the append-only flag), since the container's overlay root supports neither the flag nor fanotify name reporting. The taps are not pinned in the container (no BPF filesystem is mounted there), so nothing outlives the test on the host. The image build and `cargo fetch` use the host network (the bridge network may not reach a VPN or local resolver); the stages then run offline. The daemon stage takes about three minutes, mostly waiting for rotations and an epoch change. A failed check in either privileged stage copies the log, the daemon or script output and the configs to `$EYELID_E2E_OUT/e2e` (default `/tmp/eyelid-e2e/e2e`).

`install.sh` reads the release binaries from `$CARGO_TARGET_DIR/release` when that variable is set, else from `target/release`.

</details>

<details>
<summary><h2>Early Boot Monitoring (<code>eyelid-init</code>)</h2></summary>

The eBPF taps are pinned in the BPF filesystem (`/sys/fs/bpf/eyelid`), so they keep recording into the kernel ring buffer while no daemon runs. `eyelidd` adopts a pinned set at start and drains what it recorded in the meantime; without one it loads and pins a new set. Daemon restarts (log rotation, crashes, upgrades) therefore no longer lose process and socket events.

`eyelid-init` attaches the taps before the rest of the system starts. Boot with the kernel parameter `init=/usr/local/sbin/eyelid-init` (with an initramfs this is the init it runs after switching to the real root): as PID 1 it mounts `/proc`, `/sys`, tracefs and the BPF filesystem if they are missing, attaches and pins the taps from a child process, and execs `/sbin/init` (or `eyelid_real_init=<path>`) with the same arguments, about 15 ms later. Everything after that — udev and the processes it runs for each device, module loading, mounts, network setup — is in the log once `eyelidd` starts. Loading is fail-open: an error, a crash of the loader child or a load hanging past 10 s is logged to the kernel log and the boot continues without early monitoring.

- The process snapshot written at daemon start then only contains processes older than the taps (kernel-started ones and init); everything later comes from the ring buffer backlog, with its original timestamps, after the `boot` line.
- The ring buffer holds 8 MiB (roughly 25,000 process events). When it fills before the daemon drains it, the kernel counts what it drops and the daemon reports it as a `notice` ("eBPF ring buffer was full: N events lost"); the count survives daemon restarts, so each loss is reported once.
- Pinned taps are tied to the build that loaded them: a daemon from a different build discards them, loads its own and says so in a `notice`, as it does when the set is incomplete (for example after someone removed a pin).
- `eyelid-init --load` attaches and pins the taps on a running system; `eyelid-init --unload` removes the pins (a running `eyelidd` keeps its own until it exits). Pins otherwise last until reboot.

</details>

<details>
<summary><h2>Standalone Execution (<code>eyelidd</code>)</h2></summary>

The `eyelidd` binary can be run directly from the command line in standalone mode.

```
Usage: eyelidd [OPTIONS]

Options:
  -c, --config <PATH>           Path to TOML configuration file [default: /etc/eyelid/eyelid.toml]
      --format <ansi|binary>    Telemetry output format [default: auto (ansi on TTY, binary otherwise)]
  -f, --foreground              Run daemon in foreground [default: true in standalone]
  -w, --whitelist <PATH>        Path to trusted binary checksum whitelist
      --user <NAME|UID>         Target unprivileged user (name, or numeric UID if no such name) for privilege dropping if started as root
      --group <NAME|GID>        Target unprivileged group (name, or numeric GID if no such name) for privilege dropping if started as root
  -p, --pidfile <PATH>          Path to process lock and PID file
      --check-caps              Inspect and display process capabilities, then exit
      --hash <PATH>             Print '<blake3>  <PATH>' whitelist line(s) and exit (repeatable)
      --seal-key <PATH>         Forward-secure seal state [default: /var/lib/eyelid/seal.key]
      --log-dir <PATH>          Log segment directory [default: /var/log/eyelid]; "" writes the binary log to stdout
      --no-bpf                  Disable eBPF process/socket taps (DNS observer only; needs CAP_NET_RAW instead of root)
      --no-observe              Disable the passive DNS observer (taps only)
  -h, --help                    Print help information and exit
  -V, --version                 Print version information and exit
```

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
<summary><h2>Linux Capabilities &amp; Privilege Management</h2></summary>

Eyelid supports two execution models:

1. **Root Startup with Automated Privilege Dropping (Default & Production):**
   Loading eBPF kernel probes requires root (EUID 0) at startup. When started as root with `--user` and `--group`, `eyelidd` opens the DNS capture socket, loads all BPF maps and probes, seeds pre-existing socket tables, and then permanently drops privileges via `setgroups`, `setgid`, `setuid`, and `PR_SET_NO_NEW_PRIVS` to the specified unprivileged account. Non-root startup without `--no-bpf` is rejected by `Coordinator::new`.
   Before the drop, `eyelidd` forks a small **exe helper** process (a separate process, never a thread) that keeps only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` under the same `--user`. It opens `/proc/<pid>/exe` for exec events and returns the BLAKE3 digest and absolute path of the binary that actually ran, so relative paths, `/proc/self/exe` re-execs and unreadable binaries are attributed correctly (`exe_path` in the log, shown in `eyelid-top`). It needs those two capabilities in the host namespace (a default container lacks them: use `--cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH` or `--privileged`); if it cannot acquire them, `eyelidd` refuses to start. If it dies later, the daemon warns once (`eyelid-top` header turns red) and falls back to hashing by absolute path.

2. **Unprivileged Execution with File Capabilities (`--no-bpf` only):**
   With `--no-bpf`, kernel probes are disabled and `eyelidd` only observes DNS (no process attribution, no encrypted-DNS detection). That needs just `CAP_NET_RAW`, to open the capture socket:
   ```bash
   sudo setcap cap_net_raw=+ep /usr/local/bin/eyelidd
   ```
   `eyelidd` drops every capability as soon as the socket is open. Process capabilities can be inspected with `eyelidd --check-caps`.

</details>

<details>
<summary><h2>DNS Observation</h2></summary>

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

</details>

<details>
<summary><h2>POSIX Signals &amp; Dynamic Reload</h2></summary>

- **Graceful Shutdown (`SIGINT` / `SIGTERM`):**
  Signals a clean shutdown, reports queries still waiting for a response, flushes telemetry, and empties the PID file (it is left in place on purpose: the `flock` lives on its inode, and unlinking it would let two daemons lock different inodes).
- **Dynamic Whitelist Reload (`SIGHUP`):**
  Re-reads the trusted binary whitelist from disk without restarting. Observation continues uninterrupted; if the file cannot be read, the previous entries are kept.

</details>

<details>
<summary><h2>OpenRC Service Integration</h2></summary>

For Gentoo, Alpine, and other OpenRC-based distributions, Eyelid provides first-class `supervise-daemon` service scripts.

Run the automated installation script as root after building:

```bash
# Install binaries, init scripts, default configs, and create system user/group
sudo ./scripts/install.sh [--viewer USER] [--purge-legacy]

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

### Log Format and Layout

With `--format binary` (the service default) `eyelidd` writes the log itself; the supervisor's stdout goes to `/dev/null` and stderr to syslog (`logger -t eyelidd`). The log is a directory of segments:

```
/var/log/eyelid/
├── eyelidd-0000000001.elog   # segments, index order; never renamed or reopened
├── eyelidd-0000000002.elog
└── current.elog -> eyelidd-0000000002.elog
```

Each segment starts with a `SegmentStart` frame and ends with `SegmentEnd` (rotation), `Shutdown` (clean stop) or nothing (crash). Every frame carries a BLAKE3 link to the previous one, across segments and runs, so any reader detects edited, deleted or inserted frames. Read it with `eyelid-log` (`filter`, `summary`, `timeline`, `verify`); `eyelid-top` follows `current.elog`. There is no JSON output.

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

A custom `[log] dir` must exist and be `eyelid:eyelid` `0750` (the init script only creates `/var/log/eyelid`). `dir = ""` (stdout) and `--format ansi` are for interactive or piped runs: under OpenRC stdout is `/dev/null`, and the stdout log is never sealed.

**Upgrading from the NDJSON log.** `install.sh` migrates a kept `/etc/eyelid/eyelid.toml` and `/etc/conf.d/eyelidd` to `format = "binary"` (dropping `log_path` and `EYELID_APPEND_ONLY`) and validates them with the new binary before replacing anything; a failed validation restores the old files and leaves the running install alone. The old `eyelidd.ndjson*` files are not readable by the new `eyelid-log`: archive them first with the old binary, then remove them with `sudo ./scripts/install.sh --purge-legacy` (it stops the service, clears `chattr +a`, deletes the legacy files and starts the service again).

### Log Integrity

- **Append-only.** The keeper sets `chattr +a` on every segment it creates (`[log] append_only`), so the kernel refuses truncate, rename, delete and in-place writes until root clears the flag. Where the filesystem does not support it, the daemon writes a notice and carries on. The keeper holds only `CAP_LINUX_IMMUTABLE`, plus `CAP_DAC_OVERRIDE | CAP_FOWNER` when the daemon runs as root without `--user`.
- **Tamper tap.** `eyelidd` marks the log directory with `fanotify` (Linux 5.9+) and writes a `log_tamper` frame (pid, `comm`, operations) for every create, delete, rename, `chattr` or close-after-write not made by the daemon or keeper; `eyelid-top` turns its header red. The tap is best-effort: it is skipped with one `eyelidd: log tap disabled: <reason>` line when the kernel refuses, and it cannot see root clearing the flag and killing the daemon.
- **Chain.** Always on, unkeyed: anyone can run `eyelid-log verify` and see a `ChainBreak`, sequence gap or missing segment at the exact offset.
- **Seals.** Heartbeat, rotation and shutdown frames carry a forward-secure keyed MAC (modelled on journald FSS). The key ratchets every 15 minutes and the old key is overwritten, so root at time t cannot forge frames sealed before t. Without a seal key the daemon runs unsealed (chained only) and `verify` says so.

```bash
# Once, as root: create /var/lib/eyelid/seal.key (0600) and print the seed.
sudo eyelid-log setup-keys [--path P] [--epoch 15m] [--force]
# Store the printed 64-hex seed OFF the host (the seed is never written to disk), then:
rc-service eyelidd restart

# Verify the whole retained history (pass the directory); the seed is read from a file or stdin, never argv:
eyelid-log verify --key-file seed.txt /var/log/eyelid
eyelid-log verify --key-file - /var/log/eyelid < seed.txt
eyelid-log verify --key-file old-seed.txt --key-file seed.txt /var/log/eyelid   # history re-keyed by setup-keys: one seed per key lineage
eyelid-log verify /var/log/eyelid            # without a key: chain only, seals reported as "not checked"
eyelid-log verify --strict /var/log/eyelid   # also fails on unclean stops, a torn tail in the newest segment, segments retired during the scan, and unsealed or not-checked runs
```

`verify` exits 0 when clean, 1 on any anomaly, invalid or late seal, or run-counter gap, and 2 on a usage error. A long unsealed tail is an error in an older run and only a warning in the newest run, even with `--strict`. `--key-file` is repeatable; a seed that does not match a run's key fingerprint is an error. Verifying a single segment file instead of the directory reports its predecessor as unaccounted for (the earlier segments are not part of the input), so verify the directory for a clean result. `Retire` frames only explain segments older than the oldest segment present. If the seed is kept on the host, an attacker with root gets it too; keep it off-host. The seal state file `/var/lib/eyelid/seal.key` is 8192 bytes: two 128-byte slots at offsets 0 and 4096. See ARCHITECTURE.md section 10.

</details>

<details>
<summary><h2>Seal Key Security: Standard Operating Procedure</h2></summary>

The seal key is symmetric. Whoever holds the **seed** can verify seals and also forge them for any epoch. Whoever holds the on-host state (`/var/lib/eyelid/seal.key`) can forge seals from its current epoch onward. Sealing protects history only while the seed stays off-host and old epoch keys are really gone. The baseline below keeps both true.

1. **Generate on the monitored host.**
   - Run `sudo eyelid-log setup-keys` on the host itself, once, after install.
   - Choose `--epoch` deliberately (1m to 1d, default 15m). Root can rewrite at most the current epoch, so a shorter epoch narrows that window. Both clocks still need to agree to within 2 epochs.
   - Restart the daemon (`rc-service eyelidd restart`) and confirm the next `Boot` carries seal info: `eyelid-log verify` should no longer report the run as unsealed.
2. **Keep the seed off-host and redundant.**
   - Store the seed in at least two independent places, for example a password manager entry and a sealed paper copy.
   - Record the hostname, the creation date and the printed fingerprint with each copy. The fingerprint is public (it is in every `Boot` frame), and you use it to pick the right seed for a log.
   - Never put the seed on the monitored host or in its backups, its configuration management, a repository or a ticket.
3. **Verify somewhere else.**
   - Copy the segment directory to a trusted machine and run `verify` there.
   - Supply the seed on stdin (`--key-file -`) or from a file on tmpfs, and delete that file afterwards. Never pass the seed as a command-line argument.
   - Verify on a schedule and with `--strict` for audits. Investigate every unsealed or "not checked" run, invalid or late seal, and run-counter gap.
4. **Keep old epoch keys from surviving.**
   - `seal.key` must stay `0600 root:root` inside a `0700` directory. The daemon refuses anything looser and then runs unsealed.
   - Exclude `/var/lib/eyelid/` from backups, VM and filesystem snapshots, and image templates. A copy of an old slot holds an old epoch key that can forge seals from that epoch onward.
   - Prefer a non-copy-on-write filesystem without snapshots for `/var/lib/eyelid` (ext4 or XFS rather than btrfs or ZFS snapshots). Overwritten slots can persist on copy-on-write filesystems and, at the physical level, on SSDs.
   - Disable swap or encrypt it. Key memory is not locked, so it can be swapped out. Keep core dumps disabled; the daemon already marks itself non-dumpable.
5. **Watch for seal health.**
   - Alert on daemon notices about the seal key, such as "seal key could not be saved" or the key being missing or unusable at startup, and on `log_tamper` frames.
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
