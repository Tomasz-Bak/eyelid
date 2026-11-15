# Eyelid Workspace Codebase Audit

This document records the comprehensive audit of the Eyelid codebase across crates `eyelid-common`, `eyelid-bpf`, `eyelid-dns`, `eyelid-telemetry`, `eyelid-daemon`, and `eyelid-tui`, as well as setup scripts `scripts/install.sh` and `scripts/uninstall.sh`.

Issues are classified into:
1. **Fixed**: Logic bugs, security/correctness issues, and magic number / repetition cleanups resolved across Slices 1–7.
2. **Open (Design Call Needed)**: Valid structural or architectural findings that require cross-cutting design decisions before implementation.
3. **Rejected Claims**: Hypothesized issues investigated and verified to be false or benign by design.

---

## 1. Fixed Findings

| ID | Severity | Location | Description | Status |
|---|---|---|---|---|
| FIX-01 | P2 | `crates/eyelid-common/src/events.rs:284` | IPv6 socket address formatting lacked square brackets (`{saddr}:{sport} -> {daddr}:{dport}`), rendering IPv6 endpoints ambiguous. Resolved by formatting `SocketAddr::new` endpoints as `[::1]:443 -> [::2]:80`. | Fixed (Slice 1) |
| FIX-02 | P1 | `crates/eyelid-dns/src/proxy.rs:363` | `forward_to_upstream` accepted the first datagram received on the socket without checking transaction ID, QR bit, or packet length. Resolved by validating header length, matching transaction ID, verifying `is_response`, and looping until deadline. | Fixed (Slice 3) |
| FIX-03 | P1 | `crates/eyelid-dns/src/proxy.rs:371` | `timeout_ms == 0` bypassed socket timeout configuration, causing the single-threaded proxy to hang indefinitely on a dropped upstream datagram. Resolved by enforcing `timeout_ms > 0` and setting socket read/write timeouts unconditionally. | Fixed (Slice 3, 5) |
| FIX-04 | P1 | `crates/eyelid-dns/src/proxy.rs:319`, `crates/eyelid-dns/src/wire.rs` | Malformed non-query datagrams (QR=1) and runt packets (< 12 bytes) were replied to with FORMERR, creating potential recursive packet ping-pong loops between DNS servers. Resolved by dropping non-query and sub-header datagrams silently without generating responses or telemetry events. | Fixed (Slice 3) |
| FIX-05 | P1 | `crates/eyelid-dns/src/proxy.rs:164, 256, 350` | UDP DNS queries were falsely attributed to TCP sockets sharing the same ephemeral port via an incorrect `resolve_pid(6, port)` fallback. Resolved by removing the cross-protocol TCP fallback. | Fixed (Slice 3) |
| FIX-06 | P2 | `crates/eyelid-dns/src/proxy.rs:337` | On upstream resolution failure, `handle_packet` returned early before invoking the event handler or refreshing attribution, causing failed resolutions to be missing from telemetry. Resolved by executing attribution refresh and event emission on error paths. | Fixed (Slice 3) |
| FIX-07 | P2 | `crates/eyelid-dns/src/wire.rs:223` | DNS label length mask `(len & 0xC0) != 0` matched label lengths 64..=191, causing `LabelTooLong` to be unreachable and misreported as `CompressionInQuestion`. Resolved by strictly checking `len & 0xC0 == 0xC0` for pointers and `len > 63` for `LabelTooLong`. | Fixed (Slice 3) |
| FIX-08 | P2 | `crates/eyelid-dns/src/blocklist.rs:141` | Adblock exception rules (`@@||domain.com^`) were parsed as literal rules and inserted into exact match tables. Resolved by skipping rule lines starting with `@@` without incrementing the rule count. | Fixed (Slice 3) |
| FIX-09 | P1 | `crates/eyelid-telemetry/src/processor.rs:99` | When a socket event was observed before a process exec event, `live` stored the socket event timestamp as the process start time, causing subsequent `ProcessExit` events to report socket age instead of true process duration. Resolved by storing `Option<u64>` start times and only calculating duration if exec was observed. | Fixed (Slice 4) |
| FIX-10 | P2 | `crates/eyelid-telemetry/src/whitelist.rs:55` | Whitelist line parsing used `split_once('#')`, which stripped file paths containing `#` characters (e.g., `/opt/c#/app`). Resolved by treating `#` as a comment delimiter only when at line start or preceded by ASCII whitespace. | Fixed (Slice 4) |
| FIX-11 | P1 | `crates/eyelid-daemon/src/config.rs:379` | TOML section headers containing inline comments (e.g., `[dns] # resolver`) caused configuration parsing to fail with a syntax error. Resolved by stripping comments prior to evaluating section headers. | Fixed (Slice 5) |
| FIX-12 | P2 | `crates/eyelid-daemon/src/config.rs:316` | `--help` and `--version` CLI flags attempted to parse the configuration file before displaying output, failing if the config file was absent. Resolved by checking help/version flags immediately after CLI parsing and bypassing config file loading. | Fixed (Slice 5) |
| FIX-13 | P2 | `crates/eyelid-daemon/src/privileges.rs:5, 70` | Privileged port limit was evaluated as `<= 1024`, incorrectly classifying port 1024 as privileged. Resolved by introducing `PRIVILEGED_PORT_LIMIT = 1024` and enforcing `< 1024`. | Fixed (Slice 5) |
| FIX-14 | P1 | `crates/eyelid-daemon/src/coordinator.rs:259` | SIGHUP dynamic reload telemetry lines formatted paths using raw `path.display()` without JSON string escaping, causing corrupt NDJSON if paths contained quotes, and blocklist reload records lacked `"target"`. Resolved by serializing structured reload records via `serde_json`. | Fixed (Slice 5) |
| FIX-15 | P1 | `crates/eyelid-daemon/src/coordinator.rs:191` | The DNS proxy thread swallowed errors returned by `run_with_shutdown`, allowing the daemon to continue running without DNS service. Resolved by logging proxy failures and requesting daemon shutdown. | Fixed (Slice 5) |
| FIX-16 | P2 | `crates/eyelid-tui/src/source.rs:70` | `LogSource::stdin` set `O_NONBLOCK` on standard input (fd 0) and never restored the original file flags on shutdown, leaving the user terminal shell corrupted. Resolved by saving original flags and restoring them in `Drop`. | Fixed (Slice 6) |
| FIX-17 | P3 | `crates/eyelid-tui/src/source.rs:117` | `feed_partial` called `partial.drain(..=pos)` on each newline, causing quadratic memory copying per chunk. Resolved by indexing lines in-place and performing a single drain per read buffer. | Fixed (Slice 6) |
| FIX-18 | P2 | `crates/eyelid-tui/src/term.rs` | Terminal signal handling omitted `SIGQUIT`, causing `kill -QUIT` to leave the terminal locked in raw mode. Resolved by trapping `SIGQUIT` and restoring terminal mode. | Fixed (Slice 6) |
| FIX-19 | P1 | `scripts/install.sh:154` | Scoped IPv6 nameservers (e.g. `fe80::1%eth0`) in `/etc/resolv.conf` were parsed as `[fe80::1%eth0]:53`, failing socket address validation after rewriting `/etc/eyelid/eyelid.toml`. Resolved by filtering out scoped addresses containing `%`. | Fixed (Slice 7) |
| FIX-20 | P2 | `scripts/install.sh:163` | Upstream replacement regex `^upstream = ` failed when TOML keys had leading whitespace. Resolved by matching `^[[:space:]]*upstream[[:space:]]*=`. | Fixed (Slice 7) |
| FIX-21 | P2 | `scripts/uninstall.sh:37` | Resolver cleanup awk script dropped the line following the marker unconditionally even if it was not `nameserver 127.0.0.1`. Resolved by validating that the skipped line specifically matches `nameserver 127.0.0.1`. | Fixed (Slice 7) |
| FIX-22 | P2 | `crates/eyelid-dns/src/proxy.rs:215`, `crates/eyelid-common/src/events.rs` | Unparseable query datagrams were answered with FORMERR but reported as `DnsAction::BlockedNxDomain` (formerly OPEN-01), inflating blocked counters and mislabelling the action under sinkhole policy. Resolved by adding `DnsAction::Malformed` (`"malformed"` in NDJSON, `[DNS-MALF]` / `FORMERR` in ANSI and TUI) and `DnsAction::is_blocked()`, which the TUI blocked counters now use. | Fixed |
| FIX-23 | P2 | `crates/eyelid-telemetry/src/processor.rs` | `TapProcessor` cleared the whole `live` table at 65,536 entries and the whole `trusted_pids` set at 16,384 (formerly OPEN-02), losing exit durations and re-emitting whitelisted exits. Resolved by merging trust into a single `live` table (`LiveProc { start_ns, comm, trusted }`) and evicting only the oldest quarter on overflow (`evict_oldest`). | Fixed |
| FIX-25 | P2 | `crates/eyelid-telemetry/src/helper/`, `crates/eyelid-daemon/src/exe_helper.rs`, `processor.rs` | Relative-path, `/proc/self/exe`, fd-based, unreadable and other-namespace execs were unhashed or hashed as the wrong file (formerly OPEN-04); `/proc/<pid>/exe` is unreadable after the privilege drop. Resolved by a separate exe helper process forked before the drop that keeps only `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` under the daemon's uid, hashes the open `/proc/<pid>/exe` descriptor and returns digest and path (`exe_path` in NDJSON). Startup fails if it cannot confine itself; runtime loss degrades to path hashing with a notice (red `eyelid-top` header). Known gap: a PID that re-execs into a binary with the same `comm` between the event and the lookup is attributed to the new binary. | Fixed |
| FIX-24 | P3 | `crates/eyelid-tui/src/model.rs` | `Model` removed a process's connections with `conns.retain(\|_, c\| c.pid != pid)`, scanning every connection on every process exit. Resolved by adding a `pid_conns: HashMap<u32, Vec<ConnKey>>` index kept in sync by `insert_conn`, `remove_conn` and `remove_pid_conns` (including capacity eviction and re-ownership of a five-tuple), so an exit costs O(that process's connections). | Fixed |
| FIX-26 | P3 | `crates/eyelid-tui/src/ui/format.rs` | `fit`/`fit_right` counted width with `chars().count()`, so wide (CJK, emoji) and zero-width characters in process names and paths misaligned rows (formerly OPEN-05). `sanitize` also let C1 controls (U+009B CSI) and bidi overrides through, allowing terminal-sequence injection and right-to-left spoofing. Resolved by making `sanitize` ASCII-only plus the UI's own glyphs (`│ █ ↑ ↓ …`); every other character, including all control, bidi, zero-width and wide characters, displays as `?`, so one `char` is always one column. The NDJSON log is unchanged. | Fixed |
| FIX-27 | P3 | `crates/eyelid-tui/src/keys.rs`, `main.rs` | The key decoder resolved each `read` independently, so a sequence split across reads (a trailing lone ESC, `ESC [`, `ESC O`, or a truncated multi-byte character) produced a spurious `Esc` (clearing the filter) plus stray characters, and dropped the arrow key or character (formerly OPEN-06). Resolved by `decode_partial` plus a stateful `KeyReader` that holds a trailing partial sequence until more bytes arrive or `ESC_TIMEOUT` (50 ms) passes with no input, then resolves it as typed; the main loop shortens its poll timeout to wake for the flush. A genuine Esc key press is delayed by up to 50 ms. | Fixed |
| FIX-28 | P2 | `crates/eyelid-daemon/src/pidfile.rs` | `PidFile::drop` unlinked the path before releasing the lock (formerly OPEN-07). Because `flock` locks the inode, a second instance could lock the old inode while a third created and locked a new one at the same path, so two daemons ran; the unlink also failed silently with `EACCES` after the privilege drop when the directory was not owned by the daemon user. Resolved by never unlinking: `Drop` truncates the file while still holding the lock (works on the open fd after the drop) and then unlocks, so the path keeps one inode and never advertises a dead PID. After a `SIGKILL` the file keeps the dead PID until the next start; readers must rely on the lock, not the content. | Fixed |
| FIX-29 | P2 | `crates/eyelid-telemetry/src/socket_table.rs` | `SocketTable::resolve_comm`, called on the single DNS thread, fell back to reading `/proc/<pid>/comm` when no tracked socket carried a comm (formerly OPEN-08). The fallback rarely fired and when it did it either failed (the tap thread's own `/proc` read had already failed) or, after the process exited, returned the comm of an unrelated process that reused the PID. Resolved by making `resolve_comm` in-memory only; the comm is recorded by the tap thread at insert time (exec event, or a `/proc` read made there). A missing comm is left absent and `eyelid-top` falls back to its process table. | Fixed |
| FIX-30 | P3 | `crates/eyelid-daemon/src/privileges.rs` | `--user`/`--group` were resolved only by name (`getpwnam`/`getgrnam`), so `--user 1000 --group 1000` failed unless an account literally named `1000` existed (formerly OPEN-09). Resolved in `resolve_target`: a name that exists always wins; only if none exists and the string parses as a number is it looked up with `getpwuid`/`getgrgid`. The ID must still exist in the database, and numeric 0 is still refused as root. | Fixed |
| FIX-31 | P3 | `crates/eyelid-bpf/src/bpf/*.bpf.c`, `crates/eyelid-bpf/src/lib.rs` | Event timestamps were `bpf_ktime_get_ns()` (`CLOCK_MONOTONIC`, stopped during suspend) plus a `REALTIME - MONOTONIC` offset sampled once at load, so after a suspend of `S` seconds every absolute timestamp was `S` seconds in the past (formerly OPEN-10; durations were unaffected). Resolved by timestamping in the probes with `bpf_ktime_get_boot_ns()` (`CLOCK_BOOTTIME`, counts suspend; kernel 5.8+) and converting with `realtime_boot_offset_ns()` (`REALTIME - BOOTTIME`), resampled on every `Taps::poll` so wall-clock steps are followed too. Events already queued across a clock step carry an error of the step size. Verified by a unit test and a root test against a real exec event; no real suspend/resume was exercised. | Fixed |
| FIX-32 | P2 | `crates/eyelid-dns/src/proxy.rs`, `crates/eyelid-common/src/events.rs`, daemon config | One thread served every DNS query and `forward_to_upstream` blocked it for up to `timeout_ms` (2 s), so a slow or dead upstream stalled all clients, including queries answered locally from the blocklist (formerly OPEN-11). Resolved: `run_with_shutdown` keeps receive, policy and blocklist answers on the calling thread and hands allowed queries to `workers` forwarding threads (default 4, `[dns] workers` / `--workers`, 1-64) through a bounded queue (16 per worker). A full queue, or shutdown with queries still queued, answers SERVFAIL immediately and emits a `DnsEvent` with the new `DnsAction::Overloaded` (`"overloaded"`, `[DNS-SHED]`, `SHED` in `eyelid-top`; not counted as blocked), so shed load is visible per query. Each forward still uses its own socket and random source port. Known limits: more than `workers` simultaneously stalled queries still delay forwarding (not blocklist answers); a flood of distinct names can fill the queue and cause shedding. | Fixed |
| FIX-33 | P1 | `crates/eyelid-dns/src/{capture,packet,observer}.rs`, `crates/eyelid-telemetry/src/encrypted_dns.rs`, daemon | The DNS proxy only saw queries that clients chose to send it. Making it the host resolver meant rewriting `/etc/resolv.conf` (a resolver guard that fights VPN and DHCP clients for the file, formerly OPEN-12), and a daemon crash or stall took name resolution down with it (formerly OPEN-11, FIX-32's worker pool). Replaced by a passive observer: an `AF_PACKET` socket with a locked classic-BPF filter for UDP port 53 (opened before the privilege drop; `CAP_NET_RAW`) feeds a pairing table that emits one `DnsEvent` per exchange with the resolver address, `rcode`, latency and attribution. Loopback's double delivery is collapsed, fragments and IPv6 extension headers are rejected, the pending table is bounded and kernel drops are reported. The proxy, forwarder, resolver guard, `listen`/`upstream`/`action`/`timeout_ms`/`workers` settings and `--set-resolver` are removed; blocklist matches are only tagged (`DnsAction::Listed`). Encrypted DNS is logged as `encrypted_dns` records from socket events (TCP/UDP 853, known DoH endpoints). `install.sh` removes the legacy `nameserver 127.0.0.1` entry before the new daemon starts. Verified by unit tests, root capture tests against the real kernel and a Docker end-to-end run. Known blind spots: DNS over TCP, DoH to unlisted resolvers, HTTP/3. | Fixed |

### Constants Introduced & Redundancy Eliminated

- **Shared Protocols & Utilities:** Created `eyelid_common::proto` containing standardized protocol numbers (`IPPROTO_TCP`, `IPPROTO_UDP`, `AF_INET`, `AF_INET6`, `DNS_PORT`), kernel TCP states (`TCP_*`), DNS record types (`QTYPE_*`), and `protocol_name()`. Created `eyelid_common::util` for shared nanosecond constants (`NANOS_PER_SEC`, `NANOS_PER_MILLI`), epoch time (`now_epoch_ns()`), and unified 32-byte hexadecimal encoding and decoding (`hex_encode_32`, `hex_decode_32`).
- **eBPF & Syscall Constants:** Centralized BPF syscall commands (`BPF_MAP_CREATE`, `BPF_PROG_LOAD`), map types (`BPF_MAP_TYPE_HASH`, `BPF_MAP_TYPE_ARRAY`, `BPF_MAP_TYPE_RINGBUF`), program types (`BPF_PROG_TYPE_TRACEPOINT`), flags (`BPF_ANY`, `BPF_NOEXIST`), perf event constants (`PERF_EVENT_IOC_SET_BPF`, `PERF_EVENT_IOC_ENABLE`), ring buffer constants (`BPF_RINGBUF_BUSY_BIT`, `BPF_RINGBUF_DISCARD_BIT`, `BPF_RINGBUF_HDR_SZ`, `RINGBUF_BYTES`), and ELF/BTF parser constants.
- **DNS Wire Constants:** Centralized DNS wire parser constants (`LABEL_POINTER_MASK`, `MAX_LABEL_LEN`, `MAX_DOMAIN_LEN`, `QUESTION_TRAILER_LEN`, `RR_FIXED_LEN`, `QNAME_PTR`).
- **Deduplication:** Consolidated duplicate BPF map creation logic into `create_map`, unified io error context mapping with `sys::context`, merged C-string parsing across ELF and BTF into `read_cstr`, replaced multiple hex conversion utilities with `eyelid_common::util`, replaced ad-hoc `/proc/<pid>/comm` readers with `read_proc_comm`, unified socket table unindexing into `unindex`, streamlined DNS header building via `push_header`, deduplicated CLI option parsing via `take_value` and type parsers (`parse_socket_addr`, `parse_num`), and unified terminal buffer writes (`write_all_fd`) and table rendering (`render_table`).

---

## 2. Open Findings (Design Call Needed)

The following items are confirmed structural or architectural limitations that require explicit design decisions:

### OPEN-03: Bounded O(N) `min_by_key` Linear Eviction Scans (Accepted)
- **Location:** `crates/eyelid-telemetry/src/hasher.rs:165`, `crates/eyelid-telemetry/src/domain_cache.rs:59`, `crates/eyelid-tui/src/model.rs:80` (`evict_oldest`)
- **Severity:** P3
- **Description:** Bounded caches scan the whole map with `min_by_key` to find the oldest entry once at capacity: `Blake3Hasher::insert_cache` (4,096 entries, only on a miss that already costs a full file hash), `DomainCache::record_event` (16,384 entries under the write lock, once per new IP), and the TUI `Model` procs/conns/domains maps (32,768 / 16,384 / 4,096 entries, only when saturated). Memory and per-insert work are both bounded; estimated cost is microseconds to tens of microseconds per eviction (not benchmarked).
- **Decision:** Accepted. Revisit with a measurement if any of these caps are raised substantially. The one rate-dependent scan, TUI `conns.retain` on every process exit, was fixed separately (FIX-24).
- **Design Options if revisited:**
  1. Maintain an auxiliary generation/LRU queue for O(1) eviction.
  2. Batch-evict the oldest quarter per pass, as `TapProcessor` does (FIX-23).

### OPEN-13: fib Probes Attribute Input and Forwarded Route Lookups to Unrelated Processes
- **Location:** `crates/eyelid-bpf/src/bpf/socket.bpf.c` (`trace_fib_table_lookup`, `trace_fib6_table_lookup`)
- **Severity:** P1
- **Description:** The probes filter only on protocol and destination port. Route lookups for received or forwarded packets (a LAN host querying a DNS server on this machine, Docker containers) also hit the tracepoint, in softirq context, where `bpf_get_current_pid_tgid()` is whatever task was interrupted. The result is a `SocketTable` entry crediting that unrelated process with the remote client's port, which the observer then reports as `client_pid`.
- **Planned fix:** Keep only locally originated output lookups (`ctx->iif == LOOPBACK_IFINDEX`). Plan: `docs/plans/dns-data-edge-cases.md`, Slice A.

### OPEN-14: DNS Attribution Matches on Client Port Only
- **Location:** `crates/eyelid-telemetry/src/socket_table.rs` (`impl PidResolver for SocketTable`), `crates/eyelid-dns/src/observer.rs` (`finish`, `malformed`)
- **Severity:** P1
- **Description:** `resolve_pid(UDP, client_port)` ignores the addresses. A query from another host or a container whose source port equals a local UDP socket's port is credited to the local process.
- **Planned fix:** Attribute only when the socket's last routed destination equals the query's server address (`resolve_udp_client(client_port, server)`). Plan: Slice C1.

### OPEN-15: Attribution Races the Tap Thread
- **Location:** `crates/eyelid-dns/src/observer.rs` (`finish`)
- **Severity:** P2
- **Description:** The PID is looked up the moment a response pairs. On loopback or a fast LAN the response can arrive before the tap thread has drained the fib event from the ring buffer, so the exchange is logged without a PID.
- **Planned fix:** Park an unattributed exchange for up to 250 ms and retry the lookup. Feed the domain cache at pairing time so connection labelling is not delayed. Plan: Slices C4 and C5.

### OPEN-16: Bridged, Container and NAT Traffic Produces Duplicate Events
- **Location:** `crates/eyelid-dns/src/observer.rs` (`on_query`, `on_response`), `crates/eyelid-dns/src/capture.rs`
- **Severity:** P2
- **Description:** The capture covers every interface, so a container's query is seen on its veth, the bridge (`docker0`, `br-*`) and the uplink after NAT. Query copies with the same key are merged, but extra response copies become `unsolicited` events, and the NAT copy forms a second exchange under the host's address. Only the loopback double delivery is suppressed today.
- **Planned fix:** Keep recently completed keys to drop later copies. Match NAT copies by (server, id, name, type). Plan: Slice C6.

### OPEN-17: Non-DNS Traffic on UDP Port 53 Floods Malformed Events
- **Location:** `crates/eyelid-dns/src/observer.rs` (`on_datagram`, `malformed`)
- **Severity:** P2
- **Description:** Every unparseable port-53 datagram emits a `Malformed` event. VPNs that tunnel over port 53 (Mullvad's automatic anti-censorship mode may pick it; this host runs Mullvad with anti-censorship `auto`) would emit one event per tunnel packet.
- **Planned fix:** At most one `Malformed` event per (client, server) flow per 60 s, plus a periodic `notice` with the number suppressed. Plan: Slice C7.

### OPEN-18: Timestamps and Latency Come from Userspace Read Time
- **Location:** `crates/eyelid-dns/src/observer.rs` (`run`, `now_ns`, latency in `on_response`), `crates/eyelid-dns/src/capture.rs` (`recv`)
- **Severity:** P3
- **Description:** Packets are stamped with `SystemTime::now()`, and latency is measured with `Instant` when the daemon reads them. Under load, a query and its response read in the same batch show about 0 µs, and timestamps lag the wire.
- **Planned fix:** Use kernel receive timestamps (`SO_TIMESTAMPNS`, `SCM_TIMESTAMPNS` via `recvmsg`). Plan: Slice C2.

### OPEN-19: Unsolicited Responses Feed the IP-to-Domain Cache
- **Location:** `crates/eyelid-daemon/src/coordinator.rs` (observer emit closure), `crates/eyelid-telemetry/src/domain_cache.rs` (`record_event`)
- **Severity:** P2
- **Description:** A response with no matching query still produces a `DnsEvent` with answers, and `record_event` caches them. Anyone able to put a forged port-53 datagram on a captured interface can therefore make later connections to an address show a chosen domain. The event also does not say that the query was never seen.
- **Planned fix:** Cache answers only from paired exchanges, and add an `unsolicited` field to `DnsEvent`. Plan: Slices B and C3–C4.

### OPEN-20: Truncated Responses Look Complete
- **Location:** `crates/eyelid-dns/src/observer.rs` (`on_response`), `crates/eyelid-common/src/events.rs` (`DnsEvent`)
- **Severity:** P3
- **Description:** A response with the TC flag set is logged as a normal answer, often `NOERROR` with no addresses. The client's retry over TCP is not captured (DNS over TCP is out of scope), so the record understates what was resolved.
- **Planned fix:** Add a `truncated` field (`NOERROR+TC` in ANSI output and `eyelid-top`). Plan: Slices B and C3.

### OPEN-21: IPv6 Capture Has No Root Test
- **Location:** `crates/eyelid-dns/tests/capture.rs`, `docker/stages.sh` (`stage_taps`)
- **Severity:** P3
- **Description:** The root capture tests and the end-to-end stage exercise IPv4 only. The IPv6 decode path is unit-tested on byte fixtures but has never run against the kernel (loopback double delivery, filter offsets at byte 40/42).
- **Planned fix:** Add `exchange_on_ipv6_loopback_is_captured_once_and_paired` over `[::1]:53`. Plan: Slice C8.

### OPEN-22: SocketTable Keys IPv4 and IPv6 Sockets by Port Alone (Accepted for Now)
- **Location:** `crates/eyelid-telemetry/src/socket_table.rs` (`by_endpoint: HashMap<(u8, u16), SocketEntry>`)
- **Severity:** P3
- **Description:** An IPv4 and an IPv6 socket of the same protocol bound to the same port overwrite each other's entry, so one of them loses attribution. Rare with ephemeral ports.
- **Decision:** Not scheduled. Revisit if attribution gaps are observed; the fix is keying by family as well.

---

## 3. Rejected Claims (Verified False or Benign)

During initial exploratory scans, several hypotheses were raised that were subsequently investigated and verified to be false:

1. **Claim: `perf_event_open(cpu=0)` loses tracepoint events on multi-core systems.**
   - **Verification:** False. In Linux, attaching an eBPF program to a tracepoint via `PERF_EVENT_IOC_SET_BPF` on a file descriptor opened with `pid = -1, cpu = 0` attaches the BPF probe system-wide across all online CPUs. Standard kernel documentation and libbpf follow this exact convention, and live multi-core event reception has been repeatedly confirmed.

2. **Claim: The BPF ring buffer consumer can observe uninitialized record headers (`hdr == 0`).**
   - **Verification:** False. The kernel BPF ringbuf implementation writes the record header with the `BPF_RINGBUF_BUSY_BIT` set prior to publishing `producer_pos` with a release memory barrier. The userspace consumer (`RingBuf::drain`) performs an `Acquire` memory load of `producer_pos` before reading the header, guaranteeing that uninitialized memory is never observed.

3. **Claim: Relocation arithmetic `sym_idx * 24` and `byte_off + 16` in `elf.rs` can overflow.**
   - **Verification:** False. The eBPF object code is a trusted compile-time asset embedded directly in the binary. On 64-bit platforms, arithmetic is evaluated in 64-bit `usize` where section sizes are bounded to several kilobytes and symbol indices cannot exceed 32 bits, making overflow mathematically impossible.

4. **Claim: `uninstall.sh` must retain `/etc/logrotate.d/eyelidd`.**
   - **Verification:** False. Once the service and daemon binaries are removed, no running process exists to write logs to `/var/log/eyelid`. Retaining the logrotate script leaves orphan configuration referencing removed services.

5. **Claim: Sockets should be purged from `SocketTable` immediately upon leaving `TCP_ESTABLISHED`.**
   - **Verification:** False. Sockets in intermediate termination states (`TCP_FIN_WAIT1`, `TCP_FIN_WAIT2`, `TCP_CLOSE_WAIT`, `TCP_LAST_ACK`, `TCP_TIME_WAIT`) continue to hold their local port bindings in the kernel until transitioning to `TCP_CLOSE`. Removing them early causes late in-flight packet attribution to fail.

6. **Claim: Log rotation introduces a race condition in the TUI reader `open` loop.**
   - **Verification:** False. The TUI reader detects rotation via file inode changes and drains the previous file descriptor to completion before opening the new file handle. A race would require multiple rotations within milliseconds during active draining, which does not occur under normal logrotate configurations.

### Rejected test-review claims

Raised by automated test-validity scans (archived in `docs/archive/TEST_AUDIT.md`) and verified false:

7. `taps.rs::root_passive_connection_attributed_to_listener` is WEAK: `socket.bpf.c` gives `TCP_SYN_RECV` sockets a PID solely via the `listen_pids` BPF map with no `current` fallback, so matching the test PID proves listener attribution.
8. `taps.rs::root_signal_exit_status` and `root_exec_and_exit_events` are BRITTLE: a SIGKILL issued before `execve` completes still yields exit code 137 for that PID, and the root stage container always runs as UID 0 with `/bin/sh` present.
9. `hasher::tests::test_file_modification_updates_hash` is BRITTLE: the cache key is `(dev, ino, mtime_sec, mtime_nsec)`, and the 15 ms sleep exceeds one Linux timer jiffy (1-10 ms).
10. `coordinator::tests::test_coordinator_bpf_requires_root`, `privileges::tests::test_drop_privileges_non_root_noop` and `test_capability_report_evaluation` are VACUOUS: the non-root unit stage deliberately exercises the non-root branch, and the root-guarded paths are validated by the Docker root e2e stage.
11. `proxy::tests::test_upstream_failure_still_emits_event` asserting `DnsAction::Allowed` is WRONG: `DnsAction` records the proxy's policy decision for the query, not the upstream transport outcome.
12. `wire::parse_answer_addrs` panics on malformed A/AAAA `rdlength` (P0 crash) is false: parsing is guarded by `rdlength == 4/16` and slice bounds checks, so it is a behavior check, not a crash.
13. `processor::tests::test_socket_first_process_exit_has_no_duration` is BRITTLE: it asserts that no exit duration is recorded (`duration_ms == None`), not comm resolution, so it passes even when `/proc` is unmounted.
14. `proxy::tests::test_response_packet_is_dropped` is BRITTLE/WEAK: the 200 ms socket read timeout deliberately verifies that invalid responses are dropped without hanging.
