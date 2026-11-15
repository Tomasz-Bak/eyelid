> **Archived snapshot (measured 2026-11-09/10), not maintained.** Test counts, coverage, mutation scores, per-test verdicts and `file:line` references are as of that run and have drifted. Mutation-run settings and results have moved to the README ("Docker test stages").

# Eyelid Test Review: Validity, Surface, Composition

## 1. Method

- **Date:** 2026-11-09
- **Tooling:**
  - `cargo-llvm-cov` 0.9.1 (LLVM source-based code coverage)
  - `cargo-mutants` 27.1.0 (`scripts/docker-test.sh --mutants`; inside the container: `cargo mutants --workspace -j 1 --minimum-test-timeout 10 --output /mutants/out --exclude 'crates/eyelid-bpf/build.rs'`)
  - Resource limits (added after unbounded-allocation mutants ramped container memory to the cap):
    - Container: `--memory`/`--memory-swap` = `EYELID_MUTANTS_MEM` (default `6g`), `--cpus` and `CARGO_BUILD_JOBS` = `EYELID_MUTANTS_CPUS` (default `4`).
    - Test binaries only: cargo target runner `prlimit --as=$EYELID_MUTANTS_AS_BYTES --` (default 2 GiB), so `rustc` is unaffected and runaway allocation fails fast as a caught mutant.
    - Timeout: `--minimum-test-timeout $EYELID_MUTANTS_TIMEOUT` (default 10 s; cargo-mutants scales from the measured baseline above that floor).
    - `eyelid-tui/src/keys.rs::decode` carries `debug_assert!(i > prev)` so non-advancing-loop mutants panic instead of timing out.
  - Scope a run with `EYELID_MUTANTS_ARGS`, e.g. `EYELID_MUTANTS_ARGS="--file crates/eyelid-tui/src/keys.rs"`.
  - Latest full-workspace run with these limits: 2038 mutants in 27 min, peak container memory 1.92 GiB; 1659 caught, 310 missed, 10 timeouts, 59 unviable.
  - Environment: unprivileged non-root unit-stage container (`tester:tester`, uid 1000).
- **Measurement Boundary:**
  - Mutation testing is conducted in the non-root unit-stage environment. Root taps tests (`crates/eyelid-bpf/tests/taps.rs` and `sys.rs`) and end-to-end integration checks (`docker/stages.sh stage_e2e`) require kernel capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, `EUID 0`), tracepoint mounts, or live daemon processes; they are not mutation-measured.

## 2. Composition

### Crate Test Breakdown

| crate | unit tests | integration tests | root-ignored | e2e checks | helper defs | sync sleeps | host deps |
|---|---|---|---|---|---|---|---|
| eyelid-bpf | 63 | 11 | 12 | 0 | 7 | 0 | `/bin/sh`, `/bin/sleep`, `/bin/true`, `127.0.0.1:53`, `/proc/net/tcp*`, `/proc/*/fd/*`, `/sys/kernel/btf/vmlinux`, `/sys/kernel/tracing` |
| eyelid-common | 22 | 0 | 0 | 0 | 0 | 0 | none (in-memory only) |
| eyelid-daemon | 44 | 0 | 0 | 0 | 3 | 0 | `/proc/sys/net/ipv4/ip_unprivileged_port_start`, ports `127.0.0.1:1`, `127.0.0.1:9`, `nobody`/`nogroup` |
| eyelid-dns | 80 | 0 | 0 | 0 | 4 | 0 | none (ephemeral port `:0`) |
| eyelid-telemetry | 47 | 0 | 0 | 0 | 5 | 0 | `/proc/{pid}/comm`, `/dev/null` |
| eyelid-tui | 66 | 0 | 0 | 0 | 2 | 0 | `/tmp` |
| docker/stages.sh (e2e/taps) | 0 | 11 | 11 | 15 | 8 | 0 | `/proc`, `/sys/kernel/tracing`, `/sys/kernel/btf/vmlinux`, `/bin/true`, `/usr/bin/id`, `/usr/bin/whoami`, `nc`, `dig`, `setpriv`, `jq`, `awk`, ports 53, 5301, 9, 18080, users `tester`, `root` |
| TOTAL | 322 | 11 | 12 | 15 | 29 | 0 | — |

### Layering & Test Architecture

- **Unit Tests (322 tests):** Fast, hermetic, stack-isolated or ephemeral-socket/temporary-fixture tests executed under unprivileged non-root user (`tester`, uid 1000). Zero fixed sleeps are used for synchronization across all unit test suites. Sockets bind to ephemeral kernel-allocated ports (`:0`), and filesystem fixtures use per-test unique paths.
- **Root Taps Tests (12 tests):** Comprises 11 integration tests in `crates/eyelid-bpf/tests/taps.rs` and 1 unit test in `crates/eyelid-bpf/src/sys.rs` marked `#[ignore = "requires root"]`. Exercised sequentially in `docker/stages.sh stage_taps` with EUID 0 to load eBPF bytecode into the kernel, attach tracepoints to `sched:sched_process_exec`, `sched:sched_process_exit`, and `sock:inet_sock_set_state`, and intercept live kernel events.
- **End-to-End System Checks (15 checks):** Executed in `docker/stages.sh stage_e2e` within a dedicated container environment. Validates full daemon runtime lifecycle, CLI argument verification, privilege drop to non-root target (`tester`), dynamic list reload via `SIGHUP`, DNS query interception on port 53 with NXDOMAIN blocking, active socket attribution via `nc` listener, and JSON NDJSON schema conformance with `jq`.

### Helper Consolidation

- **Centralized `test_support` Modules:** Created `crates/eyelid-daemon/src/test_support.rs` and `crates/eyelid-telemetry/src/test_support.rs`. These provide:
  - `unique_temp_path(prefix, ext)`: Combines system temp dir, prefix, process ID, nanosecond timestamp, and an atomic sequence counter (`AtomicU64`) to guarantee collision-free path generation.
  - `TempTestFile`: RAII temporary fixture ensuring deterministic cleanup on drop. In `eyelid-telemetry`, `update_content` encapsulates a 15 ms delay ensuring `mtime_nsec` advances beyond Linux timer jiffy resolution for hasher cache invalidation.
- **Migrated Sites:** Eliminated ad-hoc `duration_since(UNIX_EPOCH)` and manual PID/nanosecond path generation in `coordinator.rs`, `config.rs`, `pidfile.rs`, `hasher.rs`, `processor.rs`, and `whitelist.rs`.
- **Remaining Duplication:** `crates/eyelid-tui/src/source.rs` retains an isolated `TempTestFile` implementation for single-crate NDJSON reader unit tests.

## 3. Test Surface

| file | lines % round 2 | lines % now | caught | missed | timeout | unviable | mutation score before | after |
|---|---|---|---|---|---|---|---|---|
| eyelid-bpf/src/btf.rs | 83.63% | 92.49% | 126 | 33 | 0 | 0 | 79.25% | 100.00% |
| eyelid-bpf/src/decode.rs | 97.87% | 99.24% | 29 | 4 | 0 | 1 | 87.88% | 93.94% |
| eyelid-bpf/src/elf.rs | 83.50% | 92.46% | 99 | 13 | 0 | 1 | 88.39% | 99.11% |
| eyelid-bpf/src/lib.rs | 81.82% | 83.99% | 5 | 34 | 0 | 2 | 12.82% | 17.95% |
| eyelid-bpf/src/ringbuf.rs | 94.03% | 94.03% | 35 | 18 | 0 | 0 | 66.04% | 64.71% |
| eyelid-bpf/src/seed.rs | 94.06% | 94.42% | 28 | 23 | 0 | 1 | 54.90% | 64.71% |
| eyelid-bpf/src/sys.rs | 91.57% | 91.76% | 2 | 35 | 0 | 4 | 5.41% | 16.22% |
| eyelid-common/src/events.rs | 89.71% | 95.66% | 59 | 9 | 0 | 6 | 86.76% | 100.00% |
| eyelid-common/src/proto.rs | 100.00% | 100.00% | 4 | 0 | 0 | 0 | 100.00% | 100.00% |
| eyelid-common/src/util.rs | 100.00% | 100.00% | 33 | 4 | 0 | 2 | 89.19% | 97.30% |
| eyelid-daemon/src/config.rs | 92.07% | 93.29% | 62 | 11 | 0 | 7 | 84.93% | 94.52% |
| eyelid-daemon/src/coordinator.rs | 87.71% | 87.05% | 9 | 4 | 0 | 0 | 69.23% | 69.23% |
| eyelid-daemon/src/main.rs | 74.19% | 74.19% | 0 | 5 | 0 | 0 | 0.00% | 0.00% |
| eyelid-daemon/src/pidfile.rs | 88.81% | 88.49% | 12 | 9 | 0 | 2 | 57.14% | 66.67% |
| eyelid-daemon/src/privileges.rs | 88.17% | 88.17% | 11 | 18 | 0 | 2 | 37.93% | 37.93% |
| eyelid-daemon/src/signals.rs | 96.77% | 96.77% | 9 | 0 | 2 | 0 | 100.00% | 100.00% |
| eyelid-daemon/src/test_support.rs | — | 100.00% | 0 | 0 | 0 | 0 | — | — |
| eyelid-dns/src/blocklist.rs | 97.82% | 98.00% | 35 | 13 | 0 | 0 | 72.92% | 89.58% |
| eyelid-dns/src/proxy.rs | 93.70% | 96.09% | 40 | 15 | 0 | 12 | 72.73% | 98.18% |
| eyelid-dns/src/wire.rs | 95.93% | 97.47% | 449 | 43 | 0 | 4 | 91.26% | 96.54% |
| eyelid-telemetry/src/domain_cache.rs | 95.27% | 95.29% | 12 | 1 | 0 | 0 | 92.31% | 100.00% |
| eyelid-telemetry/src/hasher.rs | 95.78% | 98.22% | 33 | 5 | 0 | 0 | 86.84% | 86.84% |
| eyelid-telemetry/src/lib.rs | 100.00% | 100.00% | 2 | 2 | 0 | 0 | 50.00% | 50.00% |
| eyelid-telemetry/src/processor.rs | 98.00% | 97.92% | 17 | 5 | 0 | 0 | 77.27% | 77.27% |
| eyelid-telemetry/src/socket_table.rs | 95.95% | 96.02% | 25 | 3 | 0 | 2 | 89.29% | 100.00% |
| eyelid-telemetry/src/test_support.rs | — | 100.00% | 0 | 0 | 0 | 0 | — | — |
| eyelid-telemetry/src/whitelist.rs | 96.98% | 96.83% | 23 | 2 | 0 | 0 | 92.00% | 96.00% |
| eyelid-tui/src/keys.rs | 87.58% | 100.00% | 63 | 18 | 21 | 1 | 77.78% | 95.31% |
| eyelid-tui/src/main.rs | 24.35% | 24.35% | 4 | 47 | 0 | 1 | 7.84% | 7.84% |
| eyelid-tui/src/model.rs | 100.00% | 99.22% | 43 | 5 | 0 | 0 | 89.58% | 97.92% |
| eyelid-tui/src/source.rs | 93.60% | 95.94% | 56 | 27 | 2 | 3 | 67.47% | 89.16% |
| eyelid-tui/src/term.rs | 53.22% | 55.78% | 21 | 51 | 1 | 1 | 29.17% | 31.94% |
| eyelid-tui/src/ui/chrome.rs | 94.92% | 94.92% | 8 | 4 | 0 | 0 | 66.67% | 66.67% |
| eyelid-tui/src/ui/format.rs | 97.86% | 97.86% | 49 | 2 | 0 | 0 | 96.08% | 96.08% |
| eyelid-tui/src/ui/mod.rs | 96.00% | 96.07% | 14 | 8 | 0 | 3 | 63.64% | 77.27% |
| eyelid-tui/src/ui/table.rs | 100.00% | 100.00% | 21 | 5 | 0 | 4 | 80.77% | 80.77% |
| eyelid-tui/src/ui/views/connections.rs | 95.74% | 95.74% | 6 | 1 | 0 | 0 | 85.71% | 85.71% |
| eyelid-tui/src/ui/views/dns.rs | 98.90% | 98.90% | 13 | 4 | 0 | 0 | 76.47% | 76.47% |
| eyelid-tui/src/ui/views/events.rs | 94.44% | 94.44% | 6 | 0 | 0 | 0 | 100.00% | 100.00% |
| eyelid-tui/src/ui/views/processes.rs | 97.44% | 97.44% | 6 | 3 | 0 | 0 | 66.67% | 66.67% |
| TOTAL | 90.02% | 92.06% | 1469 | 484 | 26 | 59 | 75.22% | 84.11% |

Note: eBPF C programs (`crates/eyelid-bpf/src/bpf/*.bpf.c`) are compiled to BPF bytecode and loaded into the Linux kernel; their execution is not measured by cargo-llvm-cov.

## 4. Per-Test Verdicts

| test | location | target | class | P | evidence | action |
|---|---|---|---|---|---|---|
| `test_member_offset_direct` | `crates/eyelid-bpf/src/btf.rs:328` | `member_byte_offset` | VALID | - | Pins direct member offset lookup in struct (offset 0). Deterministic, fails on regression. | keep |
| `test_member_offset_through_anonymous_union` | `crates/eyelid-bpf/src/btf.rs:335` | `member_byte_offset`, `find_member` | VALID | - | Pins recursive member lookup across anonymous union and struct containers (offset 8). | keep |
| `test_member_offset_kind_flag_bitfield_encoding` | `crates/eyelid-bpf/src/btf.rs:342` | `member_byte_offset` | VALID | - | Pins kind-flag bitfield offset bit masking (offset 8). | keep |
| `test_member_offset_not_found` | `crates/eyelid-bpf/src/btf.rs:349` | `member_byte_offset` | MISPLACED | P2 | Asserts human-readable wording in `err.to_string().contains("task_struct.exit_code")` alongside `ErrorKind::NotFound`. | report (P2) |
| `test_rejects_bad_magic` | `crates/eyelid-bpf/src/btf.rs:360` | `member_byte_offset` | VALID | - | Pins rejection of corrupt BTF header magic with `ErrorKind::InvalidData`. | keep |
| `test_find_member_recursion_limit` | `crates/eyelid-bpf/src/btf.rs:368` | `find_member` | MISPLACED | P2 | Asserts error message text `contains("BTF recursion limit exceeded")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_member_offset_unaligned_bitfield_rejected` | `crates/eyelid-bpf/src/btf.rs:375` | `member_byte_offset`, `find_member` | MISPLACED | P2 | Asserts error message text `contains("bitfield not byte-aligned")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_member_byte_offset_rejects_bad_headers` | `crates/eyelid-bpf/src/btf.rs:390` | `member_byte_offset` | MISPLACED | P2 | Asserts error message texts (`"BTF data shorter than header"`, `"invalid BTF hdr_len"`, `"BTF sections out of bounds"`). | report (P2) |
| `test_member_offset_unsupported_kind` | `crates/eyelid-bpf/src/btf.rs:408` | `member_byte_offset` | MISPLACED | P2 | Asserts error message text `contains("unsupported BTF type kind: 31")`. | report (P2) |
| `test_find_member_depth_32_allowed` | `crates/eyelid-bpf/src/btf.rs:420` | `find_member` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:18:14: replace > with >= in find_member`). | keep |
| `test_find_member_invalid_type_id_zero` | `crates/eyelid-bpf/src/btf.rs:430` | `find_member` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:24:21: replace \|\| with && in find_member`). | keep |
| `test_find_member_anonymous_zero_type` | `crates/eyelid-bpf/src/btf.rs:440` | `find_member` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:66:23: replace > with >= in find_member`). | keep |
| `test_find_member_anon_type_boundary` | `crates/eyelid-bpf/src/btf.rs:455` | `find_member` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:67:52: replace - with / in find_member`). | keep |
| `test_find_member_depth_increments_on_recursion` | `crates/eyelid-bpf/src/btf.rs:479` | `find_member` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:71:108: replace + with * in find_member`). | keep |
| `test_member_byte_offset_header_exact_24_bytes` | `crates/eyelid-bpf/src/btf.rs:494` | `member_byte_offset` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:89:18: replace < with <= in member_byte_offset`). | keep |
| `test_member_byte_offset_hdr_len_equal_btf_len` | `crates/eyelid-bpf/src/btf.rs:503` | `member_byte_offset` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:108:32: replace > with >= in member_byte_offset`). | keep |
| `test_member_byte_offset_sections_at_exact_file_end` | `crates/eyelid-bpf/src/btf.rs:518` | `member_byte_offset` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:127:40: replace > with < in member_byte_offset`). | keep |
| `test_member_byte_offset_supports_all_btf_kinds` | `crates/eyelid-bpf/src/btf.rs:540` | `member_byte_offset` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/btf.rs:166:22: replace * with / in member_byte_offset`). | keep |
| `test_decode_exec` | `crates/eyelid-bpf/src/decode.rs:142` | `decode_event`, `EVENT_TYPE_PROCESS_EXEC` | VALID | - | Pins exact decoded `ProcessEvent` fields, comm, filename, uid, gid, ppid, pid, and realtime offset addition. | keep |
| `test_decode_exit` | `crates/eyelid-bpf/src/decode.rs:170` | `decode_event`, `EVENT_TYPE_PROCESS_EXIT`, `decode_exit_status` | VALID | - | Pins exact decoded `ProcessExitEvent` fields and exit code. | keep |
| `test_decode_socket_ipv4` | `crates/eyelid-bpf/src/decode.rs:190` | `decode_event`, `EVENT_TYPE_SOCKET_STATE` | VALID | - | Pins IPv4 endpoint decoding, ports, socket state transition, and timestamp calculation. | keep |
| `test_decode_socket_ipv6` | `crates/eyelid-bpf/src/decode.rs:224` | `decode_event`, `EVENT_TYPE_SOCKET_STATE` | VALID | - | Pins IPv6 endpoint decoding, ports, socket state transition, and timestamp calculation. | keep |
| `test_decode_rejects_short_and_unknown` | `crates/eyelid-bpf/src/decode.rs:260` | `decode_event` | WEAK | P0 | `short_exec` (303 bytes filled with 1u8) and `short_exit` (23 bytes filled with 2u8) have `event_type` 0x01010101 and 0x02020202, bypassing event-specific length guards and missing short-socket entirely; allows survivors `decode.rs:36:29 (< to >)`, `decode.rs:67:29 (< to >)`, and `decode.rs:85:29 (< to >)` to pass in boundary file. | fixed: rewritten: set sample[0..4] to 1u32.to_le_bytes() for short_exec (303 bytes), 2u32.to_le_bytes() for short_exit (23 bytes), added short_socket (55 bytes with event_type 3), and tested buffers of length 0..4 for decode_event len < 4 |
| `test_decode_exit_status` | `crates/eyelid-bpf/src/decode.rs:290` | `decode_exit_status` | VALID | - | Pins exit code shift (0x0300 -> 3, 0 -> 0) and signal status mapping (9 -> 137, 0x8b -> 139). | keep |
| `test_decode_exec_full_width_comm` | `crates/eyelid-bpf/src/decode.rs:298` | `decode_event` | VALID | - | Pins full 16-byte non-null-terminated process comm decoding. | keep |
| `test_decode_exec_non_utf8_comm_is_lossy` | `crates/eyelid-bpf/src/decode.rs:319` | `decode_event` | VALID | - | Pins lossy UTF-8 replacement character handling on non-UTF-8 comm bytes. | keep |
| `test_decode_event_exact_4_bytes` | `crates/eyelid-bpf/src/decode.rs:340` | `decode_event` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/decode.rs:30:21: replace < with <= in decode_event`). | keep |
| `test_decode_event_exec_with_trailing_padding` | `crates/eyelid-bpf/src/decode.rs:346` | `decode_event` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/decode.rs:36:29: replace < with > in decode_event`). | keep |
| `test_decode_event_exit_with_trailing_padding` | `crates/eyelid-bpf/src/decode.rs:375` | `decode_event` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/decode.rs:67:29: replace < with > in decode_event`). | keep |
| `test_decode_event_socket_with_trailing_padding` | `crates/eyelid-bpf/src/decode.rs:396` | `decode_event` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/decode.rs:85:29: replace < with > in decode_event`). | keep |
| `test_parse_process_object_programs_and_relocs` | `crates/eyelid-bpf/src/elf.rs:244` | `parse_object` | VALID | - | Pins process BPF sections, relocation opcodes (0x18), relocation target symbols ("ringbuf", "task_offsets"), and license string. | keep |
| `test_parse_socket_object_programs_and_relocs` | `crates/eyelid-bpf/src/elf.rs:270` | `parse_object` | VALID | - | Pins socket BPF program count (3), section names, instruction alignment, and relocation opcodes. | keep |
| `test_parse_rejects_truncated_elf` | `crates/eyelid-bpf/src/elf.rs:291` | `parse_object` | VALID | - | Pins rejection of truncated ELF buffer with `ErrorKind::InvalidData`. | keep |
| `test_patch_map_reloc_sets_pseudo_fd_and_imm` | `crates/eyelid-bpf/src/elf.rs:297` | `patch_map_reloc` | VALID | - | Pins BPF instruction patch: opcode 0x18, pseudo map fd bit 0x11, and immediate map fd value. | keep |
| `test_patch_map_reloc_rejects_bad_target` | `crates/eyelid-bpf/src/elf.rs:308` | `patch_map_reloc` | VALID | - | Pins rejection of invalid opcode (0x85) and relocation buffer overrun. | keep |
| `test_read_cstr_errors` | `crates/eyelid-bpf/src/elf.rs:335` | `read_cstr` | MISPLACED | P2 | Asserts error message text `contains("non-terminated string in t")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_parse_object_missing_license` | `crates/eyelid-bpf/src/elf.rs:345` | `parse_object` | MISPLACED | P2 | Asserts error message text `contains("missing license section")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_parse_object_invalid_rel_link` | `crates/eyelid-bpf/src/elf.rs:370` | `parse_object` | MISPLACED | P2 | Asserts error message text `contains("invalid symbol table link in rel section")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_parse_object_header_boundary_64_bytes` | `crates/eyelid-bpf/src/elf.rs:386` | `parse_object` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:59:20: replace < with <= in parse_object`). | keep |
| `test_parse_object_rejects_invalid_class_or_endianness` | `crates/eyelid-bpf/src/elf.rs:400` | `parse_object` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:65:49: replace \|\| with && in parse_object`). | keep |
| `test_parse_object_rejects_invalid_shentsize_or_shstrndx` | `crates/eyelid-bpf/src/elf.rs:423` | `parse_object` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:77:20: replace < with > in parse_object`). | keep |
| `test_parse_object_section_at_exact_file_end` | `crates/eyelid-bpf/src/elf.rs:441` | `parse_object` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:110:16: replace > with >= in parse_object`). | keep |
| `test_parse_object_last_symbol_in_symtab` | `crates/eyelid-bpf/src/elf.rs:469` | `parse_object` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:202:33: replace + with - in parse_object`). | keep |
| `test_patch_map_reloc_empty_insns` | `crates/eyelid-bpf/src/elf.rs:495` | `patch_map_reloc` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/elf.rs:221:17: replace + with * in patch_map_reloc`). | keep |
| `test_poll_absorbs_eintr` | `crates/eyelid-bpf/src/lib.rs:330` | `Taps::poll` | BRITTLE | P1 | Modifies process-global signal action `libc::sigaction(libc::SIGUSR1, ...)` without holding a test signal lock, uses 20 ms thread sleep in helper thread, and asserts timing bound `elapsed < Duration::from_secs(2)`. | fixed: rewritten: protected SIGUSR1 handler with a process-wide test signal mutex and reset disposition via Sigusr1Reset RAII guard |
| `test_poll_propagates_non_eintr_errors` | `crates/eyelid-bpf/src/lib.rs:385` | `Taps::poll` | WEAK | P1 | Asserts generic `res.is_err()` on non-epoll pipe fd without verifying that the returned error kind/errno is `EINVAL`. | fixed: rewritten: asserted res.unwrap_err().raw_os_error() == Some(libc::EINVAL) |
| `test_seed_result_accessor` | `crates/eyelid-bpf/src/lib.rs:412` | `lib` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/lib.rs:267:9: replace Taps::seed_result -> Result<SeedStats, &str> with Ok(Default::default())`). | keep |
| `test_poll_timeout_returns_ok_zero` | `crates/eyelid-bpf/src/lib.rs:442` | `Taps::poll` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/lib.rs:282:16: replace < with <= in Taps::poll`). | keep |
| `test_drain_delivers_records_and_advances_consumer` | `crates/eyelid-bpf/src/ringbuf.rs:141` | `drain_records` | VALID | - | Pins delivery count (2), exact payloads, and consumer position advancement to 32. | keep |
| `test_drain_skips_discarded` | `crates/eyelid-bpf/src/ringbuf.rs:171` | `drain_records` | VALID | - | Pins skipping discarded records (`BPF_RINGBUF_DISCARD_BIT`), delivery of remaining records, and consumer advancement to 48. | keep |
| `test_drain_stops_at_busy` | `crates/eyelid-bpf/src/ringbuf.rs:207` | `drain_records` | VALID | - | Pins stopping delivery on busy record (`BPF_RINGBUF_BUSY_BIT`) and freezing consumer position at busy offset. | keep |
| `test_drain_skips_record_overrunning_buffer` | `crates/eyelid-bpf/src/ringbuf.rs:238` | `drain_records` | VALID | - | Pins suppression of records exceeding buffer length and consumer advancement past invalid record. | keep |
| `test_drain_rounds_consumer_to_8_bytes` | `crates/eyelid-bpf/src/ringbuf.rs:263` | `drain_records` | VALID | - | Pins 8-byte consumer alignment calculation `(len + HDR_SZ + 7) & !7` for non-8-byte payload. | keep |
| `test_parse_ipv4_listen_line` | `crates/eyelid-bpf/src/seed.rs:192` | `parse_proc_net_line` | VALID | - | Pins IPv4 listening socket parsing from `/proc/net/tcp` line (ports, address, TCP_LISTEN state, inode). | keep |
| `test_parse_ipv6_established_line` | `crates/eyelid-bpf/src/seed.rs:204` | `parse_proc_net_line` | VALID | - | Pins IPv6 established socket parsing from `/proc/net/tcp6` line (local/remote IPv6 addresses, ports). | keep |
| `test_parse_rejects_header_and_zero_inode` | `crates/eyelid-bpf/src/seed.rs:216` | `parse_proc_net_line` | VALID | - | Pins rejection of `/proc/net/tcp` column header and socket lines with inode 0. | keep |
| `test_tuple_key_layout` | `crates/eyelid-bpf/src/seed.rs:226` | `tuple_key` | VALID | - | Pins exact 40-byte binary layout of `sock_tuple_t` BPF map key. | keep |
| `test_parse_proc_net_malformed_inputs` | `crates/eyelid-bpf/src/seed.rs:257` | `parse_ip_port`, `parse_proc_net_line` | VALID | - | Pins rejection of malformed address/port strings, invalid hex, short field lists, non-numeric inodes, and bad states. | keep |
| `test_parse_proc_net_line_exact_ten_fields` | `crates/eyelid-bpf/src/seed.rs:272` | `parse_proc_net_line` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/seed.rs:50:21: replace < with <= in parse_proc_net_line`). | keep |
| `test_listen_key_layout` | `crates/eyelid-bpf/src/seed.rs:280` | `listen_key` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/seed.rs:84:25: replace << with >> in listen_key`). | keep |
| `test_bpf_prog_load_rejects_unaligned_insns` | `crates/eyelid-bpf/src/sys.rs:285` | `bpf_prog_load` | MISPLACED | P2 | Asserts error message text `contains("bpf instructions length must be a multiple of 8")` alongside `ErrorKind::InvalidData`. | report (P2) |
| `test_bpf_prog_load_aligned_insns_passes_alignment_check` | `crates/eyelid-bpf/src/sys.rs:292` | `bpf_prog_load` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-bpf/src/sys.rs:146:20: replace % with + in bpf_prog_load`). | keep |
| `root_bpf_prog_load_returns_verifier_log` | `crates/eyelid-bpf/src/sys.rs:299` | `bpf_prog_load` | VALID | - | Pins BPF verifier error log extraction from retry buffer on invalid BPF bytecode. | keep |
| `root_exec_and_exit_events` | `crates/eyelid-bpf/tests/taps.rs:20` | `Taps::load`, `Taps::poll` | VALID | - | Pins process exec and exit lifecycle event capture, PID matching, uid 0, exit code 3, and timestamp ordering. Note: rejected claim in TEST_AUDIT.md §4 (not BRITTLE; uid 0 and /bin/sh guaranteed). | keep |
| `root_signal_exit_status` | `crates/eyelid-bpf/tests/taps.rs:66` | `Taps::load`, `Taps::poll`, `decode_exit_status` | VALID | - | Pins signal exit status decoding (SIGKILL -> exit code 137). Note: rejected claim in TEST_AUDIT.md §4 (not BRITTLE; SIGKILL before exec yields 137). | keep |
| `root_tcp_connect_socket_event` | `crates/eyelid-bpf/tests/taps.rs:91` | `Taps::load`, `Taps::poll` | VALID | - | Pins TCP active connect lifecycle: SYN_SENT (state 2) and ESTABLISHED (state 1) events with matching PID and addresses. | keep |
| `root_passive_connection_attributed_to_listener` | `crates/eyelid-bpf/tests/taps.rs:149` | `Taps::load`, `Taps::poll` | VALID | - | Pins passive inbound connection attribution to listener PID via `listen_pids` BPF map. Note: rejected claim in TEST_AUDIT.md §4 (not WEAK; kernel SYN_RECV attributes PID solely via listen_pids). | keep |
| `root_preexisting_listener_seeded` | `crates/eyelid-bpf/tests/taps.rs:172` | `Taps::load`, `seed::seed_socket_owners` | VALID | - | Pins pre-existing listener seeding from `/proc` into `listen_pids` before load, correctly attributing subsequent inbound connection. | keep |
| `root_preexisting_established_socket_seeded` | `crates/eyelid-bpf/tests/taps.rs:195` | `Taps::load`, `seed::seed_socket_owners` | VALID | - | Pins pre-existing established socket seeding from `/proc` into `seed_pids`, attributing subsequent close event. | keep |
| `root_tcp_close_event_attributed` | `crates/eyelid-bpf/tests/taps.rs:222` | `Taps::load`, `Taps::poll` | VALID | - | Pins TCP close state transition (state 7) attribution to owning process PID. | keep |
| `root_ipv6_tcp_connect_socket_event` | `crates/eyelid-bpf/tests/taps.rs:251` | `Taps::load`, `Taps::poll` | VALID | - | Pins IPv6 TCP connect lifecycle: AF_INET6 family, `[::1]` addresses, and process attribution. | keep |
| `root_thread_exit_not_reported` | `crates/eyelid-bpf/tests/taps.rs:281` | `Taps::load`, `Taps::poll` | VALID | - | Pins that subthread exit (tgid != pid) is suppressed by the kernel BPF filter while leader exit is captured. | keep |
| `root_udp_dns_routing_lookup_event` | `crates/eyelid-bpf/tests/taps.rs:308` | `Taps::load`, `Taps::poll` | VALID | - | Pins UDP FIB lookup tracepoint routing event on DNS datagram send to port 53. | keep |
| `root_seed_listener_port_collision_tolerated` | `crates/eyelid-bpf/tests/taps.rs:343` | `Taps::load`, `seed::seed_socket_owners` | VALID | - | Pins `EEXIST` collision tolerance when IPv4 and IPv6 listeners bind to the same port number. | keep |
| `test_process_exec_ndjson_roundtrip` | `crates/eyelid-common/src/events.rs:387` | `TelemetryRecord` serde, `TelemetryRecord::event_type`, `TelemetryRecord::timestamp_ns`, `ProcessEvent::exe_hash_bytes` | VALID | - | Pins exact field deserialization, `exe_hash_bytes` parsing, and serialization roundtrip equality. | keep |
| `test_process_exit_ndjson_roundtrip` | `crates/eyelid-common/src/events.rs:424` | `TelemetryRecord` serde, `ProcessExitEvent::new`, `ProcessExitEvent::with_duration` | VALID | - | Pins deserialization without duration, serialization with duration, and roundtrip equality. | keep |
| `test_socket_state_ndjson_roundtrip` | `crates/eyelid-common/src/events.rs:459` | `TelemetryRecord` serde, `SocketEvent::protocol_name`, `SocketEvent::tcp_state_name` | VALID | - | Pins deserialization of SocketState fields, protocol and TCP state name conversions, and roundtrip equality. | keep |
| `test_dns_query_ndjson_roundtrip` | `crates/eyelid-common/src/events.rs:497` | `TelemetryRecord` serde, `DnsEvent::qtype_name` | VALID | - | Pins deserialization of DnsQuery fields including client socket addr, PID, comm, and roundtrip equality. | keep |
| `test_exe_hash_bytes_conversion` | `crates/eyelid-common/src/events.rs:534` | `ProcessEvent::exe_hash_bytes`, `ProcessEvent::set_exe_hash_from_bytes` | VALID | - | Pins None initial state, hex encoding via `set_exe_hash_from_bytes`, and exact byte roundtrip via `exe_hash_bytes`. | keep |
| `test_exe_hash_bytes_rejects_invalid_hex` | `crates/eyelid-common/src/events.rs:558` | `ProcessEvent::exe_hash_bytes` | VALID | - | Fails if non-hex characters or truncated hex strings are accepted by `exe_hash_bytes`. | keep |
| `test_formatting_outputs` | `crates/eyelid-common/src/events.rs:576` | `TelemetryRecord::format_plain`, `TelemetryRecord::format_ansi`, `TelemetryRecord::format_internal` | WEAK | P1 | Uses generic `contains` on partial substrings; fails to pin short hash formatting (`h.len() < 8`) allowing mutants 7 and 8 to survive, and does not test `Display` allowing mutant 9 to survive. | fixed: rewritten to assert exact plain and ANSI formatted strings, cover short hash (<8 chars) and None hash, and test Display trait |
| `test_optional_enrichment_fields_omitted_and_defaulted` | `crates/eyelid-common/src/events.rs:660` | `DnsEvent::answers`, `SocketEvent::remote_domain`, serde `skip_serializing_if` | VALID | - | Fails if empty `answers` or `remote_domain: None` are serialized, or if populated fields fail deserialization. | keep |
| `test_format_plain_ipv6_brackets` | `crates/eyelid-common/src/events.rs:743` | `TelemetryRecord::format_plain`, `SocketEvent` IPv6 formatting | VALID | - | Fails if IPv6 addresses in `SocketEvent::format_plain` are formatted without bracket enclosures around ports. | keep |
| `test_name_tables_distinct_with_unknown_fallback` | `crates/eyelid-common/src/events.rs:762` | `SocketEvent::tcp_state_name`, `DnsEvent::qtype_name`, `proto::protocol_name` | VALID | - | Exhaustively tests distinct name resolution and "UNKNOWN" fallbacks for 12 TCP states, 9 DNS qtypes, and IP protocols. | keep |
| `test_format_plain_exit_and_socket_domain` | `crates/eyelid-common/src/events.rs:839` | `TelemetryRecord::format_plain`, `ProcessExitEvent`, `SocketEvent` | WEAK | P1 | Uses generic `contains` on partial substrings; fails to assert duration formatting (`DURATION: 150ms`) despite setting `duration_ms: Some(150)`, and does not test or assert `remote_domain` despite test name and fixture setup. | fixed: rewritten to assert exact plain and ANSI formatted output for exit record (with and without DURATION) and socket record (including badges and Display trait) |
| `test_event_type_as_str` | `crates/eyelid-common/src/events.rs:896` | `events` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:20:9: replace EventType::as_str -> &'static str with "xyzzy"` and `crates/eyelid-common/src/events.rs:20:9: replace EventType::as_str -> &'static str with ""`). | keep |
| `test_dns_action_as_str` | `crates/eyelid-common/src/events.rs:904` | `events` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:47:9: replace DnsAction::as_str -> &'static str with ""` and `crates/eyelid-common/src/events.rs:47:9: replace DnsAction::as_str -> &'static str with "xyzzy"`). | keep |
| `test_event_type_display` | `crates/eyelid-common/src/events.rs:911` | `events` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:31:9: replace <impl fmt::Display for EventType>::fmt -> fmt::Result with Ok(Default::default())`). | keep |
| `test_dns_action_display` | `crates/eyelid-common/src/events.rs:919` | `events` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:57:9: replace <impl fmt::Display for DnsAction>::fmt -> fmt::Result with Ok(Default::default())`). | keep |
| `test_format_internal_short_exe_hash` | `crates/eyelid-common/src/events.rs:926` | `TelemetryRecord::format_internal` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:250:32: replace match guard h.len() >= 8 && h.is_char_boundary(8) with true in TelemetryRecord::format_internal`). | keep |
| `test_format_internal_non_char_boundary_hash` | `crates/eyelid-common/src/events.rs:943` | `TelemetryRecord::format_internal` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:250:45: replace && with \|\| in TelemetryRecord::format_internal`). | keep |
| `test_telemetry_record_display` | `crates/eyelid-common/src/events.rs:963` | `events` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/events.rs:344:9: replace <impl fmt::Display for TelemetryRecord>::fmt -> fmt::Result with Ok(Default::default())`). | keep |
| `test_hex_roundtrip` | `crates/eyelid-common/src/util.rs:57` | `util::hex_encode_32`, `util::hex_decode_32` | WEAK | P1 | Only tests byte `0xab` (`"ab"` and `"AB"`), failing to test decimal digit characters `0`..=`9`, allowing mutant 12 (`c + b'0'` instead of `c - b'0'`) to survive. | fixed: rewritten to test roundtrip on byte 0xab, uppercase hex, and all 256 byte values across 8 chunks |
| `test_now_epoch_ns_nonzero` | `crates/eyelid-common/src/util.rs:80` | `util` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/util.rs:12:5: replace now_epoch_ns -> u64 with 0` and `crates/eyelid-common/src/util.rs:12:5: replace now_epoch_ns -> u64 with 1`). | keep |
| `test_hex_decode_digits` | `crates/eyelid-common/src/util.rs:86` | `hex_decode_32` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-common/src/util.rs:37:35: replace - with + in hex_decode_32`). | keep |
| `test_hex_decode_rejects` | `crates/eyelid-common/src/util.rs:97` | `util::hex_decode_32` | VALID | - | Fails if 63-character, 65-character, or non-hex input strings are accepted as valid 32-byte hex. | keep |
| `test_format_parse_and_display` | `crates/eyelid-daemon/src/config.rs:540` | `OutputFormat::from_str`, `OutputFormat::fmt` | VALID | - | Deterministic; asserts bidirectional case-insensitive parsing and exact string formatting for Ansi and Ndjson, and rejects invalid strings | keep |
| `test_cli_argument_parsing` | `crates/eyelid-daemon/src/config.rs:558` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; asserts all CLI options (--listen, --upstream, --format, --blocklist, -w, --action, --user, --group, --pidfile, -f) parse into exact configuration struct values | keep |
| `test_cli_flags_shortcuts_and_equals` | `crates/eyelid-daemon/src/config.rs:611` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; verifies inline equals syntax (--listen=...), short flags (-l, -u, -b, -a, -p), and standalone flags (--check-caps, --help, --version) | keep |
| `test_toml_parsing_and_defaults` | `crates/eyelid-daemon/src/config.rs:646` | `DaemonConfig::apply_toml_str` | VALID | - | Deterministic; verifies multi-section TOML deserialization across [daemon], [dns], and [telemetry] sections with exact field assertions | keep |
| `test_cli_overrides_toml` | `crates/eyelid-daemon/src/config.rs:695` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; writes temp TOML and asserts CLI flags take precedence over TOML values while unoverridden TOML settings are retained | keep |
| `test_missing_and_unknown_arguments` | `crates/eyelid-daemon/src/config.rs:727` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; verifies omitted argument values produce ConfigError::MissingValue and unrecognized flags produce ConfigError::UnknownArgument | keep |
| `test_bpf_flag_defaults_toml_and_cli_precedence` | `crates/eyelid-daemon/src/config.rs:742` | `DaemonConfig::default`, `DaemonConfig::apply_toml_str`, `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; asserts bpf defaults to true, can be disabled via TOML, and CLI flag --no-bpf overrides TOML | keep |
| `test_hash_flag_collects_paths` | `crates/eyelid-daemon/src/config.rs:772` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; tests repeated --hash and --hash= arguments collecting multiple PathBuf values, and missing path error | keep |
| `test_toml_section_header_inline_comment` | `crates/eyelid-daemon/src/config.rs:806` | `DaemonConfig::apply_toml_str`, `strip_inline_comment` | VALID | - | Deterministic; verifies FIX-11 section headers containing inline comments are parsed correctly | keep |
| `test_help_skips_config_file` | `crates/eyelid-daemon/src/config.rs:817` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; verifies FIX-12 --help and -V flags bypass missing configuration file checks | keep |
| `test_timeout_ms_zero_rejected` | `crates/eyelid-daemon/src/config.rs:840` | `DaemonConfig::apply_toml_str` | VALID | - | Deterministic; verifies FIX-03 timeout_ms = 0 is rejected with ConfigError::InvalidValue | keep |
| `test_standalone_flags_reject_inline_values` | `crates/eyelid-daemon/src/config.rs:854` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; verifies boolean flags (--no-bpf=true, --check-caps=1) reject inline values | keep |
| `test_missing_explicit_config_file_is_io_error` | `crates/eyelid-daemon/src/config.rs:869` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; asserts explicit nonexistent config file path fails with ConfigError::Io | keep |
| `test_invalid_listen_address_rejected` | `crates/eyelid-daemon/src/config.rs:882` | `DaemonConfig::from_args_and_file` | VALID | - | Deterministic; asserts malformed listen address produces ConfigError::InvalidValue for key 'listen' | keep |
| `test_toml_line_without_equals_is_parse_error` | `crates/eyelid-daemon/src/config.rs:896` | `DaemonConfig::apply_toml_str` | VALID | - | Deterministic; asserts non-key-value line produces ConfigError::Parse | keep |
| `test_toml_hash_inside_quotes_preserved` | `crates/eyelid-daemon/src/config.rs:903` | `DaemonConfig::apply_toml_str`, `strip_inline_comment` | VALID | - | Deterministic; asserts '#' characters inside quoted string literals are not stripped as comments | keep |
| `test_output_format_detect` | `crates/eyelid-daemon/src/config.rs:922` | `OutputFormat::detect` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-daemon/src/config.rs:22:57: replace == with != in OutputFormat::detect` by verifying `OutputFormat::detect()` matches expected format based on `isatty(STDOUT_FILENO)`). | keep |
| `test_config_error_source` | `crates/eyelid-daemon/src/config.rs:933` | `<impl std::error::Error for ConfigError>::source` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutants `crates/eyelid-daemon/src/config.rs:85:9: replace <impl std::error::Error for ConfigError>::source -> Option<&(dyn std::error::Error +'static)> with None` and `crates/eyelid-daemon/src/config.rs:86:13: delete match arm ConfigError::Io(err) in <impl std::error::Error for ConfigError>::source` by asserting `source().is_some()` returns the inner IO error for `ConfigError::Io` and `None` for `ConfigError::Parse`). | keep |
| `test_toml_unclosed_section_header` | `crates/eyelid-daemon/src/config.rs:946` | `&& with` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-daemon/src/config.rs:352:41: replace && with). | keep |
| `test_toml_daemon_foreground` | `crates/eyelid-daemon/src/config.rs:959` | `DaemonConfig::apply_toml_str` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-daemon/src/config.rs:374:21: delete match arm ("daemon", "foreground") in DaemonConfig::apply_toml_str` by applying `[daemon]\nforeground = true` to default config and asserting `foreground == true`). | keep |
| `test_toml_unbalanced_quotes_preserved` | `crates/eyelid-daemon/src/config.rs:969` | `&& with` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutants `crates/eyelid-daemon/src/config.rs:527:29: replace && with). | keep |
| `test_coordinator_new_and_run_shutdown` | `crates/eyelid-daemon/src/coordinator.rs:417` | `Coordinator::new`, `Coordinator::run` | VALID | - | Deterministic; exercises coordinator initialization, DNS socket binding, query serving with NXDOMAIN response, and graceful shutdown within 3s | keep |
| `test_coordinator_blocklist_load_and_reload` | `crates/eyelid-daemon/src/coordinator.rs:476` | `Coordinator::run`, `signals::check_and_clear_reload_requested` | VALID | - | Deterministic; uses deadline polling to verify SIGHUP reloads blocklist and expands rule set from 1 to 2 | keep |
| `test_coordinator_bpf_requires_root` | `crates/eyelid-daemon/src/coordinator.rs:521` | `Coordinator::new`, `privileges::is_root` | VALID | - | Deterministic; verifies Coordinator::new fails with PermissionDenied when bpf: true requested without root (TEST_AUDIT.md Rejected Claim 5) | keep |
| `test_reload_line_escapes_path` | `crates/eyelid-daemon/src/coordinator.rs:539` | `coordinator::reload_line` | VALID | - | Deterministic; validates FIX-14 structured JSON reload line formatting and path string escaping | keep |
| `test_coordinator_privileged_port_bind_failure` | `crates/eyelid-daemon/src/coordinator.rs:552` | `Coordinator::new`, `UdpSocket::bind` | VALID | - | Deterministic; explicitly asserts sysctl ip_unprivileged_port_start > 1 precondition and verifies binding to port 1 fails with PermissionDenied | keep |
| `test_coordinator_unreadable_lists_fall_back_to_empty` | `crates/eyelid-daemon/src/coordinator.rs:575` | `Coordinator::new` | VALID | - | Deterministic; asserts unreadable blocklist and whitelist files fall back to empty sets without aborting initialization | keep |
| `test_coordinator_whitelist_reload` | `crates/eyelid-daemon/src/coordinator.rs:594` | `Coordinator::run`, `signals::check_and_clear_reload_requested` | VALID | - | Deterministic; uses deadline polling to verify SIGHUP reloads whitelist rules dynamically from 1 to 2 | keep |
| `test_coordinator_reload_failure_retains_blocklist` | `crates/eyelid-daemon/src/coordinator.rs:635` | `Coordinator::run`, `Blocklist` | VALID | - | Deterministic; tests atomicity of reload: when blocklist reload fails due to missing file, previous rules are retained while valid whitelist reloads | keep |
| `test_coordinator_evicts_stale_sockets` | `crates/eyelid-daemon/src/coordinator.rs:691` | `Coordinator::run`, `SocketTable::cleanup_stale` | VALID | - | Deterministic; sets short cleanup_interval and verifies stale socket is evicted while fresh socket is preserved | keep |
| `test_pidfile_creation_locking_and_cleanup` | `crates/eyelid-daemon/src/pidfile.rs:120` | `PidFile::create`, `PidFile::path`, `PidFile::fd`, `PidFile::drop` | WEAK | P0 | `assert!(pidfile1.fd() >= 0)` is weak; survivor mutant 28 (replace PidFile::fd with Default::default() [0]) passes since 0 >= 0 | fixed: rewritten: tightened `assert!(pidfile1.fd() >= 0)` to `assert!(pidfile1.fd() > 2)` and migrated pid path to `unique_temp_path` |
| `test_pidfile_nul_path_rejected` | `crates/eyelid-daemon/src/pidfile.rs:157` | `PidFile::create` | VALID | - | Deterministic; verifies path with internal NUL byte returns InvalidInput error | keep |
| `test_pidfile_unwritable_dir_permission_denied` | `crates/eyelid-daemon/src/pidfile.rs:164` | `PidFile::create` | VALID | - | Deterministic; verifies PidFile::create in read-only directory (mode 0o500) fails with PermissionDenied | keep |
| `test_pidfile_creates_nested_parents` | `crates/eyelid-daemon/src/pidfile.rs:183` | `PidFile::create` | VALID | - | Deterministic; verifies intermediate missing parent directories are created automatically on open | keep |
| `test_pidfile_fd_strictly_positive` | `crates/eyelid-daemon/src/pidfile.rs:195` | `pidfile` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-daemon/src/pidfile.rs:98:9: replace PidFile::fd -> libc::c_int with Default::default()` by asserting `pidfile.fd() > 2` on freshly created pidfile). | keep |
| `test_pidfile_create_fd_zero` | `crates/eyelid-daemon/src/pidfile.rs:202` | `PidFile::create` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-daemon/src/pidfile.rs:43:15: replace < with <= in PidFile::create` by temporarily closing stdin fd 0 under `TEST_SIGNAL_LOCK` with RAII restorer, verifying `PidFile::create` succeeds when assigned fd 0 and returns `pidfile.fd() == 0`). | keep |
| `test_capability_report_evaluation` | `crates/eyelid-daemon/src/privileges.rs:204` | `CapabilityReport::new`, `CapabilityReport::has_required` | VALID | - | Deterministic; verifies capability bitmask evaluation and CAP_NET_BIND_SERVICE detection (TEST_AUDIT.md Rejected Claim 5) | keep |
| `test_parse_capabilities_from_proc_status` | `crates/eyelid-daemon/src/privileges.rs:217` | `privileges::parse_capabilities_from_status` | VALID | - | Deterministic; parses mock /proc/self/status string and verifies exact hex capability bitmask decoding | keep |
| `test_drop_privileges_non_root_noop` | `crates/eyelid-daemon/src/privileges.rs:232` | `privileges::drop_privileges` | VALID | - | Deterministic; verifies drop_privileges is a successful no-op when executed as non-root (TEST_AUDIT.md Rejected Claim 5) | keep |
| `test_privileged_port_boundary` | `crates/eyelid-daemon/src/privileges.rs:240` | `privileges::is_privileged_port` | VALID | - | Deterministic; pins boundary port numbers (0, 53, 1023 -> privileged; 1024, 5353 -> unprivileged) per FIX-13 | keep |
| `test_drop_privileges_rejects_nul_bytes` | `crates/eyelid-daemon/src/privileges.rs:249` | `privileges::drop_privileges` | VALID | - | Deterministic; asserts user or group strings containing NUL bytes return InvalidInput error | keep |
| `test_parse_capabilities_corrupted_status` | `crates/eyelid-daemon/src/privileges.rs:260` | `privileges::parse_capabilities_from_status` | VALID | - | Deterministic; verifies malformed, non-hex, overflow, and empty status inputs fall back safely to 0 bitmasks | keep |
| `test_reload_signal_lifecycle` | `crates/eyelid-daemon/src/signals.rs:65` | `signals::set_reload_requested`, `signals::check_and_clear_reload_requested` | VALID | - | Deterministic; tests atomic set, test-and-clear swap lifecycle under TEST_SIGNAL_LOCK | keep |
| `test_install_handlers_and_raise` | `crates/eyelid-daemon/src/signals.rs:77` | `signals::install_handlers`, `signals::signal_handler` | VALID | - | Deterministic; installs POSIX handlers and uses libc::raise to trigger SIGHUP, SIGTERM, and SIGINT under TEST_SIGNAL_LOCK | keep |
| `test_exact_domain_blocking` | `crates/eyelid-dns/src/blocklist.rs:247` | `Blocklist::insert_domain`, `Blocklist::is_blocked` | VALID | - | Deterministic exact domain lookup, case folding, and negative prefix/subdomain assertions | keep |
| `test_wildcard_subdomain_blocking` | `crates/eyelid-dns/src/blocklist.rs:265` | `Blocklist::insert_wildcard`, `Blocklist::is_blocked` | VALID | - | Tests standard and adblock wildcards, base domain, direct and nested subdomains | keep |
| `test_load_from_hosts_format` | `crates/eyelid-dns/src/blocklist.rs:293` | `Blocklist::load_from_hosts_or_list`, `Blocklist::is_blocked` | VALID | - | Tests hosts parsing with comments, loopback exclusions, and rule count | keep |
| `test_clear_and_empty` | `crates/eyelid-dns/src/blocklist.rs:333` | `Blocklist::is_empty`, `Blocklist::len`, `Blocklist::clear` | VALID | - | Tests empty check, rule count tracking, and state reset on clear | keep |
| `test_exception_rules_ignored` | `crates/eyelid-dns/src/blocklist.rs:349` | `Blocklist::load_from_hosts_or_list` | VALID | - | Verifies exception rules (`@@`) are skipped while subsequent rules load | keep |
| `test_duplicate_insert_counted_once` | `crates/eyelid-dns/src/blocklist.rs:358` | `Blocklist::insert_domain`, `Blocklist::len` | VALID | - | Verifies duplicate domain insertions do not increment rule counter | keep |
| `test_hosts_line_with_custom_ip_blocks` | `crates/eyelid-dns/src/blocklist.rs:371` | `Blocklist::load_from_hosts_or_list`, `is_hosts_ip` | VALID | - | Verifies custom non-loopback IP hosts line parses and blocks domain | keep |
| `test_insert_domain_leading_dot` | `crates/eyelid-dns/src/blocklist.rs:379` | `Blocklist::insert_domain` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/blocklist.rs:59:13: replace \|\| with && in Blocklist::insert_domain`). | keep |
| `test_insert_wildcard_increments_len` | `crates/eyelid-dns/src/blocklist.rs:387` | `Blocklist::insert_wildcard` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/blocklist.rs:92:30: replace += with *= in Blocklist::insert_wildcard`). | keep |
| `test_load_from_hosts_multi_token_non_ip` | `crates/eyelid-dns/src/blocklist.rs:397` | `is_hosts_ip` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/blocklist.rs:218:18: replace == with != in is_hosts_ip`). | keep |
| `test_process_query_allowed` | `crates/eyelid-dns/src/proxy.rs:397` | `DnsProxy::process_query_packet` | VALID | - | Attributes PID/comm and asserts non-blocked domain returns None response for upstream forwarding | keep |
| `test_process_query_blocked_nxdomain` | `crates/eyelid-dns/src/proxy.rs:424` | `DnsProxy::process_query_packet` | VALID | - | Synthesizes NXDOMAIN response for blocked domain under BlockedNxDomain policy | keep |
| `test_process_query_blocked_sinkhole` | `crates/eyelid-dns/src/proxy.rs:453` | `DnsProxy::process_query_packet` | VALID | - | Synthesizes 0.0.0.0 NOERROR response for blocked domain under BlockedSinkhole policy | keep |
| `test_handle_packet_and_event_callback` | `crates/eyelid-dns/src/proxy.rs:484` | `DnsProxy::handle_packet`, `DnsProxy::with_event_handler` | VALID | - | Ephemeral socket loopback verifying NXDOMAIN transmission and telemetry event emission | keep |
| `test_mock_upstream_forwarding` | `crates/eyelid-dns/src/proxy.rs:534` | `DnsProxy::handle_packet`, `DnsProxy::forward_to_upstream` | VALID | - | Upstream forwarding thread using ephemeral ports and verified answer address extraction | keep |
| `test_shared_blocklist_dynamic_reload` | `crates/eyelid-dns/src/proxy.rs:591` | `DnsProxy::with_shared_blocklist`, `DnsProxy::process_query_packet` | VALID | - | Validates atomic blocklist reload via Arc<RwLock<Blocklist>> | keep |
| `test_response_packet_is_dropped` | `crates/eyelid-dns/src/proxy.rs:621` | `DnsProxy::handle_packet` | VALID | - | Verified drop of inbound response (QR=1) datagram without event emission (claim 9 rejected) | keep |
| `test_upstream_mismatched_id_ignored` | `crates/eyelid-dns/src/proxy.rs:658` | `DnsProxy::forward_to_upstream` | VALID | - | Verifies upstream response with mismatched transaction ID is ignored until matching ID arrives | keep |
| `test_upstream_failure_still_emits_event` | `crates/eyelid-dns/src/proxy.rs:705` | `DnsProxy::handle_packet` | VALID | - | Validates SERVFAIL response synthesis and ingress policy event emission on upstream timeout (claim 6 rejected) | keep |
| `test_udp_attribution_has_no_tcp_fallback` | `crates/eyelid-dns/src/proxy.rs:751` | `PidResolver::resolve_udp_pid`, `DnsProxy::process_query_packet` | VALID | - | Asserts UDP queries do not invoke or accept TCP socket table attribution | keep |
| `test_malformed_query_gets_formerr` | `crates/eyelid-dns/src/proxy.rs:771` | `DnsProxy::process_query_packet` | VALID | - | Verifies FORMERR (RCODE=1) response generation when inbound datagram has QDCOUNT=0 | keep |
| `test_handle_packet_drops_runt_datagram` | `crates/eyelid-dns/src/proxy.rs:794` | `DnsProxy::handle_packet` | VALID | - | Verifies datagram shorter than DNS header is dropped as InvalidData without response or event | keep |
| `test_run_with_shutdown_serves_and_stops` | `crates/eyelid-dns/src/proxy.rs:831` | `DnsProxy::run_with_shutdown` | VALID | - | Runs proxy event loop on ephemeral socket, serves query, and terminates cleanly on atomic flag | keep |
| `test_forward_to_upstream_ipv6` | `crates/eyelid-dns/src/proxy.rs:881` | `DnsProxy::forward_to_upstream` | VALID | - | Validates upstream forwarding over IPv6 loopback [::1]:0 | keep |
| `test_handle_packet_refreshes_attribution` | `crates/eyelid-dns/src/proxy.rs:915` | `DnsProxy::handle_packet` | VALID | - | Verifies secondary PID and comm resolution pass when initial lookup returned None | keep |
| `test_pid_resolver_default_resolve_comm` | `crates/eyelid-dns/src/proxy.rs:964` | `proxy` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:45:9: replace PidResolver::resolve_comm -> Option<String> with Some("xyzzy".into())`). | keep |
| `test_arc_pid_resolver_resolve_pid` | `crates/eyelid-dns/src/proxy.rs:970` | `proxy` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:71:9: replace <impl PidResolver for Arc<T>>::resolve_pid -> Option<u32> with Some(1)`). | keep |
| `test_dns_proxy_config_getter` | `crates/eyelid-dns/src/proxy.rs:980` | `proxy` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:146:9: replace DnsProxy<R>::config -> &DnsProxyConfig with Box::leak(Box::new(Default::default()))`). | keep |
| `test_dns_proxy_blocklist_getter` | `crates/eyelid-dns/src/proxy.rs:993` | `proxy` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:151:9: replace DnsProxy<R>::blocklist -> Arc<RwLock<Blocklist>> with Arc::new(RwLock::new(Default::default()))`). | keep |
| `test_handle_packet_exact_header_len` | `crates/eyelid-dns/src/proxy.rs:1004` | `DnsProxy<R>::handle_packet` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:245:25: replace < with <= in DnsProxy<R>::handle_packet`). | keep |
| `test_handle_packet_refreshes_comm_when_pid_known` | `crates/eyelid-dns/src/proxy.rs:1028` | `DnsProxy<R>::handle_packet` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:274:39: replace \|\| with && in DnsProxy<R>::handle_packet`). | keep |
| `test_forward_to_upstream_runt_packet` | `crates/eyelid-dns/src/proxy.rs:1067` | `DnsProxy<R>::forward_to_upstream` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:294:31: replace < with == in DnsProxy<R>::forward_to_upstream`). | keep |
| `test_forward_to_upstream_exact_header_len` | `crates/eyelid-dns/src/proxy.rs:1078` | `DnsProxy<R>::forward_to_upstream` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:294:31: replace < with <= in DnsProxy<R>::forward_to_upstream`). | keep |
| `test_run_with_shutdown_fatal_socket_error` | `crates/eyelid-dns/src/proxy.rs:1106` | `DnsProxy<R>::run_with_shutdown` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/proxy.rs:357:37: replace == with != in DnsProxy<R>::run_with_shutdown`). | keep |
| `test_parse_and_build_query` | `crates/eyelid-dns/src/wire.rs:575` | `build_query`, `parse_query` | VALID | - | Validates roundtrip query construction, header flags, QDCOUNT, and question section fields | keep |
| `test_case_insensitive_domain_parsing` | `crates/eyelid-dns/src/wire.rs:593` | `build_query`, `parse_query` | VALID | - | Verifies mixed-case domain labels are normalized to lowercase | keep |
| `test_nxdomain_synthesis` | `crates/eyelid-dns/src/wire.rs:601` | `build_nxdomain_response` | VALID | - | Verifies synthesized NXDOMAIN mirrors ID, question, and sets QR, AA, RA flags | keep |
| `test_sinkhole_synthesis_ipv4` | `crates/eyelid-dns/src/wire.rs:625` | `build_sinkhole_response` | VALID | - | Verifies synthesized IPv4 sinkhole response with 0.0.0.0 A record and compression pointer | keep |
| `test_sinkhole_synthesis_ipv6` | `crates/eyelid-dns/src/wire.rs:650` | `build_sinkhole_response` | VALID | - | Verifies synthesized IPv6 sinkhole response with :: AAAA record | keep |
| `test_sinkhole_non_ip_query` | `crates/eyelid-dns/src/wire.rs:669` | `build_sinkhole_response` | VALID | - | Verifies NODATA response (NOERROR, ancount=0) when querying non-IP type (TXT) | keep |
| `test_reject_short_packet` | `crates/eyelid-dns/src/wire.rs:683` | `parse_query`, `parse_header` | VALID | - | Rejects packets smaller than 12-byte header with PacketTooShort | keep |
| `test_reject_response_packet_as_query` | `crates/eyelid-dns/src/wire.rs:689` | `parse_query` | VALID | - | Rejects datagrams with QR=1 with NotAQuery error | keep |
| `test_reject_compressed_question` | `crates/eyelid-dns/src/wire.rs:697` | `parse_question`, `parse_query` | VALID | - | Rejects compression pointers (0xC0) in question section with CompressionInQuestion | keep |
| `test_servfail_and_formerr` | `crates/eyelid-dns/src/wire.rs:705` | `build_servfail_response`, `build_formerr_response` | VALID | - | Verifies SERVFAIL (RCODE=2) and FORMERR (RCODE=1) response generation | keep |
| `test_parse_answer_addrs_cname_a_aaaa` | `crates/eyelid-dns/src/wire.rs:772` | `parse_answer_addrs` | VALID | - | Parses mixed CNAME, A, and AAAA answer sections with compression pointers | keep |
| `test_parse_answer_addrs_rejects_query_and_errors` | `crates/eyelid-dns/src/wire.rs:779` | `parse_answer_addrs` | VALID | - | Verifies parse_answer_addrs returns empty for query (QR=0) and NXDOMAIN (RCODE=3) | keep |
| `test_parse_answer_addrs_truncated_keeps_prefix` | `crates/eyelid-dns/src/wire.rs:789` | `parse_answer_addrs` | VALID | - | Best-effort parsing preserves valid records before truncated trailing record | keep |
| `test_label_length_64_is_label_too_long` | `crates/eyelid-dns/src/wire.rs:797` | `parse_question` | VALID | - | Enforces 63-byte RFC 1035 label length limit (LabelTooLong) and compression rejection | keep |
| `test_parse_query_zero_questions` | `crates/eyelid-dns/src/wire.rs:830` | `parse_query` | VALID | - | Rejects query with QDCOUNT=0 with NoQuestions error | keep |
| `test_parse_query_multiple_questions` | `crates/eyelid-dns/src/wire.rs:837` | `parse_query` | VALID | - | Rejects query with QDCOUNT > 1 with MultipleQuestionsNotSupported error | keep |
| `test_parse_question_truncated_label` | `crates/eyelid-dns/src/wire.rs:858` | `parse_question` | VALID | - | Rejects label whose length byte exceeds packet boundary with TruncatedPacket | keep |
| `test_parse_question_invalid_utf8_label` | `crates/eyelid-dns/src/wire.rs:867` | `parse_question` | VALID | - | Rejects non-UTF8 label bytes with InvalidLabelEncoding | keep |
| `test_parse_question_domain_length_boundary` | `crates/eyelid-dns/src/wire.rs:878` | `parse_question` | VALID | - | Validates exact 253-byte domain limit (accepted) and 254-byte (DomainTooLong) | keep |
| `test_parse_question_truncated_trailer` | `crates/eyelid-dns/src/wire.rs:903` | `parse_question` | VALID | - | Rejects packet missing 4-byte QTYPE/QCLASS question trailer with TruncatedPacket | keep |
| `test_parse_question_root_domain` | `crates/eyelid-dns/src/wire.rs:915` | `parse_question` | VALID | - | Parses single null-byte root domain (".") question | keep |
| `test_parse_answer_addrs_skips_bad_rdlength` | `crates/eyelid-dns/src/wire.rs:927` | `parse_answer_addrs` | VALID | - | Skips A record with rdlength != 4 and continues parsing subsequent valid records (claim 7) | keep |
| `test_build_responses_reject_truncated_query` | `crates/eyelid-dns/src/wire.rs:962` | `build_nxdomain_response`, `build_sinkhole_response` | VALID | - | Rejects truncated query packet smaller than header + question_len with TruncatedPacket | keep |
| `test_formerr_from_empty_packet` | `crates/eyelid-dns/src/wire.rs:978` | `build_formerr_response` | VALID | - | Generates valid FORMERR response with ID=0 from empty buffer | keep |
| `test_servfail_header_only_for_unparseable_query` | `crates/eyelid-dns/src/wire.rs:991` | `build_servfail_response` | VALID | - | Generates header-only SERVFAIL when input datagram cannot be parsed as query | keep |
| `test_pack_flags_opcode` | `crates/eyelid-dns/src/wire.rs:1018` | `pack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:156:39: replace << with >> in pack_flags`). | keep |
| `test_pack_flags_tc` | `crates/eyelid-dns/src/wire.rs:1024` | `pack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:161:20: replace << with >> in pack_flags`). | keep |
| `test_pack_flags_z` | `crates/eyelid-dns/src/wire.rs:1030` | `pack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:169:26: replace & with ^ in pack_flags`). | keep |
| `test_unpack_flags_opcode` | `crates/eyelid-dns/src/wire.rs:1038` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:177:26: replace >> with << in unpack_flags`). | keep |
| `test_unpack_flags_aa` | `crates/eyelid-dns/src/wire.rs:1044` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:178:21: replace & with ^ in unpack_flags`). | keep |
| `test_unpack_flags_tc` | `crates/eyelid-dns/src/wire.rs:1052` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:179:26: replace << with >> in unpack_flags`). | keep |
| `test_unpack_flags_rd` | `crates/eyelid-dns/src/wire.rs:1060` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:180:21: replace & with \| in unpack_flags`). | keep |
| `test_unpack_flags_ra` | `crates/eyelid-dns/src/wire.rs:1068` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:181:21: replace & with ^ in unpack_flags`). | keep |
| `test_unpack_flags_z` | `crates/eyelid-dns/src/wire.rs:1076` | `unpack_flags` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:182:21: replace >> with << in unpack_flags`). | keep |
| `test_skip_name_reserved_pointer_bits` | `crates/eyelid-dns/src/wire.rs:1084` | `skip_name` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:319:15: replace & with \| in skip_name`). | keep |
| `test_skip_name_truncated_pointer` | `crates/eyelid-dns/src/wire.rs:1090` | `skip_name` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:320:30: replace + with - in skip_name`). | keep |
| `test_skip_name_truncated_uncompressed_label` | `crates/eyelid-dns/src/wire.rs:1096` | `skip_name` | VALID | - | Deterministic killing test pinning behavior against regression (equivalent: `crates/eyelid-dns/src/wire.rs:330:19: replace + with * in skip_name` (offset*1 + len evaluates to offset + len; if packet.len() == offset + len, offset advances past packet.len() and line 312 returns None)). | keep |
| `test_skip_name_uncompressed_label_at_eof` | `crates/eyelid-dns/src/wire.rs:1104` | `skip_name` | VALID | - | Deterministic killing test pinning behavior against regression (equivalent: `crates/eyelid-dns/src/wire.rs:330:29: replace > with >= in skip_name` (offset + 1 + len == packet.len() advances offset to packet.len(), returning None on next iteration at line 312)). | keep |
| `test_parse_answer_addrs_error_rcode_with_answers_ignored` | `crates/eyelid-dns/src/wire.rs:1110` | `parse_answer_addrs` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:345:19: replace \|\| with && in parse_answer_addrs`). | keep |
| `test_parse_answer_addrs_truncated_question_trailer` | `crates/eyelid-dns/src/wire.rs:1129` | `parse_answer_addrs` | VALID | - | Deterministic killing test pinning behavior against regression (equivalent: `crates/eyelid-dns/src/wire.rs:355:25: replace - with + in parse_answer_addrs` (packet.len() + offset >= 24; when len - offset < 4, offset advances past packet.len() and next skip_name returns None, yielding empty Vec)). | keep |
| `test_parse_answer_addrs_truncated_rr_header` | `crates/eyelid-dns/src/wire.rs:1140` | `parse_answer_addrs` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:368:25: replace - with + in parse_answer_addrs`). | keep |
| `test_parse_answer_addrs_skips_bad_aaaa_rdlength` | `crates/eyelid-dns/src/wire.rs:1153` | `parse_answer_addrs` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:385:43: replace && with \|\| in parse_answer_addrs`). | keep |
| `test_skip_name_nonzero_offset_valid_label` | `crates/eyelid-dns/src/wire.rs:1182` | `skip_name` | VALID | - | Deterministic killing test pinning behavior against regression (killed `crates/eyelid-dns/src/wire.rs:330:23: replace + with * in skip_name`). | keep |
| `test_skip_name_exact_buffer_length` | `crates/eyelid-dns/src/wire.rs:1189` | `wire` | VALID | - | Deterministic killing test pinning behavior against regression (pins exact buffer length boundary for uncompressed labels). | keep |
| `test_parse_answer_addrs_exact_question_trailer` | `crates/eyelid-dns/src/wire.rs:1194` | `wire` | VALID | - | Deterministic killing test pinning behavior against regression (pins exact question trailer boundary with 0 answers). | keep |
| `test_parse_answer_addrs_exact_rr_length` | `crates/eyelid-dns/src/wire.rs:1203` | `wire` | VALID | - | Deterministic killing test pinning behavior against regression (pins exact RR header and data length boundary returning parsed IP address). | keep |
| `test_allowed_event_maps_every_answer` | `crates/eyelid-telemetry/src/domain_cache.rs:136` | `DomainCache::record_event`, `DomainCache::lookup`, `DomainCache::len`, `DomainCache::is_empty` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/domain_cache.rs:101:9` (`replace DomainCache::is_empty -> bool with true`) passes because test asserts len() == 2 but never asserts !cache.is_empty(). | fixed: tightened with `assert!(!cache.is_empty())` after recording allowed event; kills mutant `crates/eyelid-telemetry/src/domain_cache.rs:101:9: replace DomainCache::is_empty -> bool with true` |
| `test_blocked_and_empty_answers_ignored` | `crates/eyelid-telemetry/src/domain_cache.rs:150` | `DomainCache::record_event`, `DomainCache::lookup`, `DomainCache::is_empty` | VALID | - | Deterministic; lookup(ip) == None pins that blocked and empty answers are ignored; regression storing them would fail lookup assertion. | keep |
| `test_unspecified_ips_skipped` | `crates/eyelid-telemetry/src/domain_cache.rs:165` | `DomainCache::record_event`, `DomainCache::lookup`, `DomainCache::len` | VALID | - | Deterministic; asserts len() == 1 and lookup of IPv4/IPv6 unspecified addresses returns None while valid IP resolves. | keep |
| `test_re_resolving_same_ip_updates_domain` | `crates/eyelid-telemetry/src/domain_cache.rs:186` | `DomainCache::record_event`, `DomainCache::lookup` | VALID | - | Deterministic; verifies re-resolving existing IP overwrites previous domain mapping ("old.com" -> "new.com") with len() remaining 1. | keep |
| `test_capacity_evicts_oldest_seen` | `crates/eyelid-telemetry/src/domain_cache.rs:201` | `DomainCache::record_event`, `DomainCache::lookup`, `DomainCache::len` | VALID | - | Deterministic; at capacity 2, inserting third answer with newer timestamp evicts oldest seen_ns entry (ip1) while preserving ip2 and ip3. | keep |
| `test_ipv4_mapped_ipv6_lookup` | `crates/eyelid-telemetry/src/domain_cache.rs:220` | `DomainCache::lookup` | VALID | - | Deterministic; verifies lookup of ::ffff:1.1.1.1 resolves domain registered under IPv4 1.1.1.1. | keep |
| `test_zero_capacity_caches_nothing` | `crates/eyelid-telemetry/src/domain_cache.rs:230` | `DomainCache::new`, `DomainCache::record_event`, `DomainCache::len`, `DomainCache::lookup` | VALID | - | Deterministic; capacity 0 early exit in record_event prevents caching; len() remains 0 and lookups return None. | keep |
| `test_answers_exceeding_capacity_stay_bounded` | `crates/eyelid-telemetry/src/domain_cache.rs:243` | `DomainCache::record_event`, `DomainCache::len` | VALID | - | Deterministic; single DnsEvent with 3 answers inserted into cache of capacity 2 results in exactly len() == 2. | keep |
| `test_hash_bytes_and_hex_encode` | `crates/eyelid-telemetry/src/hasher.rs:194` | `Blake3Hasher::hash_bytes`, `Blake3Hasher::new` | VALID | - | Deterministic; compares hash_bytes digest and hex_encode_32 against blake3 crate reference implementation for b"hello world". | keep |
| `test_hash_known_file` | `crates/eyelid-telemetry/src/hasher.rs:209` | `Blake3Hasher::hash_file`, `Blake3Hasher::cache_len`, `Blake3Hasher::cache_misses`, `Blake3Hasher::cache_hits` | VALID | - | Deterministic; hashes temp file with known content and validates digest, cache_len == 1, cache_misses == 1, cache_hits == 0. | keep |
| `test_caching_avoids_re_reading` | `crates/eyelid-telemetry/src/hasher.rs:224` | `Blake3Hasher::hash_file`, `Blake3Hasher::get_cached` | VALID | - | Deterministic; asserts sequential hash_file calls on unchanged file increment hits (0 -> 1 -> 2) without incrementing misses. | keep |
| `test_file_modification_updates_hash` | `crates/eyelid-telemetry/src/hasher.rs:249` | `Blake3Hasher::hash_file` | VALID | - | Deterministic; TEST_AUDIT.md §4 rejected claim 4: 15 ms sleep safely exceeds Linux timer jiffy, updating mtime nsec cache key; asserts new hash and cache_misses == 2. | keep |
| `test_capacity_bounding_and_lru_eviction` | `crates/eyelid-telemetry/src/hasher.rs:271` | `Blake3Hasher::insert_cache`, `Blake3Hasher::capacity` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/hasher.rs:158:29` (`replace += with *= in Blake3Hasher::insert_cache`) passes because test re-accesses f1 via get_cached (updating access_counter to 1) instead of verifying pure insertion-order LRU eviction. | fixed: tightened with intermediate get_cached hit on f2 and exact assertions on access_counter at each step; kills mutant `crates/eyelid-telemetry/src/hasher.rs:158:29: replace += with *= in Blake3Hasher::insert_cache` |
| `test_insert_cache_increments_access_counter` | `crates/eyelid-telemetry/src/hasher.rs:315` | `Blake3Hasher::insert_cache` | VALID | - | Deterministic killing test pinning behavior against regression (added test verifying insert_cache increments access_counter from 0 to 1 to 2; kills mutant `crates/eyelid-telemetry/src/hasher.rs:158:29: replace += with *= in Blake3Hasher::insert_cache`). | keep |
| `test_zero_capacity_hasher` | `crates/eyelid-telemetry/src/hasher.rs:339` | `Blake3Hasher::new`, `Blake3Hasher::hash_file`, `Blake3Hasher::cache_len`, `Blake3Hasher::cache_hits`, `Blake3Hasher::cache_misses` | VALID | - | Deterministic; verifies capacity 0 disables caching: hash_file re-reads disk every time, cache_len remains 0, cache_hits == 0, cache_misses == 2. | keep |
| `test_hash_file_rejects_non_regular` | `crates/eyelid-telemetry/src/hasher.rs:352` | `Blake3Hasher::hash_file` | VALID | - | Deterministic; verifies character device /dev/null is rejected with ErrorKind::InvalidInput ("not a regular file"). | keep |
| `test_hash_file_multi_chunk` | `crates/eyelid-telemetry/src/hasher.rs:359` | `Blake3Hasher::hash_file` | VALID | - | Deterministic; verifies 200 KiB file (>64 KiB buffer) streams through blake3 loop across multiple chunks and produces matching digest. | keep |
| `test_hash_file_directory_invalid_input` | `crates/eyelid-telemetry/src/hasher.rs:371` | `Blake3Hasher::hash_file` | VALID | - | Deterministic; verifies passing directory temp_dir() to hash_file returns ErrorKind::InvalidInput. | keep |
| `test_hash_file_missing_not_found` | `crates/eyelid-telemetry/src/hasher.rs:380` | `Blake3Hasher::hash_file` | VALID | - | Deterministic; verifies nonexistent path returns ErrorKind::NotFound. | keep |
| `test_clear_cache_resets_state` | `crates/eyelid-telemetry/src/hasher.rs:390` | `hasher` | VALID | - | Deterministic killing test pinning behavior against regression (added killing test for mutant `crates/eyelid-telemetry/src/hasher.rs:130:9: replace Blake3Hasher::clear_cache with ()`). | keep |
| `test_exec_then_exit_sets_duration` | `crates/eyelid-telemetry/src/processor.rs:130` | `TapProcessor::process` | VALID | - | Deterministic; ProcessExec at 1s followed by ProcessExit at 3.5s asserts exact computed duration_ms == Some(2500). | keep |
| `test_established_inserts_with_comm_and_close_removes` | `crates/eyelid-telemetry/src/processor.rs:160` | `TapProcessor::process` | VALID | - | Deterministic; verifies ESTABLISHED socket event attributes comm from ProcessExec and inserts into SocketTable, while CLOSE event removes it. | keep |
| `test_syn_sent_and_unattributed_do_not_insert` | `crates/eyelid-telemetry/src/processor.rs:213` | `TapProcessor::process` | VALID | - | Deterministic; verifies SYN_SENT state and unattributed pid 0 socket events are not inserted into SocketTable (table remains empty). | keep |
| `test_exit_purges_pid_sockets` | `crates/eyelid-telemetry/src/processor.rs:251` | `TapProcessor::process` | VALID | - | Deterministic; verifies ProcessExit purges all active sockets associated with the terminating PID from SocketTable. | keep |
| `test_absolute_filename_hashed` | `crates/eyelid-telemetry/src/processor.rs:296` | `TapProcessor::process` | VALID | - | Deterministic; verifies ProcessExec with absolute file path computes blake3 digest and populates exe_hash on the event. | keep |
| `test_established_enriched_with_cached_domain` | `crates/eyelid-telemetry/src/processor.rs:321` | `TapProcessor::process` | VALID | - | Deterministic; verifies ESTABLISHED socket event is enriched with remote_domain when destination IP is in DomainCache, and None when absent. | keep |
| `test_whitelisted_binary_suppresses_exec_and_exit` | `crates/eyelid-telemetry/src/processor.rs:386` | `TapProcessor::process` | VALID | - | Deterministic; verifies whitelisted executable suppresses both ProcessExec and ProcessExit (returns false), while untrusted binary emits both (returns true). | keep |
| `test_socket_first_process_exit_has_no_duration` | `crates/eyelid-telemetry/src/processor.rs:450` | `TapProcessor::process` | VALID | - | Deterministic; TEST_AUDIT.md §4 rejected claim 8: asserts duration_ms == None when socket event precedes ProcessExit without prior exec, passing even without /proc. | keep |
| `test_udp_dns_socket_events_suppressed` | `crates/eyelid-telemetry/src/processor.rs:488` | `TapProcessor::process` | VALID | - | Deterministic; verifies UDP dport 53 socket events are suppressed (returns false) while UDP port 5353 and TCP port 53 are emitted (returns true). | keep |
| `test_untrusted_reexec_clears_trust` | `crates/eyelid-telemetry/src/processor.rs:544` | `TapProcessor::process` | VALID | - | Deterministic; trusted exec marks PID trusted, but subsequent untrusted exec by same PID clears trust and emits both exec and exit. | keep |
| `test_exit_before_exec_timestamp_has_no_duration` | `crates/eyelid-telemetry/src/processor.rs:598` | `TapProcessor::process` | VALID | - | Deterministic; ProcessExit timestamp (1_000 ns) strictly earlier than exec (2_000 ns) guards against underflow, asserting duration_ms == None. | keep |
| `test_exec_of_missing_absolute_path_is_emitted_unhashed` | `crates/eyelid-telemetry/src/processor.rs:633` | `TapProcessor::process` | VALID | - | Deterministic; missing absolute binary path emits ProcessExec (returns true) with exe_hash == None without erroring. | keep |
| `test_dns_query_passthrough_unmodified` | `crates/eyelid-telemetry/src/processor.rs:660` | `TapProcessor::process` | VALID | - | Deterministic; verifies TelemetryRecord::DnsQuery is emitted (returns true) and record passes through unmodified. | keep |
| `test_insert_and_get` | `crates/eyelid-telemetry/src/socket_table.rs:231` | `SocketTable::insert`, `SocketTable::get`, `SocketTable::len`, `SocketTable::is_empty` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/socket_table.rs:161:9` (`replace SocketTable::is_empty -> bool with true`) passes because test asserts len() == 1 but never asserts !table.is_empty(). | fixed: tightened with `assert!(!table.is_empty())` after table.insert; kills mutant `crates/eyelid-telemetry/src/socket_table.rs:161:9: replace SocketTable::is_empty -> bool with true` |
| `test_pid_resolver_implementation` | `crates/eyelid-telemetry/src/socket_table.rs:254` | `eyelid_dns::PidResolver::resolve_pid` for `SocketTable` | VALID | - | Deterministic; tests resolve_pid for UDP and TCP sockets, unmapped ports, and cross-protocol isolation. | keep |
| `test_port_reassignment_between_pids` | `crates/eyelid-telemetry/src/socket_table.rs:272` | `SocketTable::insert`, `SocketTable::remove_pid` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/socket_table.rs:71:24` (`replace != with == in SocketTable::insert`) passes because test does not verify that the old PID's by_pid endpoint index is purged upon reassignment. | fixed: tightened with `assert!(table.resolve_comm(100).is_none())` after port 50000 re-assigned to proc2; kills mutant `crates/eyelid-telemetry/src/socket_table.rs:71:24: replace != with == in SocketTable::insert` |
| `test_remove_pid_multiple_sockets` | `crates/eyelid-telemetry/src/socket_table.rs:298` | `SocketTable::remove_pid` | VALID | - | Deterministic; removes multiple sockets across protocols for target PID while preserving sockets of unrelated PID. | keep |
| `test_cleanup_stale` | `crates/eyelid-telemetry/src/socket_table.rs:325` | `SocketTable::cleanup_stale` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/socket_table.rs:136:51` (`replace < with <= in SocketTable::cleanup_stale`) passes because test only queries intermediate timestamps (2_500, 6_000) rather than the exact boundary (1_000). | fixed: tightened with `assert_eq!(table.cleanup_stale(1_000), 0)` before pruning at 2_500; kills mutant `crates/eyelid-telemetry/src/socket_table.rs:136:51: replace < with <= in SocketTable::cleanup_stale` |
| `test_resolve_comm` | `crates/eyelid-telemetry/src/socket_table.rs:357` | `eyelid_dns::PidResolver::resolve_comm` for `SocketTable` | VALID | - | Deterministic; TEST_AUDIT.md §4 rejected claim 10: exercises comm resolution for tracked PID and nonexistent PID fallback. | keep |
| `test_remove_endpoint_updates_pid_index` | `crates/eyelid-telemetry/src/socket_table.rs:368` | `SocketTable::remove`, `SocketTableInner::unindex` | VALID | - | Deterministic; asserts removing endpoints one by one updates and cleans up by_pid index completely. | keep |
| `test_whitelist_parsing_and_lookup` | `crates/eyelid-telemetry/src/whitelist.rs:159` | `Whitelist::load_from_str`, `Whitelist::is_trusted_hex`, `Whitelist::len`, `Whitelist::is_empty` | VALID | - | Deterministic; verifies parsing standard and asterisk rules, comments, tampered hashes, and untrusted paths. | keep |
| `test_whitelist_clear_and_reload` | `crates/eyelid-telemetry/src/whitelist.rs:194` | `Whitelist::clear`, `Whitelist::len`, `Whitelist::is_empty` | VALID | - | Deterministic; asserts clear() empties both by_path and hashes sets, len() == 0, is_empty() == true, lookups return false. | keep |
| `test_symlinked_path_matches_canonical_entry` | `crates/eyelid-telemetry/src/whitelist.rs:208` | `Whitelist::load_from_str`, `Whitelist::is_trusted` | VALID | - | Deterministic; verifies symlink resolution in both rule definition and lookup directions via canonicalization. | keep |
| `test_hash_in_path_kept` | `crates/eyelid-telemetry/src/whitelist.rs:233` | `Whitelist::load_from_str` | WEAK | P1 | Survivor `crates/eyelid-telemetry/src/whitelist.rs:57:56` (`replace - with + in Whitelist::load_from_str`) passes because inline comment `# note` has whitespace on both sides of `#`. | fixed: added case for inline comment lacking space after hash (#note); kills mutant crates/eyelid-telemetry/src/whitelist.rs:57:56: replace - with + in Whitelist::load_from_str |
| `test_load_from_file_ok_and_missing` | `crates/eyelid-telemetry/src/whitelist.rs:249` | `Whitelist::load_from_file` | VALID | - | Deterministic; verifies loading rules from valid temp file parses correctly and nonexistent file returns std::io::Error. | keep |
| `test_malformed_lines_ignored` | `crates/eyelid-telemetry/src/whitelist.rs:269` | `Whitelist::load_from_str` | VALID | - | Deterministic; verifies short hashes, non-hex characters, missing paths, and blank lines are ignored without error (count == 0). | keep |
| `test_is_trusted_hex_rejects_malformed_hash` | `crates/eyelid-telemetry/src/whitelist.rs:287` | `Whitelist::is_trusted_hex` | VALID | - | Deterministic; verifies empty strings, odd lengths, non-hex strings, and lengths != 64 return false immediately without querying by_path. | keep |
| `test_decode_navigation_sequences` | `crates/eyelid-tui/src/keys.rs:160` | `keys::decode` | VALID | - | Asserts exact Key enum variants for all 15 ANSI/SS3 navigation escape sequences. | keep |
| `test_decode_lone_esc_and_mixed_buffer` | `crates/eyelid-tui/src/keys.rs:179` | `keys::decode` | VALID | - | Tests lone ESC at EOF, ESC embedded between characters, and ESC followed by non-sequence char 'x'. | keep |
| `test_decode_control_bytes` | `crates/eyelid-tui/src/keys.rs:189` | `keys::decode` | VALID | - | Tests mapping of control bytes 0x03 (CtrlC), \r (Enter), \x7f (Backspace), \t (Tab), \n (Enter), \x08 (Backspace), and ignoring 0x01. | keep |
| `test_decode_utf8_and_unknown_csi` | `crates/eyelid-tui/src/keys.rs:198` | `keys::decode` | VALID | - | Tests multibyte UTF-8 char ('é') followed by an unknown CSI sequence '\x1b[99;5uz' correctly skipped, followed by 'z'. | keep |
| `test_decode_unknown_csi_skips_parameters` | `crates/eyelid-tui/src/keys.rs:206` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:76:39: replace + with * in decode`). | keep |
| `test_decode_unknown_csi_nonzero_offset` | `crates/eyelid-tui/src/keys.rs:214` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:76:39: replace + with * in decode`). | keep |
| `test_decode_truncated_csi_sequence` | `crates/eyelid-tui/src/keys.rs:219` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:77:33: replace < with <= in decode`). | keep |
| `test_decode_unknown_ss3_sequence` | `crates/eyelid-tui/src/keys.rs:225` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:104:31: replace += with *= in decode`). | keep |
| `test_decode_unknown_ss3_nonzero_offset` | `crates/eyelid-tui/src/keys.rs:245` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:103:30: replace + with * in decode`). | keep |
| `test_decode_space_character` | `crates/eyelid-tui/src/keys.rs:261` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:115:20: replace < with <= in decode`). | keep |
| `test_decode_invalid_utf8_recovery` | `crates/eyelid-tui/src/keys.rs:266` | `decode` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/keys.rs:144:31: replace += with *= in decode`). | keep |
| `test_parse_args_cases` | `crates/eyelid-tui/src/main.rs:367` | `main::parse_args` | VALID | - | Exhaustively checks default log path, custom log path, --replay-mb flag (both separate and = syntax), short flags -h, -V, and invalid argument combinations returning UsageError. | keep |
| `test_exec_exit_removes_process_and_its_connections` | `crates/eyelid-tui/src/model.rs:203` | `Model::apply`, `Model::total_events` | VALID | - | Pins process and connection removal on process exit, tracking event counters across lifecycle. | keep |
| `test_connections_keyed_by_five_tuple` | `crates/eyelid-tui/src/model.rs:251` | `Model::apply` | VALID | - | Pins that connections differing only by destination port are stored as distinct map entries. | keep |
| `test_connection_removed_when_leaving_established` | `crates/eyelid-tui/src/model.rs:288` | `Model::apply` | VALID | - | Tests connection removal transitions when leaving TCP_ESTABLISHED or transitioning to TCP_CLOSE. | keep |
| `test_dns_stats_and_recent_cap` | `crates/eyelid-tui/src/model.rs:376` | `Model::apply` | WEAK | P1 | Passes when d.action != DnsAction::Allowed is inverted to == (mutant 68: crates/eyelid-tui/src/model.rs:164:43) because equal numbers of Allowed and Blocked events (1 each) are tested. | fixed: rewritten: added distinct counts of allowed (2) and blocked (1) queries, asserting counters.dns == 3, counters.dns_blocked == 1, stat.queries == 3, and stat.blocked == 1 |
| `test_ingest_line_classifies_reload_skipped_and_blank` | `crates/eyelid-tui/src/model.rs:445` | `Model::ingest_line` | VALID | - | Asserts deserialization of exec events, classification of reload lines, malformed JSON skipping, and ignoring empty/whitespace lines. | keep |
| `test_process_cap_evicts_oldest` | `crates/eyelid-tui/src/model.rs:481` | `Model::apply`, `evict_oldest` | VALID | - | Pins MAX_PROCS eviction behavior by filling to capacity and asserting oldest timestamp entry is evicted on next insertion. | keep |
| `test_established_conn_keeps_remote_domain` | `crates/eyelid-tui/src/model.rs:519` | `Model::apply` | VALID | - | Asserts remote_domain field preservation in Conn record for established socket events. | keep |
| `test_caps_bound_conns_domains_events` | `crates/eyelid-tui/src/model.rs:541` | `Model::apply` | WEAK | P1 | assert!(model.events.len() <= MAX_EVENTS) allows capacity truncation at MAX_EVENTS - 1, allowing mutants 69 and 70 (replace > with == and >= at line 190) to survive. | fixed: rewritten: asserted assert_eq!(model.events.len(), MAX_EVENTS) and verified oldest event (timestamp_ns 1) was evicted from ring buffer front |
| `test_total_events_includes_dns` | `crates/eyelid-tui/src/model.rs:613` | `Model::total_events` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/model.rs:93:72: replace + with - in Model::total_events`). | keep |
| `test_dns_blocked_counter_distinguishes_allowed` | `crates/eyelid-tui/src/model.rs:623` | `Model::apply` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/model.rs:164:43: replace != with == in Model::apply`). | keep |
| `test_events_ring_buffer_exact_capacity` | `crates/eyelid-tui/src/model.rs:649` | `Model::apply` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/model.rs:190:30: replace > with >= in Model::apply`). | keep |
| `test_partial_line_held_until_newline` | `crates/eyelid-tui/src/source.rs:327` | `LogSource::read_lines`, `LogSource::feed_partial` | VALID | - | Pins partial line buffering across read_lines calls until a terminating newline is appended. | keep |
| `test_copytruncate_rereads_from_start` | `crates/eyelid-tui/src/source.rs:353` | `LogSource::read_lines` | VALID | - | Pins truncation detection when file size becomes smaller than tracked offset, resetting offset to 0. | keep |
| `test_rename_rotation_drains_old_then_follows_new` | `crates/eyelid-tui/src/source.rs:375` | `LogSource::read_lines` | VALID | - | Pins dev/ino inode change detection on file rotation, draining old file to EOF before opening new path at offset 0. | keep |
| `test_replay_limit_skips_to_next_full_line` | `crates/eyelid-tui/src/source.rs:410` | `LogSource::open_file` | VALID | - | Pins replay_max seek behavior skipping partial initial lines when seeking into file. | keep |
| `test_replay_zero_starts_at_end` | `crates/eyelid-tui/src/source.rs:421` | `LogSource::open_file` | VALID | - | Pins replay_max == 0 seeking directly to EOF and delivering only lines appended after open. | keep |
| `test_oversized_partial_line_discarded` | `crates/eyelid-tui/src/source.rs:445` | `LogSource::feed_partial` | VALID | - | Pins memory bound enforcement discarding partial line buffer exceeding MAX_LINE_BYTES. | keep |
| `test_from_fd_pipe_reads_until_eof` | `crates/eyelid-tui/src/source.rs:472` | `LogSource::from_fd`, `LogSource::read_lines` | WEAK | P1 | assert!(n1 > 0) does not pin that all 3 available bytes were consumed in n1, passing even if partial read occurred before WouldBlock. | fixed: rewritten: tightened assert!(n1 > 0) to assert_eq!(n1, 3) |
| `test_followed_file_deleted_then_recreated` | `crates/eyelid-tui/src/source.rs:519` | `LogSource::read_lines` | VALID | - | Pins resilience to file unlinking (handling metadata NotFound) and resuming tailing when recreated. | keep |
| `test_replay_exact_file_len_does_not_skip_first_line` | `crates/eyelid-tui/src/source.rs:551` | `LogSource::open_file` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:46:23: replace > with >= in LogSource::open_file`). | keep |
| `test_from_fd_handles_flags_greater_than_zero` | `crates/eyelid-tui/src/source.rs:564` | `LogSource::from_fd` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:73:22: replace < with > in LogSource::from_fd`). | keep |
| `test_from_fd_preserves_existing_nonblocking_flag` | `crates/eyelid-tui/src/source.rs:577` | `LogSource::from_fd` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:76:53: replace \| with ^ in LogSource::from_fd`). | keep |
| `test_source_label_accessor` | `crates/eyelid-tui/src/source.rs:592` | `source` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:113:9: replace LogSource::label -> &str with "xyzzy"`). | keep |
| `test_feed_partial_strips_carriage_return` | `crates/eyelid-tui/src/source.rs:605` | `LogSource::feed_partial` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:130:52: replace - with + in LogSource::feed_partial`). | keep |
| `test_feed_partial_exact_max_line_bytes_not_discarded` | `crates/eyelid-tui/src/source.rs:620` | `LogSource::feed_partial` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:140:26: replace > with >= in LogSource::feed_partial`). | keep |
| `test_rotation_drain_returns_total_bytes_consumed` | `crates/eyelid-tui/src/source.rs:646` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:171:48: replace += with *= in LogSource::read_lines`). | keep |
| `test_read_lines_metadata_error_not_suppressed` | `crates/eyelid-tui/src/source.rs:683` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:193:31: replace match guard e.kind() == io::ErrorKind::NotFound with true in LogSource::read_lines`). | keep |
| `test_read_lines_respects_max_bytes_limit` | `crates/eyelid-tui/src/source.rs:716` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:210:46: replace - with + in LogSource::read_lines`). | keep |
| `test_fd_read_lines_max_bytes_does_not_mark_ended` | `crates/eyelid-tui/src/source.rs:730` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:234:38: replace < with <= in LogSource::read_lines`). | keep |
| `test_fd_read_lines_respects_max_bytes_limit` | `crates/eyelid-tui/src/source.rs:767` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:235:46: replace - with + in LogSource::read_lines`). | keep |
| `test_fd_eof_partial_strips_carriage_return` | `crates/eyelid-tui/src/source.rs:789` | `LogSource::read_lines` | VALID | - | Deterministic killing test pinning behavior against regression (killed mutant `crates/eyelid-tui/src/source.rs:251:72: replace - with / in LogSource::read_lines`). | keep |
| `test_size_falls_back_on_non_tty` | `crates/eyelid-tui/src/term.rs:230` | `Terminal::size` | VALID | - | Pins fallback to DEFAULT_SIZE (80, 24) when TIOCGWINSZ ioctl fails on non-tty pipe descriptor. | keep |
| `test_write_all_fd_handles_wouldblock` | `crates/eyelid-tui/src/term.rs:245` | `term::write_all_fd` | BRITTLE | P1 | Uses fixed 20 ms thread::sleep for writer synchronization against pipe buffer exhaustion. | fixed: rewritten: replaced fixed 20 ms thread::sleep with channel handshake (tx.send / rx.recv) after pre-filling pipe buffer until WouldBlock |
| `test_read_input_drains_until_wouldblock` | `crates/eyelid-tui/src/term.rs:328` | `Terminal::read_input` | VALID | - | Pins non-blocking drain of pipe buffer into caller input buffer until WouldBlock is returned. | keep |
| `test_sanitize` | `crates/eyelid-tui/src/ui/format.rs:169` | `ui::format::sanitize` | VALID | - | Pins replacement of control characters (< 0x20 and 0x7f DEL) with '?' while preserving printable text. | keep |
| `test_fit` | `crates/eyelid-tui/src/ui/format.rs:176` | `ui::format::fit` | VALID | - | Pins left-aligned padding, exact width preservation, ellipsis truncation ('…'), and zero width. | keep |
| `test_fit_right` | `crates/eyelid-tui/src/ui/format.rs:184` | `ui::format::fit_right` | VALID | - | Pins right-aligned padding, exact width preservation, ellipsis truncation ('…'), and zero width. | keep |
| `test_fit_line` | `crates/eyelid-tui/src/ui/format.rs:192` | `ui::format::fit_line` | VALID | - | Pins ANSI SGR escape sequence preservation across width truncation and line padding. | keep |
| `test_format_age` | `crates/eyelid-tui/src/ui/format.rs:206` | `ui::format::format_age` | VALID | - | Pins duration formatting boundaries for seconds, minutes, hours, and days. | keep |
| `test_strip_ansi` | `crates/eyelid-tui/src/ui/format.rs:217` | `ui::format::strip_ansi` | VALID | - | Pins stripping of ANSI escape sequences leaving only printable visual glyphs. | keep |
| `test_render_fills_exact_terminal_size` | `crates/eyelid-tui/src/ui/mod.rs:167` | `ui::render` | VALID | - | Asserts that every rendered line for all 4 views exactly equals terminal column width and line count equals terminal row height. | keep |
| `test_render_sanitizes_control_chars` | `crates/eyelid-tui/src/ui/mod.rs:316` | `ui::render` | VALID | - | Asserts that control sequences embedded in process comm strings are sanitized and cannot inject raw terminal escapes. | keep |
| `test_filter_limits_rows` | `crates/eyelid-tui/src/ui/mod.rs:365` | `ui::render` | VALID | - | Pins view filtering displaying matching process rows while suppressing non-matching rows. | keep |
| `test_render_too_small` | `crates/eyelid-tui/src/ui/mod.rs:416` | `ui::render` | WEAK | P1 | Both dimensions in test (cols: 30, rows: 6) are below minimums simultaneously, allowing \|  \| to be mutated to && (mutant 151: crates/eyelid-tui/src/ui/mod.rs:97:24), and only asserts lines.len() == 6 which normal rendering also satisfies. | fixed: rewritten: tested independent cols < MIN_COLS and rows < MIN_ROWS boundaries plus both below minimums, asserting max_scroll == 0 and non-header lines are blank |
| `test_connections_show_resolved_domain` | `crates/eyelid-tui/src/ui/mod.rs:455` | `ui::views::connections::render` | VALID | - | Pins display of resolved domain names alongside remote IP/port and verifies IP/domain filtering in connections view. | keep |
| `test_dns_view_renders_client_pid_and_comm_with_procs_fallback` | `crates/eyelid-tui/src/ui/mod.rs:546` | `ui::views::dns::render` | VALID | - | Pins client PID and comm display in DNS view, including fallback lookup against model.procs and '-' placeholder for unassociated queries. | keep |
| `test_processes_sorted_newest_first_pid_tiebreak` | `crates/eyelid-tui/src/ui/mod.rs:653` | `ui::views::processes::render` | VALID | - | Pins process table ordering: descending by timestamp (newest first), with ascending PID tiebreaker. | keep |
| `test_events_newest_first` | `crates/eyelid-tui/src/ui/mod.rs:702` | `ui::views::events::render` | VALID | - | Pins events table ordering in reverse chronological order (newest events first). | keep |
| `test_dns_view_both_panes_present` | `crates/eyelid-tui/src/ui/mod.rs:745` | `ui::views::dns::render` | VALID | - | Pins vertical split view rendering both recent queries and top domains panes across terminal heights. | keep |
| `test_table_column_widths_and_flex` | `crates/eyelid-tui/src/ui/table.rs:211` | `Table::render` | VALID | - | Pins table layout calculations distributing remaining terminal width to flex columns across separators. | keep |
| `test_table_alignment_and_styling` | `crates/eyelid-tui/src/ui/table.rs:258` | `Table::render` | VALID | - | Pins left/right column cell alignment and ANSI styling sequences in table rows. | keep |
| `test_table_filtering` | `crates/eyelid-tui/src/ui/table.rs:285` | `Table::render` | VALID | - | Pins case-insensitive row substring filtering and padding behavior on filtered tables. | keep |
| `test_table_scrolling_and_padding` | `crates/eyelid-tui/src/ui/table.rs:323` | `Table::render` | VALID | - | Pins max_scroll calculation, scrolling offset clamping, and trailing blank row padding. | keep |
| `test_render_fixed_widths_exceeding_cols` | `crates/eyelid-tui/src/ui/table.rs:360` | `Table::render` | VALID | - | Pins line length invariant when fixed column definitions exceed available terminal columns. | keep |
| `bpf requires --user` | `docker/stages.sh:85-86` | `eyelid_daemon::coordinator::Coordinator::new` | VALID | - | Confirms root daemon startup fails with exit code 1 and error substring when BPF is enabled without --user | keep |
| `refuses root target` | `docker/stages.sh:87-89` | `eyelid_daemon::privileges::drop_privileges` | VALID | - | Confirms drop_privileges rejects dropping to UID/GID 0 with exit code 1 and error substring | keep |
| `unknown user` | `docker/stages.sh:90-92` | `eyelid_daemon::privileges::drop_privileges` | VALID | - | Confirms drop_privileges rejects nonexistent user with exit code 1 and system database lookup error | keep |
| `group without user` | `docker/stages.sh:93-95` | `eyelid_daemon::coordinator::Coordinator::run` | VALID | - | Confirms Coordinator::run rejects configuration specifying --group without --user with exit code 1 | keep |
| `hash missing path` | `docker/stages.sh:98-99` | `eyelidd::main` | VALID | - | Confirms CLI --hash option exits with code 1 and emits formatted error message on nonexistent path | keep |
| `unprivileged --check-caps` | `docker/stages.sh:100-101` | `eyelidd::main, eyelid_daemon::privileges::CapabilityReport` | VALID | - | Confirms --check-caps executed without capabilities under setpriv exits with code 1 and displays remediation guidance | keep |
| `unprivileged port 53` | `docker/stages.sh:102-103` | `eyelidd::main, eyelid_daemon::privileges::is_privileged_port` | VALID | - | Confirms unprivileged daemon attempting to bind port < 1024 without CAP_NET_BIND_SERVICE exits with code 1 and remediation guidance | keep |
| `Hash output check` | `docker/stages.sh:106` | `eyelidd::main, eyelid_telemetry::Blake3Hasher::hash_file` | VALID | - | Regex pins CLI --hash output format to exactly 64 hex characters, two spaces, and filepath | keep |
| `Privilege drop hardening check` | `docker/stages.sh:134-137` | `eyelid_daemon::privileges::drop_privileges` | VALID | - | Verifies real kernel credential drop and hardening in /proc/$daemon_pid/status (NoNewPrivs == 1, CapEff == 0, CapPrm == 0) | keep |
| `Dynamic reload check` | `docker/stages.sh:163-173` | `eyelid_daemon::coordinator::Coordinator::run, eyelid_daemon::signals` | VALID | - | Verifies SIGHUP triggers dynamic reload of blocklist and whitelist (emitting structured reload events with updated counts) and dynamically blocks reloaded domain | keep |
| `Process exec telemetry check` | `docker/stages.sh:194` | `eyelid_bpf::Taps, eyelid_telemetry::processor::TapProcessor::process` | VALID | - | Asserts process_exec telemetry event in NDJSON for executed /bin/true with matching parent PID ($$) and string exe_hash | keep |
| `Whitelist suppression check` | `docker/stages.sh:196` | `eyelid_telemetry::processor::TapProcessor::process, eyelid_telemetry::whitelist::Whitelist` | VALID | - | Asserts executed binary /usr/bin/id listed in whitelist is suppressed from telemetry output, while non-whitelisted /bin/true is captured | keep |
| `Socket state telemetry check` | `docker/stages.sh:198` | `eyelid_bpf::Taps, eyelid_telemetry::processor::TapProcessor::process` | BRITTLE | P1 | Depends on fixed sleep 0.2 (line 147) for synchronization between background nc -l 127.0.0.1 18080 startup and nc -z connect; fails if scheduler latency exceeds 200 ms | fixed: replaced fixed sleep 0.2 with readiness probe on port 18080 (polling /proc/net/tcp for :46A0 in LISTEN state 0A with 2s deadline, 20ms interval, and early exit on netcat failure), and added failure handling to nc connection probe |
| `DNS query telemetry check` | `docker/stages.sh:200` | `eyelid_dns::proxy::DnsProxy, eyelid_daemon::coordinator::Coordinator::run` | VALID | - | Asserts blocked DNS query generates dns_query telemetry record with domain ads.example and action blocked_nx_domain | keep |
| `Stderr error/warning check` | `docker/stages.sh:202-205` | `eyelidd` | VALID | - | Negative assertion verifying absence of any lines starting with Error, Warning, or Daemon runtime error in daemon stderr across full lifecycle | keep |

## 5. Mutation Survivors

| mutant | P | disposition |
|---|---|---|
| `crates/eyelid-bpf/src/lib.rs:24:37: replace * with +` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:24:30: replace * with /` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:71:20: replace \|\| with && in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:71:15: replace != with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:71:26: replace != with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:154:25: delete match arm "ringbuf" in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:155:25: delete match arm "task_offsets" in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:156:25: delete match arm "sk_pids" in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_tcp_connect_socket_event) |
| `crates/eyelid-bpf/src/lib.rs:157:25: delete match arm "listen_pids" in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_passive_connection_attributed_to_listener) |
| `crates/eyelid-bpf/src/lib.rs:24:30: replace * with +` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:24:37: replace * with /` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:158:25: delete match arm "seed_pids" in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_preexisting_established_socket_seeded) |
| `crates/eyelid-bpf/src/lib.rs:171:37: replace \|\| with && in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:171:32: replace != with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:171:49: replace != with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:179:53: replace \|\| with && in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_udp_dns_routing_lookup_event) |
| `crates/eyelid-bpf/src/lib.rs:179:44: replace == with != in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_udp_dns_routing_lookup_event) |
| `crates/eyelid-bpf/src/lib.rs:179:65: replace == with != in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_udp_dns_routing_lookup_event) |
| `crates/eyelid-bpf/src/lib.rs:183:31: replace match guard is_optional with true in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:183:31: replace match guard is_optional with false in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:193:31: replace match guard is_optional with true in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:193:31: replace match guard is_optional with false in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:203:31: replace match guard is_optional with true in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:203:31: replace match guard is_optional with false in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:233:22: replace < with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:233:22: replace < with > in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:233:22: replace < with <= in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:250:20: replace < with == in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:250:20: replace < with > in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:250:20: replace < with <= in Taps::load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:267:9: replace Taps::seed_result -> Result<SeedStats, &str> with Ok(Default::default())` | P1 | killed by test_seed_result_accessor (absent in after run) |
| `crates/eyelid-bpf/src/lib.rs:282:16: replace < with <= in Taps::poll` | P1 | killed by test_poll_timeout_returns_ok_zero (absent in after run) |
| `crates/eyelid-bpf/src/lib.rs:295:31: replace += with -= in Taps::poll` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/lib.rs:295:31: replace += with *= in Taps::poll` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:45:50: replace \| with & in owned_cloexec` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:44:18: replace >= with < in owned_cloexec` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:45:50: replace \| with ^ in owned_cloexec` | P1 | equivalent: bitwise OR and XOR are identical because libc::FD_CLOEXEC is bit 0 and libc::F_GETFD returns flags without FD_CLOEXEC set when newly created |
| `crates/eyelid-bpf/src/sys.rs:108:12: replace < with == in bpf_map_create` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:108:12: replace < with > in bpf_map_create` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:108:12: replace < with <= in bpf_map_create` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:120:5: replace bpf_map_update_elem -> io::Result<()> with Ok(())` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:135:12: replace < with == in bpf_map_update_elem` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:135:12: replace < with > in bpf_map_update_elem` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:135:12: replace < with <= in bpf_map_update_elem` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:146:20: replace % with + in bpf_prog_load` | P1 | killed by test_bpf_prog_load_aligned_insns_passes_alignment_check (absent in after run) |
| `crates/eyelid-bpf/src/sys.rs:152:33: replace / with % in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:152:33: replace / with * in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:174:12: replace >= with < in bpf_prog_load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:200:18: replace >= with < in bpf_prog_load` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:205:50: replace == with != in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:207:36: replace > with == in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:207:36: replace > with < in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:207:36: replace > with >= in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:208:25: replace - with + in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:208:25: replace - with / in bpf_prog_load` | P1 | unmeasured: root (covered by sys.rs::root_bpf_prog_load_returns_verifier_log) |
| `crates/eyelid-bpf/src/sys.rs:238:13: delete - in perf_event_open_tracepoint` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:236:13: delete - in perf_event_open_tracepoint` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:242:12: replace < with == in perf_event_open_tracepoint` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:242:12: replace < with <= in perf_event_open_tracepoint` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:242:12: replace < with > in perf_event_open_tracepoint` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:249:5: replace perf_event_attach_bpf -> io::Result<()> with Ok(())` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:252:13: replace < with == in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:252:13: replace < with > in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:252:13: replace < with <= in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:258:13: replace < with == in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:258:13: replace < with > in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:258:13: replace < with <= in perf_event_attach_bpf` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:265:5: replace read_tracepoint_id -> io::Result<u64> with Ok(0)` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/sys.rs:265:5: replace read_tracepoint_id -> io::Result<u64> with Ok(1)` | P1 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/elf.rs:59:20: replace < with == in parse_object` | P0 | killed by test_parse_object_header_boundary_64_bytes (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:59:20: replace < with <= in parse_object` | P0 | killed by test_parse_object_header_boundary_64_bytes (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:65:66: replace \|\| with && in parse_object` | P0 | killed by test_parse_object_rejects_invalid_class_or_endianness (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:65:49: replace \|\| with && in parse_object` | P0 | killed by test_parse_object_rejects_invalid_class_or_endianness (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:77:25: replace \|\| with && in parse_object` | P0 | killed by test_parse_object_rejects_invalid_shentsize_or_shstrndx (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:77:20: replace < with > in parse_object` | P0 | killed by test_parse_object_rejects_invalid_shentsize_or_shstrndx (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:110:16: replace > with == in parse_object` | P0 | killed by test_parse_object_section_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:110:16: replace > with >= in parse_object` | P0 | killed by test_parse_object_section_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:202:50: replace > with == in parse_object` | P0 | killed by test_parse_object_last_symbol_in_symtab (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:202:50: replace > with >= in parse_object` | P0 | killed by test_parse_object_last_symbol_in_symtab (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:202:33: replace + with - in parse_object` | P0 | killed by test_parse_object_last_symbol_in_symtab (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:221:17: replace + with * in patch_map_reloc` | P0 | killed by test_patch_map_reloc_empty_insns (absent in after run) |
| `crates/eyelid-bpf/src/elf.rs:233:56: replace \| with ^ in patch_map_reloc` | P0 | equivalent: bitwise OR and XOR are identical because (insns[1] & 0x0f) and (1 << 4) have disjoint bitfields |
| `crates/eyelid-bpf/src/btf.rs:18:14: replace > with >= in find_member` | P0 | killed by test_find_member_depth_32_allowed (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:24:21: replace \|\| with && in find_member` | P0 | killed by test_find_member_invalid_type_id_zero (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:66:27: replace && with \|\| in find_member` | P0 | killed by test_find_member_anonymous_zero_type (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:66:23: replace > with >= in find_member` | P0 | killed by test_find_member_anonymous_zero_type (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:67:52: replace - with / in find_member` | P0 | killed by test_find_member_anon_type_boundary (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:71:108: replace + with * in find_member` | P0 | killed by test_find_member_depth_increments_on_recursion (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:89:18: replace < with <= in member_byte_offset` | P0 | killed by test_member_byte_offset_header_exact_24_bytes (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:108:32: replace > with == in member_byte_offset` | P0 | killed by test_member_byte_offset_hdr_len_equal_btf_len (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:108:32: replace > with >= in member_byte_offset` | P0 | killed by test_member_byte_offset_hdr_len_equal_btf_len (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:127:29: replace \|\| with && in member_byte_offset` | P0 | killed by test_member_byte_offset_sections_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:127:17: replace > with == in member_byte_offset` | P0 | killed by test_member_byte_offset_sections_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:127:17: replace > with >= in member_byte_offset` | P0 | killed by test_member_byte_offset_sections_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:127:40: replace > with < in member_byte_offset` | P0 | killed by test_member_byte_offset_sections_at_exact_file_end (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:153:13: delete match arm 2 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:154:13: delete match arm 3 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:157:13: delete match arm 6 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:158:13: delete match arm 7 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:159:13: delete match arm 8..= 12 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:161:13: delete match arm 14 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:160:13: delete match arm 13 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:162:13: delete match arm 15 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:164:13: delete match arm 17 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:163:13: delete match arm 16 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:165:13: delete match arm 18 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:166:13: delete match arm 19 in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:157:20: replace * with + in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:160:21: replace * with + in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:157:20: replace * with / in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:160:21: replace * with / in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:162:22: replace * with / in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:162:22: replace * with + in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:166:22: replace * with + in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/btf.rs:166:22: replace * with / in member_byte_offset` | P0 | killed by test_member_byte_offset_supports_all_btf_kinds (absent in after run) |
| `crates/eyelid-bpf/src/ringbuf.rs:73:9: replace RingBuf::drain -> usize with 0` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:77:49: replace * with + in RingBuf::drain` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:73:9: replace RingBuf::drain -> usize with 1` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:77:49: replace * with / in RingBuf::drain` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:77:44: replace + with - in RingBuf::drain` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:77:44: replace + with * in RingBuf::drain` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:9: replace <impl Drop for RingBuf>::drop with ()` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:41: replace && with \|\| in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:12: delete ! in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:62: replace > with == in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:62: replace > with < in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:85:62: replace > with >= in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:90:41: replace && with \|\| in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:90:12: delete ! in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:90:62: replace > with == in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:90:62: replace > with < in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:90:62: replace > with >= in <impl Drop for RingBuf>::drop` | P0 | unmeasured: root (covered by taps.rs::root_exec_and_exit_events) |
| `crates/eyelid-bpf/src/ringbuf.rs:118:48: replace \| with ^ in drain_records` | P0 | equivalent: bitwise OR and XOR are identical because BPF_RINGBUF_BUSY_BIT (1<<31) and BPF_RINGBUF_DISCARD_BIT (1<<30) are disjoint bits |
| `crates/eyelid-bpf/src/decode.rs:30:21: replace < with <= in decode_event` | P0 | killed by test_decode_event_exact_4_bytes (absent in after run) |
| `crates/eyelid-bpf/src/decode.rs:36:29: replace < with > in decode_event` | P0 | killed by test_decode_exec_short_payload_rejected (absent in after run) |
| `crates/eyelid-bpf/src/decode.rs:67:29: replace < with > in decode_event` | P0 | killed by test_decode_exit_short_payload_rejected (absent in after run) |
| `crates/eyelid-bpf/src/decode.rs:85:29: replace < with > in decode_event` | P0 | killed by test_decode_socket_short_payload_rejected (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:50:21: replace < with <= in parse_proc_net_line` | P0 | killed by test_parse_proc_net_line_exact_ten_fields (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:84:5: replace listen_key -> [u8; 4] with [0; 4]` | P0 | killed by test_listen_key_layout (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:84:5: replace listen_key -> [u8; 4] with [1; 4]` | P0 | killed by test_listen_key_layout (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:84:32: replace \| with & in listen_key` | P0 | killed by test_listen_key_layout (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:84:32: replace \| with ^ in listen_key` | P0 | equivalent: bitwise OR and XOR are identical because (protocol << 16) and port occupy disjoint 16-bit halves |
| `crates/eyelid-bpf/src/seed.rs:84:25: replace << with >> in listen_key` | P0 | killed by test_listen_key_layout (absent in after run) |
| `crates/eyelid-bpf/src/seed.rs:88:5: replace socket_owners -> HashMap<u64, u32> with HashMap::new()` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:88:5: replace socket_owners -> HashMap<u64, u32> with HashMap::from_iter([(0, 0)])` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:88:5: replace socket_owners -> HashMap<u64, u32> with HashMap::from_iter([(0, 1)])` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:88:5: replace socket_owners -> HashMap<u64, u32> with HashMap::from_iter([(1, 1)])` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:88:5: replace socket_owners -> HashMap<u64, u32> with HashMap::from_iter([(1, 0)])` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:138:5: replace seed_socket_owners -> io::Result<SeedStats> with Ok(Default::default())` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:152:19: replace match guard e.kind() == io::ErrorKind::NotFound with false in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:152:19: replace match guard e.kind() == io::ErrorKind::NotFound with true in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:152:28: replace == with != in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:171:27: replace += with -= in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:171:27: replace += with *= in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:173:27: replace == with != in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_preexisting_listener_seeded) |
| `crates/eyelid-bpf/src/seed.rs:177:31: replace match guard e.raw_os_error() == Some(libc::EEXIST) with true in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_seed_listener_port_collision_tolerated) |
| `crates/eyelid-bpf/src/seed.rs:177:31: replace match guard e.raw_os_error() == Some(libc::EEXIST) with false in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_seed_listener_port_collision_tolerated) |
| `crates/eyelid-bpf/src/seed.rs:176:46: replace += with -= in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_seed_listener_port_collision_tolerated) |
| `crates/eyelid-bpf/src/seed.rs:176:46: replace += with *= in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_seed_listener_port_collision_tolerated) |
| `crates/eyelid-bpf/src/seed.rs:177:48: replace == with != in seed_socket_owners` | P0 | unmeasured: root (covered by taps.rs::root_seed_listener_port_collision_tolerated) |
| `crates/eyelid-common/src/events.rs:20:9: replace EventType::as_str -> &'static str with "xyzzy"` | P1 | killed by test_event_type_as_str (absent in after run) |
| `crates/eyelid-common/src/events.rs:47:9: replace DnsAction::as_str -> &'static str with ""` | P1 | killed by test_dns_action_as_str (absent in after run) |
| `crates/eyelid-common/src/events.rs:20:9: replace EventType::as_str -> &'static str with ""` | P1 | killed by test_event_type_as_str (absent in after run) |
| `crates/eyelid-common/src/events.rs:31:9: replace <impl fmt::Display for EventType>::fmt -> fmt::Result with Ok(Default::default())` | P1 | killed by test_event_type_display (absent in after run) |
| `crates/eyelid-common/src/events.rs:47:9: replace DnsAction::as_str -> &'static str with "xyzzy"` | P1 | killed by test_dns_action_as_str (absent in after run) |
| `crates/eyelid-common/src/events.rs:57:9: replace <impl fmt::Display for DnsAction>::fmt -> fmt::Result with Ok(Default::default())` | P1 | killed by test_dns_action_display (absent in after run) |
| `crates/eyelid-common/src/events.rs:250:32: replace match guard h.len() >= 8 && h.is_char_boundary(8) with true in TelemetryRecord::format_internal` | P1 | killed by test_format_internal_short_exe_hash (absent in after run) |
| `crates/eyelid-common/src/events.rs:250:45: replace && with \|\| in TelemetryRecord::format_internal` | P1 | killed by test_format_internal_non_char_boundary_hash (absent in after run) |
| `crates/eyelid-common/src/events.rs:344:9: replace <impl fmt::Display for TelemetryRecord>::fmt -> fmt::Result with Ok(Default::default())` | P1 | killed by test_telemetry_record_display (absent in after run) |
| `crates/eyelid-common/src/util.rs:12:5: replace now_epoch_ns -> u64 with 0` | P1 | killed by test_now_epoch_ns_nonzero (absent in after run) |
| `crates/eyelid-common/src/util.rs:12:5: replace now_epoch_ns -> u64 with 1` | P1 | killed by test_now_epoch_ns_nonzero (absent in after run) |
| `crates/eyelid-common/src/util.rs:37:35: replace - with + in hex_decode_32` | P1 | killed by test_hex_decode_digits (absent in after run) |
| `crates/eyelid-common/src/util.rs:47:32: replace \| with ^ in hex_decode_32` | P1 | equivalent: disjoint bitmasks make bitwise OR and XOR identical for all inputs |
| `crates/eyelid-daemon/src/main.rs:16:5: replace main with ()` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/main.rs:64:8: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/main.rs:66:12: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/main.rs:34:8: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/main.rs:64:31: replace && with \|\| in main` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/config.rs:22:57: replace == with != in OutputFormat::detect` | P0 | killed by test_output_format_detect (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:71:9: replace <impl fmt::Display for ConfigError>::fmt -> fmt::Result with Ok(Default::default())` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/config.rs:85:9: replace <impl std::error::Error for ConfigError>::source -> Option<&(dyn std::error::Error +'static)> with None` | P0 | killed by test_config_error_source (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:86:13: delete match arm ConfigError::Io(err) in <impl std::error::Error for ConfigError>::source` | P0 | killed by test_config_error_source (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:204:33: replace match guard f.starts_with('-') with true in DaemonConfig::from_args_and_file` | P0 | equivalent: all flag match arms begin with '-' so non-'-' prefixes fall through to UnknownArgument(arg) identically |
| `crates/eyelid-daemon/src/config.rs:352:41: replace && with \|\| in DaemonConfig::apply_toml_str` | P0 | killed by test_toml_unclosed_section_header (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:374:21: delete match arm ("daemon", "foreground") in DaemonConfig::apply_toml_str` | P0 | killed by test_toml_daemon_foreground (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:431:9: replace DaemonConfig::help_text -> &'static str with ""` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/config.rs:431:9: replace DaemonConfig::help_text -> &'static str with "xyzzy"` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/config.rs:527:29: replace && with \|\| in unquote` | P0 | killed by test_toml_unbalanced_quotes_preserved (absent in after run) |
| `crates/eyelid-daemon/src/config.rs:527:74: replace && with \|\| in unquote` | P0 | killed by test_toml_unbalanced_quotes_preserved (absent in after run) |
| `crates/eyelid-daemon/src/coordinator.rs:218:27: delete ! in Coordinator::run` | P1 | unmeasured: root (requires active eBPF tap poller loop) |
| `crates/eyelid-daemon/src/coordinator.rs:249:57: replace && with \|\| in Coordinator::run` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/coordinator.rs:321:27: replace > with >= in Coordinator::run` | P1 | equivalent: now_epoch_ns() is in year 2026 (~1.79e18 ns), strictly greater than timeout_ns (~1e11 ns); equality boundary unreachable |
| `crates/eyelid-daemon/src/coordinator.rs:348:5: replace emit_record with ()` | P1 | unmeasured: root (reachable only via eBPF tap event callback; covered by e2e) |
| `crates/eyelid-daemon/src/pidfile.rs:39:46: replace \| with ^ in PidFile::create` | P0 | equivalent: bitwise flags O_RDWR (2), O_CREAT (64), O_CLOEXEC (524288) have disjoint bitmasks so \| and ^ are identical |
| `crates/eyelid-daemon/src/pidfile.rs:39:30: replace \| with ^ in PidFile::create` | P0 | equivalent: bitwise flags O_RDWR (2), O_CREAT (64), O_CLOEXEC (524288) have disjoint bitmasks so \| and ^ are identical |
| `crates/eyelid-daemon/src/pidfile.rs:43:15: replace < with <= in PidFile::create` | P0 | killed by test_pidfile_create_fd_zero (absent in after run) |
| `crates/eyelid-daemon/src/pidfile.rs:48:51: replace \| with ^ in PidFile::create` | P0 | equivalent: LOCK_EX (2) and LOCK_NB (4) have disjoint bitmasks so \| and ^ are identical |
| `crates/eyelid-daemon/src/pidfile.rs:76:24: replace \|\| with && in PidFile::create` | P0 | equivalent: Linux regular file write of a small buffer cannot partially succeed; short write branch is unreachable |
| `crates/eyelid-daemon/src/pidfile.rs:76:20: replace < with == in PidFile::create` | P0 | equivalent: when written < 0, (written as usize) != pid_bytes.len() is already true, making the disjunction evaluate identically |
| `crates/eyelid-daemon/src/pidfile.rs:76:20: replace < with <= in PidFile::create` | P0 | equivalent: when written < 0, (written as usize) != pid_bytes.len() is already true, making the disjunction evaluate identically |
| `crates/eyelid-daemon/src/pidfile.rs:98:9: replace PidFile::fd -> libc::c_int with Default::default()` | P0 | killed by test_pidfile_fd_strictly_positive (absent in after run) |
| `crates/eyelid-daemon/src/pidfile.rs:110:23: delete - in <impl Drop for PidFile>::drop` | P0 | equivalent: self.fd assignment occurs at the end of Drop where the object is destroyed immediately after |
| `crates/eyelid-daemon/src/privileges.rs:18:5: replace is_root -> bool with false` | P0 | unmeasured: root (unmeasured in non-root unit stage; covered by root e2e stage) |
| `crates/eyelid-daemon/src/privileges.rs:60:9: replace CapabilityReport::format_report -> String with String::new()` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/privileges.rs:60:9: replace CapabilityReport::format_report -> String with "xyzzy".into()` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/privileges.rs:76:9: replace CapabilityReport::format_remediation -> String with String::new()` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/privileges.rs:76:9: replace CapabilityReport::format_remediation -> String with "xyzzy".into()` | P2 | reported (P2) |
| `crates/eyelid-daemon/src/privileges.rs:120:14: delete ! in check_capabilities` | P0 | unmeasured: root (fallback branch reachable only without /proc/self/status under UID 0) |
| `crates/eyelid-daemon/src/privileges.rs:120:21: delete ! in check_capabilities` | P0 | unmeasured: root (fallback branch reachable only without /proc/self/status under UID 0) |
| `crates/eyelid-daemon/src/privileges.rs:120:28: delete ! in check_capabilities` | P0 | unmeasured: root (fallback branch reachable only without /proc/self/status under UID 0) |
| `crates/eyelid-daemon/src/privileges.rs:161:17: replace \|\| with && in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:161:12: replace == with != in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:161:24: replace == with != in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:170:59: replace != with == in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:173:30: replace != with == in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:178:30: replace != with == in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:183:63: replace != with == in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:188:33: replace \|\| with && in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:188:28: replace == with != in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-daemon/src/privileges.rs:188:52: replace == with != in drop_privileges` | P0 | unmeasured: root (privilege dropping requires root execution; covered in e2e) |
| `crates/eyelid-dns/src/blocklist.rs:59:13: replace \|\| with && in Blocklist::insert_domain` | P1 | killed by test_insert_domain_leading_dot (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:92:30: replace += with *= in Blocklist::insert_wildcard` | P1 | killed by test_insert_wildcard_increments_len (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:146:63: replace \|\| with && in Blocklist::load_from_hosts_or_list` | P1 | equivalent: comment lines are also skipped at line 157 via inline comment stripping |
| `crates/eyelid-dns/src/blocklist.rs:146:35: replace \|\| with && in Blocklist::load_from_hosts_or_list` | P1 | equivalent: empty and comment lines are also skipped at line 157 via inline comment stripping |
| `crates/eyelid-dns/src/blocklist.rs:167:34: replace && with \|\| in Blocklist::load_from_hosts_or_list` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:215:5: replace is_hosts_ip -> bool with true` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:218:9: replace \|\| with && in is_hosts_ip` | P1 | equivalent: "::".parse::<IpAddr>().is_ok() is always true when token is "::" |
| `crates/eyelid-dns/src/blocklist.rs:217:9: replace \|\| with && in is_hosts_ip` | P1 | equivalent: token.parse::<IpAddr>() correctly parses ::1 and :: without fast-path |
| `crates/eyelid-dns/src/blocklist.rs:216:9: replace \|\| with && in is_hosts_ip` | P1 | equivalent: token.parse::<IpAddr>() correctly parses 127.0.0.1 without fast-path |
| `crates/eyelid-dns/src/blocklist.rs:215:11: replace == with != in is_hosts_ip` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:216:18: replace == with != in is_hosts_ip` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:217:18: replace == with != in is_hosts_ip` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/blocklist.rs:218:18: replace == with != in is_hosts_ip` | P1 | killed by test_load_from_hosts_multi_token_non_ip (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:45:9: replace PidResolver::resolve_comm -> Option<String> with Some(String::new())` | P0 | killed by test_pid_resolver_default_resolve_comm (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:45:9: replace PidResolver::resolve_comm -> Option<String> with Some("xyzzy".into())` | P0 | killed by test_pid_resolver_default_resolve_comm (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:71:9: replace <impl PidResolver for Arc<T>>::resolve_pid -> Option<u32> with None` | P0 | killed by test_arc_pid_resolver_resolve_pid (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:71:9: replace <impl PidResolver for Arc<T>>::resolve_pid -> Option<u32> with Some(0)` | P0 | killed by test_arc_pid_resolver_resolve_pid (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:71:9: replace <impl PidResolver for Arc<T>>::resolve_pid -> Option<u32> with Some(1)` | P0 | killed by test_arc_pid_resolver_resolve_pid (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:146:9: replace DnsProxy<R>::config -> &DnsProxyConfig with Box::leak(Box::new(Default::default()))` | P0 | killed by test_dns_proxy_config_getter (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:151:9: replace DnsProxy<R>::blocklist -> Arc<RwLock<Blocklist>> with Arc::new(RwLock::new(Default::default()))` | P0 | killed by test_dns_proxy_blocklist_getter (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:245:25: replace < with <= in DnsProxy<R>::handle_packet` | P0 | killed by test_handle_packet_exact_header_len (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:274:39: replace \|\| with && in DnsProxy<R>::handle_packet` | P0 | killed by test_handle_packet_refreshes_comm_when_pid_known (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:294:31: replace < with == in DnsProxy<R>::forward_to_upstream` | P0 | killed by test_forward_to_upstream_runt_packet (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:294:31: replace < with <= in DnsProxy<R>::forward_to_upstream` | P0 | killed by test_forward_to_upstream_exact_header_len (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:355:24: replace match guard e.kind() == std::io::ErrorKind::WouldBlock \|\| e.kind() == std::io::ErrorKind::TimedOut \|\| e.kind() == std::io::ErrorKind::Interrupted with true in DnsProxy<R>::run_with_shutdown` | P0 | killed by test_run_with_shutdown_fatal_socket_error (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:357:25: replace \|\| with && in DnsProxy<R>::run_with_shutdown` | P0 | equivalent: on Linux SO_RCVTIMEO yields WouldBlock so TimedOut is unreachable |
| `crates/eyelid-dns/src/proxy.rs:356:37: replace == with != in DnsProxy<R>::run_with_shutdown` | P0 | killed by test_run_with_shutdown_fatal_socket_error (absent in after run) |
| `crates/eyelid-dns/src/proxy.rs:357:37: replace == with != in DnsProxy<R>::run_with_shutdown` | P0 | killed by test_run_with_shutdown_fatal_socket_error (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:76:9: replace <impl fmt::Display for DnsWireError>::fmt -> fmt::Result with Ok(Default::default())` | P2 | reported (P2) |
| `crates/eyelid-dns/src/wire.rs:156:39: replace << with >> in pack_flags` | P0 | killed by test_pack_flags_opcode (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:161:15: replace \|= with &= in pack_flags` | P0 | killed by test_pack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:161:20: replace << with >> in pack_flags` | P0 | killed by test_pack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:169:34: replace << with >> in pack_flags` | P0 | killed by test_pack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:169:26: replace & with \| in pack_flags` | P0 | killed by test_pack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:169:26: replace & with ^ in pack_flags` | P0 | killed by test_pack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:177:26: replace >> with << in unpack_flags` | P0 | killed by test_unpack_flags_opcode (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:178:21: replace & with \| in unpack_flags` | P0 | killed by test_unpack_flags_aa (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:178:21: replace & with ^ in unpack_flags` | P0 | killed by test_unpack_flags_aa (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:179:33: replace != with == in unpack_flags` | P0 | killed by test_unpack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:179:21: replace & with \| in unpack_flags` | P0 | killed by test_unpack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:179:21: replace & with ^ in unpack_flags` | P0 | killed by test_unpack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:179:26: replace << with >> in unpack_flags` | P0 | killed by test_unpack_flags_tc (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:180:21: replace & with \| in unpack_flags` | P0 | killed by test_unpack_flags_rd (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:181:21: replace & with \| in unpack_flags` | P0 | killed by test_unpack_flags_ra (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:181:21: replace & with ^ in unpack_flags` | P0 | killed by test_unpack_flags_ra (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:182:27: replace & with \| in unpack_flags` | P0 | killed by test_unpack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:182:27: replace & with ^ in unpack_flags` | P0 | killed by test_unpack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:182:21: replace >> with << in unpack_flags` | P0 | killed by test_unpack_flags_z (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:247:23: replace > with >= in parse_question` | P0 | equivalent: question ending at label boundary returns TruncatedPacket either way |
| `crates/eyelid-dns/src/wire.rs:319:15: replace & with \| in skip_name` | P0 | killed by test_skip_name_reserved_pointer_bits (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:320:30: replace + with - in skip_name` | P0 | killed by test_skip_name_truncated_pointer (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:330:29: replace > with == in skip_name` | P0 | equivalent: offset + 1 + len == packet.len() advances offset to packet.len(), returning None on next iteration at line 312 |
| `crates/eyelid-dns/src/wire.rs:330:29: replace > with >= in skip_name` | P0 | equivalent: offset + 1 + len == packet.len() advances offset to packet.len(), returning None on next iteration at line 312 |
| `crates/eyelid-dns/src/wire.rs:330:23: replace + with * in skip_name` | P0 | killed by test_skip_name_nonzero_offset_valid_label (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:330:19: replace + with - in skip_name` | P0 | killed by test_skip_name_truncated_uncompressed_label (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:330:19: replace + with * in skip_name` | P0 | equivalent: offset*1 + len evaluates to offset + len; if packet.len() == offset + len, offset advances past packet.len() and line 312 returns None |
| `crates/eyelid-dns/src/wire.rs:345:19: replace \|\| with && in parse_answer_addrs` | P0 | killed by test_parse_answer_addrs_error_rcode_with_answers_ignored (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:355:34: replace < with == in parse_answer_addrs` | P0 | equivalent: if packet.len() - offset <= 4, advancing offset leaves 0 bytes for answers, yielding empty Vec identically |
| `crates/eyelid-dns/src/wire.rs:355:34: replace < with <= in parse_answer_addrs` | P0 | equivalent: if packet.len() - offset == 4, advancing offset leaves 0 bytes for answers, yielding empty Vec identically |
| `crates/eyelid-dns/src/wire.rs:355:25: replace - with + in parse_answer_addrs` | P0 | equivalent: packet.len() + offset >= 24; when len - offset < 4, offset advances past packet.len() and next skip_name returns None, yielding empty Vec |
| `crates/eyelid-dns/src/wire.rs:368:34: replace < with == in parse_answer_addrs` | P0 | killed by test_parse_answer_addrs_truncated_rr_header (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:368:34: replace < with <= in parse_answer_addrs` | P0 | equivalent: when len - offset == 10, rdlength has 0 bytes left so no IP can be parsed; line 377 or line 363 returns addrs identically |
| `crates/eyelid-dns/src/wire.rs:368:25: replace - with + in parse_answer_addrs` | P0 | killed by test_parse_answer_addrs_truncated_rr_header (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:385:43: replace && with \|\| in parse_answer_addrs` | P0 | killed by test_parse_answer_addrs_skips_bad_aaaa_rdlength (absent in after run) |
| `crates/eyelid-dns/src/wire.rs:496:31: replace == with != in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:497:40: replace + with - in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:497:40: replace + with * in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:497:25: replace + with * in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:498:21: replace == with != in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:499:40: replace + with * in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-dns/src/wire.rs:499:25: replace + with * in build_sinkhole_response_with_ip` | P0 | equivalent: answer_len only affects Vec::with_capacity allocation hint, not packet content |
| `crates/eyelid-telemetry/src/lib.rs:23:5: replace read_proc_comm -> Option<String> with None` | P1 | unmeasured: e2e (uncovered) |
| `crates/eyelid-telemetry/src/lib.rs:26:21: delete ! in read_proc_comm` | P1 | unmeasured: e2e (uncovered) |
| `crates/eyelid-telemetry/src/hasher.rs:15:36: replace * with +` | P1 | equivalent: buffer size change does not affect streaming blake3 digest output |
| `crates/eyelid-telemetry/src/hasher.rs:68:44: replace \| with & in Blake3Hasher::hash_file` | P1 | equivalent: regular files ignore O_NONBLOCK and file descriptor is closed before return |
| `crates/eyelid-telemetry/src/hasher.rs:68:44: replace \| with ^ in Blake3Hasher::hash_file` | P1 | equivalent: bitwise XOR of disjoint bitflags is identical to bitwise OR |
| `crates/eyelid-telemetry/src/hasher.rs:130:9: replace Blake3Hasher::clear_cache with ()` | P1 | killed by test_clear_cache_resets_state (absent in after run) |
| `crates/eyelid-telemetry/src/hasher.rs:158:29: replace += with *= in Blake3Hasher::insert_cache` | P1 | killed by test_capacity_bounding_and_lru_eviction (absent in after run) |
| `crates/eyelid-telemetry/src/domain_cache.rs:101:9: replace DomainCache::is_empty -> bool with true` | P1 | killed by test_allowed_event_maps_every_answer (absent in after run) |
| `crates/eyelid-telemetry/src/processor.rs:57:36: replace >= with < in TapProcessor::process` | P1 | blocked: AUDIT.md OPEN-02 |
| `crates/eyelid-telemetry/src/processor.rs:71:48: replace >= with < in TapProcessor::process` | P1 | blocked: AUDIT.md OPEN-02 |
| `crates/eyelid-telemetry/src/processor.rs:103:52: replace < with == in TapProcessor::process` | P1 | blocked: AUDIT.md OPEN-02 |
| `crates/eyelid-telemetry/src/processor.rs:103:52: replace < with > in TapProcessor::process` | P1 | blocked: AUDIT.md OPEN-02 |
| `crates/eyelid-telemetry/src/processor.rs:103:52: replace < with <= in TapProcessor::process` | P1 | blocked: AUDIT.md OPEN-02 |
| `crates/eyelid-telemetry/src/socket_table.rs:71:24: replace != with == in SocketTable::insert` | P1 | killed by test_port_reassignment_between_pids (absent in after run) |
| `crates/eyelid-telemetry/src/socket_table.rs:136:51: replace < with <= in SocketTable::cleanup_stale` | P1 | killed by test_cleanup_stale (absent in after run) |
| `crates/eyelid-telemetry/src/socket_table.rs:161:9: replace SocketTable::is_empty -> bool with true` | P1 | killed by test_insert_and_get (absent in after run) |
| `crates/eyelid-telemetry/src/whitelist.rs:51:32: replace \|\| with && in Whitelist::load_from_str` | P1 | equivalent: empty lines and lines starting with '#' fail tokenization or hex decoding and continue |
| `crates/eyelid-telemetry/src/whitelist.rs:57:56: replace - with + in Whitelist::load_from_str` | P1 | killed by test_hash_in_path_kept (absent in after run) |
| `crates/eyelid-tui/src/main.rs:12:33: replace * with /` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:12:33: replace * with +` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:74:5: replace main with ()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:90:30: replace == with != in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:91:39: replace == with != in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:107:31: replace == with != in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:112:38: replace == with != in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:134:14: replace < with == in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:134:14: replace < with > in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:134:14: replace < with <= in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:181:21: delete match arm keys::Key::Char(c) in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:185:21: delete match arm keys::Key::Backspace in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:189:21: delete match arm keys::Key::Enter in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:192:21: delete match arm keys::Key::Esc in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:197:21: delete match arm keys::Key::CtrlC in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:204:21: delete match arm keys::Key::Char('q') \| keys::Key::CtrlC in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:207:21: delete match arm keys::Key::Esc in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:213:21: delete match arm keys::Key::Char('/') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:216:21: delete match arm keys::Key::Char('1') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:222:21: delete match arm keys::Key::Char('3') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:219:21: delete match arm keys::Key::Char('2') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:225:21: delete match arm keys::Key::Char('4') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:228:21: delete match arm keys::Key::Tab in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:231:21: delete match arm keys::Key::BackTab in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:234:21: delete match arm keys::Key::Up \| keys::Key::Char('k') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:237:21: delete match arm keys::Key::Down \| keys::Key::Char('j') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:240:21: delete match arm keys::Key::PageUp in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:243:21: delete match arm keys::Key::PageDown in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:246:21: delete match arm keys::Key::Home \| keys::Key::Char('g') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:252:21: delete match arm keys::Key::Char('p') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:249:21: delete match arm keys::Key::End \| keys::Key::Char('G') in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:208:28: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:267:36: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:253:39: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:276:18: replace > with == in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:276:18: replace > with < in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:276:18: replace > with >= in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:279:15: replace == with != in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:289:60: replace / with % in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:286:20: replace >= with < in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:289:60: replace / with * in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:334:21: delete - in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:340:12: delete ! in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:348:16: replace < with == in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:348:16: replace < with > in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:348:16: replace < with <= in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/main.rs:350:35: replace != with == in main` | P2 | reported (P2) |
| `crates/eyelid-tui/src/keys.rs:76:39: replace + with * in decode` | P1 | killed by test_decode_unknown_csi_skips_parameters (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:77:33: replace < with <= in decode` | P1 | killed by test_decode_truncated_csi_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:80:30: replace < with <= in decode` | P1 | equivalent: when j == buf.len() both branches terminate the while i < buf.len() loop before return |
| `crates/eyelid-tui/src/keys.rs:103:34: replace < with == in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:103:34: replace < with > in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:103:34: replace < with <= in decode` | P1 | equivalent: when buf ends with incomplete ESC O both branches set i >= buf.len() terminating the loop |
| `crates/eyelid-tui/src/keys.rs:103:30: replace + with - in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:103:30: replace + with * in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:104:31: replace += with -= in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:104:31: replace += with *= in decode` | P1 | killed by test_decode_unknown_ss3_sequence (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:115:20: replace < with <= in decode` | P1 | killed by test_decode_space_character (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:136:34: replace > with == in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:136:34: replace > with < in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:136:34: replace > with >= in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:141:31: replace += with -= in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:141:31: replace += with *= in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:144:31: replace += with -= in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/keys.rs:144:31: replace += with *= in decode` | P1 | killed by test_decode_invalid_utf8_recovery (absent in after run) |
| `crates/eyelid-tui/src/model.rs:93:72: replace + with - in Model::total_events` | P1 | killed by test_total_events_includes_dns (absent in after run) |
| `crates/eyelid-tui/src/model.rs:97:69: replace \|\| with && in Model::ingest_line` | P1 | equivalent: serde_json and str::trim ignore trailing whitespace regardless of trim_end_matches |
| `crates/eyelid-tui/src/model.rs:164:43: replace != with == in Model::apply` | P1 | killed by test_dns_blocked_counter_distinguishes_allowed (absent in after run) |
| `crates/eyelid-tui/src/model.rs:190:30: replace > with == in Model::apply` | P1 | killed by test_events_ring_buffer_exact_capacity (absent in after run) |
| `crates/eyelid-tui/src/model.rs:190:30: replace > with >= in Model::apply` | P1 | killed by test_events_ring_buffer_exact_capacity (absent in after run) |
| `crates/eyelid-tui/src/source.rs:46:23: replace > with >= in LogSource::open_file` | P1 | killed by test_replay_exact_file_len_does_not_skip_first_line (absent in after run) |
| `crates/eyelid-tui/src/source.rs:73:22: replace < with > in LogSource::from_fd` | P1 | killed by test_from_fd_handles_flags_greater_than_zero (absent in after run) |
| `crates/eyelid-tui/src/source.rs:76:73: replace < with > in LogSource::from_fd` | P1 | equivalent: fcntl F_SETFL always returns 0 on valid Linux file descriptors |
| `crates/eyelid-tui/src/source.rs:76:53: replace \| with ^ in LogSource::from_fd` | P1 | killed by test_from_fd_preserves_existing_nonblocking_flag (absent in after run) |
| `crates/eyelid-tui/src/source.rs:113:9: replace LogSource::label -> &str with ""` | P1 | killed by test_source_label_accessor (absent in after run) |
| `crates/eyelid-tui/src/source.rs:113:9: replace LogSource::label -> &str with "xyzzy"` | P1 | killed by test_source_label_accessor (absent in after run) |
| `crates/eyelid-tui/src/source.rs:130:52: replace - with / in LogSource::feed_partial` | P1 | killed by test_feed_partial_strips_carriage_return (absent in after run) |
| `crates/eyelid-tui/src/source.rs:130:52: replace - with + in LogSource::feed_partial` | P1 | killed by test_feed_partial_strips_carriage_return (absent in after run) |
| `crates/eyelid-tui/src/source.rs:140:26: replace > with == in LogSource::feed_partial` | P1 | killed by test_feed_partial_exact_max_line_bytes_not_discarded (absent in after run) |
| `crates/eyelid-tui/src/source.rs:140:26: replace > with >= in LogSource::feed_partial` | P1 | killed by test_feed_partial_exact_max_line_bytes_not_discarded (absent in after run) |
| `crates/eyelid-tui/src/source.rs:193:31: replace match guard e.kind() == io::ErrorKind::NotFound with true in LogSource::read_lines` | P1 | killed by test_read_lines_metadata_error_not_suppressed (absent in after run) |
| `crates/eyelid-tui/src/source.rs:152:32: replace * with + in LogSource::read_lines` | P1 | equivalent: stack read buffer size does not affect line delivery or consumed byte count |
| `crates/eyelid-tui/src/source.rs:167:47: replace match guard e.kind() == io::ErrorKind::Interrupted with true in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:167:47: replace match guard e.kind() == io::ErrorKind::Interrupted with false in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:167:56: replace == with != in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:170:52: replace += with -= in LogSource::read_lines` | P1 | equivalent: file_source.offset is unconditionally reset to 0 at line 188 after rotation drain |
| `crates/eyelid-tui/src/source.rs:170:52: replace += with *= in LogSource::read_lines` | P1 | equivalent: file_source.offset is unconditionally reset to 0 at line 188 after rotation drain |
| `crates/eyelid-tui/src/source.rs:171:48: replace += with *= in LogSource::read_lines` | P1 | killed by test_rotation_drain_returns_total_bytes_consumed (absent in after run) |
| `crates/eyelid-tui/src/source.rs:209:38: replace < with <= in LogSource::read_lines` | P1 | equivalent: when total_consumed == max_bytes to_read is 0 and read returns Ok(0) breaking immediately |
| `crates/eyelid-tui/src/source.rs:210:46: replace - with + in LogSource::read_lines` | P1 | killed by test_read_lines_respects_max_bytes_limit (absent in after run) |
| `crates/eyelid-tui/src/source.rs:214:35: replace match guard e.kind() == io::ErrorKind::Interrupted with true in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:214:35: replace match guard e.kind() == io::ErrorKind::Interrupted with false in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:214:44: replace == with != in LogSource::read_lines` | P1 | equivalent: regular file reads on Linux filesystems do not return EINTR |
| `crates/eyelid-tui/src/source.rs:234:38: replace < with <= in LogSource::read_lines` | P1 | killed by test_fd_read_lines_max_bytes_does_not_mark_ended (absent in after run) |
| `crates/eyelid-tui/src/source.rs:235:46: replace - with + in LogSource::read_lines` | P1 | killed by test_fd_read_lines_respects_max_bytes_limit (absent in after run) |
| `crates/eyelid-tui/src/source.rs:251:72: replace - with + in LogSource::read_lines` | P1 | killed by test_fd_eof_partial_strips_carriage_return (absent in after run) |
| `crates/eyelid-tui/src/source.rs:251:72: replace - with / in LogSource::read_lines` | P1 | killed by test_fd_eof_partial_strips_carriage_return (absent in after run) |
| `crates/eyelid-tui/src/term.rs:13:5: replace sig_handler with ()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:14:9: delete match arm libc::SIGINT \| libc::SIGTERM \| libc::SIGHUP \| libc::SIGQUIT in sig_handler` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:17:9: delete match arm libc::SIGWINCH in sig_handler` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:47:29: replace - with + in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:50:15: replace > with >= in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:56:35: replace == with != in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:66:24: replace < with == in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:66:24: replace < with <= in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:68:44: replace == with != in write_all_fd` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:88:48: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:88:48: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:88:30: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:88:30: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:91:15: replace < with == in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:91:15: replace < with > in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:91:15: replace < with <= in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:96:54: replace != with == in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:21: replace &= with \|= in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:24: delete ! in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:82: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:82: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:67: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:67: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:53: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:53: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:39: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:106:39: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:21: replace &= with \|= in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:24: delete ! in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:65: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:65: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:52: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:52: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:37: replace \| with & in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:107:37: replace \| with ^ in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:111:66: replace != with == in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:137:68: replace != with == in Terminal::open` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:157:38: replace \|\| with && in Terminal::size` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:157:20: replace \|\| with && in Terminal::size` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:157:15: replace != with == in Terminal::size` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:157:33: replace == with != in Terminal::size` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:157:51: replace == with != in Terminal::size` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:174:19: replace > with >= in Terminal::read_input` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:176:26: replace == with != in Terminal::read_input` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:201:9: replace <impl Drop for Terminal>::drop with ()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:206:5: replace restore_terminal with ()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:193:9: replace Terminal::write_frame -> io::Result<()> with Ok(())` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:218:5: replace quit_requested -> bool with true` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:218:5: replace quit_requested -> bool with false` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:222:5: replace take_resized -> bool with true` | P2 | reported (P2) |
| `crates/eyelid-tui/src/term.rs:222:5: replace take_resized -> bool with false` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:31:9: replace Tab::index -> usize with 0` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:31:9: replace Tab::index -> usize with 1` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:97:24: replace \|\| with && in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:97:13: replace < with == in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:97:13: replace < with <= in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:99:17: replace > with >= in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:136:5: replace compose -> String with String::new()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/mod.rs:136:5: replace compose -> String with "xyzzy".into()` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/chrome.rs:46:14: replace > with == in render_tab_bar` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/chrome.rs:46:14: replace > with < in render_tab_bar` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/chrome.rs:46:14: replace > with >= in render_tab_bar` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/chrome.rs:49:23: replace == with != in render_tab_bar` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/format.rs:36:5: replace dns_action_color -> &'static str with ""` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/format.rs:36:5: replace dns_action_color -> &'static str with "xyzzy"` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/table.rs:77:18: replace > with == in TableRow::plain_text` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/table.rs:77:18: replace > with < in TableRow::plain_text` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/table.rs:77:18: replace > with >= in TableRow::plain_text` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/table.rs:128:63: replace / with * in Table::render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/table.rs:128:51: replace + with - in Table::render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/connections.rs:32:32: replace == with != in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/dns.rs:20:44: replace / with % in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/dns.rs:99:44: replace > with == in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/dns.rs:99:44: replace > with < in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/dns.rs:99:44: replace > with >= in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/processes.rs:33:24: replace match guard h.len() >= 8 with true in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/processes.rs:33:24: replace match guard h.len() >= 8 with false in render` | P2 | reported (P2) |
| `crates/eyelid-tui/src/ui/views/processes.rs:33:32: replace >= with < in render` | P2 | reported (P2) |

## 6. Changes

### Mutants Tooling
- `docker/Dockerfile`:
  - Added layer downloading `cargo-mutants` v27.1.0 pre-compiled binary with SHA-256 integrity verification (`dfe6dc37d0342c891d2829b5a695aa57c2d0edecef7e7d0399a30cc6e206411e`).
  - Extracted binary to `/usr/local/cargo/bin` and added `/mutants` volume mount point owned by `tester:tester`.
- `docker/stages.sh`:
  - Added `stage_mutants()` stage function running `cargo mutants --workspace -j 1 --timeout 120 --output /mutants/out --exclude 'crates/eyelid-bpf/build.rs'`.
  - Configured `-j 1` concurrency to prevent memory pressure and test interference under host constraints.
  - Generates outcome summaries for caught, missed, timeout, and unviable mutants, lists missed and timeout mutants, and prints per-file breakdown.
  - Added `mutants) stage_mutants ;;` dispatch case and updated usage message.
- `scripts/docker-test.sh`:
  - Added `--mutants` flag with mutual exclusion against `--coverage`.
  - Runs Docker container with `eyelid-test-mutants:/mutants` volume and `--sysctl net.ipv4.ip_unprivileged_port_start=1024`.

### Test Support Modules
- `crates/eyelid-daemon/src/test_support.rs`:
  - Declared as `#[cfg(test)] pub(crate) mod test_support;` in `crates/eyelid-daemon/src/lib.rs`.
  - Provides `unique_temp_path(prefix, ext)` using atomic sequence numbers, PID, and timestamps.
  - Provides RAII `TempTestFile` with `new`, `append`, and `Drop` unlinking.
  - Migrated temp path sites in `coordinator.rs`, `config.rs`, and `pidfile.rs`.
- `crates/eyelid-telemetry/src/test_support.rs`:
  - Declared as `#[cfg(test)] pub(crate) mod test_support;` in `crates/eyelid-telemetry/src/lib.rs`.
  - Provides `unique_temp_path(prefix, ext)` and RAII `TempTestFile` with `new`, `update_content` (15 ms delay for mtime nanosecond progression), and `Drop`.
  - Migrated temp path sites in `hasher.rs`, `processor.rs`, and `whitelist.rs`.

### Rewritten Tests (19)
- `crates/eyelid-bpf/src/decode.rs`:
  - `test_decode_rejects_short_and_unknown`: Set exact event types (1 for exec, 2 for exit, 3 for socket) with payload sizes less than minimum headers, and tested 0..4 byte buffers.
- `crates/eyelid-bpf/src/lib.rs`:
  - `test_poll_absorbs_eintr`: Protected signal handler modification with `Sigusr1Reset` RAII guard and serialized with test mutex.
  - `test_poll_propagates_non_eintr_errors`: Tightened error assertion to assert `errno == EINVAL`.
- `crates/eyelid-common/src/events.rs`:
  - `test_formatting_outputs`: Rewritten to assert exact plain and ANSI output strings, short hash (<8 chars), `None` hash, and `Display` implementation.
  - `test_format_plain_exit_and_socket_domain`: Rewritten to assert exact plain and ANSI output for exit record (with and without duration) and socket record with remote domain and badges.
- `crates/eyelid-common/src/util.rs`:
  - `test_hex_roundtrip`: Rewritten to test full byte space roundtrip across all 256 byte values and uppercase hex characters.
- `crates/eyelid-daemon/src/pidfile.rs`:
  - `test_pidfile_creation_locking_and_cleanup`: Tightened `assert!(pidfile.fd() > 2)` and migrated path to `unique_temp_path`.
- `crates/eyelid-telemetry/src/domain_cache.rs`:
  - `test_allowed_event_maps_every_answer`: Tightened with `assert!(!cache.is_empty())`.
- `crates/eyelid-telemetry/src/hasher.rs`:
  - `test_capacity_bounding_and_lru_eviction`: Tightened with intermediate `get_cached` hit and exact assertions on `access_counter` at each step.
- `crates/eyelid-telemetry/src/socket_table.rs`:
  - `test_insert_and_get`: Tightened with `assert!(!table.is_empty())`.
  - `test_port_reassignment_between_pids`: Tightened with `assert!(table.resolve_comm(100).is_none())` after port reassignment.
  - `test_cleanup_stale`: Tightened with `assert_eq!(table.cleanup_stale(1_000), 0)`.
- `crates/eyelid-telemetry/src/whitelist.rs`:
  - `test_hash_in_path_kept`: Added test case for inline comment lacking space after hash (`#note`).
- `crates/eyelid-tui/src/model.rs`:
  - `test_dns_stats_and_recent_cap`: Rewritten with distinct counts of allowed (2) and blocked (1) queries, asserting exact counter values.
  - `test_caps_bound_conns_domains_events`: Rewritten to assert `events.len() == MAX_EVENTS` and verified oldest event eviction.
- `crates/eyelid-tui/src/source.rs`:
  - `test_from_fd_pipe_reads_until_eof`: Tightened `assert_eq!(n1, 3)`.
- `crates/eyelid-tui/src/term.rs`:
  - `test_write_all_fd_handles_wouldblock`: Replaced fixed 20 ms `thread::sleep` with channel handshake (`tx.send` / `rx.recv`).
- `crates/eyelid-tui/src/ui/mod.rs`:
  - `test_render_too_small`: Tested independent boundaries (`cols < MIN_COLS`, `rows < MIN_ROWS`, and both below minimums) and asserted max scroll and blank lines.
- `docker/stages.sh`:
  - `Socket state telemetry check`: Replaced fixed 0.2 s sleep with TCP port 18080 readiness probe polling `/proc/net/tcp` for listen state `0A`.

### Deleted Tests (0)
- None.

### Added Killing Tests (97)
- **eyelid-bpf (24 tests):**
  - `crates/eyelid-bpf/src/btf.rs`: `test_find_member_depth_32_allowed`, `test_find_member_invalid_type_id_zero`, `test_find_member_anonymous_zero_type`, `test_find_member_anon_type_boundary`, `test_find_member_depth_increments_on_recursion`, `test_member_byte_offset_header_exact_24_bytes`, `test_member_byte_offset_hdr_len_equal_btf_len`, `test_member_byte_offset_sections_at_exact_file_end`, `test_member_byte_offset_supports_all_btf_kinds`
  - `crates/eyelid-bpf/src/decode.rs`: `test_decode_event_exact_4_bytes`, `test_decode_event_exec_with_trailing_padding`, `test_decode_event_exit_with_trailing_padding`, `test_decode_event_socket_with_trailing_padding`
  - `crates/eyelid-bpf/src/elf.rs`: `test_parse_object_header_boundary_64_bytes`, `test_parse_object_rejects_invalid_class_or_endianness`, `test_parse_object_rejects_invalid_shentsize_or_shstrndx`, `test_parse_object_section_at_exact_file_end`, `test_parse_object_last_symbol_in_symtab`, `test_patch_map_reloc_empty_insns`
  - `crates/eyelid-bpf/src/lib.rs`: `test_seed_result_accessor`, `test_poll_timeout_returns_ok_zero`
  - `crates/eyelid-bpf/src/seed.rs`: `test_parse_proc_net_line_exact_ten_fields`, `test_listen_key_layout`
  - `crates/eyelid-bpf/src/sys.rs`: `test_bpf_prog_load_aligned_insns_passes_alignment_check`
- **eyelid-common (9 tests):**
  - `crates/eyelid-common/src/events.rs`: `test_event_type_as_str`, `test_dns_action_as_str`, `test_event_type_display`, `test_dns_action_display`, `test_format_internal_short_exe_hash`, `test_format_internal_non_char_boundary_hash`, `test_telemetry_record_display`
  - `crates/eyelid-common/src/util.rs`: `test_now_epoch_ns_nonzero`, `test_hex_decode_digits`
- **eyelid-daemon (7 tests):**
  - `crates/eyelid-daemon/src/config.rs`: `test_output_format_detect`, `test_config_error_source`, `test_toml_unclosed_section_header`, `test_toml_daemon_foreground`, `test_toml_unbalanced_quotes_preserved`
  - `crates/eyelid-daemon/src/pidfile.rs`: `test_pidfile_fd_strictly_positive`, `test_pidfile_create_fd_zero`
- **eyelid-dns (33 tests):**
  - `crates/eyelid-dns/src/blocklist.rs`: `test_insert_domain_leading_dot`, `test_insert_wildcard_increments_len`, `test_load_from_hosts_multi_token_non_ip`
  - `crates/eyelid-dns/src/proxy.rs`: `test_pid_resolver_default_resolve_comm`, `test_arc_pid_resolver_resolve_pid`, `test_dns_proxy_config_getter`, `test_dns_proxy_blocklist_getter`, `test_handle_packet_exact_header_len`, `test_handle_packet_refreshes_comm_when_pid_known`, `test_forward_to_upstream_runt_packet`, `test_forward_to_upstream_exact_header_len`, `test_run_with_shutdown_fatal_socket_error`
  - `crates/eyelid-dns/src/wire.rs`: `test_pack_flags_opcode`, `test_pack_flags_tc`, `test_pack_flags_z`, `test_unpack_flags_opcode`, `test_unpack_flags_aa`, `test_unpack_flags_tc`, `test_unpack_flags_rd`, `test_unpack_flags_ra`, `test_unpack_flags_z`, `test_skip_name_reserved_pointer_bits`, `test_skip_name_truncated_pointer`, `test_skip_name_truncated_uncompressed_label`, `test_skip_name_uncompressed_label_at_eof`, `test_parse_answer_addrs_error_rcode_with_answers_ignored`, `test_parse_answer_addrs_truncated_question_trailer`, `test_parse_answer_addrs_truncated_rr_header`, `test_parse_answer_addrs_skips_bad_aaaa_rdlength`, `test_skip_name_nonzero_offset_valid_label`, `test_skip_name_exact_buffer_length`, `test_parse_answer_addrs_exact_question_trailer`, `test_parse_answer_addrs_exact_rr_length`
- **eyelid-telemetry (2 tests):**
  - `crates/eyelid-telemetry/src/hasher.rs`: `test_insert_cache_increments_access_counter`, `test_clear_cache_resets_state`
- **eyelid-tui (22 tests):**
  - `crates/eyelid-tui/src/keys.rs`: `test_decode_unknown_csi_skips_parameters`, `test_decode_unknown_csi_nonzero_offset`, `test_decode_truncated_csi_sequence`, `test_decode_unknown_ss3_sequence`, `test_decode_unknown_ss3_nonzero_offset`, `test_decode_space_character`, `test_decode_invalid_utf8_recovery`
  - `crates/eyelid-tui/src/model.rs`: `test_total_events_includes_dns`, `test_dns_blocked_counter_distinguishes_allowed`, `test_events_ring_buffer_exact_capacity`
  - `crates/eyelid-tui/src/source.rs`: `test_replay_exact_file_len_does_not_skip_first_line`, `test_from_fd_handles_flags_greater_than_zero`, `test_from_fd_preserves_existing_nonblocking_flag`, `test_source_label_accessor`, `test_feed_partial_strips_carriage_return`, `test_feed_partial_exact_max_line_bytes_not_discarded`, `test_rotation_drain_returns_total_bytes_consumed`, `test_read_lines_metadata_error_not_suppressed`, `test_read_lines_respects_max_bytes_limit`, `test_fd_read_lines_max_bytes_does_not_mark_ended`, `test_fd_read_lines_respects_max_bytes_limit`, `test_fd_eof_partial_strips_carriage_return`
