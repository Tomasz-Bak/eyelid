> **Archived snapshot (measured 2026-11-09), not maintained.** Coverage figures, test names and `file:line` references are as of that run and have drifted. Still-useful content has moved: rejected claims to `AUDIT.md` section 3; mutation and Docker test usage to the README ("Docker test stages"). Open findings referenced here as `OPEN-nn` are tracked in `AUDIT.md`.

# Eyelid Test Audit

- **Date:** 2026-11-09
- **Method:** Docker stages, cargo-llvm-cov 0.9.1, unit (uid 1000) + root taps + e2e merged

## 1. Coverage

| file | baseline | round 1 | round 2 |
|---|---|---|---|
| eyelid-bpf/src/btf.rs | 74.40% | 74.40% | 83.63% |
| eyelid-bpf/src/decode.rs | 98.52% | 97.87% | 97.87% |
| eyelid-bpf/src/elf.rs | 72.98% | 72.98% | 83.50% |
| eyelid-bpf/src/lib.rs | 77.98% | 76.14% | 81.82% |
| eyelid-bpf/src/ringbuf.rs | 94.44% | 94.03% | 94.03% |
| eyelid-bpf/src/seed.rs | 90.00% | 90.53% | 94.06% |
| eyelid-bpf/src/sys.rs | 68.63% | 68.63% | 91.57% |
| eyelid-common/src/events.rs | 82.37% | 82.96% | 89.71% |
| eyelid-common/src/proto.rs | 66.67% | 66.67% | 100.00% |
| eyelid-common/src/util.rs | 100.00% | 100.00% | 100.00% |
| eyelid-daemon/src/config.rs | 89.75% | 92.07% | 92.07% |
| eyelid-daemon/src/coordinator.rs | 65.09% | 75.91% | 87.71% |
| eyelid-daemon/src/main.rs | 35.48% | 53.23% | 74.19% |
| eyelid-daemon/src/pidfile.rs | 82.02% | 82.02% | 88.81% |
| eyelid-daemon/src/privileges.rs | 70.75% | 76.19% | 88.17% |
| eyelid-daemon/src/signals.rs | 91.67% | 96.77% | 96.77% |
| eyelid-dns/src/blocklist.rs | 96.73% | 97.82% | 97.82% |
| eyelid-dns/src/proxy.rs | 91.63% | 92.22% | 93.70% |
| eyelid-dns/src/wire.rs | 92.73% | 95.48% | 95.93% |
| eyelid-telemetry/src/domain_cache.rs | 94.67% | 94.67% | 95.27% |
| eyelid-telemetry/src/hasher.rs | 96.62% | 95.37% | 95.78% |
| eyelid-telemetry/src/lib.rs | 100.00% | 100.00% | 100.00% |
| eyelid-telemetry/src/processor.rs | 97.19% | 97.72% | 98.00% |
| eyelid-telemetry/src/socket_table.rs | 95.95% | 95.95% | 95.95% |
| eyelid-telemetry/src/whitelist.rs | 91.30% | 96.26% | 96.98% |
| eyelid-tui/src/keys.rs | 87.58% | 87.58% | 87.58% |
| eyelid-tui/src/main.rs | 0.00% | 0.00% | 24.35% |
| eyelid-tui/src/model.rs | 100.00% | 100.00% | 100.00% |
| eyelid-tui/src/source.rs | 73.21% | 75.43% | 93.60% |
| eyelid-tui/src/term.rs | 0.00% | 0.00% | 53.22% |
| eyelid-tui/src/ui/chrome.rs | 94.92% | 94.92% | 94.92% |
| eyelid-tui/src/ui/format.rs | 97.86% | 97.86% | 97.86% |
| eyelid-tui/src/ui/mod.rs | 94.90% | 95.24% | 96.00% |
| eyelid-tui/src/ui/table.rs | 100.00% | 100.00% | 100.00% |
| eyelid-tui/src/ui/views/connections.rs | 95.74% | 95.74% | 95.74% |
| eyelid-tui/src/ui/views/dns.rs | 98.90% | 98.90% | 98.90% |
| eyelid-tui/src/ui/views/events.rs | 94.44% | 94.44% | 94.44% |
| eyelid-tui/src/ui/views/processes.rs | 94.87% | 94.87% | 97.44% |
| TOTAL | 83.25% | 85.31% | 90.02% |

Note: eBPF C programs (`crates/eyelid-bpf/src/bpf/*.bpf.c`) are compiled to BPF bytecode and loaded into the Linux kernel; their execution is not measured by cargo-llvm-cov.

## 2. Test Validity Findings

| test | file | class | disposition |
|---|---|---|---|
| `test_process_bpf_elf_header` | `crates/eyelid-bpf/src/lib.rs` | WEAK | deleted (duplicates `elf::tests::test_parse_process_object_programs_and_relocs`) |
| `test_socket_bpf_elf_header` | `crates/eyelid-bpf/src/lib.rs` | WEAK | deleted (duplicates `elf::tests::test_parse_socket_object_programs_and_relocs`) |
| `root_exec_and_exit_events` | `crates/eyelid-bpf/tests/taps.rs` | VALID-kept-with-note | kept unchanged (scout BRITTLE claim rejected; root stage runs as uid 0 and `/bin/sh` exists) |
| `root_signal_exit_status` | `crates/eyelid-bpf/tests/taps.rs` | VALID-kept-with-note | kept unchanged (scout BRITTLE claim rejected; SIGKILL before exec yields exit code 137) |
| `root_passive_connection_attributed_to_listener` | `crates/eyelid-bpf/tests/taps.rs` | VALID-kept-with-note | kept unchanged (scout WEAK claim rejected; `socket.bpf.c` attributes SYN_RECV only via `listen_pids`) |
| `root_preexisting_listener_seeded` | `crates/eyelid-bpf/tests/taps.rs` | WEAK | weak assertion `assert!(taps.seed_result().unwrap().listeners >= 1)` deleted; event PID assertion retained |
| `config::tests::test_cli_overrides_toml` | `crates/eyelid-daemon/src/config.rs` | BRITTLE | replaced static `/tmp/test_eyelid_config.toml` path with unique PID/nanos temp file and cleanup |
| `test_coordinator_new_and_run_shutdown` | `crates/eyelid-daemon/src/coordinator.rs` | BRITTLE | rewritten with a readiness probe (UDP DNS query replacing arbitrary sleep) |
| `test_pidfile_creation_locking_and_cleanup` | `crates/eyelid-daemon/src/pidfile.rs` | BRITTLE | nanos added to pid-only temp name to prevent collisions |
| `test_coordinator_blocklist_load_and_reload` | `crates/eyelid-daemon/src/coordinator.rs` | BRITTLE | redundant pre-reload sleep removed; lock/reset RAII protected |
| `coordinator::tests::test_coordinator_bpf_requires_root` | `crates/eyelid-daemon/src/coordinator.rs` | VALID-kept-with-note | kept unchanged (scout VACUOUS claim rejected; unit stage enforces non-root, root branch covered by e2e) |
| `privileges::tests::test_capability_report_evaluation` | `crates/eyelid-daemon/src/privileges.rs` | VALID-kept-with-note | kept unchanged (scout VACUOUS / WRONG claim rejected; unit stage enforces non-root, root behavior covered by e2e) |
| `privileges::tests::test_drop_privileges_non_root_noop` | `crates/eyelid-daemon/src/privileges.rs` | VALID-kept-with-note | kept unchanged (scout VACUOUS / WEAK claim rejected; unit stage enforces non-root, root behavior covered by e2e) |
| `signals::tests::test_shutdown_signal_lifecycle` | `crates/eyelid-daemon/src/signals.rs` | WEAK | deleted (tautological AtomicBool get/set) |
| `signals::tests::test_install_handlers_and_raise` | `crates/eyelid-daemon/src/signals.rs` | BRITTLE | extended with SIGTERM and SIGINT verification under `TEST_SIGNAL_LOCK` |
| `proxy::tests::test_handle_packet_and_event_callback` | `crates/eyelid-dns/src/proxy.rs` | BRITTLE / WEAK | fixed socket read timeout (5s) and enriched callback assertions (`action`, `client_addr`, `qtype`) |
| `proxy::tests::test_mock_upstream_forwarding` | `crates/eyelid-dns/src/proxy.rs` | BRITTLE | added 5s read timeout to upstream and client sockets |
| `proxy::tests::test_response_packet_is_dropped` | `crates/eyelid-dns/src/proxy.rs` | VALID-kept-with-note | kept unchanged (scout BRITTLE / WEAK claim rejected; 200ms read timeout specifically verifies timeout/drop behavior) |
| `proxy::tests::test_upstream_mismatched_id_ignored` | `crates/eyelid-dns/src/proxy.rs` | BRITTLE | added 5s read timeout to mock upstream socket |
| `proxy::tests::test_upstream_failure_still_emits_event` | `crates/eyelid-dns/src/proxy.rs` | BRITTLE / WEAK | added 5s read timeout to client socket (scout WRONG claim rejected: `DnsAction::Allowed` is policy decision, not transport outcome) |
| `hasher::tests::test_file_modification_updates_hash` | `crates/eyelid-telemetry/src/hasher.rs` | VALID-kept-with-note | kept unchanged (scout BRITTLE claim rejected; cache key includes nsec mtime, 15ms sleep > 1 jiffy) |
| `processor::tests::test_relative_filename_not_hashed` | `crates/eyelid-telemetry/src/processor.rs` | WEAK | deleted (pins AUDIT.md OPEN-04 limitation) |
| `processor::tests::test_whitelisted_binary_suppresses_exec_and_exit` | `crates/eyelid-telemetry/src/processor.rs` | BRITTLE | rewritten with unique temp file fixture and `exe_hash: None`, removing `/usr/bin/sleep` dependency and fallback hash |
| `processor::tests::test_socket_first_process_exit_has_no_duration` | `crates/eyelid-telemetry/src/processor.rs` | VALID-kept-with-note | kept unchanged (scout BRITTLE claim rejected; tests exit duration absence, not comm; passes without `/proc`) |
| `socket_table::tests::test_resolve_comm` | `crates/eyelid-telemetry/src/socket_table.rs` | BRITTLE | changed `resolve_comm(9999)` to `resolve_comm(u32::MAX)` to avoid host PID collision |
| `whitelist::tests::test_whitelist_parsing_and_lookup` | `crates/eyelid-telemetry/src/whitelist.rs` | VACUOUS / BRITTLE | deleted vacuous `if canonicalize("/bin/true")` block; switched host paths to `/opt/eyelid-test/` synthetic paths |
| `ui::tests::test_render_too_small` | `crates/eyelid-tui/src/ui/mod.rs` | WEAK | rewritten: removed string pin on `"terminal too small"`, kept dimension and scroll invariant assertions |
| `ui::tests::test_connections_show_resolved_domain` | `crates/eyelid-tui/src/ui/mod.rs` | WEAK | rewritten: asserted column invariants (domain line contains remote IP and port) instead of exact joined syntax |
| `ui::tests::test_dns_view_renders_client_pid_and_comm_with_procs_fallback` | `crates/eyelid-tui/src/ui/mod.rs` | WEAK | rewritten: verified `-` placeholder on `unknown.com` line and verified omitted PIDs are absent |

## 3. Coverage Gaps

| gap | P-rank | disposition |
|---|---|---|
| `eyelid_bpf::sys::bpf_prog_load (alignment check)` | P1 | test added: test_bpf_prog_load_rejects_unaligned_insns |
| `eyelid_bpf::sys::bpf_prog_load (verifier log retry)` | P0 | test added: root_bpf_prog_load_returns_verifier_log |
| `eyelid_bpf::btf::find_member (recursion limit)` | P0 | test added: test_find_member_recursion_limit |
| `eyelid_bpf::btf::find_member (unaligned bitfield)` | P1 | test added: test_member_offset_unaligned_bitfield_rejected |
| `eyelid_bpf::btf::member_byte_offset (header boundaries)` | P1 | test added: test_member_byte_offset_rejects_bad_headers |
| `eyelid_bpf::btf::member_byte_offset (unknown kind)` | P2 | test added: test_member_offset_unsupported_kind |
| `eyelid_bpf::decode::decode_event (non-null string)` | P1 | test added: test_decode_exec_full_width_comm |
| `eyelid_bpf::decode::decode_event (non-UTF8 comm/path)` | P1 | test added: test_decode_exec_non_utf8_comm_is_lossy |
| `eyelid_bpf::elf::read_cstr (unterminated string)` | P1 | test added: test_read_cstr_errors |
| `eyelid_bpf::elf::parse_object (missing license)` | P1 | test added: test_parse_object_missing_license |
| `eyelid_bpf::elf::parse_object (invalid rel links)` | P1 | test added: test_parse_object_invalid_rel_link |
| `eyelid_bpf::ringbuf::drain_records (buffer overrun)` | P0 | test added: test_drain_skips_record_overrunning_buffer |
| `eyelid_bpf::ringbuf::drain_records (non-8-byte alignment)` | P1 | test added: test_drain_rounds_consumer_to_8_bytes |
| `eyelid_bpf::seed::parse_ip_port (malformed input)` | P1 | test added: test_parse_proc_net_malformed_inputs |
| `eyelid_bpf::seed::seed_socket_owners (EEXIST collision)` | P1 | test added: root_seed_listener_port_collision_tolerated |
| `eyelid_bpf::seed::seed_socket_owners (missing tcp6)` | P2 | not tested: hardcoded /proc path |
| `eyelid_bpf::Taps::poll (EINTR handling)` | P0 | test added: test_poll_absorbs_eintr |
| `eyelid_bpf::Taps pre-existing active socket seeding (seed_pids / stats.sockets)` | P0 | test added: root_preexisting_established_socket_seeded |
| `eyelid_bpf::Taps IPv6 socket tracing (AF_INET6 TCP connect)` | P0 | test added: root_ipv6_tcp_connect_socket_event |
| `eyelid_bpf::Taps UDP DNS routing lookups (fib / fib6 tracepoints)` | P1 | test added: root_udp_dns_routing_lookup_event |
| `eyelid_bpf::Taps socket cleanup on close (TCP_CLOSE / sk_pids cleanup)` | P0 | test added: root_tcp_close_event_attributed |
| `eyelid_bpf::Taps secondary thread exit filtering (pid != tid)` | P0 | test added: root_thread_exit_not_reported |
| `eyelid_bpf::Taps optional FIB tracepoint fallback` | P1 | not tested: requires kernel without fib tracepoints |
| `eyelid_common::proto::protocol_name` | P2 | test added: test_name_tables_distinct_with_unknown_fallback |
| `eyelid_common::events::SocketEvent::tcp_state_name` | P1 | test added: test_name_tables_distinct_with_unknown_fallback |
| `eyelid_common::events::DnsEvent::qtype_name` | P1 | test added: test_name_tables_distinct_with_unknown_fallback |
| `eyelid_common::events::TelemetryRecord::format_plain` | P1 | test added: test_format_plain_exit_and_socket_domain |
| `eyelid_common::events::ProcessEvent::exe_hash_bytes` | P1 | test added: test_exe_hash_bytes_rejects_invalid_hex |
| `eyelid_common::util::now_epoch_ns` | P2 | not tested: wall clock dependency |
| `privileges::drop_privileges / target UID 0 or GID 0 rejection` | P0 | covered by e2e: refuses root target |
| `privileges::drop_privileges / user or group not found in system db` | P0 | covered by e2e: unknown user |
| `privileges::drop_privileges / embedded null bytes in user/group strings` | P0 | test added: test_drop_privileges_rejects_nul_bytes |
| `privileges::drop_privileges / real privilege drop & PR_SET_NO_NEW_PRIVS verification` | P0 | covered by e2e: privilege drop hardening |
| `coordinator::Coordinator::new / BPF taps without --user` | P0 | covered by e2e: bpf requires --user |
| `coordinator::Coordinator::run / privilege drop with --group but missing --user` | P0 | covered by e2e: group without user |
| `coordinator::Coordinator::run / privilege drop with --user defaulting group` | P1 | covered by e2e: e2e drop checks |
| `coordinator::Coordinator::new / privileged port bind failure remediation hint` | P1 | test added: test_coordinator_privileged_port_bind_failure |
| `coordinator::Coordinator::new / unreadable initial blocklist fallback` | P1 | test added: test_coordinator_unreadable_lists_fall_back_to_empty |
| `coordinator::Coordinator::new / unreadable whitelist warning fallback` | P1 | test added: test_coordinator_unreadable_lists_fall_back_to_empty |
| `coordinator::Coordinator::run / whitelist dynamic reload via SIGHUP` | P1 | test added: test_coordinator_whitelist_reload |
| `coordinator::Coordinator::run / blocklist/whitelist reload failure keeps existing rules` | P1 | test added: test_coordinator_reload_failure_retains_blocklist |
| `coordinator::Coordinator::run / periodic stale socket eviction execution` | P1 | test added: test_coordinator_evicts_stale_sockets |
| `config::DaemonConfig::from_args_and_file / reject inline values on standalone flags` | P1 | test added: test_standalone_flags_reject_inline_values |
| `config::DaemonConfig::from_args_and_file / missing explicit config file failure` | P1 | test added: test_missing_explicit_config_file_is_io_error |
| `config::DaemonConfig::from_args_and_file / invalid socket address or action CLI input` | P1 | test added: test_invalid_listen_address_rejected |
| `config::DaemonConfig::apply_toml_str / TOML syntax error without =` | P1 | test added: test_toml_line_without_equals_is_parse_error |
| `config::strip_inline_comment / # character inside quoted string value` | P1 | test added: test_toml_hash_inside_quotes_preserved |
| `privileges::parse_capabilities_from_status / corrupted status text fallback` | P1 | test added: test_parse_capabilities_corrupted_status |
| `signals::signal_handler / SIGINT and SIGTERM handler execution` | P1 | test added: test_install_handlers_and_raise |
| `pidfile::PidFile::create / null byte handling in path` | P1 | test added: test_pidfile_nul_path_rejected |
| `pidfile::PidFile::create / permission denied on unwritable directory` | P1 | test added: test_pidfile_unwritable_dir_permission_denied |
| `main::--hash / failure exit code on unreadable path` | P1 | covered by e2e: hash missing path |
| `main::--check-caps / exit code 1 when capabilities missing` | P1 | covered by e2e: unprivileged --check-caps |
| `main::privileged port check / exit code 1 when unprivileged on port < 1024` | P1 | covered by e2e: unprivileged port 53 |
| `pidfile::PidFile::create / auto-create nested parent directory` | P2 | test added: test_pidfile_creates_nested_parents |
| `privileges::CapabilityReport::format_remediation & format_report` | P2 | not tested: human wording formatting |
| `config::OutputFormat::detect` | P2 | not tested: mirrors isatty |
| `coordinator::reload_line / Ansi format string` | P2 | not tested: human wording formatting |
| `proxy::DnsProxy::process_query_packet (Malformed datagram / OPEN-01)` | P0 | test added: test_malformed_query_gets_formerr |
| `wire::parse_query (Zero questions)` | P0 | test added: test_parse_query_zero_questions |
| `wire::parse_query (Multiple questions)` | P0 | test added: test_parse_query_multiple_questions |
| `wire::parse_question (Truncated label length)` | P0 | test added: test_parse_question_truncated_label |
| `wire::parse_question (Invalid UTF-8 in label)` | P0 | test added: test_parse_question_invalid_utf8_label |
| `proxy::DnsProxy::handle_packet (Packet < 12 bytes)` | P0 | test added: test_handle_packet_drops_runt_datagram |
| `wire::parse_answer_addrs (Malformed A / AAAA RDLENGTH)` | P1 | test added: test_parse_answer_addrs_skips_bad_rdlength |
| `wire::parse_question (Boundary domain len 253 vs 254)` | P1 | test added: test_parse_question_domain_length_boundary |
| `wire::parse_question (Truncated trailer)` | P1 | test added: test_parse_question_truncated_trailer |
| `wire::parse_question (Root domain query)` | P1 | test added: test_parse_question_root_domain |
| `wire::build_responses_reject_truncated_query` | P1 | test added: test_build_responses_reject_truncated_query |
| `wire::build_servfail_response (Header-only fallback)` | P1 | test added: test_servfail_header_only_for_unparseable_query |
| `proxy::DnsProxy::run_with_shutdown` | P1 | test added: test_run_with_shutdown_serves_and_stops |
| `proxy::DnsProxy::forward_to_upstream (IPv6 upstream)` | P1 | test added: test_forward_to_upstream_ipv6 |
| `proxy::DnsProxy::attribute (PID/comm refresh fallback)` | P1 | test added: test_handle_packet_refreshes_attribution |
| `blocklist::Blocklist::insert_domain (Deduplication)` | P1 | test added: test_duplicate_insert_counted_once |
| `blocklist::Blocklist::load_from_hosts_or_list (Custom IP)` | P1 | test added: test_hosts_line_with_custom_ip_blocks |
| `wire::build_formerr_response (Packet < 2 bytes / empty)` | P2 | test added: test_formerr_from_empty_packet |
| `proxy::DnsProxy::run (Privileged port 53)` | P1 | not tested: DnsProxy::run deleted (broken, unused); port-53 serving covered by e2e dig checks |
| `processor::TapProcessor::process (OPEN-02 live map capacity clear)` | P0 | blocked: AUDIT.md OPEN-02 |
| `processor::TapProcessor::process (OPEN-02 trusted_pids capacity clear)` | P0 | blocked: AUDIT.md OPEN-02 |
| `processor::TapProcessor::process (UDP DNS routing suppression)` | P1 | test added: test_udp_dns_socket_events_suppressed |
| `processor::TapProcessor::process (Untrusted re-exec replaces trusted PID)` | P1 | test added: test_untrusted_reexec_clears_trust |
| `processor::TapProcessor::process (Process exit timestamp before start timestamp)` | P1 | test added: test_exit_before_exec_timestamp_has_no_duration |
| `processor::TapProcessor::process (Exec of unreadable/deleted binary)` | P1 | test added: test_exec_of_missing_absolute_path_is_emitted_unhashed |
| `processor::TapProcessor::process (TelemetryRecord::DnsQuery passthrough)` | P2 | test added: test_dns_query_passthrough_unmodified |
| `hasher::Blake3Hasher::hash_file (Multi-chunk streaming >64 KiB)` | P1 | test added: test_hash_file_multi_chunk |
| `hasher::Blake3Hasher::hash_file (Nonexistent file & directory error handling)` | P2 | test added: test_hash_file_directory_invalid_input |
| `hasher::Blake3Hasher::clear_cache` | P2 | deferred (P2) |
| `hasher::Blake3Hasher::insert_cache (Re-insert existing key at capacity)` | P2 | deferred (P2) |
| `domain_cache::DomainCache::record_event (Zero capacity & single event overflow)` | P1 | test added: test_zero_capacity_caches_nothing |
| `domain_cache::DomainCache::default` | P2 | deferred (P2) |
| `whitelist::Whitelist::load_from_file (ok and missing path)` | P1 | test added: test_load_from_file_ok_and_missing |
| `whitelist::Whitelist::load_from_str (Malformed line parsing)` | P1 | test added: test_malformed_lines_ignored |
| `whitelist::Whitelist::is_trusted_hex (Invalid hex argument)` | P2 | test added: test_is_trusted_hex_rejects_malformed_hash |
| `socket_table::SocketTable::resolve_comm (OPEN-08 /proc/<pid>/comm fallback)` | P1 | test added: test_resolve_comm |
| `lib::read_proc_comm (Empty comm or whitespace-only)` | P2 | not tested: hardcoded /proc path |
| `source::feed_partial (oversized line discard)` | P0 | test added: test_oversized_partial_line_discarded |
| `keys::decode (split escape sequence, OPEN-06)` | P0 | test added: test_reader_reassembles_split_arrow_without_spurious_esc, test_reader_lone_esc_resolves_only_after_timeout (OPEN-06 fixed as FIX-27) |
| `model::Model::apply (MAX_CONNS eviction)` | P1 | test added: test_caps_bound_conns_domains_events |
| `model::Model::apply (MAX_DOMAINS eviction)` | P1 | test added: test_caps_bound_conns_domains_events |
| `model::Model::apply (MAX_EVENTS ring buffer)` | P1 | test added: test_caps_bound_conns_domains_events |
| `source::LogSource::stdin & read_lines` | P1 | test added: test_from_fd_pipe_reads_until_eof |
| `source::LogSource::read_lines (rotation NotFound race)` | P1 | test added: test_followed_file_deleted_then_recreated |
| `ui::format::fit & fit_right (wide CJK/emoji, OPEN-05)` | P1 | test added: test_fit_keeps_columns_exact_for_wide_input, test_sanitize_neutralizes_c1_bidi_wide_and_zero_width (OPEN-05 fixed as FIX-26) |
| `ui::table::Table::render (fixed widths exceed cols)` | P1 | test added: test_render_fixed_widths_exceeding_cols |
| `ui::views::dns::render (2-pane split ratio)` | P1 | test added: test_dns_view_both_panes_present |
| `ui::views::processes::render (process sort invariant)` | P1 | test added: test_processes_sorted_newest_first_pid_tiebreak |
| `ui::views::events::render (reverse chronological order)` | P1 | test added: test_events_newest_first |
| `main CLI flag parsing` | P1 | test added: test_parse_args_cases |
| `term::Terminal::size (default fallback)` | P1 | test added: test_size_falls_back_on_non_tty |
| `term::write_all_fd (WouldBlock & EINTR)` | P1 | test added: test_write_all_fd_handles_wouldblock |
| `term::read_input (drains until WouldBlock)` | P1 | test added: test_read_input_drains_until_wouldblock |
| `ui::format::dns_action_color` | P2 | deferred (P2) |
| `ui::Tab navigation cycle` | P2 | deferred (P2) |
| `ui::compose (terminal escape rendering)` | P2 | deferred (P2) |
| `ui::chrome::render_footer (filter mode prompt)` | P2 | deferred (P2) |

## 4. Rejected Claims

1. `taps.rs::root_passive_connection_attributed_to_listener` is WEAK: `socket.bpf.c` gives `TCP_SYN_RECV` sockets a PID solely via the `listen_pids` BPF map with no `current` fallback, so matching the test PID proves listener attribution.
2. `taps.rs::root_signal_exit_status` is BRITTLE: A SIGKILL issued before `execve` completes still yields exit code 137 for that PID, and the root stage consistently executes as UID 0.
3. `taps.rs::root_exec_and_exit_events` is BRITTLE: The root stage container environment always executes as UID 0 and `/bin/sh` is guaranteed to exist.
4. `hasher::tests::test_file_modification_updates_hash` is BRITTLE: The cache key is `(dev, ino, mtime_sec, mtime_nsec)`, and the 15 ms sleep exceeds one Linux timer jiffy (1–10 ms).
5. `coordinator::tests::test_coordinator_bpf_requires_root`, `privileges::tests::test_drop_privileges_non_root_noop`, and `test_capability_report_evaluation` are VACUOUS: The non-root unit stage purposefully exercises the non-root branch, while root-guarded paths are fully validated in the Docker root e2e stage.
6. `proxy::tests::test_upstream_failure_still_emits_event` asserting `DnsAction::Allowed` is WRONG: `DnsAction` represents the proxy's ingress policy decision for an allowed domain, not the upstream DNS transport outcome.
7. `wire::parse_answer_addrs` panics on malformed A/AAAA `rdlength` (P0 crash): Parsing is guarded by `rdlength == 4/16` and slice bounds checks (`packet.len() - offset < rdlength`), making this a P1 behavior check rather than a P0 crash defect.
8. `processor::tests::test_socket_first_process_exit_has_no_duration` is BRITTLE: The test asserts exit duration absence (`duration_ms == None`) rather than process comm resolution, passing even when `/proc` is unmounted.
9. `proxy::tests::test_response_packet_is_dropped` is BRITTLE / WEAK: The 200 ms socket read timeout is intentionally configured to verify that invalid responses are dropped without hanging.
10. `socket_table::SocketTable::resolve_comm` lacks `/proc/<pid>/comm` fallback test: The fallback path is already exercised by `test_pid_resolver_implementation` and `test_resolve_comm`.

## 5. Production Changes

- `DnsProxy::run` deleted (bug: `AtomicBool::new(true)` returned immediately; zero callers).
- `drop_privileges` validates names before the root check.
- `Coordinator::cleanup_interval`.
- eyelid-tui `parse_args`.
- `LogSource::from_fd`.
- Unit stage sysctl `ip_unprivileged_port_start=1024`.
- `BPF_UNIT_BIN` root run.
