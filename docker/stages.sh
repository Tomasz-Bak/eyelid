#!/usr/bin/env bash
set -euo pipefail

STAGE="${1:-}"

fail() { echo "stages.sh: $*" >&2; exit 1; }
need_root() { [ "$EUID" -eq 0 ] || fail "$STAGE stage must run as root"; }
need_nonroot() { [ "$EUID" -ne 0 ] || fail "$STAGE stage must run as non-root"; }
mount_tracefs() { [ -e /sys/kernel/tracing/events ] || mount -t tracefs tracefs /sys/kernel/tracing || fail "cannot mount tracefs (run with --privileged)"; }
need_btf() { [ -r /sys/kernel/btf/vmlinux ] || fail "/sys/kernel/btf/vmlinux not readable"; }
coverage_on() { [ "${EYELID_COVERAGE:-0}" = 1 ]; }

load_bins() {
    [ -f /target/stage-bins.env ] || fail "run the unit stage first (/target/stage-bins.env missing)"
    . /target/stage-bins.env
    [ -x "$TAPS_BIN" ] || fail "taps test binary missing: $TAPS_BIN"
    [ -x "$EYELIDD_BIN" ] || fail "eyelidd binary missing: $EYELIDD_BIN"
    [ -x "$BPF_UNIT_BIN" ] || fail "eyelid-bpf unit test binary missing: $BPF_UNIT_BIN"
}

stage_unit() {
    echo "==> stage: unit"
    need_nonroot
    if coverage_on; then
        eval "$(cargo llvm-cov show-env --sh)"
        cargo llvm-cov clean --workspace
    else
        export RUSTFLAGS="-D warnings"
    fi
    cargo build --workspace --all-targets --locked
    cargo test --workspace --locked

    eyelidd_bin="$(cargo build -p eyelid-daemon --bin eyelidd --locked --message-format=json | jq -r 'select(.reason=="compiler-artifact" and .target.name=="eyelidd" and .executable != null) | .executable' | tail -n 1)"
    taps_bin="$(cargo test -p eyelid-bpf --test taps --no-run --locked --message-format=json | jq -r 'select(.reason=="compiler-artifact" and .target.name=="taps" and .executable != null) | .executable' | tail -n 1)"
    bpf_unit_bin="$(cargo test -p eyelid-bpf --lib --no-run --locked --message-format=json | jq -r 'select(.reason=="compiler-artifact" and .target.name=="eyelid_bpf" and .profile.test==true and .executable != null) | .executable' | tail -n 1)"
    [ -n "$eyelidd_bin" ] || fail "could not locate eyelidd binary"
    [ -n "$taps_bin" ] || fail "could not locate taps test binary"
    [ -n "$bpf_unit_bin" ] || fail "could not locate eyelid-bpf unit test binary"
    {
        printf 'export TAPS_BIN=%q\n' "$taps_bin"
        printf 'export EYELIDD_BIN=%q\n' "$eyelidd_bin"
        printf 'export BPF_UNIT_BIN=%q\n' "$bpf_unit_bin"
        if coverage_on; then printf 'export LLVM_PROFILE_FILE=%q\n' "$LLVM_PROFILE_FILE"; fi
    } > /target/stage-bins.env
    echo "PASS: unit"
}

stage_taps() {
    echo "==> stage: taps"
    need_root
    need_btf
    mount_tracefs
    load_bins
    timeout 120 "$TAPS_BIN" --ignored --test-threads=1
    timeout 60 "$BPF_UNIT_BIN" --ignored --test-threads=1
    echo "PASS: taps"
}

stage_e2e() {
    echo "==> stage: e2e"
    need_root
    need_btf
    mount_tracefs
    load_bins

    work="$(mktemp -d)"
    chmod 0755 "$work"
    daemon_pid=""
    nc_pid=""
    trap 'kill "${daemon_pid:-}" "${daemon2_pid:-}" "${daemon3_pid:-}" "${nc_pid:-}" 2>/dev/null || true; sleep 0.1; kill -9 "${daemon_pid:-}" "${daemon2_pid:-}" "${daemon3_pid:-}" "${nc_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT

    HELPER_CAPS=0000000000080004 # CAP_DAC_READ_SEARCH (2) | CAP_SYS_PTRACE (19)
    proc_field() { awk -v k="$2:" '$1==k{$1=""; sub(/^ /,""); print}' "/proc/$1/status" 2>/dev/null; }

    e2e_reject() {
        local label="$1"; shift
        local substr="$1"; shift
        local rc=0
        timeout 10 "$@" >/dev/null 2>"$work/rej.log" || rc=$?
        if [ "$rc" -eq 1 ] && grep -qF -- "$substr" "$work/rej.log"; then
            echo "e2e check ok: $label"
        else
            [ -f "$work/rej.log" ] && cat "$work/rej.log" >&2
            fail "e2e reject check failed: $label (rc=$rc)"
        fi
    }

    e2e_reject "bpf requires --user" "--user is required with eBPF taps" \
        "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5301 --upstream 127.0.0.1:9 --format ndjson
    e2e_reject "refuses root target" "Target user or group must not be root" \
        "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5301 --upstream 127.0.0.1:9 --format ndjson \
        --user root --group root
    e2e_reject "unknown user" "not found in system database" \
        "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5301 --upstream 127.0.0.1:9 --format ndjson \
        --user eyelid-no-such-user --group tester
    e2e_reject "group without user" "specified without target user" \
        "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5301 --upstream 127.0.0.1:9 --format ndjson \
        --no-bpf --group tester
    e2e_reject "exe helper needs capabilities" "exe helper failed to start" \
        setpriv --bounding-set=-sys_ptrace "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5301 \
        --upstream 127.0.0.1:9 --format ndjson --user tester --group tester

    common="--config /dev/null --no-bpf --listen 127.0.0.1:53 --upstream 127.0.0.1:9 --format ndjson"
    e2e_reject "hash missing path" "Error: cannot hash '/nonexistent/eyelid-hash-probe'" \
        "$EYELIDD_BIN" --hash /nonexistent/eyelid-hash-probe
    e2e_reject "unprivileged --check-caps" "Error: Missing required Linux capability" \
        setpriv --reuid=1000 --regid=1000 --clear-groups "$EYELIDD_BIN" --check-caps
    e2e_reject "unprivileged port 53" "Error: Missing required Linux capability" \
        setpriv --reuid=1000 --regid=1000 --clear-groups "$EYELIDD_BIN" $common

    "$EYELIDD_BIN" --hash /usr/bin/id > "$work/wl.txt"
    grep -qE '^[0-9a-f]{64}  /usr/bin/id$' "$work/wl.txt" || fail "--hash output malformed"

    printf 'ads.example\n' > "$work/bl.txt"

    "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:53 --upstream 127.0.0.1:9 --blocklist "$work/bl.txt" --whitelist "$work/wl.txt" --format ndjson --user tester --group tester >"$work/out.ndjson" 2>"$work/err.log" &
    daemon_pid=$!

    ready=0
    for _ in $(seq 1 100); do
        if ! kill -0 "$daemon_pid" 2>/dev/null; then
            cat "$work/err.log" >&2
            fail "eyelidd exited during startup"
        fi
        if grep -q 'attributed .* pre-existing sockets' "$work/err.log" && \
           grep -q 'loaded 1 trusted binary rules' "$work/err.log" && \
           [ "$(awk '/^Uid:/{print $2,$3,$4,$5}' "/proc/$daemon_pid/status" 2>/dev/null)" = "1000 1000 1000 1000" ] && \
           [ "$(awk '/^Gid:/{print $2,$3,$4,$5}' "/proc/$daemon_pid/status" 2>/dev/null)" = "1000 1000 1000 1000" ]; then
            ready=1
            break
        fi
        sleep 0.1
    done

    if [ "$ready" -ne 1 ]; then
        cat "$work/err.log" >&2
        fail "eyelidd did not attach taps and drop privileges within 10s"
    fi

    if [ "$(awk '/^NoNewPrivs:/{print $2}' "/proc/$daemon_pid/status" 2>/dev/null)" = "1" ] && \
       [ "$(awk '/^CapEff:/{print $2}' "/proc/$daemon_pid/status" 2>/dev/null)" = "0000000000000000" ] && \
       [ "$(awk '/^CapPrm:/{print $2}' "/proc/$daemon_pid/status" 2>/dev/null)" = "0000000000000000" ]; then
        echo "e2e check ok: privilege drop hardening"
    else
        cat "/proc/$daemon_pid/status" >&2 2>/dev/null || true
        fail "privilege drop incomplete (NoNewPrivs/CapEff/CapPrm)"
    fi

    helper_pid="$(pgrep -P "$daemon_pid" | head -n 1 || true)"
    [ -n "$helper_pid" ] || fail "exe helper process not found (no child of eyelidd)"
    helper_ok=0
    for _ in $(seq 1 50); do
        if [ "$(proc_field "$helper_pid" CapEff)" = "$HELPER_CAPS" ] && \
           [ "$(proc_field "$helper_pid" CapPrm)" = "$HELPER_CAPS" ] && \
           [ "$(proc_field "$helper_pid" CapBnd)" = "$HELPER_CAPS" ] && \
           [ "$(proc_field "$helper_pid" CapInh)" = "0000000000000000" ] && \
           [ "$(proc_field "$helper_pid" CapAmb)" = "0000000000000000" ] && \
           [ "$(proc_field "$helper_pid" NoNewPrivs)" = "1" ] && \
           [ "$(proc_field "$helper_pid" Uid)" = "1000 1000 1000 1000" ]; then
            helper_ok=1
            break
        fi
        sleep 0.1
    done
    if [ "$helper_ok" -ne 1 ]; then
        cat "/proc/$helper_pid/status" >&2 2>/dev/null || true
        fail "exe helper is not confined to uid 1000 with only CAP_DAC_READ_SEARCH|CAP_SYS_PTRACE"
    fi
    echo "e2e check ok: exe helper confinement"

    # Long-lived processes whose identity only the helper can establish: a relative exec, an
    # unreadable (mode 0111) binary, and a /proc/self/exe re-exec. The inner "; :" keeps bash
    # from exec-optimizing, so the re-exec'd process stays "bash" while the helper looks.
    cp /usr/bin/sleep "$work/relsleep"
    cp /usr/bin/sleep "$work/exonly"
    chmod 0755 "$work/relsleep"
    rel_hash="$("$EYELIDD_BIN" --hash "$work/relsleep" | cut -d' ' -f1)"
    ex_hash="$("$EYELIDD_BIN" --hash "$work/exonly" | cut -d' ' -f1)"
    chmod 0111 "$work/exonly"
    bash_path="$(readlink -f "$(command -v bash)")"
    bash_hash="$("$EYELIDD_BIN" --hash "$bash_path" | cut -d' ' -f1)"
    # bash rewrites "./x" to an absolute path before execve; env passes it through verbatim.
    (cd "$work" && exec env ./relsleep 8) &
    "$work/exonly" 8 &
    bash -c 'exec /proc/self/exe -c "sleep 8; :"' </dev/null &

    sleep 0.5

    nc -l 127.0.0.1 18080 >/dev/null &
    nc_pid=$!
    nc_ready=0
    for _ in $(seq 1 100); do
        if ! kill -0 "$nc_pid" 2>/dev/null; then
            fail "nc listener exited prematurely"
        fi
        if grep -qi ':46a0 .* 0a' /proc/net/tcp 2>/dev/null; then
            nc_ready=1
            break
        fi
        sleep 0.02
    done
    [ "$nc_ready" -eq 1 ] || fail "nc listener did not bind port 18080 within 2s"

    /bin/true
    /usr/bin/id >/dev/null

    nc -z -w 2 127.0.0.1 18080 || fail "nc connection probe to 127.0.0.1:18080 failed"

    dig @127.0.0.1 -p 53 ads.example +tries=1 +time=2 > "$work/dig.txt"
    grep -q 'status: NXDOMAIN' "$work/dig.txt" || { cat "$work/dig.txt" >&2; fail "blocked query did not return NXDOMAIN"; }

    printf 'tracker.example\n' >> "$work/bl.txt"
    "$EYELIDD_BIN" --hash /usr/bin/whoami >> "$work/wl.txt"
    kill -HUP "$daemon_pid"

    reloaded=0
    for _ in $(seq 1 30); do
        if jq -e -s 'any(.[]; .event_type=="reload" and .target=="blocklist" and .rules==2) and any(.[]; .event_type=="reload" and .target=="whitelist" and .rules==2)' "$work/out.ndjson" >/dev/null 2>&1; then
            reloaded=1
            break
        fi
        sleep 0.1
    done

    if [ "$reloaded" -ne 1 ]; then
        tail -n 20 "$work/err.log"
        fail "blocklist/whitelist reload not observed"
    fi

    dig @127.0.0.1 -p 53 tracker.example +tries=1 +time=2 > "$work/dig2.txt"
    grep -q 'status: NXDOMAIN' "$work/dig2.txt" || { cat "$work/dig2.txt" >&2; fail "reloaded domain not blocked"; }

    sleep 1

    kill -TERM "$daemon_pid"
    stopped=0
    for _ in $(seq 1 50); do
        if ! kill -0 "$daemon_pid" 2>/dev/null; then
            stopped=1
            break
        fi
        sleep 0.1
    done

    if [ "$stopped" -ne 1 ]; then
        fail "eyelidd did not exit within 5s of SIGTERM"
    fi

    helper_gone=0
    for _ in $(seq 1 30); do
        kill -0 "$helper_pid" 2>/dev/null || { helper_gone=1; break; }
        sleep 0.1
    done
    [ "$helper_gone" -eq 1 ] || fail "exe helper still running after eyelidd exited"

    jq -e -s --argjson ppid "$$" 'any(.[]; .event_type=="process_exec" and .data.filename=="/bin/true" and .data.ppid==$ppid and (.data.exe_hash|type)=="string")' "$work/out.ndjson" >/dev/null || { wc -l "$work/out.ndjson"; tail -n 20 "$work/err.log"; fail "assertion failed: process_exec"; }

    jq -e -s 'all(.[]; (.event_type=="process_exec" and .data.filename=="/usr/bin/id") | not)' "$work/out.ndjson" >/dev/null || { wc -l "$work/out.ndjson"; tail -n 20 "$work/err.log"; fail "assertion failed: whitelist suppression"; }

    jq -e -s 'any(.[]; .event_type=="socket_state" and .data.dport==18080 and .data.pid!=0)' "$work/out.ndjson" >/dev/null || { wc -l "$work/out.ndjson"; tail -n 20 "$work/err.log"; fail "assertion failed: socket_state"; }

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="ads.example" and .data.action=="blocked_nx_domain")' "$work/out.ndjson" >/dev/null || { wc -l "$work/out.ndjson"; tail -n 20 "$work/err.log"; fail "assertion failed: dns_query"; }

    jq -e -s --arg p "$work/relsleep" --arg h "$rel_hash" 'any(.[]; .event_type=="process_exec" and .data.filename=="./relsleep" and .data.exe_path==$p and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F relsleep "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: relative exec resolved by helper"; }

    jq -e -s --arg f "$work/exonly" --arg h "$ex_hash" 'any(.[]; .event_type=="process_exec" and .data.filename==$f and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F exonly "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: mode-0111 binary hashed by helper"; }

    jq -e -s --arg p "$bash_path" --arg h "$bash_hash" 'any(.[]; .event_type=="process_exec" and .data.filename=="/proc/self/exe" and .data.exe_path==$p and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F /proc/self/exe "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: /proc/self/exe re-exec resolved to the real binary"; }

    if grep -qE '^(Error|Warning|Daemon runtime error)' "$work/err.log"; then
        tail -n 20 "$work/err.log"
        fail "assertion failed: error or warning in stderr"
    fi

    # Lifecycle: the helper must not outlive a daemon killed without cleanup (PR_SET_PDEATHSIG).
    "$EYELIDD_BIN" --config /dev/null --listen 127.0.0.1:5302 --upstream 127.0.0.1:9 --format ndjson --user 1000 --group 1000 >/dev/null 2>"$work/err2.log" &
    daemon2_pid=$!
    helper2_pid=""
    for _ in $(seq 1 100); do
        helper2_pid="$(pgrep -P "$daemon2_pid" | head -n 1 || true)"
        if [ -n "$helper2_pid" ] && [ "$(proc_field "$daemon2_pid" Uid)" = "1000 1000 1000 1000" ] && \
           [ "$(proc_field "$helper2_pid" CapEff)" = "$HELPER_CAPS" ]; then
            break
        fi
        helper2_pid=""
        sleep 0.1
    done
    [ -n "$helper2_pid" ] || { cat "$work/err2.log" >&2; fail "second eyelidd did not start its exe helper"; }
    kill -9 "$daemon2_pid"
    { wait "$daemon2_pid"; } 2>/dev/null || true
    helper2_gone=0
    for _ in $(seq 1 30); do
        kill -0 "$helper2_pid" 2>/dev/null || { helper2_gone=1; break; }
        sleep 0.1
    done
    [ "$helper2_gone" -eq 1 ] || fail "exe helper outlived a SIGKILLed eyelidd"
    echo "e2e check ok: exe helper dies with the daemon"

    # Resolver guard: keep resolv.conf on the daemon, capture and revert foreign changes, restore on exit.
    rc_file="$work/resolv.conf"
    rc_conf="$work/guard.toml"
    printf '[resolver]\nguard = true\npath = "%s"\n' "$rc_file" > "$rc_conf"
    guard_args=(--config "$rc_conf" --no-bpf --listen 127.0.0.1:53 --upstream 127.0.0.1:9 --format ndjson --user tester --group tester)
    ns_of() { awk '$1=="nameserver"{print $2}' "$rc_file" 2>/dev/null | paste -sd, -; }
    wait_ns() { local i; for i in $(seq 1 "$2"); do [ "$(ns_of)" = "$1" ] && return 0; sleep 0.1; done; return 1; }
    wait_guard_event() { local i; for i in $(seq 1 30); do jq -e -s "any(.[]; $1)" "$work/guard.out" >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }
    guard_fail() { cat "$work/guard.err" >&2; echo "--- resolv.conf:" >&2; cat "$rc_file" >&2 2>/dev/null || true; echo "--- events:" >&2; grep resolver_change "$work/guard.out" >&2 || true; fail "$1"; }

    e2e_reject "resolver guard needs port 53" "port 53" \
        "$EYELIDD_BIN" --config "$rc_conf" --no-bpf --listen 127.0.0.1:5303 --upstream 127.0.0.1:9 --format ndjson --user tester --group tester

    printf 'nameserver 9.9.9.9\nsearch lab.example\n' > "$rc_file"
    chmod 0644 "$rc_file"
    : > "$work/guard.out"
    "$EYELIDD_BIN" "${guard_args[@]}" >"$work/guard.out" 2>"$work/guard.err" &
    daemon3_pid=$!
    wait_ns 127.0.0.1 50 || guard_fail "resolver guard did not take over resolv.conf"
    grep -qx 'search lab.example' "$rc_file" || guard_fail "guard dropped non-nameserver lines"
    grep -qxF '# eyelid-managed: route DNS through eyelidd' "$rc_file" || guard_fail "guard did not mark resolv.conf"
    grep -qxF '# eyelid-replaced 1: nameserver 9.9.9.9' "$rc_file" || guard_fail "the replaced nameserver was not kept as a comment"
    wait_guard_event '.event_type=="resolver_change" and .action=="enforced" and .found==["9.9.9.9"] and .wrote==["127.0.0.1"]' \
        || guard_fail "takeover was not reported as a resolver_change record"
    echo "e2e check ok: resolver guard takes over resolv.conf"

    guard_pid="$(pgrep -P "$daemon3_pid" | head -n 1 || true)"
    [ -n "$guard_pid" ] || guard_fail "resolver guard process not found"
    if [ "$(proc_field "$guard_pid" CapEff)" = "0000000000000000" ] && [ "$(proc_field "$guard_pid" CapPrm)" = "0000000000000000" ] && \
       [ "$(proc_field "$guard_pid" NoNewPrivs)" = "1" ] && [ "$(proc_field "$guard_pid" Uid)" = "0 0 0 0" ]; then
        echo "e2e check ok: resolver guard holds no capabilities"
    else
        cat "/proc/$guard_pid/status" >&2; guard_fail "resolver guard is not confined (expected uid 0, no capabilities, NoNewPrivs)"
    fi

    # Another program replaces the file atomically (the way dhcpcd and resolvconf do).
    printf 'nameserver 8.8.8.8\n' > "$work/replacement.conf"
    mv "$work/replacement.conf" "$rc_file"
    wait_ns 127.0.0.1 30 || guard_fail "atomic replacement of resolv.conf was not reverted"
    wait_guard_event '.action=="reverted" and .found==["8.8.8.8"]' || guard_fail "reverted replacement did not report what the other program set"
    echo "e2e check ok: resolver guard reverts an atomic replacement and reports it"

    # Another program appends in place.
    echo 'nameserver 1.2.3.4' >> "$rc_file"
    wait_ns 127.0.0.1 30 || guard_fail "in-place append to resolv.conf was not reverted"
    wait_guard_event '.action=="reverted" and ((.found|index("1.2.3.4"))!=null)' || guard_fail "reverted append was not reported"
    echo "e2e check ok: resolver guard reverts an in-place edit"

    kill -TERM "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    [ "$(ns_of)" = "1.2.3.4" ] || guard_fail "clean shutdown did not restore the last captured nameserver (got: $(ns_of))"
    grep -qF 'eyelid-managed' "$rc_file" && guard_fail "restore left the eyelid marker behind"
    kill -0 "$guard_pid" 2>/dev/null && guard_fail "resolver guard still running after eyelidd exited"
    echo "e2e check ok: resolver guard restores resolv.conf on clean shutdown"

    # Crash: SIGKILL gives the daemon no chance to clean up; the guard must restore anyway.
    printf 'nameserver 9.9.9.9\nsearch lab.example\n' > "$rc_file"
    : > "$work/guard.out"
    "$EYELIDD_BIN" "${guard_args[@]}" >"$work/guard.out" 2>"$work/guard.err" &
    daemon3_pid=$!
    wait_ns 127.0.0.1 50 || guard_fail "second takeover failed"
    guard_pid="$(pgrep -P "$daemon3_pid" | head -n 1 || true)"
    [ -n "$guard_pid" ] || guard_fail "resolver guard process not found (crash test)"
    kill -9 "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    wait_ns 9.9.9.9 50 || guard_fail "guard did not restore resolv.conf after eyelidd was SIGKILLed (got: $(ns_of))"
    gone=0
    for _ in $(seq 1 30); do kill -0 "$guard_pid" 2>/dev/null || { gone=1; break; }; sleep 0.1; done
    [ "$gone" -eq 1 ] || guard_fail "resolver guard outlived a SIGKILLed eyelidd"
    echo "e2e check ok: resolver guard restores resolv.conf after a daemon crash"

    # Guard memory loss: if the guard itself dies, the replaced nameserver must still be in the file,
    # and a new guard must be able to put it back from there.
    printf 'nameserver 9.9.9.9\nsearch lab.example\n' > "$rc_file"
    : > "$work/guard.out"
    "$EYELIDD_BIN" "${guard_args[@]}" >"$work/guard.out" 2>"$work/guard.err" &
    daemon3_pid=$!
    wait_ns 127.0.0.1 50 || guard_fail "third takeover failed"
    guard_pid="$(pgrep -P "$daemon3_pid" | head -n 1 || true)"
    [ -n "$guard_pid" ] || guard_fail "resolver guard process not found (guard-loss test)"
    kill -9 "$guard_pid"
    wait_guard_event '.event_type=="notice" and ((.message|tostring)|test("resolver guard lost"))' || guard_fail "daemon did not report the lost resolver guard"
    kill -TERM "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    [ "$(ns_of)" = "127.0.0.1" ] || guard_fail "expected resolv.conf to stay managed after the guard died (got: $(ns_of))"
    grep -qxF '# eyelid-replaced 1: nameserver 9.9.9.9' "$rc_file" || guard_fail "the replaced nameserver was lost from the file"
    : > "$work/guard.out"
    "$EYELIDD_BIN" "${guard_args[@]}" >"$work/guard.out" 2>"$work/guard.err" &
    daemon3_pid=$!
    sleep 1
    kill -TERM "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    [ "$(ns_of)" = "9.9.9.9" ] || guard_fail "a new guard did not recover the original from the comments (got: $(ns_of))"
    grep -qF 'eyelid-' "$rc_file" && guard_fail "recovery left eyelid markers or comments behind"
    echo "e2e check ok: resolver guard recovers the original nameserver from the file after losing its state"

    # A symlinked resolv.conf (systemd-resolved, NetworkManager) is managed elsewhere: report, never touch.
    printf 'nameserver 127.0.0.53\n' > "$work/stub-resolv.conf"
    rm -f "$rc_file"
    ln -s "$work/stub-resolv.conf" "$rc_file"
    : > "$work/guard.out"
    "$EYELIDD_BIN" "${guard_args[@]}" >"$work/guard.out" 2>"$work/guard.err" &
    daemon3_pid=$!
    wait_guard_event '.action=="failed" and ((.error|tostring)|test("symlink"))' || guard_fail "symlinked resolv.conf was not reported"
    [ "$(cat "$work/stub-resolv.conf")" = "nameserver 127.0.0.53" ] || guard_fail "guard modified the symlink target"
    kill -TERM "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    daemon3_pid=""
    echo "e2e check ok: resolver guard leaves a symlinked resolv.conf alone"

    echo "PASS: e2e"
}

stage_report() {
    echo "==> stage: report"
    need_nonroot
    coverage_on || fail "report stage requires EYELID_COVERAGE=1"
    eval "$(cargo llvm-cov show-env --sh)"
    cargo llvm-cov report
    echo "PASS: report"
}

stage_mutants() {
    echo "==> stage: mutants"
    need_nonroot
    [ -d /mutants ] && [ -w /mutants ] || fail "/mutants volume missing or not writable"
    unset CARGO_TARGET_DIR
    mkdir -p /mutants/tmp
    export TMPDIR=/mutants/tmp
    local extra=() rc=0 out k
    read -r -a extra <<< "${EYELID_MUTANTS_ARGS:-}"
    rm -rf /mutants/out && mkdir -p /mutants/out
    # Cap address space of test binaries only (runner), not rustc: unbounded-allocation
    # mutants then fail fast as caught instead of ramping to the container limit.
    local triple runner_var
    triple="$(rustc -vV | sed -n 's/^host: //p')"
    runner_var="CARGO_TARGET_$(echo "$triple" | tr 'a-z-' 'A-Z_')_RUNNER"
    export "$runner_var=prlimit --as=${EYELID_MUTANTS_AS_BYTES:-2147483648} --"
    cargo mutants --workspace -j 1 --minimum-test-timeout "${EYELID_MUTANTS_TIMEOUT:-10}" --output /mutants/out \
        --exclude 'crates/eyelid-bpf/build.rs' "${extra[@]}" || rc=$?
    out="$(dirname "$(find /mutants/out -maxdepth 2 -name outcomes.json | head -n 1)")"
    [ -f "$out/outcomes.json" ] || fail "cargo mutants produced no outcomes.json (rc=$rc)"
    case "$rc" in
        0|2|3) ;;
        4) tail -n 50 "$out/log" 2>/dev/null || true; fail "mutants baseline tests failed (rc=4)" ;;
        *) fail "cargo mutants failed (rc=$rc)" ;;
    esac
    for k in caught missed timeout unviable; do
        echo "== $k: $(cat "$out/$k.txt" 2>/dev/null | wc -l)"
    done
    echo "== missed"; cat "$out/missed.txt" 2>/dev/null || true
    echo "== timeout"; cat "$out/timeout.txt" 2>/dev/null || true
    echo "== per-file"
    for k in caught missed timeout unviable; do
        cut -d: -f1 "$out/$k.txt" 2>/dev/null | sed "s/\$/ $k/" || true
    done | sort | uniq -c
    echo "PASS: mutants"
}

case "$STAGE" in
    unit)   stage_unit ;;
    taps)   stage_taps ;;
    e2e)    stage_e2e ;;
    report) stage_report ;;
    mutants) stage_mutants ;;
    *)      echo "Usage: stages.sh <unit|taps|e2e|report|mutants>" >&2; exit 2 ;;
esac
