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
    [ -x "$DNS_CAPTURE_BIN" ] || fail "eyelid-dns capture test binary missing: $DNS_CAPTURE_BIN"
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
    dns_capture_bin="$(cargo test -p eyelid-dns --test capture --no-run --locked --message-format=json | jq -r 'select(.reason=="compiler-artifact" and .target.name=="capture" and .executable != null) | .executable' | tail -n 1)"
    [ -n "$eyelidd_bin" ] || fail "could not locate eyelidd binary"
    [ -n "$taps_bin" ] || fail "could not locate taps test binary"
    [ -n "$bpf_unit_bin" ] || fail "could not locate eyelid-bpf unit test binary"
    [ -n "$dns_capture_bin" ] || fail "could not locate eyelid-dns capture test binary"
    {
        printf 'export TAPS_BIN=%q\n' "$taps_bin"
        printf 'export EYELIDD_BIN=%q\n' "$eyelidd_bin"
        printf 'export BPF_UNIT_BIN=%q\n' "$bpf_unit_bin"
        printf 'export DNS_CAPTURE_BIN=%q\n' "$dns_capture_bin"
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
    # The IPv6 capture test binds [::1]:53; containers often start with IPv6 disabled on lo.
    sysctl -qw net.ipv6.conf.lo.disable_ipv6=0 || true
    timeout 60 "$DNS_CAPTURE_BIN" --ignored --test-threads=1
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
    trap 'kill "${daemon_pid:-}" "${daemon2_pid:-}" "${daemon3_pid:-}" "${nc_pid:-}" "${dot_pid:-}" "${dnsmasq_pid:-}" 2>/dev/null || true; sleep 0.1; kill -9 "${daemon_pid:-}" "${daemon2_pid:-}" "${daemon3_pid:-}" "${nc_pid:-}" "${dot_pid:-}" "${dnsmasq_pid:-}" 2>/dev/null || true; ip netns del eyelid-c 2>/dev/null || true; ip link del eyelid-h 2>/dev/null || true; rm -rf "$work"' EXIT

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
        "$EYELIDD_BIN" --config /dev/null --format ndjson
    e2e_reject "refuses root target" "Target user or group must not be root" \
        "$EYELIDD_BIN" --config /dev/null --format ndjson --user root --group root
    e2e_reject "unknown user" "not found in system database" \
        "$EYELIDD_BIN" --config /dev/null --format ndjson --user eyelid-no-such-user --group tester
    e2e_reject "group without user" "specified without target user" \
        "$EYELIDD_BIN" --config /dev/null --format ndjson --no-bpf --group tester
    e2e_reject "exe helper needs capabilities" "exe helper failed to start" \
        setpriv --bounding-set=-sys_ptrace "$EYELIDD_BIN" --config /dev/null \
        --format ndjson --user tester --group tester
    e2e_reject "proxy flags are gone" "Unknown argument '--listen'" \
        "$EYELIDD_BIN" --listen 127.0.0.1:53
    e2e_reject "hash missing path" "Error: cannot hash '/nonexistent/eyelid-hash-probe'" \
        "$EYELIDD_BIN" --hash /nonexistent/eyelid-hash-probe
    e2e_reject "unprivileged --check-caps" "Error: Missing required Linux capability" \
        setpriv --reuid=1000 --regid=1000 --clear-groups "$EYELIDD_BIN" --check-caps
    e2e_reject "unprivileged DNS capture" "Error: Missing required Linux capability" \
        setpriv --reuid=1000 --regid=1000 --clear-groups "$EYELIDD_BIN" --config /dev/null --no-bpf --format ndjson

    "$EYELIDD_BIN" --hash /usr/bin/id > "$work/wl.txt"
    grep -qE '^[0-9a-f]{64}  /usr/bin/id$' "$work/wl.txt" || fail "--hash output malformed"

    printf 'ads.example\n' > "$work/bl.txt"

    # A netns client with its own veth pair: its queries are input lookups on the host, which
    # must be observed but never attributed to a local process.
    ip netns add eyelid-c
    ip link add eyelid-h type veth peer name eyelid-n
    ip link set eyelid-n netns eyelid-c
    ip addr add 10.200.0.1/24 dev eyelid-h
    ip link set eyelid-h up
    ip -n eyelid-c addr add 10.200.0.2/24 dev eyelid-n
    ip -n eyelid-c link set eyelid-n up
    ip -n eyelid-c link set lo up
    # Mock resolver on loopback:53 and the veth address so the observer has real exchanges to pair.
    dnsmasq -C /dev/null --keep-in-foreground --port=53 --listen-address=127.0.0.1 --listen-address=10.200.0.1 --bind-interfaces \
        --no-resolv --no-hosts --no-poll --address=/ok.example/10.9.8.7 --address=/ads.example/10.9.8.8 --address=/remote.example/10.9.8.9 \
        >"$work/dnsmasq.log" 2>&1 &
    dnsmasq_pid=$!
    mock_ready=0
    for _ in $(seq 1 50); do
        if [ "$(dig @127.0.0.1 ok.example +short +tries=1 +time=1 2>/dev/null)" = "10.9.8.7" ]; then mock_ready=1; break; fi
        sleep 0.1
    done
    [ "$mock_ready" -eq 1 ] || { cat "$work/dnsmasq.log" >&2; fail "mock resolver (dnsmasq) did not come up on 127.0.0.1:53"; }
    resolv_before="$(sha256sum < /etc/resolv.conf)"

    "$EYELIDD_BIN" --config /dev/null --blocklist "$work/bl.txt" --whitelist "$work/wl.txt" --format ndjson --user tester --group tester >"$work/out.ndjson" 2>"$work/err.log" &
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

    dig @127.0.0.1 ok.example +tries=1 +time=2 > "$work/dig.txt"
    grep -q 'status: NOERROR' "$work/dig.txt" || { cat "$work/dig.txt" >&2; fail "mock resolver did not answer ok.example"; }
    dig @127.0.0.1 ads.example +tries=1 +time=2 >/dev/null || fail "mock resolver did not answer ads.example"
    ip netns exec eyelid-c dig @10.200.0.1 remote.example +tries=1 +time=2 >/dev/null || fail "netns query failed"

    # A resolver that never answers: the query is still observed, without a response.
    dig @127.0.0.2 dead.example +tries=1 +time=1 >/dev/null 2>&1 || true

    # Encrypted DNS: a TCP connection to the DoT port and a UDP datagram to the DoQ port.
    nc -l 127.0.0.1 853 >/dev/null &
    dot_pid=$!
    for _ in $(seq 1 100); do
        grep -qi ':0355 .* 0a' /proc/net/tcp 2>/dev/null && break
        sleep 0.02
    done
    nc -z -w 2 127.0.0.1 853 || fail "nc connection probe to 127.0.0.1:853 failed"
    printf 'q' | nc -u -w 1 127.0.0.1 853 >/dev/null 2>&1 || true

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

    dig @127.0.0.1 tracker.example +tries=1 +time=2 >/dev/null 2>&1 || true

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

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="ok.example" and .data.action=="observed" and .data.rcode==0 and .data.server_addr=="127.0.0.1:53" and .data.answers==["10.9.8.7"] and .data.client_comm=="dig" and (.data.client_pid|type)=="number" and .data.latency_us>0)' "$work/out.ndjson" >/dev/null || { grep -F ok.example "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: paired dns_query with rcode, server, answers and attribution"; }

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="remote.example" and (.data.client_addr|startswith("10.200.0.2:"))) and all(.[]; (.event_type=="dns_query" and .data.domain=="remote.example" and (.data.client_comm//"dig")!="dig")|not)' "$work/out.ndjson" >/dev/null || { grep -F remote.example "$work/out.ndjson" >&2; fail "assertion failed: query from another netns must be observed from its own address (never attributed to an unrelated process)"; }

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="ads.example" and .data.action=="listed" and .data.rcode==0)' "$work/out.ndjson" >/dev/null || { grep -F ads.example "$work/out.ndjson" >&2; fail "assertion failed: blocklisted name tagged listed (and still answered)"; }

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="tracker.example" and .data.action=="listed" and .data.rcode!=null)' "$work/out.ndjson" >/dev/null || { grep -F tracker.example "$work/out.ndjson" >&2; fail "assertion failed: name added by reload tagged listed"; }

    jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="dead.example" and .data.server_addr=="127.0.0.2:53" and .data.rcode==null and .data.latency_us==0)' "$work/out.ndjson" >/dev/null || { grep -F dead.example "$work/out.ndjson" >&2; fail "assertion failed: unanswered query reported without a response"; }

    jq -e -s 'any(.[]; .event_type=="encrypted_dns" and .data.kind=="dot" and .data.protocol==6 and .data.dport==853 and .data.basis=="port" and .data.comm=="nc" and .data.pid>0)' "$work/out.ndjson" >/dev/null || { grep -F encrypted_dns "$work/out.ndjson" >&2; fail "assertion failed: DoT connection detected"; }

    jq -e -s 'any(.[]; .event_type=="encrypted_dns" and .data.kind=="doq" and .data.protocol==17 and .data.dport==853 and .data.comm=="nc")' "$work/out.ndjson" >/dev/null || { grep -F encrypted_dns "$work/out.ndjson" >&2; fail "assertion failed: DoQ datagram detected"; }

    jq -e -s 'all(.[]; (.event_type=="socket_state" and .data.protocol==17 and .data.dport==853)|not)' "$work/out.ndjson" >/dev/null || fail "assertion failed: UDP routing records leaked into the stream"

    jq -e -s --arg p "$work/relsleep" --arg h "$rel_hash" 'any(.[]; .event_type=="process_exec" and .data.filename=="./relsleep" and .data.exe_path==$p and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F relsleep "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: relative exec resolved by helper"; }

    jq -e -s --arg f "$work/exonly" --arg h "$ex_hash" 'any(.[]; .event_type=="process_exec" and .data.filename==$f and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F exonly "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: mode-0111 binary hashed by helper"; }

    jq -e -s --arg p "$bash_path" --arg h "$bash_hash" 'any(.[]; .event_type=="process_exec" and .data.filename=="/proc/self/exe" and .data.exe_path==$p and .data.exe_hash==$h)' "$work/out.ndjson" >/dev/null || { grep -F /proc/self/exe "$work/out.ndjson" >&2; tail -n 20 "$work/err.log"; fail "assertion failed: /proc/self/exe re-exec resolved to the real binary"; }

    if grep -qE '^(Error|Warning|Daemon runtime error)' "$work/err.log"; then
        tail -n 20 "$work/err.log"
        fail "assertion failed: error or warning in stderr"
    fi

    # Lifecycle: the helper must not outlive a daemon killed without cleanup (PR_SET_PDEATHSIG).
    "$EYELIDD_BIN" --config /dev/null --format ndjson --user 1000 --group 1000 >/dev/null 2>"$work/err2.log" &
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

    # An unprivileged start holding only CAP_NET_RAW (file or ambient capability deployments):
    # the capture socket opens, then every capability is dropped while observation continues.
    setpriv --reuid=1000 --regid=1000 --clear-groups --inh-caps=+net_raw --ambient-caps=+net_raw \
        "$EYELIDD_BIN" --config /dev/null --no-bpf --format ndjson >"$work/cap.out" 2>"$work/cap.err" &
    daemon3_pid=$!
    cap_ok=0
    for _ in $(seq 1 50); do
        kill -0 "$daemon3_pid" 2>/dev/null || { cat "$work/cap.err" >&2; fail "CAP_NET_RAW-only eyelidd exited during startup"; }
        dig @127.0.0.1 ok.example +tries=1 +time=1 >/dev/null 2>&1 || true
        if jq -e -s 'any(.[]; .event_type=="dns_query" and .data.domain=="ok.example" and .data.rcode==0)' "$work/cap.out" >/dev/null 2>&1; then
            cap_ok=1
            break
        fi
        sleep 0.1
    done
    [ "$cap_ok" -eq 1 ] || { cat "$work/cap.err" >&2; fail "CAP_NET_RAW-only eyelidd did not observe DNS"; }
    if [ "$(proc_field "$daemon3_pid" CapEff)" = "0000000000000000" ] && [ "$(proc_field "$daemon3_pid" CapPrm)" = "0000000000000000" ] && \
       [ "$(proc_field "$daemon3_pid" CapAmb)" = "0000000000000000" ] && [ "$(proc_field "$daemon3_pid" Uid)" = "1000 1000 1000 1000" ]; then
        echo "e2e check ok: capabilities dropped after the capture socket is open"
    else
        cat "/proc/$daemon3_pid/status" >&2; fail "unprivileged eyelidd kept capabilities after opening the capture socket"
    fi
    kill -TERM "$daemon3_pid"
    { wait "$daemon3_pid"; } 2>/dev/null || true
    daemon3_pid=""

    # Observation must never touch the resolver configuration.
    [ "$(sha256sum < /etc/resolv.conf)" = "$resolv_before" ] || fail "/etc/resolv.conf changed while eyelidd was running"
    echo "e2e check ok: resolv.conf untouched"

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
