#!/usr/bin/env bash
# Test stages run inside the eyelid-test image (see scripts/docker-test.sh).
#   unit  non-root: warning-free build of every target and the whole test suite.
#   e2e   root in a privileged container: the checks that need real root on a host.
#   install  root under OpenRC: install.sh / uninstall.sh.
#   systemd  root in a container booted by systemd: install.sh --init systemd, units, sandbox.
set -euo pipefail

STAGE="${1:-}"
BIN=/target/debug

fail() {
    echo "stages.sh: FAIL: $*" >&2
    keep_artifacts
    exit 1
}

# After a failed e2e check, copies the log segments and daemon output to /out (host:
# $EYELID_E2E_OUT, default /tmp/eyelid-e2e).
keep_artifacts() {
    case "$STAGE" in e2e|install|systemd) ;; *) return 0 ;; esac
    [ -d /out ] && [ -n "${work:-}" ] || return 0
    rm -rf /out/e2e
    mkdir -p /out/e2e
    cp -r "$LOG" /out/e2e/log 2>/dev/null || true
    cp "$work"/*.err "$work"/*.out "$work"/*.txt "$work"/*.log /out/e2e/ 2>/dev/null || true
    cp -r /etc/eyelid /etc/conf.d /out/e2e/ 2>/dev/null || true
    if [ "$STAGE" = systemd ]; then
        journalctl --no-pager -o short-precise -u eyelidd -u eyelid-notify >/out/e2e/journal.txt 2>&1 || true
        systemctl status --no-pager eyelidd eyelid-notify >/out/e2e/status.txt 2>&1 || true
    fi
    chown -R 1000:1000 /out/e2e
    echo "stages.sh: artifacts kept in \$EYELID_E2E_OUT/e2e" >&2
}
ok() { echo "e2e check ok: $*"; }
need_root() { [ "$EUID" -eq 0 ] || fail "$STAGE stage must run as root"; }
need_nonroot() { [ "$EUID" -ne 0 ] || fail "$STAGE stage must run as non-root"; }

stage_unit() {
    echo "==> stage: unit"
    need_nonroot
    RUSTFLAGS="-D warnings" cargo build --workspace --all-targets --locked
    RUSTFLAGS="-D warnings" cargo test --workspace --locked
    echo "PASS: unit"
}

# --- e2e helpers ---------------------------------------------------------------------------

DAEMON_CAPS_NONE=0000000000000000
HELPER_CAPS=0000000000080004 # CAP_DAC_READ_SEARCH (2) | CAP_SYS_PTRACE (19)
KEEPER_CAPS=0000000000000200 # CAP_LINUX_IMMUTABLE (9)
LOG=/var/log/eyelid
KEY=/var/lib/eyelid/seal.key

proc_field() { awk -v k="$2:" '$1==k{$1=""; sub(/^ /,""); print}' "/proc/$1/status" 2>/dev/null; }

# e2e_reject LABEL SUBSTRING CMD...: CMD must exit 1 with SUBSTRING on stderr.
e2e_reject() {
    local label="$1" substr="$2" rc=0
    shift 2
    timeout 20 "$@" >/dev/null 2>"$work/rej.log" || rc=$?
    if [ "$rc" -eq 1 ] && grep -qF -- "$substr" "$work/rej.log"; then
        ok "$label"
    else
        cat "$work/rej.log" >&2
        fail "reject check failed: $label (rc=$rc)"
    fi
}

# start_daemon NAME: starts eyelidd with $work/eyelid.toml, sets DAEMON, HELPER and KEEPER once
# it has dropped privileges, forked both helpers and written the boot snapshot.
start_daemon() {
    local name="$1" c caps
    "$BIN/eyelidd" --config "$work/eyelid.toml" --format binary --user tester --group tester \
        >"$work/$name.out" 2>"$work/$name.err" &
    DAEMON=$!
    HELPER="" KEEPER=""
    for _ in $(seq 1 200); do
        kill -0 "$DAEMON" 2>/dev/null || { cat "$work/$name.err" >&2; fail "$name: eyelidd exited during startup"; }
        if [ "$(proc_field "$DAEMON" Uid)" = "1000 1000 1000 1000" ]; then
            for c in $(pgrep -P "$DAEMON" || true); do
                caps="$(proc_field "$c" CapEff)"
                [ "$caps" = "$HELPER_CAPS" ] && HELPER=$c
                [ "$caps" = "$KEEPER_CAPS" ] && KEEPER=$c
            done
            if [ -n "$HELPER" ] && [ -n "$KEEPER" ] && \
               [ -n "$("$BIN/eyelid-log" filter --type process_exec --limit 1 "$LOG" 2>/dev/null)" ]; then
                return 0
            fi
        fi
        sleep 0.1
    done
    cat "$work/$name.err" >&2
    fail "$name: eyelidd did not drop privileges, fork its helpers and log the snapshot within 20s"
}

# stop_daemon NAME: SIGTERM, then the daemon and both helpers must be gone.
stop_daemon() {
    local name="$1"
    kill -TERM "$DAEMON"
    for _ in $(seq 1 100); do kill -0 "$DAEMON" 2>/dev/null || break; sleep 0.1; done
    kill -0 "$DAEMON" 2>/dev/null && fail "$name: eyelidd did not exit within 10s of SIGTERM"
    wait "$DAEMON" 2>/dev/null || true
    wait_gone "$name: helpers after SIGTERM" "$HELPER" "$KEEPER"
    DAEMON=""
}

wait_gone() {
    local label="$1" p alive
    shift
    for _ in $(seq 1 50); do
        alive=0
        for p in "$@"; do kill -0 "$p" 2>/dev/null && alive=1; done
        [ "$alive" -eq 0 ] && return 0
        sleep 0.1
    done
    fail "$label: still running"
}

segment() { printf '%s/eyelidd-%010d.elog' "$LOG" "$1"; }
seed_of() { { grep -oE '^  [0-9a-f]{64}$' "$1" || true; } | tr -d ' '; }
nonzero_slots() {
    local n=0
    [ -n "$(head -c 128 "$KEY" | tr -d '\0')" ] && n=$((n + 1))
    [ -n "$(tail -c +4097 "$KEY" | head -c 128 | tr -d '\0')" ] && n=$((n + 1))
    echo "$n"
}

# verify_expect LABEL RC SUBSTRING ARGS...: eyelid-log verify ARGS must exit RC and print SUBSTRING.
verify_expect() {
    local label="$1" want="$2" substr="$3" rc=0
    shift 3
    "$BIN/eyelid-log" verify "$@" >"$work/verify.out" 2>&1 || rc=$?
    if [ "$rc" -eq "$want" ] && grep -qF -- "$substr" "$work/verify.out"; then
        ok "$label"
    else
        cat "$work/verify.out" >&2
        fail "$label: verify exited $rc (want $want) or lacks '$substr'"
    fi
}

# Log directory on a filesystem that supports the append-only flag and fanotify FID reporting
# (the container's overlay root supports neither): tmpfs, else an ext4 image on a loop device.
# mount_appendable DIR: a tmpfs at DIR, or an ext4 loop image when tmpfs lacks the append-only flag.
mount_appendable() {
    local dir="$1"
    mkdir -p "$dir"
    mount -t tmpfs -o size=64m,mode=0755 tmpfs "$dir"
    touch "$dir/.probe"
    if ! chattr +a "$dir/.probe" 2>/dev/null; then
        rm -f "$dir/.probe"
        umount "$dir"
        truncate -s 64M "$work/log.img"
        mkfs.ext4 -q "$work/log.img"
        mount -o loop "$work/log.img" "$dir"
        rm -rf "$dir/lost+found"
        echo "e2e: tmpfs lacks the append-only flag; using an ext4 loop image"
    else
        chattr -a "$dir/.probe"
        rm -f "$dir/.probe"
    fi
}

mount_log_dir() {
    mount_appendable "$LOG"
    chown tester:tester "$LOG"
    chmod 0750 "$LOG"
}

cleanup() {
    local p
    for p in "${DAEMON:-}" "${nc_pid:-}" "${dnsmasq_pid:-}"; do [ -z "$p" ] || kill -9 "$p" 2>/dev/null || true; done
    sleep 0.2
    chattr -R -a "$LOG" 2>/dev/null || true
    umount "$LOG" 2>/dev/null || true
    rm -rf "$work"
}

stage_e2e() {
    echo "==> stage: e2e"
    need_root
    [ -r /sys/kernel/btf/vmlinux ] || fail "/sys/kernel/btf/vmlinux not readable"
    [ -e /sys/kernel/tracing/events ] || mount -t tracefs tracefs /sys/kernel/tracing || fail "cannot mount tracefs (run with --privileged)"

    # Build as the unprivileged user so the shared /target volume stays owned by it.
    runuser -u tester -- env CARGO_TARGET_DIR=/target RUSTFLAGS="-D warnings" \
        cargo build --workspace --locked -q
    [ -x "$BIN/eyelidd" ] && [ -x "$BIN/eyelid-log" ] || fail "binaries missing after build"

    work="$(mktemp -d)"
    chmod 0755 "$work"
    DAEMON=""
    trap cleanup EXIT
    mount_log_dir

    # --- Rejections -----------------------------------------------------------------------
    e2e_reject "NDJSON output is gone" "unknown format 'ndjson'" \
        "$BIN/eyelidd" --config /dev/null --format ndjson
    e2e_reject "eBPF taps require --user" "--user is required with eBPF taps" \
        "$BIN/eyelidd" --config /dev/null --format binary --seal-key /nonexistent/seal.key

    # --- Seal key setup (root) ------------------------------------------------------------
    "$BIN/eyelid-log" setup-keys --epoch 1m >"$work/seed1.out"
    seed_of "$work/seed1.out" >"$work/seed1.hex"
    [ "$(wc -c <"$work/seed1.hex")" -eq 65 ] || { cat "$work/seed1.out" >&2; fail "setup-keys printed no seed"; }
    [ "$(stat -c '%U %a %s' "$KEY")" = "root 600 8192" ] || fail "seal key is not root 0600 8192 bytes: $(stat -c '%U %a %s' "$KEY")"
    [ "$(stat -c '%U %a' "$(dirname "$KEY")")" = "root 700" ] || fail "seal key directory is not root 0700"
    grep -qF "$(cat "$work/seed1.hex")" "$KEY" && fail "seed written to disk"
    ok "setup-keys: root 0600 8192-byte state, seed only printed"
    if "$BIN/eyelid-log" setup-keys --epoch 1m >/dev/null 2>&1; then fail "setup-keys overwrote a key without --force"; fi
    ok "setup-keys refuses to overwrite without --force"

    printf '[daemon]\nheartbeat_secs = 0\n[log]\ndir = "%s"\n' "$LOG" >"$work/hb0.toml"
    e2e_reject "sealing needs heartbeats" "must be non-zero while log sealing is enabled" \
        "$BIN/eyelidd" --config "$work/hb0.toml" --format binary --no-bpf --no-observe --user tester --group tester
    [ -z "$(ls -A "$LOG")" ] || { ls -la "$LOG" >&2; fail "a rejected start left files in the log directory"; }

    # --- Run 1: sealed, rotation, epoch ratchet, append-only, tamper tap ------------------
    cat >"$work/eyelid.toml" <<EOF
[daemon]
heartbeat_secs = 5

[log]
dir = "$LOG"
segment_max_age = "1m"
retain_age = "90s"
retain_min_age = "0"

[telemetry]
rules = "$work/rules.toml"
EOF
    # Detection rules, all seven new ones with test-friendly settings. Run 1 is the only run that
    # triggers them; the later runs only start with the same files.
    mkdir "$work/wdx" "$work/allowed"
    printf '# test blocklist\nok.example\n' >"$work/blocklist.txt"
    cat >"$work/rules.toml" <<EOF
[fileless_exec]
[writable_dir_exec]
dirs = "/tmp /dev/shm"
allow_paths = "$work/allowed"
[service_shell]
services = "nginx"
[privilege_change]
[shell_connect]
ignore_loopback = false
[new_listener]
allow_ports = ""
allow_comms = "dnsmasq"
ignore_loopback = false
[dns_blocklist]
blocklist = "$work/blocklist.txt"
EOF
    chmod 0644 "$work/rules.toml" "$work/blocklist.txt"
    dnsmasq -C /dev/null --keep-in-foreground --port=53 --listen-address=127.0.0.1 --bind-interfaces \
        --no-resolv --no-hosts --no-poll --address=/ok.example/10.9.8.7 >"$work/dnsmasq.log" 2>&1 &
    dnsmasq_pid=$!
    for _ in $(seq 1 50); do
        [ "$(dig @127.0.0.1 ok.example +short +tries=1 +time=1 2>/dev/null)" = "10.9.8.7" ] && break
        sleep 0.1
    done

    run1_start=$SECONDS
    start_daemon run1

    [ "$(proc_field "$DAEMON" CapEff)" = "$DAEMON_CAPS_NONE" ] && [ "$(proc_field "$DAEMON" CapPrm)" = "$DAEMON_CAPS_NONE" ] && \
        [ "$(proc_field "$DAEMON" NoNewPrivs)" = "1" ] || { cat "/proc/$DAEMON/status" >&2; fail "daemon kept capabilities"; }
    ok "daemon runs as uid 1000 without capabilities"
    [ "$(proc_field "$KEEPER" Uid)" = "1000 1000 1000 1000" ] && [ "$(proc_field "$KEEPER" CapPrm)" = "$KEEPER_CAPS" ] && \
        [ "$(proc_field "$KEEPER" CapBnd)" = "$KEEPER_CAPS" ] && [ "$(proc_field "$KEEPER" CapAmb)" = "$DAEMON_CAPS_NONE" ] && \
        [ "$(proc_field "$KEEPER" NoNewPrivs)" = "1" ] || { cat "/proc/$KEEPER/status" >&2; fail "log keeper not confined to uid 1000 + CAP_LINUX_IMMUTABLE"; }
    ok "log keeper confined to uid 1000 and CAP_LINUX_IMMUTABLE"
    ls -l "/proc/$DAEMON/fd" | grep -qF "$KEY" || fail "daemon does not hold the seal key open"
    if ls -l "/proc/$KEEPER/fd" "/proc/$HELPER/fd" | grep -qF "$KEY"; then fail "a helper process holds the seal key"; fi
    ok "only the daemon holds the seal key"

    seg1="$(segment 1)"
    [ "$(readlink "$LOG/current.elog")" = "$(basename "$seg1")" ] || fail "current.elog does not point at segment 1"
    lsattr "$seg1" | awk '{print $1}' | grep -q a || { lsattr "$seg1" >&2; fail "segment 1 is not append-only"; }
    [ "$(stat -c '%U:%G %a' "$seg1")" = "tester:tester 640" ] || fail "segment 1 is $(stat -c '%U:%G %a' "$seg1")"
    if printf X | dd of="$seg1" bs=1 seek=100 conv=notrunc status=none 2>/dev/null; then fail "root rewrote an append-only segment"; fi
    if rm -f "$seg1" 2>/dev/null; then fail "root deleted an append-only segment"; fi
    ok "segments are append-only: in-place write and unlink refused even for root"
    key_after_start="$(md5sum <"$KEY")"

    /bin/true
    nc -l 127.0.0.1 18080 >/dev/null &
    nc_pid=$!
    for _ in $(seq 1 100); do grep -qi ':46a0 .* 0a' /proc/net/tcp 2>/dev/null && break; sleep 0.02; done
    nc -z -w 2 127.0.0.1 18080 || fail "nc probe failed"
    dig @127.0.0.1 ok.example +tries=1 +time=2 >/dev/null || fail "mock resolver did not answer"
    # The tap reads the actor's comm when the event arrives, so the actor must outlive it.
    perl -e 'open(my $f, ">", $ARGV[0]) or die; close($f); unlink($ARGV[0]) or die; sleep 2' "$LOG/intruder"

    # Detection rules (see rules.toml above): one trigger each, asserted after the daemon stops.
    # fileless_exec: /bin/true copied into a memfd (memfd_create is syscall 319 on x86_64), executed.
    perl -e '$^F = 1000; my $name = "evil"; my $fd = syscall(319, $name, 0); $fd >= 0 or die "memfd_create: $!";
        open(my $m, ">&=", $fd) or die; open(my $t, "<", "/bin/true") or die; binmode($m); binmode($t);
        local $/; print {$m} scalar <$t>; close($t); $m->flush; exec {"/proc/self/fd/$fd"} "evil" or die "exec: $!"'
    # writable_dir_exec: copies of true under /tmp (alert), /dev/shm (alert) and an allow_paths directory (none).
    cp /bin/true "$work/wdx/wd-bad"
    cp /bin/true "$work/allowed/wd-ok"
    "$work/wdx/wd-bad"
    "$work/allowed/wd-ok"
    # (/dev/shm is often mounted noexec; then nothing executes there and nothing is asserted.)
    shm_exec=0
    cp /bin/true /dev/shm/wd-shm 2>/dev/null && /dev/shm/wd-shm 2>/dev/null && shm_exec=1
    rm -f /dev/shm/wd-shm
    # service_shell: a process named nginx starts a shell that does not exec-replace itself.
    cp /bin/bash "$work/nginx"
    "$work/nginx" -c "sh -c 'true; true'; :"
    # privilege_change: real uid 1000 with euid 0 (setpriv --ruid), then it becomes uid 0 and forks a child that execs.
    setpriv --ruid 1000 perl -e '$ENV{PATH} = "/bin"; $< = 0; $< == 0 or die; system("/bin/true") == 0 or die'
    # shell_connect: a connecting nc that outlives its connect (a second listener also feeds new_listener).
    nc -l 127.0.0.1 18081 >/dev/null &
    nc2_pid=$!
    for _ in $(seq 1 100); do grep -qi ':46a1 .* 0a' /proc/net/tcp 2>/dev/null && break; sleep 0.02; done
    sleep 2 | nc -w 3 127.0.0.1 18081 || fail "second nc probe failed"
    wait "$nc2_pid" 2>/dev/null || true

    # One rotation by age plus at least one epoch ratchet.
    while [ $((SECONDS - run1_start)) -lt 130 ]; do
        kill -0 "$DAEMON" 2>/dev/null || { cat "$work/run1.err" >&2; fail "run1: eyelidd died"; }
        sleep 2
    done
    [ -e "$(segment 2)" ] || { ls -la "$LOG" >&2; fail "no rotation after segment_max_age"; }
    [ "$(md5sum <"$KEY")" != "$key_after_start" ] || fail "seal state not persisted after an epoch change"
    [ "$(nonzero_slots)" -eq 1 ] || fail "seal state keeps $(nonzero_slots) live slots (old key not wiped)"
    ok "rotation by age; ratchet persisted with the old slot wiped"

    # Re-key while the daemon runs: it keeps sealing into its open (now unlinked) state file.
    old_inode="$(stat -c %i "$KEY")"
    "$BIN/eyelid-log" setup-keys --epoch 1m --force >"$work/seed2.out" 2>/dev/null
    seed_of "$work/seed2.out" >"$work/seed2.hex"
    [ "$(stat -c %i "$KEY")" != "$old_inode" ] || fail "setup-keys --force rewrote the key in place"
    ls -l "/proc/$DAEMON/fd" | grep -q "seal.key (deleted)" || fail "running daemon lost its own seal state on re-key"
    ok "setup-keys --force replaces the file; the running daemon keeps its own state"
    sleep 6
    stop_daemon run1
    kill "$nc_pid" 2>/dev/null || true
    ok "SIGTERM stops the daemon, the exe helper and the log keeper"

    # --- Content (before run 2 retires segment 1, which holds it) -------
    L="$BIN/eyelid-log"
    [ -n "$("$L" filter --type process_exec --comm true --pid "$$" "$LOG")" ] || {
        echo "shell pid $$; execs named true:" >&2
        "$L" filter --type process_exec --comm true "$LOG" >&2 || true
        fail "exec of /bin/true not logged"
    }
    [ -n "$("$L" filter --type dns_query --domain ok.example "$LOG")" ] || fail "DNS exchange not logged"
    "$L" filter --type socket_state "$LOG" | grep -q ':18080' || fail "TCP connection not logged"
    "$L" summary "$LOG" >"$work/summary.txt"
    grep -E 'pid [0-9]+ perl +[a-z_,]*create' "$work/summary.txt" >/dev/null || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the creating process"; }
    grep -E 'pid [0-9]+ perl +[a-z_,]*delete' "$work/summary.txt" >/dev/null || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the deleting process"; }
    # Only the tamper section: alerts use the same "pid N comm" form for any process.
    if sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ eyelid'; then fail "daemon or keeper reported as tamperer"; fi
    ok "records, DNS, sockets and named tamper events in the log"

    # Detection rules: each trigger produced its alert frame (the summary's Alerts section).
    sed -n '/^Alerts$/,/^Snapshot execs$/p' "$work/summary.txt" >"$work/alerts.txt"
    alert_has() { # RULE SUBSTRING
        grep -F "  $1  " "$work/alerts.txt" | grep -qF -- "$2" || {
            cat "$work/alerts.txt" >&2; fail "no $1 alert containing '$2'"; }
    }
    alert_has fileless_exec "runs from a fileless or deleted binary /memfd:evil"
    alert_has writable_dir_exec "binary executed from writable directory: $work/wdx/wd-bad"
    [ "$shm_exec" -eq 0 ] || alert_has writable_dir_exec "binary executed from writable directory: /dev/shm/wd-shm"
    alert_has service_shell "nginx (pid "
    alert_has service_shell "started sh"
    alert_has privilege_change "true runs as root, started by perl running as uid 1000"
    alert_has shell_connect "nc connected to 127.0.0.1:18081"
    alert_has new_listener "nc listens on 127.0.0.1:18080"
    alert_has dns_blocklist "DNS query for blocklisted domain ok.example"
    "$L" filter --type process_exec --comm wd-ok "$LOG" | grep -q . || fail "allowlisted exec was not logged"
    if grep -qF "$work/allowed" "$work/alerts.txt"; then cat "$work/alerts.txt" >&2; fail "writable_dir_exec alerted on an allow_paths binary"; fi
    ok "all seven detection rules alert; allow_paths exec stays silent"

    # --- Run 2: new key, retention at start ------------------------------------------------
    # Segment 1 ended at the first rotation (~60 s); retain_age (90 s) keeps it through the
    # second rotation (~120 s) and must retire it when run 2 starts.
    [ -e "$seg1" ] || { ls -la "$LOG" >&2; fail "segment 1 retired before its retain_age"; }
    while [ $((SECONDS - run1_start)) -lt 165 ]; do sleep 1; done
    start_daemon run2
    sleep 6
    stop_daemon run2
    [ ! -e "$seg1" ] || { ls -la "$LOG" >&2; fail "segment 1 not retired by retain_age"; }
    ok "retention retired the oldest segment"

    # --- Run 3: killed; helpers must die with it (PR_SET_PDEATHSIG) ------------------------
    start_daemon run3
    sleep 6 # one sealed heartbeat, so the run counts as sealed; it then ends without a seal
    kill -9 "$DAEMON"
    wait "$DAEMON" 2>/dev/null || true
    DAEMON=""
    wait_gone "helpers after SIGKILL of eyelidd" "$HELPER" "$KEEPER"
    ok "exe helper and log keeper die with a killed daemon"

    # --- Run 4: clean start after the unclean stop -----------------------------------------
    start_daemon run4
    sleep 6
    stop_daemon run4
    kill "$dnsmasq_pid" 2>/dev/null || true

    for f in "$work"/run*.err; do
        if grep -qE '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled' "$f"; then
            cat "$f" >&2
            fail "unexpected error or degraded mode in $(basename "$f")"
        fi
    done
    ok "no errors, sealing, append-only flag and tamper tap active in every run"

    # --- Verify ----------------------------------------------------------------------------
    verify_expect "verify with both seeds" 0 "result ok" --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$LOG"
    if grep -E '^run ' "$work/verify.out" | grep -v 'sealed yes' | grep -q .; then cat "$work/verify.out" >&2; fail "a run is not sealed"; fi
    grep -q 'unclean stop' "$work/verify.out" || fail "killed run not reported as an unclean stop"
    verify_expect "--strict fails on the unclean stop" 1 "unclean stop" --strict \
        --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$LOG"
    verify_expect "new seed alone fails the old-key runs" 1 "result failed" --key-file "$work/seed2.hex" "$LOG"
    verify_expect "without a key seals are not checked" 0 "seals not checked" "$LOG"

    # Tampering by root on copies (the live segments are append-only).
    newest="$(readlink "$LOG/current.elog")"
    middle="$(basename "$(segment 3)")"
    [ "$middle" != "$newest" ] || fail "test needs a middle segment"
    for t in flip gone; do mkdir "$work/$t"; cp "$LOG"/eyelidd-*.elog "$work/$t/"; done
    printf 'X' | dd of="$work/flip/$middle" bs=1 seek=200 conv=notrunc status=none
    verify_expect "one edited byte breaks the chain" 1 "chain break" \
        --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$work/flip"
    rm "$work/gone/$middle"
    verify_expect "a deleted middle segment is missing" 1 "is missing" \
        --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$work/gone"

    echo "PASS: e2e"
}

# --- install: scripts/install.sh and scripts/uninstall.sh under OpenRC ---------------------

INSTALL=/src/scripts/install.sh
UNINSTALL=/src/scripts/uninstall.sh
FIXTURES=/src/docker/fixtures

# run_script LABEL RC SCRIPT ARGS...: SCRIPT must exit RC; its output is kept in $work/LABEL.log.
run_script() {
    local label="$1" want="$2" rc=0
    shift 2
    timeout 120 "$@" >"$work/$label.log" 2>&1 || rc=$?
    [ "$rc" -eq "$want" ] || { cat "$work/$label.log" >&2; fail "$label: exited $rc (want $want)"; }
}

# Service actions of both init systems (the stage is `systemd` or `install`).
svc_is_up() {
    if [ "$STAGE" = systemd ]; then systemctl is-active --quiet "$1"; else rc-service "$1" status >/dev/null 2>&1; fi
}
svc_do() { # ACTION NAME
    if [ "$STAGE" = systemd ]; then systemctl "$1" "$2"; else rc-service "$2" "$1"; fi
}
svc_up() { svc_is_up eyelidd; }
svc_down() { ! svc_up && ! pgrep -x eyelidd >/dev/null; }
md5() { md5sum <"$1"; }
assert_file() { [ "$(stat -c '%U:%G %a' "$1" 2>/dev/null)" = "$2" ] || fail "$1 is '$(stat -c '%U:%G %a' "$1" 2>&1)', want '$2'"; }
MAN_PAGES="man8/eyelidd.8 man1/eyelid-log.1 man1/eyelid-notify.1"
# assert_man_pages: each page is installed root:root 644 and equals its source in /src/man.
assert_man_pages() {
    local m
    for m in $MAN_PAGES; do
        assert_file "/usr/local/share/man/$m" "root:root 644"
        cmp -s "/usr/local/share/man/$m" "/src/man/${m#*/}" || fail "man page $m differs from its source"
    done
}
# assert_man_pages_gone: no page is left behind.
assert_man_pages_gone() {
    local m
    for m in $MAN_PAGES; do assert_gone "/usr/local/share/man/$m"; done
}
assert_gone() { local p; for p in "$@"; do [ ! -e "$p" ] && [ ! -L "$p" ] || fail "$p still exists"; done; }

# Waits until the service runs as user eyelid and has written its first segment.
wait_service() {
    local label="$1" seg
    for _ in $(seq 1 200); do
        seg="$(readlink "$LOG/current.elog" 2>/dev/null || true)"
        if svc_up && [ -n "$seg" ] && [ -s "$LOG/$seg" ] && pgrep -u eyelid -x eyelidd >/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    if [ "$STAGE" = systemd ]; then systemctl status --no-pager eyelidd >&2 || true; else rc-service eyelidd status >&2 || true; fi
    ls -la "$LOG" >&2 || true
    fail "$label: service did not come up as user eyelid with a log segment"
}

notify_up() { svc_is_up eyelid-notify; }
notify_down() { ! notify_up && ! pgrep -x eyelid-notify >/dev/null; }

# Waits until eyelid-notify runs as its own unprivileged user.
wait_notify() {
    local label="$1"
    for _ in $(seq 1 100); do
        if notify_up && pgrep -u eyelid-notify -x eyelid-notify >/dev/null; then
            [ -z "$(pgrep -u root -x eyelid-notify || true)" ] || fail "$label: eyelid-notify runs as root"
            return 0
        fi
        sleep 0.1
    done
    if [ "$STAGE" = systemd ]; then systemctl status --no-pager eyelid-notify >&2 || true; else rc-service eyelid-notify status >&2 || true; fi
    fail "$label: eyelid-notify did not come up as user eyelid-notify"
}

# End to end: an alert reaches every adapter of notify.toml whose severity floor it meets. Under
# OpenRC it is hash_mismatch (exec of a binary whose digest differs from its manifest line); under
# systemd a log_tamper alert (see below).
check_hash_mismatch_hook() {
    local probe hookdir=/run/eyelid-hook-test hook=/usr/local/libexec/eyelid-test-hook found=0 adapters
    probe="$(mktemp /tmp/eyelid-probe.XXXXXX)"
    cp /usr/bin/true "$probe"
    chmod 0755 "$probe"
    cp -p /etc/eyelid/manifest.b3 "$work/manifest.good"
    cp -p /etc/eyelid/notify.toml "$work/notify.toml.good"

    install -d -o eyelid-notify -g eyelid -m 0755 "$hookdir"
    if [ "$STAGE" = systemd ]; then
        # The notifier's sandbox is read-only (ProtectSystem=strict); adapters that write need a drop-in.
        install -d /etc/systemd/system/eyelid-notify.service.d
        printf '[Service]\nReadWritePaths=%s\n' "$hookdir" >/etc/systemd/system/eyelid-notify.service.d/test-hook.conf
        systemctl daemon-reload
    fi
    install -d -m 0755 "$(dirname "$hook")"
    printf '#!/bin/sh\ncat >> %s/out\n' "$hookdir" >"$hook"
    printf '#!/bin/sh\ncat >> %s/pager\n' "$hookdir" >"$hook-pager"
    chmod 0755 "$hook" "$hook-pager"
    adapters=2
    if [ "$STAGE" = systemd ]; then
        # The tap pids are host pids and the exe helper resolves them in /proc of its own pid
        # namespace, so no exec can be hashed in the booted container (systemd must be PID 1, which
        # rules out --pid=host): the alert comes from the log tamper tap, severity high.
        printf '#!/bin/sh\ncat >> %s/high\n' "$hookdir" >"$hook-high"
        chmod 0755 "$hook-high"
        printf '\n[adapter.high]\ncommand = "%s"\nmin_severity = "high"\n' "$hook-high" >>/etc/eyelid/notify.toml
        adapters=3
    fi
    printf '\n[adapter.test]\ncommand = "%s"\n\n[adapter.pager]\ncommand = "%s"\nmin_severity = "critical"\ntimeout_secs = 5\n' \
        "$hook" "$hook-pager" >>/etc/eyelid/notify.toml
    if [ "$STAGE" = systemd ]; then
        /usr/local/bin/eyelid-notify --check-config >"$work/notify-check.log" 2>&1 || { cat "$work/notify-check.log" >&2; fail "notify.toml with two adapters did not validate"; }
    else
        rc-service eyelid-notify checkconfig >"$work/notify-check.log" 2>&1 || { cat "$work/notify-check.log" >&2; fail "notify.toml with two adapters did not validate"; }
    fi
    grep -q "$adapters adapter" "$work/notify-check.log" || { cat "$work/notify-check.log" >&2; fail "checkconfig did not list all adapters"; }
    svc_do restart eyelid-notify >/dev/null
    wait_notify adapters-configured

    if [ "$STAGE" = systemd ]; then
        # Re-trigger until the tamper alert shows up (reports are coalesced and rate limited).
        for _ in $(seq 1 20); do
            perl -e 'open(my $f, ">", $ARGV[0]) or die; close($f); unlink($ARGV[0]) or die; sleep 1' "$LOG/intruder-hook"
            if grep -qF "$LOG/intruder-hook" "$hookdir/out" 2>/dev/null && grep -qF "$LOG/intruder-hook" "$hookdir/high" 2>/dev/null; then found=1; break; fi
            sleep 1
        done
        if [ "$found" -ne 1 ]; then
            cat "$hookdir/out" >&2 2>/dev/null || true
            journalctl --no-pager -n 30 -u eyelid-notify >&2 || true
            fail "no log_tamper notification reached the hooks"
        fi
        grep -F '"rule":"log_tamper"' "$hookdir/out" | grep -F "$LOG/intruder-hook" | head -n 1 >"$work/alert.json"
        grep -qF '"type":"log_tamper"' "$work/alert.json" && grep -qF '"severity":"high"' "$work/alert.json" \
            && grep -qF '"path":"'"$LOG"'/intruder-hook"' "$work/alert.json" || { cat "$work/alert.json" >&2; fail "log_tamper notification has the wrong shape"; }
        if [ -s "$hookdir/pager" ]; then
            cat "$hookdir/pager" >&2
            fail "the critical-only adapter received a high-severity notification"
        fi
    else
        printf '%s  %s\n' "$(printf 'aa%.0s' $(seq 1 32))" "$probe" >>/etc/eyelid/manifest.b3
        svc_do reload eyelidd >/dev/null || fail "reloading eyelidd failed"
        sleep 2
        # Re-exec until the alert shows up (a reported path+digest is not reported again for a while).
        for _ in $(seq 1 20); do
            "$probe" || true
            if grep -qF '"rule":"hash_mismatch"' "$hookdir/out" 2>/dev/null; then found=1; break; fi
            sleep 1
        done
        if [ "$found" -ne 1 ]; then
            cat "$hookdir/out" >&2 2>/dev/null || true
            if [ "$STAGE" = systemd ]; then journalctl --no-pager -n 30 -u eyelid-notify >&2 || true; else logread 2>/dev/null | tail -n 20 >&2 || true; fi
            fail "no hash_mismatch notification reached the hook"
        fi
        grep -F '"rule":"hash_mismatch"' "$hookdir/out" | head -n 1 >"$work/alert.json"
        grep -qF '"type":"alert"' "$work/alert.json" && grep -qF '"severity":"critical"' "$work/alert.json" \
            && grep -qF "\"path\":\"$probe\"" "$work/alert.json" || { cat "$work/alert.json" >&2; fail "hash_mismatch notification has the wrong shape"; }
        grep -qF '"rule":"hash_mismatch"' "$hookdir/pager" 2>/dev/null || fail "the critical alert did not reach the second adapter"
        if grep -qvF '"severity":"critical"' "$hookdir/pager"; then
            cat "$hookdir/pager" >&2
            fail "the critical-only adapter received a lower-severity notification"
        fi
    fi

    # A broken adapter list stops the service from starting instead of silently dropping alerts.
    printf '[adapter.bad]\ncommand = "relative"\n' >/etc/eyelid/notify.toml
    if svc_do restart eyelid-notify >/dev/null 2>&1; then fail "eyelid-notify started with an invalid notify.toml"; fi

    cp -p "$work/manifest.good" /etc/eyelid/manifest.b3
    cp -p "$work/notify.toml.good" /etc/eyelid/notify.toml
    svc_do reload eyelidd >/dev/null
    if [ "$STAGE" = systemd ]; then
        rm -rf /etc/systemd/system/eyelid-notify.service.d
        systemctl daemon-reload
        systemctl reset-failed eyelid-notify 2>/dev/null || true
    fi
    svc_do restart eyelid-notify >/dev/null
    wait_notify adapters-removed
    rm -rf "$hookdir" "$hook" "$hook-pager" "$hook-high" "$probe"
}

# A legacy (NDJSON + logrotate) install: account, configs, logrotate policy and append-only logs.
legacy_state() {
    groupadd --system eyelid
    useradd --system --gid eyelid --home-dir /var/empty --shell /sbin/nologin --comment "Eyelid daemon" eyelid
    install -d -m 0755 /etc/eyelid /etc/conf.d /etc/logrotate.d
    install -m 0644 "$FIXTURES/legacy-eyelid.toml" /etc/eyelid/eyelid.toml
    install -m 0644 "$FIXTURES/legacy-eyelidd.confd" /etc/conf.d/eyelidd
    install -m 0644 "$FIXTURES/legacy-logrotate" /etc/logrotate.d/eyelidd
    install -m 0644 /src/init/whitelist.txt /etc/eyelid/whitelist.txt
    install -d -o eyelid -g eyelid -m 0750 "$LOG"
    printf '{"event_type":"boot","timestamp_ns":1}\n' >"$LOG/eyelidd.ndjson"
    printf '{"event_type":"boot","timestamp_ns":0}\n' >"$LOG/eyelidd.ndjson.1"
    printf 'Warning: old\n' >"$LOG/eyelidd.err"
    chown eyelid:eyelid "$LOG"/eyelidd.*
    chattr +a "$LOG/eyelidd.ndjson" "$LOG/eyelidd.ndjson.1"
}

cleanup_install() {
    rc-service eyelid-notify stop >/dev/null 2>&1 || true
    rc-service eyelidd stop >/dev/null 2>&1 || true
    pkill -9 -x eyelid-notify 2>/dev/null || true
    pkill -9 -x eyelidd 2>/dev/null || true
    sleep 0.2
    chattr -R -a /var/log 2>/dev/null || true
    umount /var/log 2>/dev/null || true
    rm -rf "$work"
}

stage_install() {
    echo "==> stage: install"
    need_root
    [ -r /sys/kernel/btf/vmlinux ] || fail "/sys/kernel/btf/vmlinux not readable"
    [ -e /sys/kernel/tracing/events ] || mount -t tracefs tracefs /sys/kernel/tracing || fail "cannot mount tracefs (run with --privileged)"
    # install.sh takes its binaries from $CARGO_TARGET_DIR/release.
    runuser -u tester -- env CARGO_TARGET_DIR=/target RUSTFLAGS="-D warnings" \
        cargo build --release --locked -q -p eyelid-daemon -p eyelid-tui -p eyelid-log -p eyelid-notify
    BIN=/target/release
    local L="$BIN/eyelid-log"

    work="$(mktemp -d)"
    trap cleanup_install EXIT
    # /var/log itself, so uninstall --purge can remove /var/log/eyelid (a mount point could not be).
    mount_appendable /var/log
    mkdir -p /run/openrc
    touch /run/openrc/softlevel

    # --- Fresh install -----------------------------------------------------------------------
    run_script install-fresh 0 "$INSTALL" --viewer tester
    grep -q "setup-keys" "$work/install-fresh.log" || { cat "$work/install-fresh.log" >&2; fail "no setup-keys hint without a seal key"; }
    getent passwd eyelid | grep -q ':/sbin/nologin$' || fail "user eyelid missing or has a login shell"
    id -nG tester | tr ' ' '\n' | grep -qx eyelid || fail "--viewer did not add tester to group eyelid"
    for b in eyelidd eyelid-top eyelid-log eyelid-notify; do assert_file "/usr/local/bin/$b" "root:root 755"; done
    assert_file /usr/local/libexec/eyelid/notify-mako "root:root 755"
    cmp -s /usr/local/libexec/eyelid/notify-mako /src/init/adapters/notify-mako || fail "notify-mako differs from the shipped adapter"
    assert_man_pages
    assert_file /etc/init.d/eyelidd "root:root 755"
    assert_file /etc/init.d/eyelid-notify "root:root 755"
    getent passwd eyelid-notify | grep -q ':/sbin/nologin$' || fail "user eyelid-notify missing or has a login shell"
    [ "$(id -gn eyelid-notify)" = eyelid ] || fail "eyelid-notify's group is not eyelid"
    cmp -s /etc/conf.d/eyelid-notify /src/init/openrc/eyelid-notify.confd || fail "fresh notify conf.d differs from the template"
    cmp -s /etc/eyelid/rules.toml /src/init/rules.toml || fail "fresh rules.toml differs from the template"
    cmp -s /etc/eyelid/notify.toml /src/init/notify.toml || fail "fresh notify.toml differs from the template"
    assert_file /etc/eyelid/notify.toml "root:eyelid 640"
    assert_file /etc/eyelid/rules.toml "root:root 644"
    assert_file /etc/eyelid/manifest.b3 "root:root 644"
    grep -qE '^[0-9a-f]{64}  /usr/(local/)?bin/' /etc/eyelid/manifest.b3 || fail "manifest has no binary lines"
    grep -qE "^[0-9a-f]{64}  /usr/bin/true\$" /etc/eyelid/manifest.b3 || fail "manifest lacks /usr/bin/true"
    [ "$(grep -cvE '^[0-9a-f]{64}  /' /etc/eyelid/manifest.b3)" -eq 0 ] || fail "manifest has malformed lines"
    grep -qE '^[[:space:]]*rules[[:space:]]*=' /etc/eyelid/eyelid.toml || fail "eyelid.toml does not reference rules.toml"
    rc-update show default | grep -qw eyelid-notify || fail "eyelid-notify not in the default runlevel"
    wait_notify fresh
    cmp -s /etc/eyelid/eyelid.toml /src/init/eyelid.toml || fail "fresh eyelid.toml differs from the template"
    cmp -s /etc/conf.d/eyelidd /src/init/openrc/eyelidd.confd || fail "fresh conf.d differs from the template"
    assert_file /var/lib/eyelid "root:root 700"
    assert_gone /etc/logrotate.d/eyelidd
    rc-update show default | grep -qw eyelidd || fail "eyelidd not in the default runlevel"
    wait_service fresh
    assert_file "$LOG" "eyelid:eyelid 750"
    seg="$LOG/$(readlink "$LOG/current.elog")"
    assert_file "$seg" "eyelid:eyelid 640"
    lsattr "$seg" | awk '{print $1}' | grep -q a || fail "service segment is not append-only"
    [ -z "$(pgrep -u root -x eyelidd || true)" ] || fail "an eyelidd process still runs as root"
    runuser -u tester -- "$L" summary "$LOG" >"$work/viewer.txt" 2>&1 || { cat "$work/viewer.txt" >&2; fail "viewer cannot read the log"; }
    grep -q "log sealing disabled: no seal key" "$work/viewer.txt" || fail "unsealed start not announced in the log"
    ok "fresh install: account, viewer group, files, runlevel, service as eyelid, append-only segment"

    # --- Sealing, restart and reload under the service ---------------------------------------
    "$L" setup-keys >"$work/seed.out"
    seed_of "$work/seed.out" >"$work/seed.hex"
    sed -i -E 's/^heartbeat_secs[[:space:]]*=.*/heartbeat_secs = 5/' /etc/eyelid/eyelid.toml
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "test could not set heartbeat_secs"
    rc-service eyelidd restart >/dev/null
    wait_service restart
    sleep 7
    rc-service eyelidd reload >/dev/null || fail "rc-service eyelidd reload failed"
    sleep 1
    "$L" summary "$LOG" | awk '/reload markers/{n=$1} END{exit !(n>=1)}' || fail "reload not recorded"
    verify_expect "service log verifies with the seed" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "setup-keys, restart, reload: the service seals and the log verifies"

    # --- Detection: hash_mismatch alert reaches the notifier hook ----------------------------
    check_hash_mismatch_hook
    verify_expect "log with alert frames still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "hash_mismatch: exec of a binary with a wrong manifest digest raised an alert, delivered as JSON to the notify.toml adapters by severity; an invalid notify.toml blocks start"

    # --- Re-install over a running service ---------------------------------------------------
    run_script install-again 0 "$INSTALL"
    grep -q "keeping existing /etc/eyelid/eyelid.toml" "$work/install-again.log" || fail "re-install did not keep the config"
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "re-install changed the kept config"
    if grep -q "setup-keys" "$work/install-again.log"; then fail "setup-keys hint shown although a seal key exists"; fi
    wait_service reinstall
    wait_notify reinstall
    ok "re-install keeps configs and restarts the service"

    # --- Refused installs leave the running install untouched --------------------------------
    bin_before="$(stat -c %Y /usr/local/bin/eyelidd)"
    cp /etc/conf.d/eyelidd "$work/confd.good"
    sed -i 's/^EYELID_FORMAT=.*/EYELID_FORMAT="ansi"/' /etc/conf.d/eyelidd
    confd_ansi="$(md5 /etc/conf.d/eyelidd)"
    run_script install-ansi 1 "$INSTALL"
    grep -q "effective --format is ansi" "$work/install-ansi.log" || fail "ansi refusal not explained"
    [ "$(md5 /etc/conf.d/eyelidd)" = "$confd_ansi" ] || fail "refused install changed conf.d"
    cp "$work/confd.good" /etc/conf.d/eyelidd
    cp /etc/eyelid/eyelid.toml "$work/toml.good"
    sed -i 's/^heartbeat_secs = 5$/heartbeat_secs = "abc"/' /etc/eyelid/eyelid.toml
    toml_bad="$(md5 /etc/eyelid/eyelid.toml)"
    run_script install-invalid 1 "$INSTALL"
    grep -q "failed validation" "$work/install-invalid.log" || fail "validation failure not explained"
    [ "$(md5 /etc/eyelid/eyelid.toml)" = "$toml_bad" ] || fail "failed install changed the config"
    cp "$work/toml.good" /etc/eyelid/eyelid.toml
    [ "$(stat -c %Y /usr/local/bin/eyelidd)" = "$bin_before" ] || fail "a refused install replaced the binary"
    svc_up || fail "a refused install stopped the service"
    ok "refused installs (ansi format, invalid config) change nothing"

    # --- Uninstall keeping state, then install again -----------------------------------------
    run_script uninstall-keep 0 "$UNINSTALL"
    for _ in $(seq 1 50); do svc_down && break; sleep 0.1; done
    svc_down || fail "uninstall left eyelidd running"
    if rc-update show default 2>/dev/null | grep -qw eyelidd; then fail "uninstall left eyelidd in the runlevel"; fi
    for _ in $(seq 1 50); do notify_down && break; sleep 0.1; done
    notify_down || fail "uninstall left eyelid-notify running"
    if rc-update show default 2>/dev/null | grep -qw eyelid-notify; then fail "uninstall left eyelid-notify in the runlevel"; fi
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /etc/init.d/eyelidd
    assert_gone /usr/local/bin/eyelid-notify /etc/init.d/eyelid-notify /usr/local/libexec/eyelid/notify-mako
    assert_man_pages_gone
    for p in /etc/eyelid/eyelid.toml /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /var/lib/eyelid/seal.key "$LOG/current.elog"; do
        [ -e "$p" ] || fail "uninstall without --purge removed $p"
    done
    getent passwd eyelid >/dev/null || fail "uninstall without --purge removed user eyelid"
    getent passwd eyelid-notify >/dev/null || fail "uninstall without --purge removed user eyelid-notify"
    verify_expect "kept log verifies after uninstall" 0 "result ok" --key-file "$work/seed.hex" "$LOG"
    run_script install-after-uninstall 0 "$INSTALL"
    wait_service reinstall-after-uninstall
    wait_notify reinstall-after-uninstall
    ok "uninstall keeps configs, key, log and account; a later install picks them up"

    # --- Uninstall --purge -------------------------------------------------------------------
    run_script uninstall-purge 0 "$UNINSTALL" --purge
    svc_down || fail "purge left eyelidd running"
    notify_down || fail "purge left eyelid-notify running"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-notify /etc/init.d/eyelidd /etc/init.d/eyelid-notify /etc/eyelid /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify "$LOG" /var/lib/eyelid /run/eyelidd
    if getent passwd eyelid >/dev/null || getent group eyelid >/dev/null; then fail "purge left user or group eyelid"; fi
    if getent passwd eyelid-notify >/dev/null; then fail "purge left user eyelid-notify"; fi
    ok "uninstall --purge removes everything, append-only segments included"

    # --- Upgrade from the NDJSON + logrotate install -----------------------------------------
    legacy_state
    sed -i -E 's/^heartbeat_secs[[:space:]]*=.*/heartbeat_secs = "abc"/' /etc/eyelid/eyelid.toml
    toml_bad="$(md5 /etc/eyelid/eyelid.toml)"
    confd_legacy="$(md5 /etc/conf.d/eyelidd)"
    run_script upgrade-invalid 1 "$INSTALL" --purge-legacy
    [ "$(md5 /etc/eyelid/eyelid.toml)" = "$toml_bad" ] || fail "failed upgrade did not restore the legacy config"
    [ "$(md5 /etc/conf.d/eyelidd)" = "$confd_legacy" ] || fail "failed upgrade did not restore the legacy conf.d"
    [ -e /etc/logrotate.d/eyelidd ] && [ -e "$LOG/eyelidd.ndjson" ] || fail "failed upgrade removed legacy files"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-notify /etc/init.d/eyelid-notify
    ok "a failed upgrade restores the legacy configs and changes nothing else"

    install -m 0644 "$FIXTURES/legacy-eyelid.toml" /etc/eyelid/eyelid.toml
    run_script upgrade 0 "$INSTALL" --purge-legacy
    grep -q '^format = "binary"' /etc/eyelid/eyelid.toml || fail "toml format not migrated"
    if grep -qE '^[[:space:]]*log_path|ndjson' /etc/eyelid/eyelid.toml; then fail "toml still mentions log_path or ndjson"; fi
    grep -q '^EYELID_FORMAT="binary"' /etc/conf.d/eyelidd || fail "conf.d format not migrated"
    if grep -qE 'EYELID_APPEND_ONLY|ndjson' /etc/conf.d/eyelidd; then fail "conf.d still mentions EYELID_APPEND_ONLY or ndjson"; fi
    assert_gone /etc/logrotate.d/eyelidd "$LOG/eyelidd.ndjson" "$LOG/eyelidd.ndjson.1" "$LOG/eyelidd.err"
    wait_service upgrade
    wait_notify upgrade
    ok "upgrade migrates configs, drops logrotate and purges the legacy logs"

    run_script uninstall-final 0 "$UNINSTALL" --purge
    assert_gone /etc/eyelid "$LOG"
    echo "PASS: install"
}

# --- systemd: scripts/install.sh --init systemd, the units and their sandbox ---------------

# Capabilities of the unit's CapabilityBoundingSet (see init/systemd/eyelidd.service).
UNIT_BOUND_CAPS="cap_sys_admin cap_net_raw cap_linux_immutable cap_sys_ptrace cap_dac_read_search cap_setuid cap_setgid cap_setpcap cap_kill"
SD_SYSTEM=/usr/local/lib/systemd/system
SD_USER=/usr/local/lib/systemd/user
SD_TMPFILES=/usr/local/lib/tmpfiles.d/eyelid.conf

main_pid() { systemctl show -p MainPID --value "${1:-eyelidd}"; }
nrestarts() { systemctl show -p NRestarts --value eyelidd; }
reload_markers() { "$BIN/eyelid-log" summary "$LOG" | awk '/reload markers/{n=$1} END{print n+0}'; }
# journal_of ARGS...: the daemon's journal lines (message only) since this boot.
journal_of() { journalctl --no-pager -o cat -b "$@"; }

cleanup_systemd() {
    rm -rf /etc/systemd/system/eyelidd.service.d /etc/systemd/system/eyelid-notify.service.d
    systemctl stop eyelid-notify eyelidd >/dev/null 2>&1 || true
    pkill -9 -x eyelid-notify 2>/dev/null || true
    pkill -9 -x eyelidd 2>/dev/null || true
    pkill -x dnsmasq 2>/dev/null || true
    sleep 0.2
    chattr -R -a /var/log 2>/dev/null || true
    umount /var/log 2>/dev/null || true
    rm -rf "$work"
}

# Child of PID $1 whose CapEff is $2 (the helper processes), or empty.
child_with_caps() {
    local c
    for c in $(pgrep -P "$1" || true); do
        [ "$(proc_field "$c" CapEff)" = "$2" ] && { echo "$c"; return 0; }
    done
    return 0
}

stage_systemd() {
    echo "==> stage: systemd"
    need_root
    [ "$(cat /proc/1/comm)" = systemd ] || fail "PID 1 is not systemd (run through docker-test.sh)"
    [ "$(systemctl is-system-running)" = running ] || fail "systemd is not in state running: $(systemctl is-system-running)"
    [ -r /sys/kernel/btf/vmlinux ] || fail "/sys/kernel/btf/vmlinux not readable"
    [ -e /sys/kernel/tracing/events ] || mount -t tracefs tracefs /sys/kernel/tracing || fail "cannot mount tracefs (run with --privileged)"
    runuser -u tester -- env CARGO_TARGET_DIR=/target RUSTFLAGS="-D warnings" \
        cargo build --release --locked -q -p eyelid-daemon -p eyelid-tui -p eyelid-log -p eyelid-notify
    BIN=/target/release
    local L="$BIN/eyelid-log"

    work="$(mktemp -d)"
    chmod 0755 "$work"
    trap cleanup_systemd EXIT
    # /var/log itself, so uninstall --purge can remove /var/log/eyelid (a mount point could not be).
    # journald keeps its journal in /run, so the mount hides nothing it needs.
    mount_appendable /var/log
    install -d /etc/systemd/journald.conf.d
    printf '[Journal]\nStorage=volatile\n' >/etc/systemd/journald.conf.d/volatile.conf
    systemctl restart systemd-journald
    dnsmasq -C /dev/null --keep-in-foreground --port=53 --listen-address=127.0.0.1 --bind-interfaces \
        --no-resolv --no-hosts --no-poll --address=/ok.example/10.9.8.7 >"$work/dnsmasq.log" 2>&1 &
    for _ in $(seq 1 50); do
        [ "$(dig @127.0.0.1 ok.example +short +tries=1 +time=1 2>/dev/null)" = "10.9.8.7" ] && break
        sleep 0.1
    done

    # --- Fresh install -----------------------------------------------------------------------
    run_script install-fresh 0 "$INSTALL" --init systemd --viewer tester
    grep -q "init system: systemd" "$work/install-fresh.log" || fail "install.sh did not report the systemd init system"
    grep -q "setup-keys" "$work/install-fresh.log" || { cat "$work/install-fresh.log" >&2; fail "no setup-keys hint without a seal key"; }
    grep -q "systemctl restart eyelidd" "$work/install-fresh.log" || fail "setup-keys hint does not name systemctl restart"
    getent passwd eyelid | grep -q ':/sbin/nologin$' || fail "user eyelid missing or has a login shell"
    id -nG tester | tr ' ' '\n' | grep -qx eyelid || fail "--viewer did not add tester to group eyelid"
    for b in eyelidd eyelid-top eyelid-log eyelid-notify; do assert_file "/usr/local/bin/$b" "root:root 755"; done
    assert_file /usr/local/libexec/eyelid/notify-mako "root:root 755"
    cmp -s /usr/local/libexec/eyelid/notify-mako /src/init/adapters/notify-mako || fail "notify-mako differs from the shipped adapter"
    assert_man_pages
    for u in eyelidd eyelid-notify; do
        assert_file "$SD_SYSTEM/$u.service" "root:root 644"
        cmp -s "$SD_SYSTEM/$u.service" "/src/init/systemd/$u.service" || fail "$u.service differs from init/systemd"
    done
    assert_file "$SD_USER/eyelid-notify-desktop.service" "root:root 644"
    cmp -s "$SD_USER/eyelid-notify-desktop.service" /src/init/systemd/eyelid-notify-desktop.service || fail "desktop user unit differs from init/systemd"
    assert_file "$SD_TMPFILES" "root:root 644"
    cmp -s "$SD_TMPFILES" /src/init/systemd/eyelid.tmpfiles || fail "tmpfiles.d entry differs from init/systemd"
    assert_gone /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /etc/init.d/eyelidd /etc/init.d/eyelid-notify /etc/logrotate.d/eyelidd
    getent passwd eyelid-notify | grep -q ':/sbin/nologin$' || fail "user eyelid-notify missing or has a login shell"
    [ "$(id -gn eyelid-notify)" = eyelid ] || fail "eyelid-notify's group is not eyelid"
    cmp -s /etc/eyelid/rules.toml /src/init/rules.toml || fail "fresh rules.toml differs from the template"
    cmp -s /etc/eyelid/notify.toml /src/init/notify.toml || fail "fresh notify.toml differs from the template"
    cmp -s /etc/eyelid/eyelid.toml /src/init/eyelid.toml || fail "fresh eyelid.toml differs from the template"
    assert_file /etc/eyelid/notify.toml "root:eyelid 640"
    assert_file /etc/eyelid/rules.toml "root:root 644"
    assert_file /etc/eyelid/manifest.b3 "root:root 644"
    grep -qE '^[0-9a-f]{64}  /usr/(local/)?bin/' /etc/eyelid/manifest.b3 || fail "manifest has no binary lines"
    grep -qE "^[0-9a-f]{64}  /usr/bin/true\$" /etc/eyelid/manifest.b3 || fail "manifest lacks /usr/bin/true"
    [ "$(grep -cvE '^[0-9a-f]{64}  /' /etc/eyelid/manifest.b3)" -eq 0 ] || fail "manifest has malformed lines"
    grep -qE '^[[:space:]]*rules[[:space:]]*=' /etc/eyelid/eyelid.toml || fail "eyelid.toml does not reference rules.toml"
    assert_file /var/lib/eyelid "root:root 700"
    [ "$(systemctl is-enabled eyelidd)" = enabled ] || fail "eyelidd is not enabled"
    [ "$(systemctl is-enabled eyelid-notify)" = enabled ] || fail "eyelid-notify is not enabled"
    wait_notify fresh
    wait_service fresh
    assert_file "$LOG" "eyelid:eyelid 750"
    seg="$LOG/$(readlink "$LOG/current.elog")"
    assert_file "$seg" "eyelid:eyelid 640"
    lsattr "$seg" | awk '{print $1}' | grep -q a || fail "service segment is not append-only"
    [ -z "$(pgrep -u root -x eyelidd || true)" ] || fail "an eyelidd process still runs as root"
    [ "$(stat -c %U "/proc/$(main_pid)")" = eyelid ] || fail "the main process is not owned by eyelid"
    runuser -u tester -- "$L" summary "$LOG" >"$work/viewer.txt" 2>&1 || { cat "$work/viewer.txt" >&2; fail "viewer cannot read the log"; }
    grep -q "log sealing disabled: no seal key" "$work/viewer.txt" || fail "unsealed start not announced in the log"
    ok "fresh install: account, viewer group, files, units, tmpfiles, enabled, service as eyelid, append-only segment"

    # --- Journal priorities (daemon stderr prefixes <N>) -------------------------------------
    journal_of -u eyelidd -p warning >"$work/j-warning.txt"
    journal_of -u eyelidd -p info >"$work/j-info.txt"
    grep -q '^Warning: ' "$work/j-warning.txt" || { cat "$work/j-info.txt" >&2; fail "no warning-level daemon line in 'journalctl -p warning'"; }
    if grep -qE '^eyelidd: |^<[0-9]>' "$work/j-warning.txt"; then cat "$work/j-warning.txt" >&2; fail "an info line or a raw priority prefix reached 'journalctl -p warning'"; fi
    grep -q '^eyelidd: ' "$work/j-info.txt" || { cat "$work/j-info.txt" >&2; fail "no info-level daemon line in 'journalctl -p info'"; }
    if journal_of -u eyelidd -p err | grep -q '^Warning: '; then fail "a warning is stored with error priority"; fi
    ok "journal priorities: warnings under -p warning, info lines only under -p info"

    # --- Unit verification and sandbox exposure ----------------------------------------------
    systemd-analyze verify "$SD_SYSTEM/eyelidd.service" "$SD_SYSTEM/eyelid-notify.service" >"$work/analyze-verify.log" 2>&1 \
        || { cat "$work/analyze-verify.log" >&2; fail "systemd-analyze verify rejected a system unit"; }
    if grep -q . "$work/analyze-verify.log"; then cat "$work/analyze-verify.log" >&2; fail "systemd-analyze verify has findings for the system units"; fi
    XDG_RUNTIME_DIR="$work" systemd-analyze --user verify "$SD_USER/eyelid-notify-desktop.service" >"$work/analyze-user.log" 2>&1 \
        || { cat "$work/analyze-user.log" >&2; fail "systemd-analyze verify rejected the desktop user unit"; }
    ok "systemd-analyze verify: eyelidd, eyelid-notify and the desktop user unit are clean"
    systemd-analyze security --no-pager eyelidd.service eyelid-notify.service >"$work/analyze-security.log" 2>&1 || true
    grep -E '^(→|NAME|\S+\.service)|Overall exposure' "$work/analyze-security.log" | sed 's/^/systemd-analyze security: /' || true
    ok "systemd-analyze security printed (informational)"

    # --- Sandbox: capabilities of the daemon and both helpers --------------------------------
    daemon="$(main_pid)"
    [ "$(proc_field "$daemon" CapEff)" = "$DAEMON_CAPS_NONE" ] && [ "$(proc_field "$daemon" CapPrm)" = "$DAEMON_CAPS_NONE" ] && \
        [ "$(proc_field "$daemon" NoNewPrivs)" = "1" ] || { cat "/proc/$daemon/status" >&2; fail "daemon kept capabilities"; }
    keeper="$(child_with_caps "$daemon" "$KEEPER_CAPS")"
    helper="$(child_with_caps "$daemon" "$HELPER_CAPS")"
    [ -n "$keeper" ] && [ -n "$helper" ] || { for c in $(pgrep -P "$daemon"); do grep Cap "/proc/$c/status" >&2; done; fail "daemon lacks its keeper or exe helper"; }
    [ "$(proc_field "$keeper" CapPrm)" = "$KEEPER_CAPS" ] && [ "$(proc_field "$keeper" CapBnd)" = "$KEEPER_CAPS" ] && \
        [ "$(proc_field "$keeper" CapAmb)" = "$DAEMON_CAPS_NONE" ] && [ "$(proc_field "$keeper" NoNewPrivs)" = "1" ] \
        || { cat "/proc/$keeper/status" >&2; fail "log keeper not confined to CAP_LINUX_IMMUTABLE"; }
    [ "$(proc_field "$helper" CapPrm)" = "$HELPER_CAPS" ] && [ "$(proc_field "$helper" CapBnd)" = "$HELPER_CAPS" ] && \
        [ "$(proc_field "$helper" NoNewPrivs)" = "1" ] || { cat "/proc/$helper/status" >&2; fail "exe helper not confined to CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH"; }
    [ "$(proc_field "$keeper" Uid)" = "$(proc_field "$daemon" Uid)" ] || fail "keeper runs under another uid than the daemon"
    unit_caps="$(systemctl show -p CapabilityBoundingSet --value eyelidd | tr ' ' '\n' | sort | tr '\n' ' ')"
    [ "$unit_caps" = "$(printf '%s\n' $UNIT_BOUND_CAPS | sort | tr '\n' ' ')" ] \
        || fail "unit CapabilityBoundingSet is '$unit_caps', want '$UNIT_BOUND_CAPS'"
    [ -z "$(systemctl show -p CapabilityBoundingSet --value eyelid-notify)" ] || fail "the notifier's bounding set is not empty"
    notifier="$(main_pid eyelid-notify)"
    [ "$(proc_field "$notifier" CapEff)" = "$DAEMON_CAPS_NONE" ] && [ "$(proc_field "$notifier" CapBnd)" = "$DAEMON_CAPS_NONE" ] \
        || fail "notifier has capabilities"
    [ "$(stat -c %U "/proc/$notifier")" = eyelid-notify ] || fail "notifier does not run as eyelid-notify"
    ok "capabilities: daemon none after the drop; keeper CAP_LINUX_IMMUTABLE only; exe helper CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH only; notifier none"

    # --- Sealing, restart and reload under the service ---------------------------------------
    "$L" setup-keys >"$work/seed.out"
    seed_of "$work/seed.out" >"$work/seed.hex"
    sed -i -E 's/^heartbeat_secs[[:space:]]*=.*/heartbeat_secs = 5/' /etc/eyelid/eyelid.toml
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "test could not set heartbeat_secs"
    restart_mark="$(date '+%Y-%m-%d %H:%M:%S')"
    systemctl restart eyelidd || { systemctl status --no-pager eyelidd >&2; fail "systemctl restart eyelidd failed"; }
    wait_service restart
    sleep 7
    markers_before="$(reload_markers)"
    systemctl reload eyelidd || fail "systemctl reload eyelidd failed"
    sleep 1
    [ "$(systemctl is-active eyelidd)" = active ] || fail "eyelidd is not active after a reload"
    [ "$(reload_markers)" -gt "$markers_before" ] || fail "reload not recorded as a Reload frame"
    verify_expect "service log verifies with the seed" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "setup-keys, restart, reload: the service seals, systemctl reload records a Reload frame and the log verifies"

    # --- Records, DNS, sockets and tamper events reach the log under the sandbox -------------
    # No --pid=host here (systemd must be PID 1 of the container), so the tap's pids are not ours:
    # the exec is recognised by the comm of a private copy of true.
    cp /usr/bin/true "$work/eyelidprobe"
    "$work/eyelidprobe"
    nc -l 127.0.0.1 18080 >/dev/null &
    nc_pid=$!
    for _ in $(seq 1 100); do grep -qi ':46a0 .* 0a' /proc/net/tcp 2>/dev/null && break; sleep 0.02; done
    nc -z -w 2 127.0.0.1 18080 || fail "nc probe failed"
    dig @127.0.0.1 ok.example +tries=1 +time=2 >/dev/null || fail "mock resolver did not answer"
    perl -e 'open(my $f, ">", $ARGV[0]) or die; close($f); unlink($ARGV[0]) or die; sleep 2' "$LOG/intruder"
    kill "$nc_pid" 2>/dev/null || true
    sleep 3
    [ -n "$("$L" filter --type process_exec --comm eyelidprobe "$LOG")" ] || fail "exec of a probe binary not logged under the sandbox"
    [ -n "$("$L" filter --type dns_query --domain ok.example "$LOG")" ] || fail "DNS exchange not logged under the sandbox"
    "$L" filter --type socket_state "$LOG" | grep -q ':18080' || fail "TCP connection not logged under the sandbox"
    "$L" summary "$LOG" >"$work/summary.txt"
    grep -E 'pid [0-9]+ perl +[a-z_,]*create' "$work/summary.txt" >/dev/null || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the creating process under the sandbox"; }
    grep -E 'pid [0-9]+ perl +[a-z_,]*delete' "$work/summary.txt" >/dev/null || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the deleting process under the sandbox"; }
    # Only the tamper section: alerts use the same "pid N comm" form for any process.
    if sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ eyelid'; then fail "daemon or keeper reported as tamperer"; fi
    if journal_of -u eyelidd --since "$restart_mark" | grep -E '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled'; then
        fail "unexpected error or degraded mode in the daemon's journal"
    fi
    ok "records, DNS, sockets and named tamper events in the log; no errors or degraded mode in the journal"

    # --- Detection: hash_mismatch alert reaches the notifier hook ----------------------------
    check_hash_mismatch_hook
    verify_expect "log with alert frames still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "alert delivered as JSON to the notify.toml adapters by severity; an invalid notify.toml blocks start"

    # --- Readiness: a broken config must fail the start --------------------------------------
    cp -p /etc/eyelid/eyelid.toml "$work/eyelid.toml.good"
    sed -i 's/^heartbeat_secs = 5$/heartbeat_secs = "abc"/' /etc/eyelid/eyelid.toml
    if timeout 60 systemctl restart eyelidd >"$work/restart-broken.log" 2>&1; then fail "systemctl restart eyelidd succeeded with a broken eyelid.toml"; fi
    cp -p "$work/eyelid.toml.good" /etc/eyelid/eyelid.toml
    systemctl reset-failed eyelidd
    systemctl restart eyelidd || fail "systemctl restart eyelidd failed after restoring the config"
    wait_service readiness-restored
    ok "readiness: a broken eyelid.toml makes systemctl restart fail; the restored config starts"

    # --- Watchdog: a stuck daemon is killed and restarted ------------------------------------
    install -d /etc/systemd/system/eyelidd.service.d
    printf '[Service]\nWatchdogSec=3s\nTimeoutStopSec=10s\n' >/etc/systemd/system/eyelidd.service.d/watchdog-test.conf
    systemctl daemon-reload
    systemctl restart eyelidd || fail "restart with WatchdogSec=3s failed"
    wait_service watchdog-armed
    [ "$(systemctl show -p WatchdogUSec --value eyelidd)" = 3s ] || fail "drop-in did not set WatchdogSec=3s"
    sleep 8
    daemon="$(main_pid)"
    restarts_before="$(nrestarts)"
    sleep 1
    [ "$(main_pid)" = "$daemon" ] && [ "$(nrestarts)" = "$restarts_before" ] || fail "a healthy daemon was killed by a 3s watchdog"
    old_kids="$(pgrep -P "$daemon" | tr '\n' ' ')"
    kill -STOP "$daemon"
    for _ in $(seq 1 300); do
        [ "$(nrestarts)" -gt "$restarts_before" ] && break
        sleep 0.1
    done
    [ "$(nrestarts)" -gt "$restarts_before" ] || { kill -CONT "$daemon" 2>/dev/null || true; systemctl status --no-pager eyelidd >&2 || true; fail "systemd did not restart the stopped daemon"; }
    wait_service watchdog-restarted
    [ "$(main_pid)" != "$daemon" ] || fail "MainPID unchanged after the watchdog restart"
    kill -0 "$daemon" 2>/dev/null && fail "the stopped daemon is still alive"
    # shellcheck disable=SC2086
    wait_gone "helpers of the watchdog-killed daemon" $old_kids
    journal_of -u eyelidd | grep -qi 'watchdog timeout' || { journal_of -u eyelidd | tail -n 20 >&2; fail "journal does not show the watchdog timeout"; }
    rm -rf /etc/systemd/system/eyelidd.service.d
    systemctl daemon-reload
    systemctl reset-failed eyelidd
    systemctl restart eyelidd || fail "restart after removing the watchdog drop-in failed"
    wait_service watchdog-restored
    [ "$(systemctl show -p WatchdogUSec --value eyelidd)" = 30s ] || fail "WatchdogSec not back to 30s"
    ok "watchdog: a SIGSTOPped daemon is killed and restarted by systemd (3s drop-in, removed again)"

    # --- Re-install over a running service ---------------------------------------------------
    pid_before="$(main_pid)"
    run_script install-again 0 "$INSTALL" --init systemd
    grep -q "keeping existing /etc/eyelid/eyelid.toml" "$work/install-again.log" || fail "re-install did not keep the config"
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "re-install changed the kept config"
    if grep -q "setup-keys" "$work/install-again.log"; then fail "setup-keys hint shown although a seal key exists"; fi
    wait_service reinstall
    wait_notify reinstall
    [ "$(main_pid)" != "$pid_before" ] || fail "re-install did not restart the service"
    ok "re-install keeps configs and restarts the service"

    # --- Refused install leaves the running install untouched --------------------------------
    bin_before="$(stat -c %Y /usr/local/bin/eyelidd)"
    unit_before="$(md5 "$SD_SYSTEM/eyelidd.service")"
    cp /etc/eyelid/eyelid.toml "$work/toml.good"
    sed -i 's/^heartbeat_secs = 5$/heartbeat_secs = "abc"/' /etc/eyelid/eyelid.toml
    toml_bad="$(md5 /etc/eyelid/eyelid.toml)"
    pid_before="$(main_pid)"
    run_script install-invalid 1 "$INSTALL" --init systemd
    grep -q "failed validation" "$work/install-invalid.log" || fail "validation failure not explained"
    [ "$(md5 /etc/eyelid/eyelid.toml)" = "$toml_bad" ] || fail "failed install changed the config"
    cp "$work/toml.good" /etc/eyelid/eyelid.toml
    [ "$(stat -c %Y /usr/local/bin/eyelidd)" = "$bin_before" ] || fail "a refused install replaced the binary"
    [ "$(md5 "$SD_SYSTEM/eyelidd.service")" = "$unit_before" ] || fail "a refused install replaced the unit"
    svc_up && [ "$(main_pid)" = "$pid_before" ] || fail "a refused install restarted or stopped the service"
    ok "a refused install (invalid config) changes nothing"

    # --- Uninstall keeping state, then install again -----------------------------------------
    run_script uninstall-keep 0 "$UNINSTALL" --init systemd
    for _ in $(seq 1 50); do svc_down && break; sleep 0.1; done
    svc_down || fail "uninstall left eyelidd running"
    [ "$(systemctl is-enabled eyelidd 2>&1 || true)" != enabled ] || fail "uninstall left eyelidd enabled"
    for _ in $(seq 1 50); do notify_down && break; sleep 0.1; done
    notify_down || fail "uninstall left eyelid-notify running"
    [ "$(systemctl is-enabled eyelid-notify 2>&1 || true)" != enabled ] || fail "uninstall left eyelid-notify enabled"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /usr/local/bin/eyelid-notify /usr/local/libexec/eyelid/notify-mako
    assert_man_pages_gone
    assert_gone "$SD_SYSTEM/eyelidd.service" "$SD_SYSTEM/eyelid-notify.service" /etc/systemd/system/multi-user.target.wants/eyelidd.service /etc/systemd/system/multi-user.target.wants/eyelid-notify.service
    systemctl cat eyelidd >/dev/null 2>&1 && fail "systemd still knows eyelidd.service after uninstall"
    for p in /etc/eyelid/eyelid.toml /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml /var/lib/eyelid/seal.key "$LOG/current.elog" "$SD_TMPFILES" "$SD_USER/eyelid-notify-desktop.service"; do
        [ -e "$p" ] || fail "uninstall without --purge removed $p"
    done
    getent passwd eyelid >/dev/null || fail "uninstall without --purge removed user eyelid"
    getent passwd eyelid-notify >/dev/null || fail "uninstall without --purge removed user eyelid-notify"
    verify_expect "kept log verifies after uninstall" 0 "result ok" --key-file "$work/seed.hex" "$LOG"
    run_script install-after-uninstall 0 "$INSTALL" --init systemd
    wait_service reinstall-after-uninstall
    wait_notify reinstall-after-uninstall
    ok "uninstall keeps configs, key, log, account, tmpfiles and user unit; a later install picks them up"

    # --- Uninstall --purge -------------------------------------------------------------------
    run_script uninstall-purge 0 "$UNINSTALL" --init systemd --purge
    svc_down || fail "purge left eyelidd running"
    notify_down || fail "purge left eyelid-notify running"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-notify "$SD_SYSTEM/eyelidd.service" "$SD_SYSTEM/eyelid-notify.service" \
        "$SD_USER/eyelid-notify-desktop.service" "$SD_TMPFILES" /etc/eyelid "$LOG" /var/lib/eyelid /run/eyelidd
    if systemctl list-unit-files --no-legend 'eyelid*' | grep -q .; then fail "purge left unit files known to systemd"; fi
    if getent passwd eyelid >/dev/null || getent group eyelid >/dev/null; then fail "purge left user or group eyelid"; fi
    if getent passwd eyelid-notify >/dev/null; then fail "purge left user eyelid-notify"; fi
    ok "uninstall --purge removes everything, append-only segments, tmpfiles entry and user unit included"
    echo "PASS: systemd"
}

case "$STAGE" in
    unit) stage_unit ;;
    e2e)  stage_e2e ;;
    install) stage_install ;;
    systemd) stage_systemd ;;
    *)    echo "Usage: stages.sh <unit|e2e|install|systemd>" >&2; exit 2 ;;
esac
