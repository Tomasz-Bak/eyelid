#!/usr/bin/env bash
# Test stages run inside the eyelid-test image (see scripts/docker-test.sh).
#   unit  non-root: warning-free build of every target and the whole test suite.
#   e2e   root in a VM (or a privileged container): the checks that need real root on a host.
#   install  root under OpenRC: install.sh / uninstall.sh.
#   systemd  root under systemd as PID 1 (VM or booted container): install.sh --init systemd, units, sandbox.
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
    # Non-root with netlink: the conditions the #[ignore]d tests need (non-root user, uevent socket).
    RUSTFLAGS="-D warnings" cargo test --workspace --locked -- --include-ignored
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

# start_daemon NAME [ARGS...]: starts eyelidd with $work/eyelid.toml (and ARGS), sets DAEMON, HELPER
# and KEEPER once it has dropped privileges, forked both helpers and written the boot snapshot.
start_daemon() {
    local name="$1" c caps t
    shift
    # The log keeps every earlier run: only records written after this moment prove the snapshot.
    sleep 1
    t=$(date +%s)
    "$BIN/eyelidd" --config "$work/eyelid.toml" --format binary --user tester --group tester "$@" \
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
               [ -n "$("$BIN/eyelid-log" filter --type process_exec --since "$t" --limit 1 "$LOG" 2>/dev/null)" ]; then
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
# (the container's overlay root supports neither): tmpfs, else ext4 on $EYELID_APPEND_DEV (the
# VM's scratch disk) or an image on a loop device.
# mount_appendable DIR: a tmpfs at DIR, or ext4 when tmpfs lacks the append-only flag.
mount_appendable() {
    local dir="$1"
    mkdir -p "$dir"
    mount -t tmpfs -o size=64m,mode=0755 tmpfs "$dir"
    touch "$dir/.probe"
    if ! chattr +a "$dir/.probe" 2>/dev/null; then
        rm -f "$dir/.probe"
        umount "$dir"
        if [ -b "${EYELID_APPEND_DEV:-}" ]; then
            mkfs.ext4 -q -F "$EYELID_APPEND_DEV"
            mount "$EYELID_APPEND_DEV" "$dir"
            echo "e2e: tmpfs lacks the append-only flag; using ext4 on $EYELID_APPEND_DEV"
        else
            truncate -s 64M "$work/log.img"
            mkfs.ext4 -q "$work/log.img"
            mount -o loop "$work/log.img" "$dir"
            echo "e2e: tmpfs lacks the append-only flag; using an ext4 loop image"
        fi
        rm -rf "$dir/lost+found"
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
    for p in "${DAEMON:-}" "${nc_pid:-}" "${dnsmasq_pid:-}" "${dnsmasq2_pid:-}" "${responder_pid:-}"; do
        [ -z "$p" ] || kill -9 "$p" 2>/dev/null || true
    done
    hw_cleanup
    if [ -n "${BPF_MOUNTED:-}" ]; then
        "$BIN/eyelid-init" --unload 2>/dev/null || true
        umount /sys/fs/bpf 2>/dev/null || true
    fi
    sleep 0.2
    chattr -R -a "$LOG" 2>/dev/null || true
    umount "$LOG" 2>/dev/null || true
    rm -rf "$work"
}

# --- Hardware inventory and device monitoring (e2e runs 5 and 6) -----------------------------
#
# Hotplug mechanisms, each probed on its own; one that is unavailable prints `SKIP <mechanism>:
# <reason>` and the stage goes on:
#   synthetic uevents  writing add/bind to a real USB device's sysfs `uevent` file makes the kernel
#                      send a genuine uevent (sender nl_pid 0); needs a physical USB device
#   usb gadget         dummy_hcd + libcomposite + usb_f_hid + usb_f_mass_storage + configfs: a HID +
#                      mass storage composite device
#   scsi_debug         a SCSI disk that appears and disappears (block class)
#   netdevsim          a network interface that appears and disappears (net class)
#   forged uevent      a userspace-sent message to the kernel group must be ignored
# The three module based mechanisms need /lib/modules of the running kernel in the VM or container
# (scripts/docker-test.sh provides it read-only).
HW_GADGET=/sys/kernel/config/usb_gadget/eyelid_e2e
HW_T0=0
# Modules this stage loaded (not those already loaded on the host), unloaded again by hw_cleanup.
HW_LOADED=()

skip() { echo "SKIP $1: $2"; }

hw_events() { "$BIN/eyelid-log" filter --type device_event --since "$HW_T0" "$LOG" 2>/dev/null || true; }
# The alert lines of the log summary: "  TIMESTAMP  SEVERITY  rule  summary".
hw_alerts() { "$BIN/eyelid-log" summary "$LOG" 2>/dev/null | awk '/^Alerts$/{f=1;next} /^[^ ]/{f=0} f'; }
# hw_event_seen ACTION CLASS TEXT: a DeviceEvent frame of this run renders "ACTION CLASS TEXT...".
hw_event_seen() { local t; t="$(hw_events)"; grep -qF -- "[DEVICE]   $1 $2 $3" <<<"$t"; }
# hw_event_line ACTION CLASS FRAGMENT: the first DeviceEvent line of this run for ACTION CLASS whose
# text (key, name or devpath) contains FRAGMENT; hw_event_with succeeds when there is one.
hw_event_line() { hw_events | awk -v p="[DEVICE]   $1 $2 " -v f="$3" 'index($0, p) && index($0, f) { print substr($0, index($0, p)); exit }'; }
hw_event_with() { [ -n "$(hw_event_line "$@")" ]; }
# hw_event_key ACTION CLASS FRAGMENT: the item key of that line ("[DEVICE]   ACTION CLASS KEY ["NAME"] (DEVPATH)").
hw_event_key() { hw_event_line "$@" | sed -E 's/^\[DEVICE\]   [a-z]+ [a-z]+ //; s/ \([^()]*\)$//; s/ "[^"]*"$//'; }
# hw_assert_device LABEL ACTION CLASS FRAGMENT: such a line is logged within 20 s.
hw_assert_device() { hw_wait "$1: $2 $3 frame for $4" hw_event_with "$2" "$3" "$4"; }
# hw_alert_seen RULE TEXT: an alert of RULE whose line contains TEXT.
hw_alert_seen() { hw_alerts | awk -v r="  $1  " -v s="$2" 'index($0, r) && index($0, s) {f = 1} END {exit !f}'; }
# hw_wait LABEL CMD...: CMD must succeed within 20 s.
hw_wait() {
    local what="$1" n
    shift
    for n in $(seq 1 40); do "$@" && return 0; sleep 0.5; done
    echo "--- device events of this run" >&2; hw_events >&2
    echo "--- alerts" >&2; hw_alerts >&2
    fail "hardware: $what not logged within 20s"
}
# hw_assert_event LABEL ACTION CLASS TEXT, hw_assert_alert LABEL RULE TEXT
hw_assert_event() { hw_wait "$1: $2 $3 $4 frame" hw_event_seen "$2" "$3" "$4"; }
hw_assert_alert() { hw_wait "$1: $2 alert for $3" hw_alert_seen "$2" "$3"; }

# hw_usb_devices: "ID<TAB>PORT<TAB>INTERFACES" per physical (non root hub) USB device now present.
hw_usb_devices() {
    "$BIN/eyelidd" hardware show --class usb | awk '
        function flush() { if (id != "" && port !~ /^usb/) printf "%s\t%s\t%s\n", id, port, ifs }
        /^usb:/ { flush(); id = $0; port = ""; ifs = ""; next }
        /^  port=/ { port = substr($0, 8) }
        /^  interfaces=/ { ifs = substr($0, 14) }
        END { flush() }'
}
# hw_class_keys CLASS: item keys of the live inventory, and of the newest run's log inventory.
hw_show_keys() { { "$BIN/eyelidd" hardware show --class "$1" | { grep -v '^ ' || true; }; } | sed "s/^$1://" | sort; }
hw_log_keys() { awk -v c="$1" '/^== /{f = ($2 == c)} f && /^  [^ ]/{print $1}' "$work/hwlog.out" | sort; }

# hw_load_modules MOD...: modprobe each; HW_WHY says what is missing when that fails.
hw_load_modules() {
    local m
    command -v modprobe >/dev/null || { HW_WHY="modprobe is not installed in the image"; return 1; }
    [ -d "/lib/modules/$(uname -r)" ] || { HW_WHY="/lib/modules/$(uname -r) is not available in the test environment (the host has none for its running kernel)"; return 1; }
    for m in "$@"; do
        [ -d "/sys/module/$m" ] && continue
        modprobe "$m" 2>"$work/modprobe.err" || { HW_WHY="modprobe $m failed: $(head -n1 "$work/modprobe.err")"; return 1; }
        HW_LOADED+=("$m")
    done
}

hw_gadget_destroy() {
    local g="$HW_GADGET" f
    [ -d "$g" ] || return 0
    echo "" >"$g/UDC" 2>/dev/null || true
    for f in "$g"/configs/c.1/*.usb0; do [ -L "$f" ] && rm -f "$f"; done
    rmdir "$g"/configs/c.1/strings/* "$g/configs/c.1" "$g"/functions/* "$g"/strings/* "$g" 2>/dev/null || true
}
# hw_scsi_debug_disks: the whole disks scsi_debug provides now, one sysfs name per line.
hw_scsi_debug_disks() {
    local d
    for d in /sys/class/block/*; do
        [ -e "$d/partition" ] && continue
        case "$(readlink -f "$d")" in /sys/devices/pseudo_*/adapter*/*) basename "$d" ;; esac
    done
}
# hw_unload MOD: host udev may still hold a just-removed device briefly; retry for 10 s.
hw_unload() {
    local n
    for n in $(seq 1 40); do [ -d "/sys/module/$1" ] || return 0; modprobe -r "$1" 2>/dev/null && return 0; sleep 0.25; done
    return 1
}
hw_cleanup() {
    local i
    hw_gadget_destroy
    [ ! -e /sys/bus/netdevsim/devices/netdevsim77 ] || echo 77 >/sys/bus/netdevsim/del_device 2>/dev/null || true
    for ((i = ${#HW_LOADED[@]} - 1; i >= 0; i--)); do
        hw_unload "${HW_LOADED[i]}" || echo "stages.sh: warning: cannot unload kernel module ${HW_LOADED[i]}" >&2
    done
    HW_LOADED=()
}

# hw_gadget_create: a HID keyboard + mass storage gadget (vendor 1209:0e2e, serial E2E0001).
hw_gadget_create() (
    set -e
    g="$HW_GADGET"
    mkdir "$g"
    echo 0x1209 >"$g/idVendor"
    echo 0x0e2e >"$g/idProduct"
    mkdir "$g/strings/0x409" "$g/configs/c.1"
    echo E2E0001 >"$g/strings/0x409/serialnumber"
    echo "eyelid e2e" >"$g/strings/0x409/manufacturer"
    echo "eyelid e2e composite" >"$g/strings/0x409/product"
    mkdir "$g/functions/hid.usb0"
    echo 1 >"$g/functions/hid.usb0/protocol"
    echo 1 >"$g/functions/hid.usb0/subclass"
    echo 8 >"$g/functions/hid.usb0/report_length"
    printf '\x05\x01\x09\x06\xa1\x01\x05\x07\x19\xe0\x29\xe7\x15\x00\x25\x01\x75\x01\x95\x08\x81\x02\x95\x01\x75\x08\x81\x03\x95\x06\x75\x08\x15\x00\x25\x65\x05\x07\x19\x00\x29\x65\x81\x00\xc0' \
        >"$g/functions/hid.usb0/report_desc"
    mkdir "$g/functions/mass_storage.usb0"
    truncate -s 8M "$work/gadget.img"
    echo "$work/gadget.img" >"$g/functions/mass_storage.usb0/lun.0/file"
    ln -s "$g/functions/hid.usb0" "$g/configs/c.1/hid.usb0"
    ln -s "$g/functions/mass_storage.usb0" "$g/configs/c.1/mass_storage.usb0"
)

hw_gadget_find() { # prints the sysfs name of the gadget's device on the dummy host controller
    local d
    for d in /sys/bus/usb/devices/*; do
        [ -e "$d/idVendor" ] && [ "$(cat "$d/idVendor")" = 1209 ] && { basename "$d"; return 0; }
    done
    return 1
}

# top_json_ok FILE LOG: every line of FILE is a notification JSON v1 object: it decodes (perl's JSON::PP,
# required) to an object with "v" 1, the schema fields, details an object and src null or an object with
# segment (null or number), seq and a 32-hex link; and eyelid-log verify-json, whose parser also rejects
# duplicate keys (JSON::PP accepts them), finds no invalid line when reading FILE against LOG.
top_json_ok() {
    local f="$1" log="$2" vj
    perl -MJSON::PP -e1 2>/dev/null || fail "perl JSON::PP is required to check the notification JSON (install perl-modules/perl-core)"
    perl -MJSON::PP -ne '
        my $o = decode_json($_);
        ref $o eq "HASH" or die "line $.: not an object\n";
        my $v = $o->{v};
        defined $v && !ref $v && $v =~ /^1$/ or die "line $.: v is not 1\n";
        exists $o->{$_} or die "line $.: no $_\n" for qw(type rule severity time timestamp_ns host pid comm summary details src);
        ref $o->{details} eq "HASH" or die "line $.: details is not an object\n";
        my $src = $o->{src};
        if (defined $src) {
            ref $src eq "HASH" or die "line $.: src is neither null nor an object\n";
            exists $src->{$_} or die "line $.: src has no $_\n" for qw(segment seq link);
            defined $src->{seq} && !ref $src->{seq} or die "line $.: src.seq\n";
            !defined $src->{segment} || !ref $src->{segment} or die "line $.: src.segment\n";
            defined $src->{link} && !ref $src->{link} && $src->{link} =~ /^[0-9a-f]{32}$/ or die "line $.: src.link\n";
        }
        END { $. > 0 or die "no lines\n" }
    ' "$f" || return 1
    vj="$("$BIN/eyelid-log" verify-json --json "$f" "$log" 2>&1 || true)"
    if grep -q ': invalid: ' <<<"$vj" || ! grep -q ' result ' <<<"$vj"; then
        printf '%s\n' "$vj" >&2
        return 1
    fi
}
# top_checks_gadget KEY: the present, unbaselined gadget shows as NEW in eyelid-top's Hardware tab and its
# usb_new_hid alert in the Alerts tab and in the exports of eyelid-top and eyelid-log (root reads the log).
top_checks_gadget() {
    local key="$1" top="$BIN/eyelid-top" cur="$LOG/current.elog" L="$BIN/eyelid-log" f rc
    timeout 60 "$top" --snapshot 200x50:hardware "$cur" >"$work/top-hw.txt" 2>"$work/top-hw.err" \
        || { cat "$work/top-hw.err" >&2; fail "eyelid-top --snapshot hardware failed"; }
    grep -qE "NEW.{0,24}$key" "$work/top-hw.txt" || { cat "$work/top-hw.txt" >&2; fail "eyelid-top hardware tab does not list $key as NEW"; }
    timeout 60 "$top" --snapshot 200x50:alerts "$cur" >"$work/top-alerts.txt" 2>&1 \
        || { cat "$work/top-alerts.txt" >&2; fail "eyelid-top --snapshot alerts failed"; }
    grep -q 'usb_new_hid' "$work/top-alerts.txt" || { cat "$work/top-alerts.txt" >&2; fail "eyelid-top alerts tab does not list usb_new_hid"; }

    f="$work/top-export.jsonl"
    rm -f "$f"
    timeout 60 "$top" --export-alerts "$f" "$cur" 2>"$work/top-exp.err" || { cat "$work/top-exp.err" >&2; fail "eyelid-top --export-alerts (jsonl) failed"; }
    [ "$(stat -c %a "$f")" = 600 ] || fail "$f is mode $(stat -c %a "$f"), want 600"
    [ -s "$f" ] && top_json_ok "$f" "$cur" || { cat "$f" >&2; fail "eyelid-top export lines are not notification JSON v1 objects"; }
    grep -q '"rule":"usb_new_hid"' "$f" || { cat "$f" >&2; fail "eyelid-top export has no usb_new_hid alert"; }
    cp "$f" "$work/top-export.keep"
    rc=0
    timeout 60 "$top" --export-alerts "$f" "$cur" 2>"$work/top-exp.err" || rc=$?
    [ "$rc" -eq 1 ] || { cat "$work/top-exp.err" >&2; fail "eyelid-top export over an existing file exited $rc, want 1"; }
    cmp -s "$f" "$work/top-export.keep" || fail "a refused eyelid-top export changed the file"
    timeout 60 "$top" --export-alerts "$f" --force "$cur" 2>"$work/top-exp.err" || { cat "$work/top-exp.err" >&2; fail "eyelid-top --export-alerts --force failed"; }
    [ "$(stat -c %a "$f")" = 600 ] && grep -q '"rule":"usb_new_hid"' "$f" || fail "forced eyelid-top export lost its mode or content"

    f="$work/top-export.csv"
    rm -f "$f"
    timeout 60 "$top" --export-alerts "$f" "$cur" 2>"$work/top-exp.err" || { cat "$work/top-exp.err" >&2; fail "eyelid-top --export-alerts (csv) failed"; }
    [ "$(stat -c %a "$f")" = 600 ] || fail "$f is mode $(stat -c %a "$f"), want 600"
    [ "$(sed -n 1p "$f")" = "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link" ] \
        || { head -n3 "$f" >&2; fail "eyelid-top CSV export has no header row"; }
    grep -q '"usb_new_hid"' "$f" || { cat "$f" >&2; fail "eyelid-top CSV export has no usb_new_hid alert"; }

    "$L" alerts --kind alert --min-severity high "$cur" >"$work/log-alerts.jsonl" 2>"$work/log-alerts.err" \
        || { cat "$work/log-alerts.err" >&2; fail "eyelid-log alerts failed"; }
    grep -q '"rule":"usb_new_hid"' "$work/log-alerts.jsonl" || { cat "$work/log-alerts.jsonl" >&2; fail "eyelid-log alerts --min-severity high misses usb_new_hid"; }
    [ -s "$work/log-alerts.jsonl" ] && top_json_ok "$work/log-alerts.jsonl" "$cur" \
        || { cat "$work/log-alerts.jsonl" >&2; fail "eyelid-log alerts lines are not notification JSON v1 objects"; }
    # Every exported line is checked against the log it came from (the seals are not checked without the seed):
    # the whole directory, since eyelid-top exports the alerts of every daemon run of this boot.
    for f in "$work/log-alerts.jsonl" "$work/top-export.jsonl"; do
        rc=0
        "$L" verify-json --json "$f" "$LOG" >"$work/verify-json.out" 2>&1 || rc=$?
        [ "$rc" -eq 0 ] && grep -q ' result ok ' "$work/verify-json.out" && ! grep -qE '^line [0-9]+: (MISMATCH|not found|invalid|SEAL|unverifiable)' "$work/verify-json.out" \
            && grep -q '^line 1: verified' "$work/verify-json.out" \
            || { cat "$work/verify-json.out" >&2; fail "eyelid-log verify-json on $(basename "$f") exited $rc, or a line is not verified"; }
    done
    f="$work/log-alerts.csv"
    rm -f "$f"
    "$L" alerts --format csv -o "$f" "$cur" 2>"$work/log-alerts.err" || { cat "$work/log-alerts.err" >&2; fail "eyelid-log alerts --format csv -o failed"; }
    [ "$(stat -c %a "$f")" = 600 ] && [ "$(sed -n 1p "$f")" = "time,timestamp_ns,type,severity,rule,host,pid,comm,summary,details,segment,seq,link" ] \
        || { head -n3 "$f" >&2; fail "eyelid-log alerts csv file: want mode 600 and a header row"; }
    ok "eyelid-top: hardware tab lists the gadget as NEW, alerts tab and exports (jsonl, csv; 0600; refuse then --force) carry usb_new_hid; eyelid-log alerts selects it and writes a 0600 CSV; both JSON exports pass the strict v1 check and eyelid-log verify-json"
}

hotplug_gadget() {
    local udc="" key=1209:0e2e:E2E0001 n
    hw_load_modules dummy_hcd libcomposite usb_f_hid usb_f_mass_storage || { skip "usb gadget" "$HW_WHY"; return 0; }
    mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config 2>/dev/null \
        || { skip "usb gadget" "cannot mount configfs"; return 0; }
    udc="$(ls /sys/class/udc 2>/dev/null | sed -n 1p)"
    [ -n "$udc" ] || { skip "usb gadget" "no USB device controller after loading dummy_hcd"; return 0; }
    hw_gadget_create 2>"$work/gadget.err" || { skip "usb gadget" "configfs setup failed: $(head -n1 "$work/gadget.err")"; hw_gadget_destroy; return 0; }
    echo "$udc" >"$HW_GADGET/UDC" 2>"$work/gadget.err" || { skip "usb gadget" "cannot bind the UDC: $(head -n1 "$work/gadget.err")"; hw_gadget_destroy; return 0; }
    for n in $(seq 1 40); do hw_gadget_find >/dev/null && break; sleep 0.25; done
    hw_gadget_find >/dev/null || { skip "usb gadget" "the gadget did not enumerate on dummy_hcd"; hw_gadget_destroy; return 0; }
    hw_assert_event "gadget" add usb "$key"
    hw_assert_event "gadget" bind usb "$key"
    hw_assert_alert "gadget" usb_unknown_device "1209:0e2e"
    hw_assert_alert "gadget" usb_new_hid "1209:0e2e"
    hw_assert_alert "gadget" usb_suspicious_composite "1209:0e2e"
    hw_assert_alert "gadget" usb_mass_storage "1209:0e2e"
    top_checks_gadget "$key"
    echo "" >"$HW_GADGET/UDC"
    hw_assert_event "gadget" remove usb "$key"
    hw_gadget_destroy
    ok "usb gadget hotplug: add/bind/remove frames, unknown device, new HID, suspicious composite and mass storage alerts"
}

# Disks come and go through scsi_debug's add_host knob, so a module already loaded on the host
# does not matter; a module this stage loaded is unloaded in hw_cleanup.
hotplug_scsi_debug() {
    local knob=/sys/bus/pseudo/drivers/scsi_debug/add_host before disk key n
    if [ ! -d /sys/module/scsi_debug ]; then
        command -v modprobe >/dev/null || { skip scsi_debug "modprobe is not installed in the image"; return 0; }
        modprobe scsi_debug add_host=0 2>"$work/modprobe.err" \
            || { skip scsi_debug "modprobe scsi_debug failed: $(head -n1 "$work/modprobe.err")"; return 0; }
        HW_LOADED+=(scsi_debug)
    fi
    [ -w "$knob" ] || { skip scsi_debug "no writable $knob"; return 0; }
    before="$(hw_scsi_debug_disks)"
    echo 1 >"$knob"
    for n in $(seq 1 40); do
        disk="$(hw_scsi_debug_disks | grep -vxF -- "$before" | sed -n 1p || true)"
        [ -n "$disk" ] && break
        sleep 0.25
    done
    [ -n "$disk" ] || { skip scsi_debug "no SCSI disk appeared after adding a scsi_debug host"; return 0; }
    hw_assert_device "scsi_debug" add block "/block/$disk)"
    key="$(hw_event_key add block "/block/$disk)")"
    [ -n "$key" ] || fail "scsi_debug: the add frame for $disk carries no item key"
    hw_assert_alert "scsi_debug" hardware_change "added: block $key"
    echo -1 >"$knob"
    for n in $(seq 1 40); do [ -e "/sys/class/block/$disk" ] || break; sleep 0.25; done
    [ ! -e "/sys/class/block/$disk" ] || fail "scsi_debug: $disk still present after removing its host"
    hw_assert_device "scsi_debug" remove block "/block/$disk)"
    ok "scsi_debug hotplug: block add and remove frames ($disk), hardware_change for the added disk"
}

# Virtual devices (dummy, veth) are never reported: no e2edummy0 line in this run's events.
hw_assert_no_virtual_netdev() {
    if hw_events | grep -q 'e2edummy0'; then hw_events >&2; fail "a virtual network device was reported"; fi
    ok "virtual network devices raise no device event"
}

hotplug_netdevsim() {
    # The dummy device is created before the netdevsim one: uevents are handled in order, so
    # once the netdevsim add frame is logged the dummy's uevents have been handled too.
    ip link add e2edummy0 type dummy
    ip link del e2edummy0
    if ! hw_load_modules netdevsim; then
        skip netdevsim "$HW_WHY"; sleep 1; hw_assert_no_virtual_netdev; return 0
    fi
    if [ ! -e /sys/bus/netdevsim/new_device ]; then
        skip netdevsim "no /sys/bus/netdevsim/new_device"; sleep 1; hw_assert_no_virtual_netdev; return 0
    fi
    if ! echo "77 1" >/sys/bus/netdevsim/new_device 2>"$work/netdevsim.err"; then
        skip netdevsim "new_device refused: $(head -n1 "$work/netdevsim.err")"; sleep 1; hw_assert_no_virtual_netdev; return 0
    fi
    local key
    hw_assert_device "netdevsim" add net "/netdevsim77/"
    hw_assert_no_virtual_netdev
    key="$(hw_event_key add net "/netdevsim77/")"
    [ -n "$key" ] || fail "netdevsim: the add frame carries no item key"
    hw_assert_alert "netdevsim" hardware_change "added: net $key"
    # The interface names the device it was registered on: parent=<subsystem>:<device>
    "$BIN/eyelid-log" alerts --rule hardware_change "$LOG" 2>/dev/null | grep -F "\"key\":\"$key\"" \
        | grep -qF 'parent=netdevsim:netdevsim77' \
        || { "$BIN/eyelid-log" alerts --rule hardware_change "$LOG" >&2; fail "netdevsim: the added interface lacks parent=netdevsim:netdevsim77"; }
    echo 77 >/sys/bus/netdevsim/del_device
    hw_assert_device "netdevsim" remove net "/netdevsim77/"
    ok "netdevsim hotplug: net add and remove frames, hardware_change for the added interface ($key, parent netdevsim:netdevsim77)"
}

# Sends "bind" for a usb_device from userspace to the kernel uevent group (needs CAP_NET_BROADCAST):
# the message carries the sender's portid, not 0, which the daemon must reject.
hw_forge_uevent() { # DEVPATH
    perl -e 'use Socket;
        my $dp = shift;
        socket(my $s, 16, SOCK_DGRAM, 15) or die "socket: $!\n";
        bind($s, pack("SSLL", 16, 0, 0, 0)) or die "bind: $!\n";
        my $m = join("\0", "bind\@$dp", "ACTION=bind", "DEVPATH=$dp", "SUBSYSTEM=usb", "DEVTYPE=usb_device", "SEQNUM=999999") . "\0";
        send($s, $m, 0, pack("SSLL", 16, 0, 0, 1)) or die "send: $!\n";' "$1"
}

# check_hardware: runs 5 (inventory, hotplug, alerts) and 6 (--no-devices).
check_hardware() {
    local id class first="" ports=() ids=() ifss=() line dev_id dev_port dev_ifs devpath vp
    local expect_hid=0 expect_comp=0 expect_mass=0 forge_port forge_path forged=0

    # Baseline: everything the machine has now, then without one fixed device so the start-up
    # scan raises hardware_change for it.
    mkdir -p /etc/eyelid
    chmod 0755 /etc/eyelid
    "$BIN/eyelidd" hardware accept --all --reason "e2e baseline" --no-reload >"$work/hwaccept.out" 2>&1 \
        || { cat "$work/hwaccept.out" >&2; fail "eyelidd hardware accept --all failed"; }
    assert_file /etc/eyelid/hardware.toml "root:root 644"
    "$BIN/eyelidd" hardware diff >"$work/hwdiff.out" 2>&1 || { cat "$work/hwdiff.out" >&2; fail "hardware diff differs right after accept --all"; }
    ok "eyelidd hardware accept --all creates the baseline (root:root 0644); diff is clean"
    for class in pci block net; do
        first="$("$BIN/eyelidd" hardware show --class "$class" | { grep -m1 -v '^ ' || true; })"
        [ -z "$first" ] || break
    done
    if [ -n "$first" ]; then
        "$BIN/eyelidd" hardware remove --reason "e2e: pretend new hardware" --no-reload "$first" >/dev/null
    else
        skip "start-up hardware_change" "no pci, block or net item on this host to remove from the baseline"
    fi

    cat >>"$work/rules.toml" <<EOF
[hardware_change]
enabled = true
classes = "pci dmi block net cpu"
[usb_unknown_device]
enabled = true
[usb_new_hid]
enabled = true
[usb_suspicious_composite]
enabled = true
[usb_mass_storage]
enabled = true
EOF
    sleep 1
    HW_T0=$(date +%s)
    start_daemon run5

    # Boot inventory: one frame set per class, verified digests, equal to the live inventory.
    local inv
    inv="$("$L" filter --type hw_inventory --since "$HW_T0" "$LOG")"
    for class in usb pci dmi block net cpu; do
        grep -qE "\[HWINV\] +$class [0-9]+ items digest [0-9a-f]{16} \(part 1/[0-9]+\)" <<<"$inv" \
            || { echo "$inv" >&2; fail "no HwInventory frame for class $class at start"; }
    done
    "$L" hardware "$LOG" >"$work/hwlog.out" 2>"$work/hwlog.err" || { cat "$work/hwlog.err" "$work/hwlog.out" >&2; fail "eyelid-log hardware failed (missing part or digest mismatch)"; }
    [ "$(grep -c '^== ' "$work/hwlog.out")" -eq 6 ] && [ "$(grep '^== ' "$work/hwlog.out" | grep -c '(verified)')" -eq 6 ] \
        || { cat "$work/hwlog.out" >&2; fail "eyelid-log hardware: not all six classes present with a verified digest"; }
    ok "daemon logs one HwInventory set per class at start; eyelid-log hardware verifies all six digests"
    for class in pci cpu dmi; do
        [ "$(hw_show_keys "$class")" = "$(hw_log_keys "$class")" ] && [ -n "$(hw_show_keys "$class")" ] \
            || { diff <(hw_show_keys "$class") <(hw_log_keys "$class") >&2 || true; fail "boot inventory of class $class differs from eyelidd hardware show"; }
    done
    [ "$(grep -F '== block' "$work/hwlog.out" | awk '{print $3}')" = "$("$BIN/eyelidd" hardware show --class block | grep -c '^block:')" ] \
        || fail "boot block inventory size differs from eyelidd hardware show"
    grep -qF "$("$BIN/eyelidd" hardware show --class cpu | tr -d ' ' | grep '^logical_cpus=')" <<<"$(tr -d ' ' <"$work/hwlog.out")" \
        || fail "cpu attributes in the log differ from eyelidd hardware show"
    ok "boot inventory matches eyelidd hardware show (pci, dmi and cpu keys, cpu attributes, block count)"
    if [ -n "$first" ]; then
        hw_assert_alert "start-up" hardware_change "added: ${first/:/ }"
        ok "hardware_change alert at start for $first (absent from the baseline)"
    fi

    # Physical USB devices on this host drive the synthetic-uevent mechanism.
    while IFS=$'\t' read -r dev_id dev_port dev_ifs; do
        [ -n "$dev_id" ] || continue
        ids+=("$dev_id"); ports+=("$dev_port"); ifss+=("$dev_ifs")
    done < <(hw_usb_devices)
    if [ "${#ids[@]}" -eq 0 ]; then
        skip "synthetic uevents" "no physical USB device on this host"
        skip "forged uevent" "no physical USB device on this host to aim it at"
    else
        # Forged first: a userspace message (nl_pid != 0) naming a real device must produce nothing.
        forge_port="${ports[0]}"
        forge_path="$(readlink -f "/sys/bus/usb/devices/$forge_port")"
        forge_path="${forge_path#/sys}"
        if hw_forge_uevent "$forge_path" >"$work/forge.out" 2>&1; then
            # Checked after the real replay of the same device below: uevents are handled in
            # order, so the real bind frame is the barrier proving the forged one was seen.
            forged=1
        else
            skip "forged uevent" "cannot send to the kernel group: $(head -n1 "$work/forge.out")"
        fi

        # Make every physical USB device unknown: remove it from the baseline and reload.
        local rm_ids=("${ids[@]}")
        "$BIN/eyelidd" hardware remove --reason "e2e: pretend new USB devices" --no-reload "${rm_ids[@]}" >/dev/null \
            || fail "hardware remove of the USB devices failed"
        kill -HUP "$DAEMON"
        for id in "${ids[@]}"; do
            vp="$(awk -F'[:@]' '{print $2":"$3}' <<<"$id")"
            hw_assert_alert "reload" hardware_baseline_change "$vp"
        done
        ok "reload after hardware remove: hardware_baseline_change alert per removed device"

        local i
        for i in "${!ids[@]}"; do
            id="${ids[$i]}"
            devpath="$(readlink -f "/sys/bus/usb/devices/${ports[$i]}")"
            echo add >"$devpath/uevent"
            echo bind >"$devpath/uevent"
        done
        for i in "${!ids[@]}"; do
            id="${ids[$i]}"
            hw_assert_event "uevent replay" add usb "${id#usb:}"
            hw_assert_event "uevent replay" bind usb "${id#usb:}"
            vp="$(awk -F'[:@]' '{print $2":"$3}' <<<"$id")"
            hw_assert_alert "uevent replay" usb_unknown_device "$vp"
            if [[ " ${ifss[$i]} " == *" 03/"* ]]; then
                hw_assert_alert "uevent replay" usb_new_hid "$vp"; expect_hid=1
                if [[ " ${ifss[$i]} " =~ \ (08/|02/|0a/|e0/|ef/04/01) ]]; then hw_assert_alert "uevent replay" usb_suspicious_composite "$vp"; expect_comp=1; fi
            fi
            if [[ " ${ifss[$i]} " == *" 08/"* ]]; then hw_assert_alert "uevent replay" usb_mass_storage "$vp"; expect_mass=1; fi
        done
        kill -0 "$DAEMON" 2>/dev/null || fail "daemon died after a forged uevent"
        if [ "$forged" -eq 1 ]; then
            # The real replay produced exactly one bind frame for the forged device's path;
            # a forged bind that was acted on would be a second one.
            [ "$(hw_events | grep -F "($forge_path)" | grep -c '\] *bind usb ')" -eq 1 ] \
                || { hw_events >&2; fail "expected exactly one bind frame for $forge_path: a forged uevent (sender nl_pid != 0) was acted on"; }
            ok "a uevent forged from userspace is ignored (only the real bind of $forge_path was logged)"
        fi
        ok "kernel uevents of real USB devices (written to sysfs uevent): add and bind frames, usb_unknown_device"
        [ "$expect_hid" -eq 1 ] && ok "usb_new_hid on a physical HID device" || skip "usb_new_hid (uevent replay)" "no physical HID device on this host"
        [ "$expect_comp" -eq 1 ] && ok "usb_suspicious_composite on a physical device" || skip "usb_suspicious_composite (uevent replay)" "no physical composite device on this host"
        [ "$expect_mass" -eq 1 ] && ok "usb_mass_storage on a physical device" || skip "usb_mass_storage (uevent replay)" "no physical mass storage device on this host"
        skip "synthetic remove uevent" "a synthetic remove makes udev on the host delete the real device's nodes"
    fi

    hotplug_gadget
    hotplug_scsi_debug
    hotplug_netdevsim

    kill -0 "$DAEMON" 2>/dev/null || fail "daemon died during the hardware checks"
    stop_daemon run5

    # --no-devices: no uevent socket, no scan, no device frames.
    sleep 2
    local t6
    t6=$(date +%s)
    start_daemon run6 --no-devices
    sleep 3
    stop_daemon run6
    [ -n "$("$L" filter --type process_exec --since "$t6" --limit 1 "$LOG")" ] || fail "run6 logged no process records"
    [ -z "$("$L" filter --type device --since "$t6" "$LOG")" ] || { "$L" filter --type device --since "$t6" "$LOG" >&2; fail "--no-devices still wrote device frames"; }
    ok "--no-devices writes no DeviceEvent or HwInventory frames"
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
    e2e_reject "eBPF taps require --user" "--user is required with eBPF taps" \
        "$BIN/eyelidd" --config /dev/null --format binary --seal-key /nonexistent/seal.key

    # --- Seal key setup (root) ------------------------------------------------------------
    "$BIN/eyelid-log" setup-keys --epoch 1m >"$work/seed1.out"
    seed_of "$work/seed1.out" >"$work/seed1.hex"
    [ "$(wc -c <"$work/seed1.hex")" -eq 65 ] || { cat "$work/seed1.out" >&2; fail "setup-keys printed no seed"; }
    [ "$(stat -c '%U %a %s' "$KEY")" = "root 600 8192" ] || fail "seal key is not root 0600 8192 bytes: $(stat -c '%U %a %s' "$KEY")"
    [ "$(stat -c '%U %a' "$(dirname "$KEY")")" = "root 700" ] || fail "seal key directory is not root 0700"
    grep -qF "$(cat "$work/seed1.hex")" "$KEY" && fail "seed written to disk (hex)"
    # The key file is binary: also look for the raw seed bytes.
    perl -e 'local $/; open F, "<", $ARGV[0] or die; binmode F; exit(index(<F>, pack("H*", $ARGV[1])) >= 0 ? 0 : 1)' \
        "$KEY" "$(cat "$work/seed1.hex")" && fail "seed written to disk (raw bytes)"
    ok "setup-keys: root 0600 8192-byte state, seed only printed"
    key_md5=$(md5sum <"$KEY")
    rc=0
    "$BIN/eyelid-log" setup-keys --epoch 1m >/dev/null 2>"$work/setup-again.err" || rc=$?
    [ "$rc" -ne 0 ] || fail "setup-keys overwrote a key without --force"
    [ "$(md5sum <"$KEY")" = "$key_md5" ] || fail "a refused setup-keys changed the key file"
    grep -qF "use --force to replace it" "$work/setup-again.err" || { cat "$work/setup-again.err" >&2; fail "setup-keys refusal did not name --force"; }
    ok "setup-keys refuses to overwrite without --force (rc=$rc, key untouched, --force hint)"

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
    perl_exe="$(readlink -f "$(command -v perl)")"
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
[dns_conflicting_response]
[dns_unlisted_resolver]
resolv_conf = "$work/resolv.conf $work/later/resolv.conf"
allow = "127.0.0.4"
ignore_loopback = false
[dns_resolver_change]
writers = "$perl_exe"
EOF
    # The configured resolver is the mock on 127.0.0.1; 127.0.0.2 is a second, unlisted one and
    # 127.0.0.4 an allowed test responder that answers conflict.example twice (differently) and
    # late.example after 7 s (past the 5 s response timeout, inside the 30 s late window).
    printf 'nameserver 127.0.0.1\n' >"$work/resolv.conf"
    chmod 0644 "$work/rules.toml" "$work/blocklist.txt" "$work/resolv.conf"
    dnsmasq -C /dev/null --keep-in-foreground --port=53 --listen-address=127.0.0.1 --bind-interfaces \
        --no-resolv --no-hosts --no-poll --address=/ok.example/10.9.8.7 >"$work/dnsmasq.log" 2>&1 &
    dnsmasq_pid=$!
    dnsmasq -C /dev/null --keep-in-foreground --port=53 --listen-address=127.0.0.2 --bind-interfaces \
        --pid-file= --no-resolv --no-hosts --no-poll --address=/ok.example/10.9.8.7 >"$work/dnsmasq2.log" 2>&1 &
    dnsmasq2_pid=$!
    cat >"$work/responder.pl" <<'EOF'
use strict;
use warnings;
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => '127.0.0.4', LocalPort => 53, Proto => 'udp') or die "bind: $!";
while (1) {
    my $peer = $s->recv(my $q, 512) or next;
    next if length($q) < 12;
    my $off = 12;    # end of the question name, then type and class
    while ($off < length $q) { my $l = ord substr($q, $off++, 1); last if $l == 0; $off += $l; }
    my $question = substr($q, 12, $off + 4 - 12);
    my $reply = sub {
        substr($q, 0, 2) . pack('n5', 0x8180, 1, 1, 0, 0) . $question
            . pack('n3Nn', 0xc00c, 1, 1, 60, 4) . pack('C4', split /\./, $_[0]);
    };
    if (index($q, "\x08conflict") >= 0) {
        $s->send($reply->('10.1.1.1'), 0, $peer);
        $s->send($reply->('10.6.6.6'), 0, $peer);
    } elsif (index($q, "\x04late") >= 0) {
        sleep 7;
        $s->send($reply->('10.7.7.7'), 0, $peer);
    } else {
        $s->send($reply->('10.9.9.9'), 0, $peer);
    }
}
EOF
    perl "$work/responder.pl" >"$work/responder.log" 2>&1 &
    responder_pid=$!
    dns_ready=0
    for _ in $(seq 1 50); do
        [ "$(dig @127.0.0.1 ok.example +short +tries=1 +time=1 2>/dev/null)" = "10.9.8.7" ] \
            && [ "$(dig @127.0.0.2 ok.example +short +tries=1 +time=1 2>/dev/null)" = "10.9.8.7" ] \
            && [ "$(dig @127.0.0.4 up.example +noedns +short +tries=1 +time=1 2>/dev/null)" = "10.9.9.9" ] \
            && { dns_ready=1; break; }
        sleep 0.1
    done
    [ "$dns_ready" -eq 1 ] || {
        cat "$work/dnsmasq.log" "$work/dnsmasq2.log" "$work/responder.log" >&2
        fail "mock DNS servers (127.0.0.1, 127.0.0.2, 127.0.0.4) did not come up"
    }

    run1_start=$SECONDS
    start_daemon run1

    [ "$(proc_field "$DAEMON" CapEff)" = "$DAEMON_CAPS_NONE" ] && [ "$(proc_field "$DAEMON" CapPrm)" = "$DAEMON_CAPS_NONE" ] && \
        [ "$(proc_field "$DAEMON" NoNewPrivs)" = "1" ] || { cat "/proc/$DAEMON/status" >&2; fail "daemon kept capabilities"; }
    ok "daemon runs as uid 1000 without capabilities"
    [ "$(proc_field "$KEEPER" Uid)" = "1000 1000 1000 1000" ] && [ "$(proc_field "$KEEPER" CapPrm)" = "$KEEPER_CAPS" ] && \
        [ "$(proc_field "$KEEPER" CapBnd)" = "$KEEPER_CAPS" ] && [ "$(proc_field "$KEEPER" CapAmb)" = "$DAEMON_CAPS_NONE" ] && \
        [ "$(proc_field "$KEEPER" NoNewPrivs)" = "1" ] || { cat "/proc/$KEEPER/status" >&2; fail "log keeper not confined to uid 1000 + CAP_LINUX_IMMUTABLE"; }
    ok "log keeper confined to uid 1000 and CAP_LINUX_IMMUTABLE"
    fd_targets "$DAEMON" | grep -qF "$KEY" || fail "daemon does not hold the seal key open"
    if fd_targets "$KEEPER" "$HELPER" | grep -qF "$KEY"; then fail "a helper process holds the seal key"; fi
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
    # DNS security rules (asserted after the daemon stops):
    # dns_conflicting_response: two different answers to one query.
    dig @127.0.0.4 conflict.example +noedns +tries=1 +time=2 >/dev/null || fail "test responder did not answer conflict.example"
    # dns_unlisted_resolver: a query to a resolver the resolver file does not name.
    dig @127.0.0.2 ok.example +tries=1 +time=2 >/dev/null || fail "second mock resolver did not answer"
    # Late window: answered after the 5 s timeout, still paired with its query.
    dig @127.0.0.4 late.example +noedns +tries=1 +time=10 >/dev/null || fail "test responder did not answer late.example"
    # dns_resolver_change with its writer (`writers` lists perl): perl adds the allowed 127.0.0.4
    # (low, writer allowed); the tick plus the one-tick hold for the writer record pass before the
    # next rewrite.
    perl -e 'open(my $f, ">", "$ARGV[0].new") or die; print $f "nameserver 127.0.0.1\nnameserver 127.0.0.4\n"; close($f);
        chmod(0644, "$ARGV[0].new"); rename("$ARGV[0].new", $ARGV[0]) or die' "$work/resolv.conf"
    sleep 4
    # mv, not a listed writer, names 127.0.0.2 (not allowed: high), and the resolver file is
    # re-read before a query is judged: the next query goes there at once (no second unlisted
    # alert).
    printf 'nameserver 127.0.0.1\nnameserver 127.0.0.2\n' >"$work/resolv.conf.new"
    chmod 0644 "$work/resolv.conf.new"
    mv -f "$work/resolv.conf.new" "$work/resolv.conf"
    dig @127.0.0.2 ok.example +tries=1 +time=2 >/dev/null || fail "second mock resolver did not answer"
    # A resolver file in a directory that did not exist at start (configured as
    # $work/later/resolv.conf): the tap watched the nearest existing ancestor, marks the new
    # directory once it appears, and still names the writer. The file's first content repeats a
    # listed resolver, so its creation is not a change; perl then adds the allowed 127.0.0.4.
    mkdir "$work/later"
    sleep 2
    printf 'nameserver 127.0.0.1\n' >"$work/later/resolv.conf"
    chmod 0644 "$work/later/resolv.conf"
    sleep 4
    perl -e 'open(my $f, ">", "$ARGV[0].new") or die; print $f "nameserver 127.0.0.1\nnameserver 127.0.0.4\n"; close($f);
        chmod(0644, "$ARGV[0].new"); rename("$ARGV[0].new", $ARGV[0]) or die' "$work/later/resolv.conf"
    sleep 4
    # SIGHUP reload with a longer resolv_conf list: the tap follows it without a restart. mv (not
    # a listed writer) then adds 127.0.0.6 to the new file.
    mkdir "$work/viahup"
    printf 'nameserver 127.0.0.1\n' >"$work/viahup/resolv.conf"
    chmod 0644 "$work/viahup/resolv.conf"
    cp "$work/rules.toml" "$work/rules.toml.run1"
    sed -i "s|^resolv_conf = .*|resolv_conf = \"$work/resolv.conf $work/later/resolv.conf $work/viahup/resolv.conf\"|" "$work/rules.toml"
    kill -HUP "$DAEMON"
    sleep 4
    printf 'nameserver 127.0.0.1\nnameserver 127.0.0.6\n' >"$work/viahup/resolv.conf.new"
    chmod 0644 "$work/viahup/resolv.conf.new"
    mv -f "$work/viahup/resolv.conf.new" "$work/viahup/resolv.conf"
    sleep 4
    cp "$work/rules.toml.run1" "$work/rules.toml"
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
    fd_targets "$DAEMON" | grep -q "seal.key (deleted)" || fail "running daemon lost its own seal state on re-key"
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
    sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ perl +[a-z_,]*create' || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the creating process"; }
    sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ perl +[a-z_,]*delete' || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the deleting process"; }
    # Only the tamper section: alerts use the same "pid N comm" form for any process.
    if sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ eyelid'; then fail "daemon or keeper reported as tamperer"; fi
    ok "records, DNS, sockets and named tamper events in the log"

    # Detection rules: each trigger produced its alert frame (the summary's Alerts section).
    sed -n '/^Alerts$/,/^Snapshot execs$/p' "$work/summary.txt" >"$work/alerts.txt"
    alert_has() { # RULE SUBSTRING
        grep -F "  $1  " "$work/alerts.txt" | grep -qF -- "$2" || {
            cat "$work/alerts.txt" >&2; fail "no $1 alert containing '$2'"; }
    }
    alert_has fileless_exec "runs from a fileless or deleted binary /memfd:evil (deleted)"
    # The kernel probe flags the unlinked exe at exec, so the log names it even though /bin/true
    # exits before the exe helper can read /proc/<pid>/exe.
    "$L" filter --type process_exec "$LOG" | grep -F -- '[unlinked: /memfd:evil (deleted)]' | grep -qE 'PATH: /(proc/self|dev)/fd/[0-9]+' || {
        "$L" filter --type process_exec "$LOG" | grep -F unlinked >&2
        fail "the logged memfd exec lacks the unlinked flag and the /memfd:evil (deleted) path"; }
    alert_has writable_dir_exec "binary executed from writable directory: $work/wdx/wd-bad"
    if [ "$shm_exec" -eq 1 ]; then
        alert_has writable_dir_exec "binary executed from writable directory: /dev/shm/wd-shm"
    else
        skip "writable_dir_exec /dev/shm" "/dev/shm is noexec: that path was not exercised"
    fi
    alert_has service_shell "nginx (pid "
    alert_has service_shell "started sh"
    alert_has privilege_change "true runs as root, started by perl running as uid 1000"
    alert_has shell_connect "nc connected to 127.0.0.1:18081"
    alert_has new_listener "nc listens on 127.0.0.1:18080"
    alert_has dns_blocklist "DNS query for blocklisted domain ok.example"
    alert_has dns_conflicting_response "two different DNS responses for conflict.example (A) from 127.0.0.4:53"
    alert_has dns_unlisted_resolver "DNS query for ok.example to 127.0.0.2:53, which is not a configured resolver"
    grep -F "  LOW  dns_resolver_change  " "$work/alerts.txt" \
        | grep -qF "DNS resolvers changed: 127.0.0.1 -> 127.0.0.1 127.0.0.4 (written by perl (pid " \
        || { cat "$work/alerts.txt" >&2; fail "dns_resolver_change: want a low alert for the rewrite by perl (an allowed writer)"; }
    grep -F "  HIGH  dns_resolver_change  " "$work/alerts.txt" \
        | grep -qF "DNS resolvers changed: 127.0.0.1 127.0.0.4 -> 127.0.0.1 127.0.0.2 (written by mv (pid " \
        || { cat "$work/alerts.txt" >&2; fail "dns_resolver_change: want a high alert for the rewrite by mv (not in writers)"; }
    grep -F "  LOW  dns_resolver_change  " "$work/alerts.txt" \
        | grep -qF "DNS resolvers changed: 127.0.0.1 127.0.0.2 -> 127.0.0.1 127.0.0.2 127.0.0.4 (written by perl (pid " \
        || { cat "$work/alerts.txt" >&2; fail "dns_resolver_change: want a low alert naming perl for the file in the directory created after start"; }
    grep -F "  HIGH  dns_resolver_change  " "$work/alerts.txt" \
        | grep -qF "127.0.0.1 127.0.0.2 127.0.0.4 -> 127.0.0.1 127.0.0.2 127.0.0.4 127.0.0.6 (written by mv (pid " \
        || { cat "$work/alerts.txt" >&2; fail "dns_resolver_change: want a high alert naming mv for the file added by the SIGHUP reload"; }
    [ "$(grep -cF "  dns_unlisted_resolver  " "$work/alerts.txt")" -eq 1 ] || {
        cat "$work/alerts.txt" >&2
        fail "dns_unlisted_resolver: want exactly one alert (127.0.0.2 before it was listed; 127.0.0.4 is allowed)"
    }
    grep -qF "DNS resolvers: 127.0.0.1 (from $work/resolv.conf $work/later/resolv.conf)" "$work/summary.txt" \
        || { sed -n '/^Notices$/,/^$/p' "$work/summary.txt" >&2; fail "resolver notice missing"; }
    # The late answer is a second event of its query: no response at the timeout, then NOERROR
    # with the real latency (over 5 s), flagged late, attributed to dig, never unsolicited.
    "$L" filter --type dns_query --domain late.example "$LOG" >"$work/late.txt"
    grep -- '-> NO-RESPONSE' "$work/late.txt" | grep -qvF '[late]' && ! grep -qF '[unsolicited]' "$work/late.txt" \
        && grep -- '-> NOERROR' "$work/late.txt" | grep -E '\(([5-9][0-9]{6}|[0-9]{8,})µs\) \[late\]$' | grep -qF 'COMM: dig' \
        || { cat "$work/late.txt" >&2; fail "late.example: want an unflagged NO-RESPONSE event and a late-flagged NOERROR one (latency > 5 s) attributed to dig, none unsolicited"; }
    ok "DNS security: conflicting responses, an unlisted resolver (once), resolver changes attributed to their writers (allowed: low, not allowed: high; also in a directory created after start and in a file added by SIGHUP), a late answer paired with its query"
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
    kill "$dnsmasq_pid" "$dnsmasq2_pid" "$responder_pid" 2>/dev/null || true

    for f in "$work"/run*.err; do
        if grep -qE '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled' "$f"; then
            cat "$f" >&2
            fail "unexpected error or degraded mode in $(basename "$f")"
        fi
    done
    ok "no error or degraded-mode message in the stderr of runs 1-4"
    # Positive evidence: every segment the runs created carries the append-only flag.
    for f in "$LOG"/eyelidd-*.elog; do
        lsattr "$f" | awk '{print $1}' | grep -q a || { lsattr "$f" >&2; fail "$(basename "$f") is not append-only"; }
    done
    ok "every segment of runs 1-4 is append-only"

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

    # --- Hardware inventory and device monitoring: after the tamper checks, because these runs
    # start the retention that retires the middle segment those checks copy.
    check_hardware
    for f in "$work"/run5.err "$work"/run6.err; do
        if grep -qE '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled|monitoring disabled|monitoring stopped|device rules disabled' "$f"; then
            cat "$f" >&2
            fail "unexpected error or degraded mode in $(basename "$f")"
        fi
    done
    verify_expect "verify after the hardware runs" 0 "result ok" --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$LOG"

    # --- Adopted taps: events recorded while no daemon runs, fork-only processes in the snapshot.
    # A private BPF filesystem instance: these pins never reach the host's /sys/fs/bpf.
    mount -t bpf bpf /sys/fs/bpf || fail "cannot mount a BPF filesystem on /sys/fs/bpf"
    BPF_MOUNTED=1
    start_daemon run7
    grep -qF "pinned the eBPF taps in /sys/fs/bpf/eyelid" "$work/run7.err" || { cat "$work/run7.err" >&2; fail "run7 did not pin its taps"; }
    stop_daemon run7
    # While no daemon runs: sleep execs (its exec waits in the pinned ring buffer); perl forks a
    # child that never execs (only the next run's /proc snapshot can show it).
    sleep 300 &
    down_exec=$!
    perl -e 'my $c = fork() // die "fork: $!"; if ($c) { print "$c\n"; exit 0 } close STDOUT; sleep 300' >"$work/forkonly.pid"
    fork_child="$(cat "$work/forkonly.pid")"
    kill -0 "$fork_child" 2>/dev/null || fail "fork-only child $fork_child is not running"
    start_daemon run8
    grep -qF "adopted the eBPF taps pinned in /sys/fs/bpf/eyelid" "$work/run8.err" || { cat "$work/run8.err" >&2; fail "run8 did not adopt the pinned taps"; }
    stop_daemon run8
    "$L" filter --type process_exec --pid "$down_exec" "$LOG" >"$work/down_exec.txt"
    [ "$(grep -c . "$work/down_exec.txt")" -eq 1 ] && ! grep -qF '[snapshot]' "$work/down_exec.txt" || {
        cat "$work/down_exec.txt" >&2; fail "exec while stopped: want exactly one exec record, from the pinned backlog"; }
    "$L" filter --type process_exec --pid "$fork_child" "$LOG" | grep -qF '[snapshot]' || {
        "$L" filter --type process_exec --pid "$fork_child" "$LOG" >&2; fail "fork-only process $fork_child missing from the adopting run's snapshot"; }
    ok "adopted taps: an exec while stopped is logged once from the backlog; a fork-only process is in the snapshot"
    kill "$down_exec" "$fork_child" 2>/dev/null || true
    "$BIN/eyelid-init" --unload || fail "eyelid-init --unload failed"
    [ ! -e /sys/fs/bpf/eyelid ] || fail "pinned taps left after --unload"
    umount /sys/fs/bpf && BPF_MOUNTED=""
    for f in "$work"/run7.err "$work"/run8.err; do
        if grep -qE '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled' "$f"; then
            cat "$f" >&2
            fail "unexpected error or degraded mode in $(basename "$f")"
        fi
    done
    verify_expect "verify after the adopted-taps runs" 0 "result ok" --key-file "$work/seed1.hex" --key-file "$work/seed2.hex" "$LOG"

    # --- Run 9: the log is gone while no daemon runs (an empty directory stands in for a wiped
    # one; the real segments are append-only). The seal state remembers the highest segment.
    install -d -o tester -g tester -m 0750 "$work/wiped"
    sed "s#^dir = \"$LOG\"\$#dir = \"$work/wiped\"#" "$work/eyelid.toml" >"$work/wiped.toml"
    grep -qF "dir = \"$work/wiped\"" "$work/wiped.toml" || fail "could not point the config at $work/wiped"
    cp "$work/eyelid.toml" "$work/eyelid.toml.keep"
    cp "$work/wiped.toml" "$work/eyelid.toml"
    LOG_KEEP="$LOG" LOG="$work/wiped"
    start_daemon run9
    stop_daemon run9
    LOG="$LOG_KEEP"
    cp "$work/eyelid.toml.keep" "$work/eyelid.toml"
    "$BIN/eyelid-log" alerts --rule log_history_missing "$work/wiped" >"$work/wiped-alerts.txt" 2>&1 || true
    grep -F '"severity":"critical"' "$work/wiped-alerts.txt" \
        | grep -F '"summary":"log history missing while eyelidd was not running"' | grep -qF '"newest_present":"0"' \
        || { cat "$work/wiped-alerts.txt" >&2; fail "run9: no critical log_history_missing alert for the emptied log"; }
    ok "a log emptied while no daemon ran raises a critical log_history_missing alert at the next start"
    chattr -a "$work/wiped"/eyelidd-*.elog

    # --- Run 10: a fake container. An overlay root (minimal lower layer, writable upper layer)
    # entered with chroot from its own cgroup: its /usr/bin/true is not the host's file.
    check_foreign_exec

    # --- Run 11: processes that outlive an upgrade of their binary
    check_stale_binary

    # --- Run 12: the fake container's lower layer is audited; changes to it are image_mismatch
    check_image_mismatch

    echo "PASS: e2e"
}

# ctr_exec PATH ARG: runs PATH ARG as a container runtime would: own cgroup, own mount namespace,
# the overlay pivoted to / and the old root detached, so the file is not reachable from the host root.
ctr_exec() {
    sh -c 'echo $$ >/sys/fs/cgroup/e2e-ctr.scope/cgroup.procs && exec unshare -m --propagation private sh -c '\''
        cd "$1" && mkdir -p .old && pivot_root . .old \
            && exec /usr/bin/perl -e "my \$old = q(/.old); syscall(166, \$old, 2) == 0 or die qq(umount2: \$!\n); exec(@ARGV) or die qq(exec: \$!\n)" "$2" "$3"'\'' _ "$0" "$1" "$2"' \
        "$work/ctr/merged" "$1" "$2"
}

# check_foreign_exec: hash_mismatch judges only the host's own files; a container's own file at a
# manifest path is foreign_exec (image layer) or foreign_exec_dropped (writable layer).
check_foreign_exec() {
    local ctr="$work/ctr" lib f
    mkdir -p "$ctr/lower/usr/bin" "$ctr/upper/usr/bin" "$ctr/work" "$ctr/merged"
    # The container's /usr/bin/true is a copy of sleep (alive long enough for the exe helper to
    # resolve it); perl detaches the old root and execs. Both come with their libraries.
    cp /usr/bin/sleep "$ctr/lower/usr/bin/true"
    cp "$(readlink -f "$(command -v perl)")" "$ctr/lower/usr/bin/perl"
    for lib in $( { ldd /usr/bin/sleep; ldd "$(command -v perl)"; } | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' | sort -u); do
        mkdir -p "$ctr/lower$(dirname "$lib")"
        cp -L "$lib" "$ctr/lower$lib"
    done
    mkdir -p "$ctr/lower/dev" && mknod -m 0666 "$ctr/lower/dev/null" c 1 3
    # Written after the "container" started: lives in the upper layer
    cp /usr/bin/sleep "$ctr/upper/usr/bin/dropped"
    printf 'dropped\n' >>"$ctr/upper/usr/bin/dropped" # its own digest: dedup is per (container, digest)
    modprobe overlay 2>/dev/null || true
    if ! mount -t overlay overlay -o "lowerdir=$ctr/lower,upperdir=$ctr/upper,workdir=$ctr/work" "$ctr/merged" 2>"$work/overlay.err"; then
        # An upper layer on overlayfs (the --no-vm container's /tmp) is refused by the kernel
        skip "fake container" "cannot mount an overlay here: $(head -n1 "$work/overlay.err")"
        return 0
    fi
    mkdir -p /sys/fs/cgroup/e2e-ctr.scope
    # The host's /usr/bin/true is listed with its real digest: the container's own file must not
    # raise hash_mismatch against it. /usr/bin/false is listed wrong as the positive control.
    printf '%s\n%s  /usr/bin/false\n' "$("$BIN/eyelidd" --hash /usr/bin/true)" "$(printf 'ab%.0s' $(seq 1 32))" >"$work/manifest10.b3"
    chmod 0644 "$work/manifest10.b3"
    cp "$work/rules.toml" "$work/rules.toml.keep"
    printf '[hash_mismatch]\nmanifest = "%s"\n[foreign_exec]\n[foreign_exec_dropped]\n' "$work/manifest10.b3" >"$work/rules.toml"
    start_daemon run10
    /usr/bin/false || true
    ctr_exec /usr/bin/true 1 || true
    ctr_exec /usr/bin/dropped 1 || true
    for _ in $(seq 1 40); do
        [ -n "$(mf_alerts foreign_exec_dropped)" ] && [ -n "$(mf_alerts foreign_exec)" ] && [ -n "$(mf_alerts hash_mismatch)" ] && break
        sleep 0.5
    done
    sleep 1
    stop_daemon run10
    cp "$work/rules.toml.keep" "$work/rules.toml"
    umount "$ctr/merged"
    rmdir /sys/fs/cgroup/e2e-ctr.scope 2>/dev/null || true

    mf_alerts foreign_exec '"severity":"medium"' '"path":"/usr/bin/true"' '"cgroup":"e2e-ctr.scope"' | grep -q . \
        || { mf_alerts foreign_exec >&2; fail "container /usr/bin/true: no medium foreign_exec alert"; }
    mf_alerts foreign_exec_dropped '"severity":"high"' '"path":"/usr/bin/dropped"' '"cgroup":"e2e-ctr.scope"' "\"upperdir\":\"$ctr/upper\"" | grep -q . \
        || { mf_alerts foreign_exec_dropped >&2; fail "container /usr/bin/dropped: no high foreign_exec_dropped alert with its upperdir"; }
    if mf_alerts hash_mismatch '"path":"/usr/bin/true"' | grep -q .; then
        mf_alerts hash_mismatch >&2; fail "the container's own /usr/bin/true raised hash_mismatch"
    fi
    mf_alerts hash_mismatch '"path":"/usr/bin/false"' | grep -q . \
        || { mf_alerts hash_mismatch >&2; fail "control: the host's /usr/bin/false with a wrong manifest digest raised no hash_mismatch"; }
    "$L" summary "$LOG" | grep -qF 'container e2e-ctr.scope: executables not covered by a manifest' \
        || fail "no containers notice for e2e-ctr.scope"
    for f in foreign_exec foreign_exec_dropped; do
        if mf_alerts "$f" '/usr/bin/false' | grep -q .; then mf_alerts "$f" >&2; fail "the host's own /usr/bin/false raised $f"; fi
    done
    ok "fake container: own /usr/bin/true is foreign_exec (medium), an upper-layer binary foreign_exec_dropped (high), neither hash_mismatch; the host's file still is; one containers notice"
}

# ctr_mount: mounts the fake container's overlay (see check_foreign_exec) at $work/ctr/merged.
ctr_mount() {
    local ctr="$work/ctr"
    mount -t overlay overlay -o "lowerdir=$ctr/lower,upperdir=$ctr/upper,workdir=$ctr/work" "$ctr/merged" 2>"$work/overlay.err"
}

# ia_alerts SINCE RULE [FRAGMENT...]: like mf_alerts, for alerts at or after SINCE (epoch seconds).
ia_alerts() {
    local out since="$1" frag
    out="$("$BIN/eyelid-log" alerts --rule "$2" --since "$since" "$LOG" 2>/dev/null || true)"
    shift 2
    for frag in "$@"; do out="$(grep -F -- "$frag" <<<"$out" || true)"; done
    [ -z "$out" ] || printf '%s\n' "$out"
}

# check_image_mismatch: `eyelidd manifest image` audits the fake container's lower layer. Executing
# the audited files raises nothing (no foreign_exec, no containers notice). After the layer changes
# (a file's content, a new executable) each exec is a critical image_mismatch instead of foreign_exec.
# `--prune` drops the manifest of a layer directory that was deleted.
check_image_mismatch() {
    local ctr="$work/ctr" images="$work/images12" lower layer12 digest t1 t2 f
    lower="$(readlink -f "$ctr/lower")"
    layer12="$work/layer12"
    if [ ! -e "$ctr/lower/usr/bin/true" ]; then
        skip "image_mismatch" "no fake container layer (run 10 did not set it up)"
        return 0
    fi
    if ! ctr_mount; then
        skip "image_mismatch" "cannot mount an overlay here: $(head -n1 "$work/overlay.err")"
        return 0
    fi
    umount "$ctr/merged"
    # Run 10 left the container's true a plain copy of sleep: give it a digest of its own, so the
    # control below cannot match the host's sleep. Run 10 also removed the container's cgroup.
    printf 'run12\n' >>"$ctr/lower/usr/bin/true"
    mkdir -p /sys/fs/cgroup/e2e-ctr.scope
    # The CLI reads the images directory from the rules file named by the default config
    [ ! -e /etc/eyelid/eyelid.toml ] || fail "/etc/eyelid/eyelid.toml exists; the stage would overwrite it"
    mkdir -p /etc/eyelid
    printf '[telemetry]\nrules = "%s"\n' "$work/rules.toml" >/etc/eyelid/eyelid.toml
    chmod 0644 /etc/eyelid/eyelid.toml
    cp "$work/rules.toml" "$work/rules.toml.keep"
    printf '[image_mismatch]\nimage_manifests = "%s"\n[foreign_exec]\n' "$images" >"$work/rules.toml"
    install -d -o root -g root -m 0755 "$images"

    "$BIN/eyelidd" manifest image --layers "$ctr/lower" --name e2e/ctr --no-reload >"$work/image12.out" 2>"$work/image12.err" \
        || { cat "$work/image12.err" >&2; fail "eyelidd manifest image --layers failed"; }
    grep -qE "^layer $lower: [1-9][0-9]* executables -> $images/[0-9a-f]{16}\\.b3\$" "$work/image12.out" \
        || { cat "$work/image12.out" >&2; fail "manifest image printed no per-layer line for $lower"; }
    f="$(sed -n 's/.* -> //p' "$work/image12.out" | head -n1)"
    assert_file "$images" "root:root 755"
    assert_file "$f" "root:root 644"
    grep -qxF "#@ layer $lower" "$f" && grep -qxF '#@ image e2e/ctr' "$f" || { cat "$f" >&2; fail "layer manifest lacks its layer or image annotation"; }
    grep -qE '^[0-9a-f]{64}  /usr/bin/true$' "$f" || fail "layer manifest lacks /usr/bin/true"
    e2e_reject "a second audit of the layer is refused without --force" "use --force to replace it" \
        "$BIN/eyelidd" manifest image --layers "$ctr/lower"

    # Unchanged layer: the container's executables raise nothing
    digest="$("$BIN/eyelidd" --hash "$ctr/lower/usr/bin/true" | cut -c1-16)"
    ctr_mount
    sleep 1
    t1=$(date +%s)
    start_daemon run12a
    ctr_exec /usr/bin/true 1 || fail "the audited container /usr/bin/true did not run"
    for _ in $(seq 1 40); do
        [ -n "$("$BIN/eyelid-log" filter --type process_exec --since "$t1" --exe-hash "$digest" --limit 1 "$LOG" 2>/dev/null)" ] && break
        sleep 0.5
    done
    sleep 1
    stop_daemon run12a
    umount "$ctr/merged"
    [ -n "$("$BIN/eyelid-log" filter --type process_exec --since "$t1" --exe-hash "$digest" --limit 1 "$LOG" 2>/dev/null)" ] \
        || fail "control: the daemon never saw the container's /usr/bin/true exec"
    for f in foreign_exec image_mismatch; do
        if [ -n "$(ia_alerts "$t1" "$f" '/usr/bin/true')" ]; then ia_alerts "$t1" "$f" >&2; fail "the audited container /usr/bin/true raised $f"; fi
    done
    if "$BIN/eyelid-log" alerts --kind notice --since "$t1" "$LOG" 2>/dev/null | grep -qF 'container e2e-ctr.scope'; then
        fail "an audited container exec raised a containers notice"
    fi
    ok "audited layer: the container's /usr/bin/true raises no foreign_exec, image_mismatch or containers notice"

    # The layer changes: new content for a listed file, and an executable the manifest does not list
    printf 'tampered\n' >>"$ctr/lower/usr/bin/true"
    cp /usr/bin/sleep "$ctr/lower/usr/bin/extra"
    printf 'extra\n' >>"$ctr/lower/usr/bin/extra"
    ctr_mount
    sleep 1
    t2=$(date +%s)
    start_daemon run12b
    ctr_exec /usr/bin/true 1 || fail "the changed container /usr/bin/true did not run"
    ctr_exec /usr/bin/extra 1 || fail "the container's unlisted /usr/bin/extra did not run"
    for _ in $(seq 1 40); do
        [ "$(ia_alerts "$t2" image_mismatch | grep -c .)" -ge 2 ] && break
        sleep 0.5
    done
    sleep 1
    stop_daemon run12b
    umount "$ctr/merged"
    rmdir /sys/fs/cgroup/e2e-ctr.scope 2>/dev/null || true

    ia_alerts "$t2" image_mismatch '"severity":"critical"' '"path":"/usr/bin/true"' "\"layer\":\"$lower\"" '"image":"e2e/ctr"' \
        '"expected":"' '"cgroup":"e2e-ctr.scope"' "does not match the audited layer $lower" | grep -q . \
        || { ia_alerts "$t2" image_mismatch >&2; fail "changed container /usr/bin/true: no critical 'does not match' image_mismatch alert"; }
    ia_alerts "$t2" image_mismatch '"severity":"critical"' '"path":"/usr/bin/extra"' "is not in the audited layer $lower" | grep -q . \
        || { ia_alerts "$t2" image_mismatch >&2; fail "unlisted container /usr/bin/extra: no critical 'is not in' image_mismatch alert"; }
    if ia_alerts "$t2" image_mismatch '"path":"/usr/bin/extra"' '"expected":"' | grep -q .; then
        fail "the unlisted /usr/bin/extra alert names an expected digest"
    fi
    [ "$(ia_alerts "$t2" image_mismatch | grep -c .)" -eq 2 ] \
        || { ia_alerts "$t2" image_mismatch >&2; fail "expected exactly two image_mismatch alerts (perl and the libraries are unchanged)"; }
    if [ -n "$(ia_alerts "$t2" foreign_exec)" ]; then ia_alerts "$t2" foreign_exec >&2; fail "an audited layer's exec raised foreign_exec besides image_mismatch"; fi
    ok "changed layer: a modified /usr/bin/true is image_mismatch 'does not match', a new /usr/bin/extra 'is not in' (both critical, no foreign_exec)"

    # --prune: a layer directory that was deleted loses its manifest; other manifests stay
    mkdir -p "$layer12/bin"
    cp /usr/bin/sleep "$layer12/bin/sleep"
    "$BIN/eyelidd" manifest image --layers "$layer12" --no-reload >"$work/image12b.out" 2>&1 \
        || { cat "$work/image12b.out" >&2; fail "eyelidd manifest image --layers on the scratch layer failed"; }
    f="$(sed -n 's/.* -> //p' "$work/image12b.out" | head -n1)"
    [ -f "$f" ] || fail "no manifest written for the scratch layer"
    rm -rf "$layer12"
    "$BIN/eyelidd" manifest image --prune --no-reload >"$work/image12c.out" 2>&1 \
        || { cat "$work/image12c.out" >&2; fail "eyelidd manifest image --prune failed"; }
    [ ! -e "$f" ] || fail "--prune left the manifest of a deleted layer"
    grep -qF "removed $f" "$work/image12c.out" || { cat "$work/image12c.out" >&2; fail "--prune did not print the removed manifest"; }
    [ "$(grep -c '^removed ' "$work/image12c.out")" -eq 1 ] || fail "--prune removed more than the deleted layer's manifest"
    [ -f "$images/$(basename "$(sed -n 's/.* -> //p' "$work/image12.out" | head -n1)")" ] || fail "--prune removed the manifest of a layer that still exists"
    ok "manifest image --prune removes only the manifest of the deleted layer directory"

    cp "$work/rules.toml.keep" "$work/rules.toml"
    rm -f /etc/eyelid/eyelid.toml
}

# check_stale_binary: a deleted binary whose digest the manifest (or its .prev) lists for the
# original path is a low stale_binary, not fileless_exec; one the manifest does not list stays
# a critical fileless_exec. The processes predate the daemon, so the boot snapshot sees them.
check_stale_binary() {
    local dir="$work/stale" name digest pid_current pid_previous pid_unlisted
    mkdir -p "$dir"
    for name in current previous unlisted; do cp /usr/bin/sleep "$dir/$name"; done
    digest="$("$BIN/eyelidd" --hash /usr/bin/sleep | cut -d' ' -f1)"
    printf '%s  %s/current\n' "$digest" "$dir" >"$work/manifest11.b3"
    printf '%s  %s/previous\n' "$digest" "$dir" >"$work/manifest11.b3.prev"
    chmod 0644 "$work/manifest11.b3" "$work/manifest11.b3.prev"
    "$dir/current" 60 & pid_current=$!
    "$dir/previous" 60 & pid_previous=$!
    "$dir/unlisted" 60 & pid_unlisted=$!
    sleep 1
    # An upgrade replaces the files; the processes keep running the old ones
    for name in current previous unlisted; do rm "$dir/$name"; done
    cp /usr/bin/sleep "$dir/current"
    printf 'upgraded\n' >>"$dir/current"
    cp "$work/rules.toml" "$work/rules.toml.keep"
    printf '[hash_mismatch]\nmanifest = "%s"\n[stale_binary]\n[fileless_exec]\n' "$work/manifest11.b3" >"$work/rules.toml"
    start_daemon run11
    for _ in $(seq 1 40); do
        [ -n "$(mf_alerts stale_binary "\"path\":\"$dir/previous\"")" ] \
            && [ -n "$(mf_alerts fileless_exec "$dir/unlisted")" ] && break
        sleep 0.5
    done
    sleep 1
    stop_daemon run11
    cp "$work/rules.toml.keep" "$work/rules.toml"
    kill "$pid_current" "$pid_previous" "$pid_unlisted" 2>/dev/null || true
    wait "$pid_current" "$pid_previous" "$pid_unlisted" 2>/dev/null || true

    mf_alerts stale_binary '"severity":"low"' "\"path\":\"$dir/current\"" '"matched":"current"' | grep -q . \
        || { mf_alerts stale_binary >&2; fail "replaced $dir/current: no low stale_binary alert with matched=current"; }
    mf_alerts stale_binary '"severity":"low"' "\"path\":\"$dir/previous\"" '"matched":"previous"' | grep -q . \
        || { mf_alerts stale_binary >&2; fail "replaced $dir/previous: no low stale_binary alert with matched=previous"; }
    if mf_alerts stale_binary "$dir/unlisted" | grep -q .; then
        mf_alerts stale_binary >&2; fail "$dir/unlisted, not in the manifest, raised stale_binary"
    fi
    if mf_alerts fileless_exec "$dir/current" | grep -q . || mf_alerts fileless_exec "$dir/previous" | grep -q .; then
        mf_alerts fileless_exec >&2; fail "a replaced manifest-listed binary raised fileless_exec"
    fi
    mf_alerts fileless_exec '"severity":"critical"' "$dir/unlisted (deleted)" | grep -q . \
        || { mf_alerts fileless_exec >&2; fail "control: deleted $dir/unlisted raised no critical fileless_exec"; }
    ok "processes running a replaced binary: stale_binary (low) when the manifest or its .prev lists the digest, fileless_exec (critical) for an unlisted one"
}

# --- install: scripts/install.sh and scripts/uninstall.sh under OpenRC ---------------------

# The stage installs the build it made itself (/src is read-only and owned by the host user)
INSTALL=/usr/local/sbin/e2e-install
case "$STAGE" in
    install|systemd)
        printf '#!/bin/sh\nexec /src/scripts/install.sh --no-build "$@"\n' >"$INSTALL"
        chmod 0755 "$INSTALL"
        ;;
esac
UNINSTALL=/src/scripts/uninstall.sh

# fd_targets PID...: what each open descriptor of the PIDs points to. Descriptors that close
# while being listed are skipped (the daemon opens short-lived files, e.g. /proc/<pid>/comm).
fd_targets() {
    local p fd
    for p in "$@"; do
        for fd in /proc/"$p"/fd/*; do readlink "$fd" 2>/dev/null || true; done
    done
}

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
MAN_PAGES="man8/eyelidd.8 man1/eyelid-log.1 man1/eyelid-notify.1 man1/eyelid-top.1"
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
    # The shipped template already lists the notify-file adapter.
    adapters=3
    if [ "$STAGE" = systemd ]; then
        # The tap pids are host pids and the exe helper resolves them in /proc of its own pid
        # namespace, so no exec can be hashed in the booted container (systemd must be PID 1, which
        # rules out --pid=host): the alert comes from the log tamper tap, severity high.
        printf '#!/bin/sh\ncat >> %s/high\n' "$hookdir" >"$hook-high"
        chmod 0755 "$hook-high"
        printf '\n[adapter.high]\ncommand = "%s"\nmin_severity = "high"\n' "$hook-high" >>/etc/eyelid/notify.toml
        adapters=4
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

    # The shipped notify-file adapter wrote the same object to the alert file viewers can read.
    for _ in $(seq 1 50); do grep -qxF "$(cat "$work/alert.json")" /var/log/eyelid-notify/alerts.jsonl 2>/dev/null && break; sleep 0.1; done
    grep -qxF "$(cat "$work/alert.json")" /var/log/eyelid-notify/alerts.jsonl \
        || { tail -n 5 /var/log/eyelid-notify/alerts.jsonl >&2 2>/dev/null || true; fail "notify-file did not write the notification to /var/log/eyelid-notify/alerts.jsonl"; }
    assert_file /var/log/eyelid-notify/alerts.jsonl "eyelid-notify:eyelid 640"
    runuser -u tester -- grep -qF '"type":' /var/log/eyelid-notify/alerts.jsonl || fail "a viewer in group eyelid cannot read alerts.jsonl"

    # Everything the adapters received and the alert file holds is notification JSON v1 and traces back to the log.
    local f
    for f in "$hookdir/out" "$hookdir/pager" "$hookdir/high" /var/log/eyelid-notify/alerts.jsonl; do
        [ -s "$f" ] || continue
        top_json_ok "$f" "$LOG" || fail "$f holds lines that are not notification JSON v1 objects"
    done
    local vj="$BIN/eyelid-log" rc=0 hv="$work/hook-vj" line
    "$vj" verify-json --json /var/log/eyelid-notify/alerts.jsonl --key-file "$work/seed.hex" "$LOG" >"$hv.out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ] || ! grep -q ' result ok ' "$hv.out" || ! grep -qE '^line [0-9]+: verified \(seal (valid|not yet covered)\)' "$hv.out"; then
        cat "$hv.out" >&2; fail "verify-json did not verify alerts.jsonl against the log (exit $rc)"
    fi
    line="$(cat "$work/alert.json")"
    printf '%s\n' "$line" >"$hv.good"
    "$vj" verify-json --json "$hv.good" --key-file "$work/seed.hex" "$LOG" >"$hv.out" 2>&1 || rc=$?
    [ "$rc" -eq 0 ] && grep -q '^line 1: verified' "$hv.out" || { cat "$hv.out" >&2; fail "verify-json did not verify the hook notification line"; }
    # An edited summary is a mismatch, a forged link names no frame.
    perl -pe 's/"summary":"/"summary":"edited: /' "$hv.good" >"$hv.edited"
    cmp -s "$hv.good" "$hv.edited" && fail "the test did not alter the summary"
    rc=0
    "$vj" verify-json --json "$hv.edited" --key-file "$work/seed.hex" "$LOG" >"$hv.out" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] && grep -q '^line 1: MISMATCH summary' "$hv.out" || { cat "$hv.out" >&2; fail "verify-json exited $rc on an edited summary, want 1 with MISMATCH summary"; }
    perl -pe 's/"link":"[0-9a-f]{32}"/"link":"'"$(printf 'ab%.0s' $(seq 1 16))"'"/' "$hv.good" >"$hv.forged"
    cmp -s "$hv.good" "$hv.forged" && fail "the test did not alter the link"
    rc=0
    "$vj" verify-json --json "$hv.forged" --key-file "$work/seed.hex" "$LOG" >"$hv.out" 2>&1 || rc=$?
    [ "$rc" -eq 1 ] && grep -q '^line 1: not found' "$hv.out" || { cat "$hv.out" >&2; fail "verify-json exited $rc on a forged link, want 1 with not found"; }
    ok "notification JSON v1: adapter outputs and alerts.jsonl are strict v1 objects; verify-json verifies them against the log, rejects an edited summary (MISMATCH summary) and a forged link (not found)"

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

# --- Audited manifest refresh -------------------------------------------------------------
MF=/etc/eyelid/manifest.b3
EYELIDD=/usr/local/bin/eyelidd
MF_HOOKDIR=/run/eyelid-manifest-test
MF_HOOK=/usr/local/libexec/eyelid-manifest-test-hook
MF_COPY=/usr/local/bin/eyelid-e2e-copy

# mf_fps: the fingerprints of every manifest notice in the log, oldest first.
mf_fps() {
    { "$BIN/eyelid-log" summary "$LOG" 2>/dev/null | grep -oE "manifest $MF: [0-9]+ entries, fingerprint [0-9a-f]{16}" || true; } | awk '{print $NF}'
}
# mf_fp_of_file: first 16 hex of the BLAKE3 of the manifest, as the daemon's notice prints it.
mf_fp_of_file() { "$EYELIDD" --hash "$MF" | cut -c1-16; }
# mf_wait_fp LABEL: waits until the newest notice carries the fingerprint of the manifest on disk.
mf_wait_fp() {
    local want last=""
    want="$(mf_fp_of_file)"
    for _ in $(seq 1 60); do
        last="$(mf_fps | tail -n 1)"
        [ "$last" != "$want" ] || return 0
        sleep 0.5
    done
    "$BIN/eyelid-log" summary "$LOG" | sed -n '/^Notices/,/^Reloads/p' >&2 || true
    fail "$1: newest manifest notice fingerprint '$last' != manifest fingerprint $want"
}
# mf_wait_alert LABEL SEVERITY SUMMARY [JSON-FRAGMENT...]: waits until the log summary lists the
# manifest_change alert and the notify adapter received it with every JSON fragment.
mf_wait_alert() {
    local label="$1" sev="$2" summary="$3" cand frag in_log=0
    shift 3
    for _ in $(seq 1 60); do
        "$BIN/eyelid-log" summary "$LOG" >"$work/mf-summary.txt" 2>&1 || true
        if grep -qF "  ${sev^^}  manifest_change  $summary" "$work/mf-summary.txt"; then
            in_log=1
            cand="$(grep -F '"rule":"manifest_change"' "$MF_HOOKDIR/out" 2>/dev/null | grep -F "\"severity\":\"${sev,,}\"" | grep -F "\"summary\":\"$summary\"" || true)"
            for frag in "$@"; do cand="$(grep -F -- "$frag" <<<"$cand" || true)"; done
            [ -z "$cand" ] || return 0
        fi
        sleep 0.5
    done
    sed -n '/^Alerts/,/^Snapshot execs/p' "$work/mf-summary.txt" >&2 || true
    cat "$MF_HOOKDIR/out" >&2 2>/dev/null || true
    fail "$label: no $sev manifest_change alert '$summary' (in log: $in_log; adapter fragments: $*)"
}
# mf_wait_reload N: waits until the log holds more than N reload markers.
mf_wait_reload() {
    for _ in $(seq 1 60); do
        [ "$(reload_markers)" -le "$1" ] || return 0
        sleep 0.5
    done
    fail "$2: the service was not reloaded"
}
# mf_sed_digest PATH: replaces the manifest digest of PATH with a wrong one, as a hand edit.
mf_sed_digest() { # PATH [HEXCHAR]: the digest becomes 64 times HEXCHAR (default b)
    local c="${2:-b}"
    sed -i -E "s#^[0-9a-f]{64}  $1\$#$(printf "$c%.0s" $(seq 1 64))  $1#" "$MF"
    grep -qE "^$c{64}  $1\$" "$MF" || fail "could not corrupt the manifest line of $1"
}
# mf_count_alerts TEXT: how many alerts in the log summary carry TEXT.
mf_count_alerts() { { "$BIN/eyelid-log" summary "$LOG" 2>/dev/null | grep -cF "$1" || true; }; }
# mf_alerts RULE [FRAGMENT...]: the RULE alerts of the log as JSON lines, filtered by every fragment.
mf_alerts() {
    local out frag
    out="$("$BIN/eyelid-log" alerts --rule "$1" "$LOG" 2>/dev/null || true)"
    shift
    for frag in "$@"; do out="$(grep -F -- "$frag" <<<"$out" || true)"; done
    [ -z "$out" ] || printf '%s\n' "$out"
}

# check_self_refresh: a re-install whose kept manifest lists other digests for eyelid's own binaries
# (an upgrade) refreshes them with basis install:eyelid-<version>: one medium manifest_change per
# binary, no critical one, and no hash_mismatch for the new binaries.
check_self_refresh() {
    local ver p crit0 hm0
    ver="$("$BIN/eyelidd" --version | awk '{ print $NF }')"
    # Simulate the previous build's entries; the reload makes the edited manifest the logged one.
    mf_sed_digest /usr/local/bin/eyelidd c
    mf_sed_digest /usr/local/bin/eyelid-log c
    svc_do reload eyelidd >/dev/null || fail "reload after the self-entry edit failed"
    mf_wait_fp "notice after the self-entry edit"
    for _ in $(seq 1 60); do
        [ -z "$(mf_alerts manifest_change '"severity":"critical"' '"path":"/usr/local/bin/eyelid-log"')" ] || break
        sleep 0.5
    done
    [ -n "$(mf_alerts manifest_change '"severity":"critical"' '"path":"/usr/local/bin/eyelid-log"')" ] \
        || fail "the hand edit of the self entries raised no critical manifest_change"
    # mf_wait_fp ran /usr/local/bin/eyelidd against the edited entry; let that hash_mismatch land first
    sleep 2
    crit0="$(mf_alerts manifest_change '"severity":"critical"' | wc -l)"
    hm0="$(mf_alerts hash_mismatch '/usr/local/bin/eyelid' | wc -l)"

    run_script install-again 0 "$INSTALL" "$@"
    for p in /usr/local/bin/eyelidd /usr/local/bin/eyelid-log; do
        grep -qE "^refreshed $p .*\\(install:eyelid-$ver\\)" "$work/install-again.log" \
            || { cat "$work/install-again.log" >&2; fail "re-install did not refresh $p with basis install:eyelid-$ver"; }
        grep -B1 -E "^[0-9a-f]{64}  $p\$" "$MF" | head -n 1 | grep -qE " basis=install:eyelid-$ver reason=" \
            || { grep -B2 -F "$p" "$MF" >&2; fail "no basis=install:eyelid-$ver annotation before $p"; }
    done
    wait_service reinstall
    for p in /usr/local/bin/eyelidd /usr/local/bin/eyelid-log; do
        for _ in $(seq 1 60); do
            [ -z "$(mf_alerts manifest_change '"severity":"medium"' "\"path\":\"$p\"" "\"basis\":\"install:eyelid-$ver\"" '"reverified":"ok"')" ] || break
            sleep 0.5
        done
        [ -n "$(mf_alerts manifest_change '"severity":"medium"' "\"path\":\"$p\"" "\"basis\":\"install:eyelid-$ver\"" '"reverified":"ok"')" ] \
            || { mf_alerts manifest_change >&2; fail "no medium manifest_change (basis install:eyelid-$ver, reverified ok) for $p"; }
    done
    /usr/local/bin/eyelid-log --version >/dev/null
    sleep 2
    [ "$(mf_alerts manifest_change '"severity":"critical"' | wc -l)" -eq "$crit0" ] \
        || { mf_alerts manifest_change '"severity":"critical"' >&2; fail "the upgrade raised a critical manifest_change"; }
    [ "$(mf_alerts hash_mismatch '/usr/local/bin/eyelid' | wc -l)" -eq "$hm0" ] \
        || { mf_alerts hash_mismatch >&2; fail "an eyelid binary raised hash_mismatch after the upgrade"; }
    ok "upgrade: eyelid's own manifest entries refreshed (basis install:eyelid-$ver), one medium manifest_change per binary, no critical alert, no hash_mismatch"
}

# check_default_config ARGS...: install.sh --default-config replaces the configs with the shipped ones,
# keeps each previous file as <file>.<timestamp>; the originals are put back afterwards.
check_default_config() {
    local f files="/etc/eyelid/eyelid.toml /etc/eyelid/rules.toml /etc/eyelid/notify.toml" kept
    [ "$STAGE" = systemd ] || files="$files /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify"
    for f in $files; do
        printf '# e2e marker\n' >>"$f"
        cp -p "$f" "$work/default-config.$(basename "$f")"
    done
    run_script install-default 0 "$INSTALL" --default-config "$@"
    for f in $files; do
        case "$f" in
            /etc/conf.d/eyelidd) cmp -s "$f" /src/init/openrc/eyelidd.confd ;;
            /etc/conf.d/eyelid-notify) cmp -s "$f" /src/init/openrc/eyelid-notify.confd ;;
            *) cmp -s "$f" "/src/init/$(basename "$f")" ;;
        esac || fail "--default-config did not install the shipped $f"
        kept="$(ls "$f".2*Z 2>/dev/null | tail -n 1 || true)"
        [ -n "$kept" ] && cmp -s "$kept" "$work/default-config.$(basename "$f")" \
            || fail "--default-config did not keep the previous $f"
        grep -qF "previous file kept as $kept" "$work/install-default.log" || fail "--default-config did not report $kept"
        [ "$(stat -c '%U:%G %a' "$kept")" = "$(stat -c '%U:%G %a' "$work/default-config.$(basename "$f")")" ] \
            || fail "$kept lost the owner or mode of $f"
    done
    assert_file /etc/eyelid/notify.toml "root:eyelid 640"
    wait_service default-config
    # Put the stage's configs back
    for f in $files; do
        mv -f "$(ls "$f".2*Z | tail -n 1)" "$f"
        sed -i '/^# e2e marker$/d' "$f"
    done
    svc_do restart eyelidd >/dev/null
    wait_service default-config-restored
    svc_do restart eyelid-notify >/dev/null
    wait_notify default-config-restored
    ok "--default-config installs the shipped configs and keeps the previous ones (owner and mode) as <file>.<timestamp>"
}

# Hook, apt drop-in (both inits) and, under OpenRC, the portage bashrc block after an install.
assert_manifest_packaging() {
    assert_file /usr/local/libexec/eyelid/manifest-refresh "root:root 755"
    cmp -s /usr/local/libexec/eyelid/manifest-refresh /src/init/hooks/manifest-refresh || fail "manifest-refresh differs from the shipped hook"
    assert_file /etc/apt/apt.conf.d/80eyelid-manifest "root:root 644"
    grep -qF 'DPkg::Post-Invoke' /etc/apt/apt.conf.d/80eyelid-manifest \
        && grep -qF '/usr/local/libexec/eyelid/manifest-refresh dpkg' /etc/apt/apt.conf.d/80eyelid-manifest \
        || { cat /etc/apt/apt.conf.d/80eyelid-manifest >&2; fail "apt drop-in does not call the hook"; }
    apt-config dump >"$work/apt-config.txt" 2>&1 || true
    grep -qF 'manifest-refresh dpkg' "$work/apt-config.txt" || fail "apt does not pick up the post-invoke hook"
}

# check_manifest_refresh: the audited `eyelidd manifest` workflow end to end, against the running
# service, with a notify adapter capturing the alert JSON.
check_manifest_refresh() {
    local m0 fp_a fp_b fp_c hook_copy_line
    cp -p "$MF" "$work/manifest.mf-good"
    cp -p /etc/eyelid/notify.toml "$work/notify.toml.mf-good"
    grep -qE "^[0-9a-f]{64}  /usr/bin/false\$" "$MF" || fail "manifest lacks /usr/bin/false"

    # Adapter that records every notification
    install -d -o eyelid-notify -g eyelid -m 0755 "$MF_HOOKDIR"
    if [ "$STAGE" = systemd ]; then
        install -d /etc/systemd/system/eyelid-notify.service.d
        printf '[Service]\nReadWritePaths=%s\n' "$MF_HOOKDIR" >/etc/systemd/system/eyelid-notify.service.d/manifest-test.conf
        systemctl daemon-reload
    fi
    printf '#!/bin/sh\ncat >> %s/out\n' "$MF_HOOKDIR" >"$MF_HOOK"
    chmod 0755 "$MF_HOOK"
    printf '\n[adapter.manifest]\ncommand = "%s"\n' "$MF_HOOK" >>/etc/eyelid/notify.toml
    svc_do restart eyelid-notify >/dev/null
    wait_notify manifest-adapter
    svc_up || fail "service is down before the manifest checks"

    # 9a. a notice with the fingerprint of the manifest was written at start / the last reload
    mf_wait_fp "notice at start"
    fp_a="$(mf_fps | tail -n 1)"
    [ -n "$fp_a" ] || fail "no manifest fingerprint notice in the log"

    # 1. Hand edit raises a critical alert without a basis
    m0="$(reload_markers)"
    mf_sed_digest /usr/bin/true
    svc_do reload eyelidd >/dev/null || fail "reload after the hand edit failed"
    mf_wait_alert hand-edit critical "manifest entry changed: /usr/bin/true" '"path":"/usr/bin/true"' '"basis":"-"' '"by":"-"'
    mf_wait_fp "notice after hand edit"
    fp_b="$(mf_fps | tail -n 1)"
    [ "$fp_b" != "$fp_a" ] || fail "fingerprint did not change after the hand edit"
    ok "manifest hand edit: critical manifest_change alert (basis '-') and a new fingerprint notice"

    # 2. diff
    run_script mf-diff-bad 1 "$EYELIDD" manifest diff /usr/bin/true
    grep -q '^changed /usr/bin/true ' "$work/mf-diff-bad.log" || { cat "$work/mf-diff-bad.log" >&2; fail "diff did not print 'changed /usr/bin/true'"; }

    # 7. Non-root refresh is refused and writes nothing
    cp -p "$MF" "$work/manifest.edited"
    rm -f "$MF.prev"
    run_script mf-nonroot 1 runuser -u tester -- "$EYELIDD" manifest refresh --reason x /usr/bin/true
    cmp -s "$MF" "$work/manifest.edited" || fail "non-root refresh changed the manifest"
    [ ! -e "$MF.prev" ] || fail "non-root refresh wrote $MF.prev"
    ok "manifest diff exits 1 on a changed entry; a non-root refresh is refused and writes nothing"

    # 3. Verified refresh: dpkg confirms the digest, the service is reloaded by the command itself
    m0="$(reload_markers)"
    run_script mf-refresh 0 "$EYELIDD" manifest refresh --reason "e2e" /usr/bin/true
    grep -qE '^refreshed /usr/bin/true .*\(dpkg:coreutils' "$work/mf-refresh.log" || { cat "$work/mf-refresh.log" >&2; fail "refresh output lacks 'refreshed /usr/bin/true ... (dpkg:coreutils'"; }
    grep -B1 -E "^[0-9a-f]{64}  /usr/bin/true\$" "$MF" | head -n 1 \
        | grep -qE '^#@ changed=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z by=[^ ]+ basis=dpkg:coreutils reason=e2e$' \
        || { grep -B2 -F '/usr/bin/true' "$MF" >&2; fail "no changed=... basis=dpkg:coreutils annotation before /usr/bin/true"; }
    assert_file "$MF" "root:root 644"
    assert_file "$MF.prev" "root:root 644"
    cmp -s "$MF.prev" "$work/manifest.edited" || fail "manifest.b3.prev is not the pre-refresh manifest"
    mf_wait_reload "$m0" refresh
    mf_wait_alert refresh medium "manifest entry changed: /usr/bin/true" '"basis":"dpkg:coreutils"' '"reason":"e2e"' '"path":"/usr/bin/true"'
    mf_wait_fp "notice after refresh"
    fp_c="$(mf_fps | tail -n 1)"
    [ "$fp_c" != "$fp_b" ] || fail "fingerprint did not change after the refresh"
    run_script mf-diff-ok 0 "$EYELIDD" manifest diff /usr/bin/true
    grep -q '^ok /usr/bin/true' "$work/mf-diff-ok.log" || { cat "$work/mf-diff-ok.log" >&2; fail "diff did not print 'ok /usr/bin/true'"; }
    ok "manifest refresh: dpkg-verified, annotated, .prev kept, service reloaded, medium alert with basis and reason, new fingerprint"

    # 4. Unverifiable additions are refused without --force; forced ones raise a critical alert
    cp /usr/bin/true "$MF_COPY"
    chmod 0755 "$MF_COPY"
    cp -p "$MF" "$work/manifest.pre-add"
    run_script mf-add-refused 1 "$EYELIDD" manifest add --reason e2e "$MF_COPY"
    cmp -s "$MF" "$work/manifest.pre-add" || fail "a refused add changed the manifest"
    m0="$(reload_markers)"
    run_script mf-add-force 0 "$EYELIDD" manifest add --force --reason e2e "$MF_COPY"
    grep -q "^added $MF_COPY " "$work/mf-add-force.log" || { cat "$work/mf-add-force.log" >&2; fail "forced add did not print 'added $MF_COPY'"; }
    grep -qE "^[0-9a-f]{64}  $MF_COPY\$" "$MF" || fail "forced add did not list $MF_COPY"
    mf_wait_reload "$m0" add-force
    mf_wait_alert add-force critical "manifest entry added: $MF_COPY" '"basis":"forced"' '"reason":"e2e"'
    ok "manifest add: refused (manifest byte-identical) without --force; --force lists it with a critical alert (basis forced)"

    # 6. The package-manager hook refreshes what dpkg confirms and leaves the rest
    mf_sed_digest /usr/bin/false
    svc_do reload eyelidd >/dev/null || fail "reload after corrupting /usr/bin/false failed"
    mf_wait_alert hook-corrupt critical "manifest entry changed: /usr/bin/false" '"basis":"-"'
    printf 'tampered\n' >>"$MF_COPY"
    hook_copy_line="$(grep -E "^[0-9a-f]{64}  $MF_COPY\$" "$MF")"
    m0="$(reload_markers)"
    run_script mf-hook 0 /usr/local/libexec/eyelid/manifest-refresh dpkg
    grep -B1 -E "^[0-9a-f]{64}  /usr/bin/false\$" "$MF" | head -n 1 \
        | grep -qE '^#@ changed=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z by=[^ ]+ basis=dpkg:coreutils reason=dpkg post-invoke$' \
        || { cat "$work/mf-hook.log" >&2; grep -B2 -F '/usr/bin/false' "$MF" >&2; fail "hook did not refresh /usr/bin/false with a dpkg annotation"; }
    [ "$(grep -E "^[0-9a-f]{64}  $MF_COPY\$" "$MF")" = "$hook_copy_line" ] || fail "hook refreshed an entry the package database cannot verify"
    run_script mf-hook-diff-false 0 "$EYELIDD" manifest diff /usr/bin/false
    run_script mf-hook-diff-copy 1 "$EYELIDD" manifest diff "$MF_COPY"
    mf_wait_reload "$m0" hook
    mf_wait_alert hook medium "manifest entry changed: /usr/bin/false" '"basis":"dpkg:coreutils"' '"reason":"dpkg post-invoke"'
    ok "manifest-refresh dpkg: refreshed the corrupted /usr/bin/false (annotated dpkg:coreutils), left the unverifiable entry, exit 0"

    # 5. Removal leaves a tombstone and raises a high alert
    run_script mf-remove 0 "$EYELIDD" manifest remove --reason e2e "$MF_COPY"
    grep -q "^removed $MF_COPY" "$work/mf-remove.log" || { cat "$work/mf-remove.log" >&2; fail "remove did not print 'removed $MF_COPY'"; }
    grep -qE "^#@ removed path=$MF_COPY changed=[^ ]+ by=[^ ]+ basis=manual reason=e2e\$" "$MF" || { tail -n 3 "$MF" >&2; fail "no tombstone for $MF_COPY"; }
    if grep -qE "^[0-9a-f]{64}  $MF_COPY\$" "$MF"; then fail "remove left the entry listed"; fi
    mf_wait_alert remove high "manifest entry removed: $MF_COPY" '"basis":"manual"' '"reason":"e2e"'
    ok "manifest remove: tombstone written, high alert (basis manual)"

    # Write commands only touch the configured manifest; reasons may not hide text
    cp -p "$MF" "$work/manifest.pre-elsewhere"
    cp -p "$MF" "$work/other.b3"
    cp -p "$work/other.b3" "$work/other.b3.pre"
    mf_sed_digest /usr/bin/true
    cp -p "$MF" "$work/manifest.pre-elsewhere"
    run_script mf-elsewhere-refresh 1 "$EYELIDD" manifest refresh --manifest "$work/other.b3" --reason e2e /usr/bin/true
    run_script mf-elsewhere-add 1 "$EYELIDD" manifest add --force --manifest "$work/other.b3" --reason e2e /usr/bin/true
    cmp -s "$work/other.b3" "$work/other.b3.pre" || fail "a write command changed a manifest other than the configured one"
    cmp -s "$MF" "$work/manifest.pre-elsewhere" || fail "a refused write command changed the configured manifest"
    run_script mf-bidi 2 "$EYELIDD" manifest refresh --reason "$(printf 'e2e \342\200\256gnp.exe')" /usr/bin/true
    grep -qF -- "--reason must not contain control, bidirectional or zero-width characters" "$work/mf-bidi.log" \
        || { cat "$work/mf-bidi.log" >&2; fail "mf-bidi: exit 2 without the reason-rejection message (a generic usage error?)"; }
    cmp -s "$MF" "$work/manifest.pre-elsewhere" || fail "a refused bidi reason changed the manifest"
    cp -p "$work/manifest.mf-good" "$MF"
    ok "manifest write commands refuse --manifest other than the configured file (exit 1, untouched) and a reason with U+202E (exit 2)"

    # Annotation reuse: swapping only the hex digest under a valid annotation is not a verified change
    mf_sed_digest /usr/bin/head
    m0="$(reload_markers)"
    run_script mf-reuse-refresh 0 "$EYELIDD" manifest refresh --reason e2e /usr/bin/head
    mf_wait_reload "$m0" reuse-refresh
    mf_wait_fp "after the verified refresh of head"
    grep -B1 -E "^[0-9a-f]{64}  /usr/bin/head\$" "$MF" | head -n 1 | grep -q 'basis=dpkg:coreutils' || fail "no dpkg annotation before /usr/bin/head"
    mf_sed_digest /usr/bin/head c
    svc_do reload eyelidd >/dev/null || fail "reload after the digest swap failed"
    mf_wait_alert annotation-reuse critical "manifest entry changed: /usr/bin/head" '"new":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"' '"note":"digest changed without a new annotation"'
    cp -p "$work/manifest.mf-good" "$MF"
    svc_do reload eyelidd >/dev/null || fail "reload after restoring the manifest failed"
    mf_wait_fp "after annotation reuse"
    ok "a digest swapped under an existing annotation raises a critical alert with the 'without a new annotation' note"

    # Disable and enable hash_mismatch around a manifest edit
    cp -p /etc/eyelid/rules.toml "$work/rules.toml.mf-good"
    sed -i -E '/^\[hash_mismatch\]/,/^\[/ s/^enabled[[:space:]]*=.*/enabled = false/' /etc/eyelid/rules.toml
    grep -A3 '^\[hash_mismatch\]' /etc/eyelid/rules.toml | grep -qx 'enabled = false' || fail "could not disable hash_mismatch in rules.toml"
    svc_do reload eyelidd >/dev/null || fail "reload with hash_mismatch disabled failed"
    mf_wait_alert disable high "hash_mismatch disabled" "\"path\":\"$MF\""
    mf_sed_digest /usr/bin/cat
    cp -p "$work/rules.toml.mf-good" /etc/eyelid/rules.toml
    svc_do reload eyelidd >/dev/null || fail "reload with hash_mismatch re-enabled failed"
    mf_wait_alert enable critical "manifest entry changed: /usr/bin/cat" '"path":"/usr/bin/cat"' '"basis":"-"' '"note":"digest changed without a new annotation"'
    cp -p "$work/manifest.mf-good" "$MF"
    svc_do reload eyelidd >/dev/null || fail "reload after restoring the manifest failed"
    mf_wait_fp "after re-enable"
    ok "disabling hash_mismatch raises a high alert; re-enabling diffs against the last loaded manifest (critical, unannotated edit)"

    # Restart baseline: a manifest edited while the daemon is stopped is reported at the next start
    local base_alerts fp_old fp_new
    base_alerts="$(mf_count_alerts 'manifest changed while eyelidd was not running')"
    [ "$base_alerts" -eq 0 ] || fail "a restart baseline alert exists before the test"
    fp_old="$(mf_fp_of_file)"
    local nfp; nfp="$(mf_fps | wc -l)"
    svc_do restart eyelidd >/dev/null || fail "restart without a change failed"
    wait_service restart-unchanged
    for _ in $(seq 1 60); do [ "$(mf_fps | wc -l)" -gt "$nfp" ] && break; sleep 0.5; done
    [ "$(mf_fps | wc -l)" -gt "$nfp" ] || fail "no manifest notice after the restart"
    [ "$(mf_count_alerts 'manifest changed while eyelidd was not running')" -eq 0 ] || { "$BIN/eyelid-log" summary "$LOG" >&2; fail "restart without a change raised a baseline alert"; }
    svc_do stop eyelidd >/dev/null || fail "stopping eyelidd failed"
    for _ in $(seq 1 50); do svc_down && break; sleep 0.1; done
    svc_down || fail "eyelidd did not stop"
    mf_sed_digest /usr/bin/ls
    fp_new="$(mf_fp_of_file)"
    [ "$fp_new" != "$fp_old" ] || fail "editing the manifest did not change its fingerprint"
    svc_do start eyelidd >/dev/null || fail "starting eyelidd failed"
    wait_service restart-changed
    mf_wait_alert baseline critical "manifest changed while eyelidd was not running" "\"old\":\"$fp_old\"" "\"new\":\"$fp_new\"" "\"path\":\"$MF\""
    cp -p "$work/manifest.mf-good" "$MF"
    svc_do reload eyelidd >/dev/null || fail "reload after restoring the manifest failed"
    mf_wait_fp "after baseline"
    ok "restart baseline: no alert for an unchanged restart; a manifest edited while stopped raises a critical alert with old and new fingerprint"

    # Restore the pristine manifest and notifier
    rm -f "$MF_COPY" "$MF.prev"
    cp -p "$work/manifest.mf-good" "$MF"
    cp -p "$work/notify.toml.mf-good" /etc/eyelid/notify.toml
    svc_do reload eyelidd >/dev/null || fail "reload after restoring the manifest failed"
    if [ "$STAGE" = systemd ]; then
        rm -rf /etc/systemd/system/eyelid-notify.service.d
        systemctl daemon-reload
        systemctl reset-failed eyelid-notify 2>/dev/null || true
    fi
    svc_do restart eyelid-notify >/dev/null
    wait_notify manifest-adapter-removed
    rm -rf "$MF_HOOKDIR" "$MF_HOOK"
}

# --- Hardware baseline and device monitoring under the service (install and systemd stages) ---

HWB=/etc/eyelid/hardware.toml

# hw_check_fresh: after a fresh install the installer generated the baseline and the service
# monitors devices ($work/viewer.txt is the viewer's summary of the log).
hw_check_fresh() {
    local L="$BIN/eyelid-log" n
    assert_file "$HWB" "root:root 644"
    grep -qF "generated $HWB" "$work/install-fresh.log" || { cat "$work/install-fresh.log" >&2; fail "install.sh did not report generating $HWB"; }
    "$EYELIDD" hardware diff >"$work/hwdiff.out" 2>&1 || { cat "$work/hwdiff.out" >&2; fail "the generated baseline does not parse or differs from the live inventory (eyelidd hardware diff)"; }
    "$EYELIDD" hardware show --baseline >/dev/null || fail "eyelidd hardware show --baseline cannot read the generated baseline"
    grep -q '^#@ .*basis=install' "$HWB" || fail "the generated baseline entries are not annotated basis=install"
    grep -qE "hardware baseline $HWB: [0-9]+ entries, fingerprint [0-9a-f]{16}" "$work/viewer.txt" || { cat "$work/viewer.txt" >&2; fail "service did not log its hardware baseline"; }
    if grep -qE 'monitoring disabled|monitoring stopped|device rules disabled' "$work/viewer.txt"; then cat "$work/viewer.txt" >&2; fail "service reports device monitoring or the device rules disabled"; fi
    "$L" hardware "$LOG" >"$work/hwlog.out" 2>&1 || { cat "$work/hwlog.out" >&2; fail "the service's hardware inventory is incomplete or its digests do not verify"; }
    n="$(grep -c '^== .*(verified)' "$work/hwlog.out" || true)"
    [ "$n" -eq 6 ] || { cat "$work/hwlog.out" >&2; fail "service logged $n verified inventory classes, want 6"; }
    ok "fresh install generated $HWB (root:root 0644, basis install, parses, diff clean); the service logged its baseline and a verified inventory of all six classes"
}

# hw_check_uevent: the service's device thread receives a kernel uevent (a synthetic `bind`
# written to a physical USB device's sysfs uevent file) and logs it: the thread could open its
# uevent socket under the unit's sandbox and the privilege drop.
hw_check_uevent() {
    local L="$BIN/eyelid-log" port devpath n t0
    port=""
    for devpath in /sys/bus/usb/devices/*; do
        case "$(basename "$devpath")" in *:*|usb*) continue ;; esac
        port="$(basename "$devpath")"
        break
    done
    if [ -z "$port" ]; then
        skip "service uevent delivery" "no physical USB device on this host to replay a kernel uevent for"
        return 0
    fi
    devpath="$(readlink -f "/sys/bus/usb/devices/$port")"
    # Only a bind frame for this very device, written after this moment, counts.
    sleep 1
    t0=$(date +%s)
    echo bind >"$devpath/uevent" || { skip "service uevent delivery" "cannot write $devpath/uevent"; return 0; }
    for n in $(seq 1 40); do
        if "$L" filter --type device_event --since "$t0" "$LOG" 2>/dev/null | grep -F "(${devpath#/sys})" | grep -q 'bind usb '; then
            ok "the service logged a kernel uevent (DeviceEvent bind): its device thread opened the uevent socket"
            return 0
        fi
        sleep 0.5
    done
    "$L" summary "$LOG" >&2 || true
    fail "the service logged no DeviceEvent for a kernel uevent within 20s"
}

# hw_check_admin: `eyelidd hardware remove|accept --reason` against the running service: the file
# changes (annotated, .prev kept, root:root 0644), the daemon reloads without restarting and
# logs a medium hardware_baseline_change alert.
hw_check_admin() {
    local procs before n
    before="$(md5 "$HWB")"
    cp -p "$HWB" "$work/hardware.before"
    procs="$(pgrep -x eyelidd | sort | tr '\n' ' ')"
    if "$EYELIDD" hardware remove --no-reload cpu:cpu >/dev/null 2>&1; then fail "eyelidd hardware remove worked without --reason"; fi
    [ "$(md5 "$HWB")" = "$before" ] || fail "a refused hardware remove changed the baseline"

    n="$(mf_count_alerts "MEDIUM  hardware_baseline_change")"
    "$EYELIDD" hardware remove --reason "e2e: retire cpu entry" cpu:cpu >"$work/hwremove.out" 2>&1 || { cat "$work/hwremove.out" >&2; fail "eyelidd hardware remove failed"; }
    [ "$(md5 "$HWB")" != "$before" ] || fail "hardware remove did not change the baseline"
    cmp -s "$HWB.prev" "$work/hardware.before" || fail "hardware remove did not keep the previous baseline as $HWB.prev"
    grep -qF "reason=e2e: retire cpu entry" "$HWB" || { cat "$HWB" >&2; fail "the removal is not annotated with its reason"; }
    assert_file "$HWB" "root:root 644"
    hw_wait_alert "remove" "$n"
    [ "$("$EYELIDD" hardware diff >/dev/null 2>&1; echo $?)" -eq 1 ] || fail "hardware diff does not report the removed cpu entry"

    n="$(mf_count_alerts "MEDIUM  hardware_baseline_change")"
    "$EYELIDD" hardware accept --reason "e2e: accept cpu again" cpu:cpu >"$work/hwaccept.out" 2>&1 || { cat "$work/hwaccept.out" >&2; fail "eyelidd hardware accept failed"; }
    grep -qF "reason=e2e: accept cpu again" "$HWB" || { cat "$HWB" >&2; fail "the acceptance is not annotated with its reason"; }
    assert_file "$HWB" "root:root 644"
    hw_wait_alert "accept" "$n"
    "$EYELIDD" hardware diff >/dev/null 2>&1 || fail "hardware diff differs after accepting the cpu entry again"
    svc_up && [ "$(pgrep -x eyelidd | sort | tr '\n' ' ')" = "$procs" ] || fail "the hardware reload restarted or stopped the service"
    ok "eyelidd hardware remove/accept --reason: annotated, .prev kept, reload (no restart) logs a medium hardware_baseline_change alert; a missing --reason is refused"
}
# hw_wait_alert LABEL COUNT: waits until the log holds more medium hardware_baseline_change alerts than COUNT.
hw_wait_alert() {
    local n
    for n in $(seq 1 60); do
        [ "$(mf_count_alerts "MEDIUM  hardware_baseline_change")" -gt "$2" ] && return 0
        sleep 0.5
    done
    "$BIN/eyelid-log" summary "$LOG" >&2 || true
    fail "hardware $1: no medium hardware_baseline_change alert within 30s of the reload"
}

# The install stage reads a fake kernel command line: install.sh and uninstall.sh look at init= in
# /proc/cmdline, and the host's must not decide the outcome. set_cmdline WORDS... rewrites it.
INIT_BIN=/usr/local/sbin/eyelid-init
set_cmdline() { echo "BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro $*" >"$work/cmdline"; }
fake_cmdline() {
    set_cmdline
    mount --bind "$work/cmdline" /proc/cmdline || fail "cannot bind-mount a fake /proc/cmdline"
    grep -q '^BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro' /proc/cmdline || fail "the fake /proc/cmdline is not visible"
}

# check_early_boot: install.sh --early-boot installs and then keeps updating the loader; install.sh
# warns about an init= naming a loader that is missing and refuses to update without a built one;
# uninstall.sh refuses to remove the loader the running kernel was booted with.
check_early_boot() {
    local bin_before
    set_cmdline "init=$INIT_BIN"
    run_script install-init-missing 0 "$INSTALL"
    grep -qF "has init=$INIT_BIN, which is not installed" "$work/install-init-missing.log" \
        || { cat "$work/install-init-missing.log" >&2; fail "install.sh did not warn about init= naming a missing loader"; }
    assert_gone "$INIT_BIN"
    wait_service init-missing

    set_cmdline
    run_script install-early 0 "$INSTALL" --early-boot
    assert_file "$INIT_BIN" "root:root 755"
    cmp -s "$INIT_BIN" "$BIN/eyelid-init" || fail "--early-boot installed a loader that differs from the build"
    grep -qF "early boot: installed $INIT_BIN; not active yet" "$work/install-early.log" \
        || { cat "$work/install-early.log" >&2; fail "install.sh --early-boot did not say how to activate the loader"; }
    if compgen -G "/usr/local/sbin/.eyelid-init.*" >/dev/null; then fail "install.sh left a temporary loader file"; fi
    wait_service early-boot

    # An installed loader is kept in step with eyelidd on every install, without the option.
    echo stale >"$INIT_BIN"
    set_cmdline "init=$INIT_BIN"
    run_script install-early-update 0 "$INSTALL"
    cmp -s "$INIT_BIN" "$BIN/eyelid-init" || fail "re-install did not update the installed loader"
    grep -qF "early boot: updated $INIT_BIN; the kernel command line runs it" "$work/install-early-update.log" \
        || { cat "$work/install-early-update.log" >&2; fail "re-install did not report the updated loader in use"; }
    wait_service early-update

    # Without a built loader, an install that would leave the installed one stale is refused.
    bin_before="$(stat -c %Y /usr/local/bin/eyelidd)"
    mv "$BIN/eyelid-init" "$work/eyelid-init.built"
    run_script install-no-loader 1 "$INSTALL"
    mv "$work/eyelid-init.built" "$BIN/eyelid-init"
    grep -qF "$INIT_BIN is installed and must match the new eyelidd" "$work/install-no-loader.log" \
        || { cat "$work/install-no-loader.log" >&2; fail "install.sh did not explain the missing loader build"; }
    [ "$(stat -c %Y /usr/local/bin/eyelidd)" = "$bin_before" ] || fail "a refused install replaced the binary"

    # uninstall.sh refuses while the running kernel was booted with the loader, before any change.
    run_script uninstall-init-in-use 1 "$UNINSTALL"
    grep -qF "booted with init=$INIT_BIN; nothing was changed" "$work/uninstall-init-in-use.log" \
        || { cat "$work/uninstall-init-in-use.log" >&2; fail "uninstall.sh did not explain the refusal"; }
    [ -e "$INIT_BIN" ] && [ -e /usr/local/bin/eyelidd ] || fail "a refused uninstall removed files"
    svc_up || fail "a refused uninstall stopped the service"
    set_cmdline
    ok "early boot: --early-boot installs the loader, re-installs keep it in step (and refuse without a build), a missing init= loader is warned about, uninstall refuses while the kernel runs it"
}

cleanup_install() {
    rc-service eyelid-notify stop >/dev/null 2>&1 || true
    rc-service eyelidd stop >/dev/null 2>&1 || true
    pkill -9 -x eyelid-notify 2>/dev/null || true
    pkill -9 -x eyelidd 2>/dev/null || true
    sleep 0.2
    umount /proc/cmdline 2>/dev/null || true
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
        cargo build --release --locked -q -p eyelid-daemon -p eyelid-init -p eyelid-top -p eyelid-log -p eyelid-notify
    BIN=/target/release
    local L="$BIN/eyelid-log"

    work="$(mktemp -d)"
    trap cleanup_install EXIT
    fake_cmdline
    # /var/log itself, so uninstall --purge can remove /var/log/eyelid (a mount point could not be).
    mount_appendable /var/log
    mkdir -p /run/openrc
    touch /run/openrc/softlevel

    # --- Fresh install -----------------------------------------------------------------------
    # /etc/portage exists before the first install: the installer adds its bashrc block there.
    mkdir -p /etc/portage
    run_script install-fresh 0 "$INSTALL" --viewer tester
    assert_manifest_packaging
    [ "$(grep -c '^# BEGIN eyelid manifest refresh$' /etc/portage/bashrc)" -eq 1 ] \
        && [ "$(grep -c '^# END eyelid manifest refresh$' /etc/portage/bashrc)" -eq 1 ] \
        && grep -qF 'manifest-refresh portage "${CATEGORY}/${PF}"' /etc/portage/bashrc \
        && grep -qE '^post_pkg_postinst\(\)' /etc/portage/bashrc || { cat /etc/portage/bashrc >&2; fail "fresh install did not add the portage bashrc block once"; }
    bash -n /etc/portage/bashrc || fail "portage bashrc block is not valid shell"
    cp -p /etc/portage/bashrc "$work/bashrc.block"
    grep -q "setup-keys" "$work/install-fresh.log" || { cat "$work/install-fresh.log" >&2; fail "no setup-keys hint without a seal key"; }
    getent passwd eyelid | grep -q ':/sbin/nologin$' || fail "user eyelid missing or has a login shell"
    id -nG tester | tr ' ' '\n' | grep -qx eyelid || fail "--viewer did not add tester to group eyelid"
    for b in eyelidd eyelid-top eyelid-log eyelid-notify; do assert_file "/usr/local/bin/$b" "root:root 755"; done
    assert_gone "$INIT_BIN"
    if grep -q 'early boot' "$work/install-fresh.log"; then fail "install without --early-boot mentioned the loader"; fi
    assert_file /usr/local/libexec/eyelid/notify-mako "root:root 755"
    cmp -s /usr/local/libexec/eyelid/notify-mako /src/init/adapters/notify-mako || fail "notify-mako differs from the shipped adapter"
    assert_file /usr/local/libexec/eyelid/notify-file "root:root 755"
    cmp -s /usr/local/libexec/eyelid/notify-file /src/init/adapters/notify-file || fail "notify-file differs from the shipped adapter"
    cmp -s /etc/eyelid/notify.toml /src/init/notify.toml || fail "fresh notify.toml differs from the template"
    assert_file /var/log/eyelid-notify "eyelid-notify:eyelid 750"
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
    rc-update show default | grep -qw eyelidd || fail "eyelidd not in the default runlevel"
    wait_service fresh
    assert_file "$LOG" "eyelid:eyelid 750"
    seg="$LOG/$(readlink "$LOG/current.elog")"
    assert_file "$seg" "eyelid:eyelid 640"
    lsattr "$seg" | awk '{print $1}' | grep -q a || fail "service segment is not append-only"
    [ -z "$(pgrep -u root -x eyelidd || true)" ] || fail "an eyelidd process still runs as root"
    runuser -u tester -- "$L" summary "$LOG" >"$work/viewer.txt" 2>&1 || { cat "$work/viewer.txt" >&2; fail "viewer cannot read the log"; }
    runuser -u tester -- /usr/local/bin/eyelid-top --snapshot 120x30 >"$work/viewer-top.txt" 2>&1 \
        || { cat "$work/viewer-top.txt" >&2; fail "viewer cannot render eyelid-top --snapshot"; }
    grep -q '1 Alerts' "$work/viewer-top.txt" && grep -q '6 Events' "$work/viewer-top.txt" \
        || { cat "$work/viewer-top.txt" >&2; fail "viewer's eyelid-top snapshot has no tab bar"; }
    grep -q "log sealing disabled: no seal key" "$work/viewer.txt" || fail "unsealed start not announced in the log"
    ok "fresh install: account, viewer group, files, runlevel, service as eyelid, append-only segment"
    hw_check_fresh

    # --- Sealing, restart and reload under the service ---------------------------------------
    "$L" setup-keys >"$work/seed.out"
    seed_of "$work/seed.out" >"$work/seed.hex"
    sed -i -E 's/^heartbeat_secs[[:space:]]*=.*/heartbeat_secs = 5/' /etc/eyelid/eyelid.toml
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "test could not set heartbeat_secs"
    rc-service eyelidd restart >/dev/null
    wait_service restart
    sleep 7
    m0=$(reload_markers)
    rc-service eyelidd reload >/dev/null || fail "rc-service eyelidd reload failed"
    mf_wait_reload "$m0" reload
    verify_expect "service log verifies with the seed" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "setup-keys, restart, reload: the service seals and the log verifies"

    # --- Detection: hash_mismatch alert reaches the notifier hook ----------------------------
    check_hash_mismatch_hook
    verify_expect "log with alert frames still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "hash_mismatch: exec of a binary with a wrong manifest digest raised an alert, delivered as JSON to the notify.toml adapters by severity and into alerts.jsonl by notify-file; an invalid notify.toml blocks start"

    check_manifest_refresh
    verify_expect "log with manifest_change alerts still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"

    hw_check_uevent
    hw_check_admin
    verify_expect "log with hardware alerts still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"

    # --- Re-install over a running service, as an upgrade ------------------------------------
    hw_md5="$(md5 "$HWB")"
    check_self_refresh
    grep -qF "keeping existing $HWB" "$work/install-again.log" || fail "re-install did not keep the hardware baseline"
    [ "$(md5 "$HWB")" = "$hw_md5" ] || fail "re-install changed the hardware baseline"
    grep -q "keeping existing /etc/eyelid/eyelid.toml" "$work/install-again.log" || fail "re-install did not keep the config"
    grep -qx 'heartbeat_secs = 5' /etc/eyelid/eyelid.toml || fail "re-install changed the kept config"
    if grep -q "setup-keys" "$work/install-again.log"; then fail "setup-keys hint shown although a seal key exists"; fi
    wait_service reinstall
    wait_notify reinstall
    assert_manifest_packaging
    cmp -s /etc/portage/bashrc "$work/bashrc.block" || { cat /etc/portage/bashrc >&2; fail "re-install changed the portage bashrc (block not idempotent)"; }
    ok "re-install keeps configs and restarts the service; the hook files and the portage block are unchanged"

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

    check_default_config

    # --- Early-boot loader -------------------------------------------------------------------
    check_early_boot

    # --- Uninstall keeping state, then install again -----------------------------------------
    run_script uninstall-keep 0 "$UNINSTALL"
    for _ in $(seq 1 50); do svc_down && break; sleep 0.1; done
    svc_down || fail "uninstall left eyelidd running"
    if rc-update show default 2>/dev/null | grep -qw eyelidd; then fail "uninstall left eyelidd in the runlevel"; fi
    for _ in $(seq 1 50); do notify_down && break; sleep 0.1; done
    notify_down || fail "uninstall left eyelid-notify running"
    if rc-update show default 2>/dev/null | grep -qw eyelid-notify; then fail "uninstall left eyelid-notify in the runlevel"; fi
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /etc/init.d/eyelidd "$INIT_BIN"
    assert_gone /usr/local/bin/eyelid-notify /etc/init.d/eyelid-notify /usr/local/libexec/eyelid/notify-mako /usr/local/libexec/eyelid/notify-file
    assert_gone /usr/local/libexec/eyelid/manifest-refresh /etc/apt/apt.conf.d/80eyelid-manifest
    if grep -q 'eyelid manifest refresh' /etc/portage/bashrc; then cat /etc/portage/bashrc >&2; fail "uninstall left the portage bashrc block"; fi
    assert_man_pages_gone
    for p in /etc/eyelid/eyelid.toml /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml "$HWB" /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /var/lib/eyelid/seal.key "$LOG/current.elog" /var/log/eyelid-notify/alerts.jsonl; do
        [ -e "$p" ] || fail "uninstall without --purge removed $p"
    done
    getent passwd eyelid >/dev/null || fail "uninstall without --purge removed user eyelid"
    getent passwd eyelid-notify >/dev/null || fail "uninstall without --purge removed user eyelid-notify"
    verify_expect "kept log verifies after uninstall" 0 "result ok" --key-file "$work/seed.hex" "$LOG"
    # A bashrc that already defines post_pkg_postinst keeps it: no block, the rest untouched.
    printf '# local portage settings\nMAKEOPTS="-j2"\npost_pkg_postinst() {\n    echo local hook\n}\n' >/etc/portage/bashrc
    cp -p /etc/portage/bashrc "$work/bashrc.own"
    run_script install-after-uninstall 0 "$INSTALL"
    wait_service reinstall-after-uninstall
    wait_notify reinstall-after-uninstall
    grep -qF "keeping existing $HWB" "$work/install-after-uninstall.log" || fail "install after uninstall did not keep the hardware baseline"
    [ "$(md5 "$HWB")" = "$hw_md5" ] || fail "uninstall or a later install changed the hardware baseline"
    cmp -s /etc/portage/bashrc "$work/bashrc.own" || { cat /etc/portage/bashrc >&2; fail "install touched a bashrc that defines post_pkg_postinst"; }
    grep -q 'already defines post_pkg_postinst' "$work/install-after-uninstall.log" || { cat "$work/install-after-uninstall.log" >&2; fail "install did not explain the post_pkg_postinst conflict"; }
    assert_manifest_packaging
    ok "uninstall keeps configs, key, log and account and removes hook, apt drop-in and portage block; a later install picks them up and respects a bashrc with its own post_pkg_postinst"

    # A bashrc with a BEGIN marker but no END marker is never rewritten, by install or uninstall
    printf '# local\nMAKEOPTS="-j2"\n# BEGIN eyelid manifest refresh\npost_pkg_postinst() { echo half; }\n' >/etc/portage/bashrc
    cp -p /etc/portage/bashrc "$work/bashrc.unpaired"
    run_script install-unpaired 0 "$INSTALL" --early-boot
    cmp -s /etc/portage/bashrc "$work/bashrc.unpaired" || { cat /etc/portage/bashrc >&2; fail "install rewrote a bashrc with an unpaired BEGIN marker"; }
    grep -q 'unpaired or repeated' "$work/install-unpaired.log" || { cat "$work/install-unpaired.log" >&2; fail "install did not explain the unpaired markers"; }
    wait_service reinstall-unpaired
    wait_notify reinstall-unpaired

    # --- Uninstall --purge -------------------------------------------------------------------
    # --force removes the loader although the running kernel was booted with it.
    [ -e "$INIT_BIN" ] || fail "install --early-boot after an uninstall did not install the loader"
    set_cmdline "init=$INIT_BIN"
    run_script uninstall-purge 0 "$UNINSTALL" --purge --force
    grep -qF -- "--force: removing $INIT_BIN" "$work/uninstall-purge.log" || { cat "$work/uninstall-purge.log" >&2; fail "uninstall --force did not warn about the loader in use"; }
    set_cmdline
    cmp -s /etc/portage/bashrc "$work/bashrc.unpaired" || { cat /etc/portage/bashrc >&2; fail "uninstall rewrote a bashrc with an unpaired BEGIN marker"; }
    assert_gone /usr/local/libexec/eyelid/manifest-refresh /etc/apt/apt.conf.d/80eyelid-manifest
    svc_down || fail "purge left eyelidd running"
    notify_down || fail "purge left eyelid-notify running"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-notify "$INIT_BIN" /etc/init.d/eyelidd /etc/init.d/eyelid-notify /etc/eyelid /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml "$HWB" "$HWB.prev" /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify "$LOG" /var/log/eyelid-notify /var/lib/eyelid /run/eyelidd
    if getent passwd eyelid >/dev/null || getent group eyelid >/dev/null; then fail "purge left user or group eyelid"; fi
    if getent passwd eyelid-notify >/dev/null; then fail "purge left user eyelid-notify"; fi
    ok "uninstall --purge --force removes everything, append-only segments and the loader in use included"

    rm -rf /etc/portage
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
        cargo build --release --locked -q -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify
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
    assert_file /usr/local/libexec/eyelid/notify-file "root:root 755"
    cmp -s /usr/local/libexec/eyelid/notify-file /src/init/adapters/notify-file || fail "notify-file differs from the shipped adapter"
    cmp -s /etc/eyelid/notify.toml /src/init/notify.toml || fail "fresh notify.toml differs from the template"
    assert_file /var/log/eyelid-notify "eyelid-notify:eyelid 750"
    assert_man_pages
    for u in eyelidd eyelid-notify; do
        assert_file "$SD_SYSTEM/$u.service" "root:root 644"
        cmp -s "$SD_SYSTEM/$u.service" "/src/init/systemd/$u.service" || fail "$u.service differs from init/systemd"
    done
    assert_file "$SD_USER/eyelid-notify-desktop.service" "root:root 644"
    cmp -s "$SD_USER/eyelid-notify-desktop.service" /src/init/systemd/eyelid-notify-desktop.service || fail "desktop user unit differs from init/systemd"
    assert_file "$SD_TMPFILES" "root:root 644"
    cmp -s "$SD_TMPFILES" /src/init/systemd/eyelid.tmpfiles || fail "tmpfiles.d entry differs from init/systemd"
    assert_gone /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /etc/init.d/eyelidd /etc/init.d/eyelid-notify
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
    runuser -u tester -- /usr/local/bin/eyelid-top --snapshot 120x30 >"$work/viewer-top.txt" 2>&1 \
        || { cat "$work/viewer-top.txt" >&2; fail "viewer cannot render eyelid-top --snapshot"; }
    grep -q '1 Alerts' "$work/viewer-top.txt" && grep -q '6 Events' "$work/viewer-top.txt" \
        || { cat "$work/viewer-top.txt" >&2; fail "viewer's eyelid-top snapshot has no tab bar"; }
    grep -q "log sealing disabled: no seal key" "$work/viewer.txt" || fail "unsealed start not announced in the log"
    ok "fresh install: account, viewer group, files, units, tmpfiles, enabled, service as eyelid, append-only segment"
    hw_check_fresh
    if journal_of -u eyelidd | grep -qE 'monitoring disabled|monitoring stopped|device rules disabled'; then
        journal_of -u eyelidd >&2; fail "the journal reports device monitoring or the device rules disabled (sandbox blocks the uevent socket?)"
    fi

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
    echo "info: systemd-analyze security output above is informational, not a check"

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
    # Wait (up to 20 s) until the live service has flushed all four kinds of frame.
    for _ in $(seq 1 40); do
        [ -n "$("$L" filter --type process_exec --comm eyelidprobe "$LOG")" ] \
            && [ -n "$("$L" filter --type dns_query --domain ok.example "$LOG")" ] \
            && "$L" filter --type socket_state "$LOG" | grep -q ':18080' \
            && "$L" summary "$LOG" | sed -n '/^Log tamper/,/^$/p' | grep -qE 'pid [0-9]+ perl +[a-z_,]*delete' \
            && break
        sleep 0.5
    done
    [ -n "$("$L" filter --type process_exec --comm eyelidprobe "$LOG")" ] || fail "exec of a probe binary not logged under the sandbox"
    [ -n "$("$L" filter --type dns_query --domain ok.example "$LOG")" ] || fail "DNS exchange not logged under the sandbox"
    "$L" filter --type socket_state "$LOG" | grep -q ':18080' || fail "TCP connection not logged under the sandbox"
    "$L" summary "$LOG" >"$work/summary.txt"
    sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ perl +[a-z_,]*create' || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the creating process under the sandbox"; }
    sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ perl +[a-z_,]*delete' || { sed -n '/Log tamper/,/^$/p' "$work/summary.txt" >&2; fail "tamper tap did not name the deleting process under the sandbox"; }
    # Only the tamper section: alerts use the same "pid N comm" form for any process.
    if sed -n '/^Log tamper/,/^$/p' "$work/summary.txt" | grep -qE 'pid [0-9]+ eyelid'; then fail "daemon or keeper reported as tamperer"; fi
    if journal_of -u eyelidd --since "$restart_mark" | grep -E '^(Error|Daemon runtime error)|without the append-only flag|log sealing disabled|log tap disabled'; then
        fail "unexpected error or degraded mode in the daemon's journal"
    fi
    ok "records, DNS, sockets and named tamper events in the log; no errors or degraded mode in the journal"

    # --- Detection: hash_mismatch alert reaches the notifier hook ----------------------------
    check_hash_mismatch_hook
    verify_expect "log with alert frames still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"
    ok "alert delivered as JSON to the notify.toml adapters by severity and into alerts.jsonl by notify-file; an invalid notify.toml blocks start"

    assert_manifest_packaging
    check_manifest_refresh
    verify_expect "log with manifest_change alerts still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"

    hw_check_uevent
    hw_check_admin
    verify_expect "log with hardware alerts still verifies" 0 "sealed yes" --key-file "$work/seed.hex" "$LOG"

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
    hw_md5="$(md5 "$HWB")"
    check_self_refresh --init systemd
    grep -q "keeping existing /etc/eyelid/eyelid.toml" "$work/install-again.log" || fail "re-install did not keep the config"
    grep -qF "keeping existing $HWB" "$work/install-again.log" || fail "re-install did not keep the hardware baseline"
    [ "$(md5 "$HWB")" = "$hw_md5" ] || fail "re-install changed the hardware baseline"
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

    check_default_config --init systemd

    # --- Uninstall keeping state, then install again -----------------------------------------
    run_script uninstall-keep 0 "$UNINSTALL" --init systemd
    for _ in $(seq 1 50); do svc_down && break; sleep 0.1; done
    svc_down || fail "uninstall left eyelidd running"
    [ "$(systemctl is-enabled eyelidd 2>&1 || true)" != enabled ] || fail "uninstall left eyelidd enabled"
    for _ in $(seq 1 50); do notify_down && break; sleep 0.1; done
    notify_down || fail "uninstall left eyelid-notify running"
    [ "$(systemctl is-enabled eyelid-notify 2>&1 || true)" != enabled ] || fail "uninstall left eyelid-notify enabled"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /usr/local/bin/eyelid-notify /usr/local/libexec/eyelid/notify-mako /usr/local/libexec/eyelid/notify-file
    assert_gone /usr/local/libexec/eyelid/manifest-refresh /etc/apt/apt.conf.d/80eyelid-manifest
    assert_man_pages_gone
    assert_gone "$SD_SYSTEM/eyelidd.service" "$SD_SYSTEM/eyelid-notify.service" /etc/systemd/system/multi-user.target.wants/eyelidd.service /etc/systemd/system/multi-user.target.wants/eyelid-notify.service
    systemctl cat eyelidd >/dev/null 2>&1 && fail "systemd still knows eyelidd.service after uninstall"
    for p in /etc/eyelid/eyelid.toml /etc/eyelid/rules.toml /etc/eyelid/manifest.b3 /etc/eyelid/notify.toml "$HWB" /var/lib/eyelid/seal.key "$LOG/current.elog" /var/log/eyelid-notify/alerts.jsonl "$SD_TMPFILES" "$SD_USER/eyelid-notify-desktop.service"; do
        [ -e "$p" ] || fail "uninstall without --purge removed $p"
    done
    getent passwd eyelid >/dev/null || fail "uninstall without --purge removed user eyelid"
    getent passwd eyelid-notify >/dev/null || fail "uninstall without --purge removed user eyelid-notify"
    verify_expect "kept log verifies after uninstall" 0 "result ok" --key-file "$work/seed.hex" "$LOG"
    run_script install-after-uninstall 0 "$INSTALL" --init systemd
    grep -qF "keeping existing $HWB" "$work/install-after-uninstall.log" || fail "install after uninstall did not keep the hardware baseline"
    [ "$(md5 "$HWB")" = "$hw_md5" ] || fail "uninstall or a later install changed the hardware baseline"
    wait_service reinstall-after-uninstall
    wait_notify reinstall-after-uninstall
    ok "uninstall keeps configs, key, log, account, tmpfiles and user unit; a later install picks them up"

    # --- Uninstall --purge -------------------------------------------------------------------
    run_script uninstall-purge 0 "$UNINSTALL" --init systemd --purge
    svc_down || fail "purge left eyelidd running"
    notify_down || fail "purge left eyelid-notify running"
    assert_gone /usr/local/bin/eyelidd /usr/local/bin/eyelid-notify "$SD_SYSTEM/eyelidd.service" "$SD_SYSTEM/eyelid-notify.service" \
        "$SD_USER/eyelid-notify-desktop.service" "$SD_TMPFILES" "$HWB" "$HWB.prev" /etc/eyelid "$LOG" /var/log/eyelid-notify /var/lib/eyelid /run/eyelidd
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
