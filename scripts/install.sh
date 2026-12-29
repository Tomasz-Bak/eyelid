#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Release binaries: $CARGO_TARGET_DIR/release when set (e.g. a separate target directory), else target/release
RELEASE="${CARGO_TARGET_DIR:-$REPO/target}/release"

VIEWER=""
INIT=""
EARLY_BOOT=0
DEFAULT_CONFIG=0
BUILD=1
USAGE="Usage: install.sh [--init openrc|systemd] [--viewer USER] [--early-boot] [--default-config] [--no-build]"
# Early-boot loader (README, "Early Boot Monitoring"); the kernel parameter is never edited here.
INIT_BIN=/usr/local/sbin/eyelid-init

# cmdline_init: the init= value the running kernel was booted with (last one before "--"), or empty.
cmdline_init() {
    awk '{ for (i = 1; i <= NF && $i != "--"; i++) if ($i ~ /^init=/) v = substr($i, 6) } END { print v }' /proc/cmdline 2>/dev/null || true
}

# 1. Arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --init)
            INIT="${2:-}"
            case "$INIT" in
                openrc|systemd) ;;
                *)
                    echo "$USAGE" >&2
                    exit 2
                    ;;
            esac
            shift 2
            ;;
        --viewer)
            VIEWER="${2:-}"
            if [ -z "$VIEWER" ]; then
                echo "$USAGE" >&2
                exit 2
            fi
            shift 2
            ;;
        --early-boot)
            EARLY_BOOT=1
            shift
            ;;
        --default-config)
            DEFAULT_CONFIG=1
            shift
            ;;
        --no-build)
            BUILD=0
            shift
            ;;
        -h|--help)
            echo "$USAGE"
            echo "  --init: service manager (default: systemd when /run/systemd/system is a directory, else openrc)"
            echo "  --early-boot: also install the early-boot loader $INIT_BIN (an installed one is always"
            echo "                updated); the init= kernel parameter that runs it is left to you"
            echo "  --default-config: replace eyelid.toml, rules.toml, notify.toml (and the OpenRC conf.d files)"
            echo "                with the shipped defaults; each replaced file is kept as <file>.<UTC timestamp>"
            echo "  --no-build: install the existing release build instead of running cargo build --release first"
            echo "                (as the owner of the repository); a binary older than its sources is refused"
            exit 0
            ;;
        *)
            echo "$USAGE" >&2
            exit 2
            ;;
    esac
done

if [ -z "$INIT" ]; then
    if [ -d /run/systemd/system ]; then
        INIT=systemd
    else
        INIT=openrc
    fi
fi

# 2. Root check
if [ "$EUID" -ne 0 ]; then
    echo "install.sh: must run as root" >&2
    exit 1
fi

# 2b. Release build as the repository's owner (never as root: target/ stays theirs); cargo rebuilds
# only what changed. A login shell gives the owner's PATH and HOME (rustup, registry).
if [ "$BUILD" -eq 1 ]; then
    OWNER="$(stat -c %U "$REPO")"
    BUILD_CMD="cd $(printf '%q' "$REPO") && ${CARGO_TARGET_DIR:+CARGO_TARGET_DIR=$(printf '%q' "$CARGO_TARGET_DIR") }cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init"
    echo "install.sh: building as $OWNER: cargo build --release"
    if [ "$OWNER" = root ]; then BUILD_AS=(bash -lc); else BUILD_AS=(runuser -l "$OWNER" -c); fi
    if ! "${BUILD_AS[@]}" "$BUILD_CMD"; then
        echo "install.sh: the release build failed (see above); nothing was changed. Fix it, or install an existing build with --no-build" >&2
        exit 1
    fi
fi

# 3. Pre-flight checks (no system changes yet)
if [ ! -f "$RELEASE/eyelidd" ]; then
    echo "install.sh: missing $RELEASE/eyelidd; build first: cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init" >&2
    exit 1
fi

if [ ! -f "$RELEASE/eyelid-top" ]; then
    echo "install.sh: missing $RELEASE/eyelid-top; build first: cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init" >&2
    exit 1
fi

if [ ! -f "$RELEASE/eyelid-log" ]; then
    echo "install.sh: missing $RELEASE/eyelid-log; build first: cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init" >&2
    exit 1
fi

if [ ! -f "$RELEASE/eyelid-notify" ]; then
    echo "install.sh: missing $RELEASE/eyelid-notify; build first: cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init" >&2
    exit 1
fi

# A binary older than one of its sources (cargo's dep-info <bin>.d) lacks what this script relies on
STALE=""
for b in eyelidd eyelid-top eyelid-log eyelid-notify eyelid-init; do
    [ -f "$RELEASE/$b" ] && [ -f "$RELEASE/$b.d" ] || continue
    for src in $(sed 's/^[^:]*://' "$RELEASE/$b.d"); do
        if [ "$src" -nt "$RELEASE/$b" ]; then
            STALE="$STALE $b"
            break
        fi
    done
done
if [ -n "$STALE" ]; then
    echo "install.sh: $RELEASE has binaries older than the sources:$STALE; rebuild first: cargo build --release --locked -p eyelid-daemon -p eyelid-top -p eyelid-log -p eyelid-notify -p eyelid-init" >&2
    exit 1
fi

# The early-boot loader is installed on request and kept in step with eyelidd once installed: a
# loader from another build pins taps the daemon discards, losing what they recorded.
INSTALL_INIT=0
if [ "$EARLY_BOOT" -eq 1 ] || [ -e "$INIT_BIN" ]; then
    INSTALL_INIT=1
    if [ ! -f "$RELEASE/eyelid-init" ]; then
        if [ "$EARLY_BOOT" -eq 1 ]; then
            echo "install.sh: missing $RELEASE/eyelid-init; build first: cargo build --release -p eyelid-init" >&2
        else
            echo "install.sh: $INIT_BIN is installed and must match the new eyelidd, but $RELEASE/eyelid-init is missing; build first: cargo build --release -p eyelid-init" >&2
        fi
        exit 1
    fi
fi

if [ "$INIT" = systemd ]; then
    INIT_CMDS="systemctl systemd-tmpfiles"
else
    INIT_CMDS="rc-service rc-update"
fi
REQUIRED_CMDS="$INIT_CMDS useradd groupadd getent install awk sed grep cp mktemp find mv readlink sort"
for cmd in $REQUIRED_CMDS; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "install.sh: required command not found: $cmd" >&2
        exit 1
    fi
done

if [ -n "$VIEWER" ]; then
    for cmd in gpasswd id; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            echo "install.sh: required command not found: $cmd" >&2
            exit 1
        fi
    done
    if ! getent passwd "$VIEWER" >/dev/null 2>&1; then
        echo "install.sh: user not found: $VIEWER" >&2
        exit 1
    fi
fi

echo "install.sh: init system: $INIT"

# Service actions; everything below is init-agnostic
svc_enable() {
    if [ "$INIT" = systemd ]; then
        systemctl enable "$1.service"
    elif ! rc-update show default 2>/dev/null | grep -qw "$1"; then
        rc-update add "$1" default
    fi
}

svc_is_running() {
    if [ "$INIT" = systemd ]; then
        systemctl is-active --quiet "$1.service"
    else
        rc-service "$1" status >/dev/null 2>&1
    fi
}

svc_stop() {
    if [ "$INIT" = systemd ]; then
        systemctl stop "$1.service"
    else
        rc-service "$1" stop
    fi
}

# A failed start is reported by the caller's svc_is_running check
svc_start_or_restart() {
    if [ "$INIT" = systemd ]; then
        systemctl restart "$1.service" || true
    elif svc_is_running "$1"; then
        rc-service "$1" restart
    else
        rc-service "$1" start
    fi
}

svc_status() {
    if [ "$INIT" = systemd ]; then
        systemctl status --no-pager "$1.service"
    else
        rc-service "$1" status
    fi
}

if [ "$INIT" = systemd ]; then
    CONFIG_FILES="/etc/eyelid/eyelid.toml"
    RELOAD_CMD="systemctl reload eyelidd"
    RESTART_DAEMON_CMD="systemctl restart eyelidd"
    RESTART_NOTIFY_CMD="systemctl restart eyelid-notify"
    ALERT_LOG="the journal"
else
    CONFIG_FILES="/etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /etc/eyelid/eyelid.toml"
    RELOAD_CMD="rc-service eyelidd reload"
    RESTART_DAEMON_CMD="rc-service eyelidd restart"
    RESTART_NOTIFY_CMD="rc-service eyelid-notify restart"
    ALERT_LOG="syslog"
fi
# --default-config also resets these; all of them are backed up and restored on a failed validation
if [ "$DEFAULT_CONFIG" -eq 1 ]; then
    CONFIG_FILES="$CONFIG_FILES /etc/eyelid/rules.toml /etc/eyelid/notify.toml"
fi

# 4. Account setup (idempotent)
if ! getent group eyelid >/dev/null 2>&1; then
    groupadd --system eyelid
fi

if ! getent passwd eyelid >/dev/null 2>&1; then
    useradd --system --gid eyelid --home-dir /var/empty --shell /sbin/nologin --comment "Eyelid daemon" eyelid
fi

if ! getent passwd eyelid-notify >/dev/null 2>&1; then
    useradd --system --gid eyelid --home-dir /var/empty --shell /sbin/nologin --comment "Eyelid notifier" eyelid-notify
fi

if [ -n "$VIEWER" ]; then
    if ! id -nG "$VIEWER" | tr ' ' '\n' | grep -qx eyelid; then
        gpasswd -a "$VIEWER" eyelid >/dev/null
    fi
    echo "install.sh: $VIEWER can read telemetry (group eyelid); log in again or use: sg eyelid -c eyelid-top"
fi

# 5. Config files (install only if absent; kept ones are migrated). Kept files are backed up first so a
# failed validation (step 7) restores them and leaves the installed daemon, binaries and scripts untouched.
install -d -m 0755 /etc/eyelid
# Audited container image layers (eyelidd manifest image); the daemon only reads it
install -d -m 0755 -o root -g root /etc/eyelid/images

BACKUP="$(mktemp -d)"
restore_configs() {
    for f in $CONFIG_FILES; do
        if [ -e "$BACKUP/$(basename "$f")" ]; then
            cp -p "$BACKUP/$(basename "$f")" "$f"
        fi
    done
}
# Any exit (failure or signal) before the configuration validated (step 7) puts the old configs back;
# an exit while step 8 has the daemon stopped starts it again.
VALIDATED=0
STOPPED=0
on_exit() {
    [ "$VALIDATED" -eq 1 ] || restore_configs
    if [ "$STOPPED" -eq 1 ]; then
        svc_start_or_restart eyelidd || true
    fi
    rm -rf "$BACKUP"
}
trap on_exit EXIT
for f in $CONFIG_FILES; do
    if [ -e "$f" ]; then
        cp -p "$f" "$BACKUP/$(basename "$f")"
    fi
done

# --default-config: remove the current files so the defaults below are installed; the originals stay
# in $BACKUP until validation passed and are then kept next to the new files
if [ "$DEFAULT_CONFIG" -eq 1 ]; then
    for f in $CONFIG_FILES; do
        rm -f "$f"
    done
fi

if [ "$INIT" = openrc ]; then
    if [ ! -e /etc/conf.d/eyelidd ]; then
        install -D -m 0644 "$REPO/init/openrc/eyelidd.confd" /etc/conf.d/eyelidd
    else
        echo "install.sh: keeping existing /etc/conf.d/eyelidd"
    fi

    if [ ! -e /etc/conf.d/eyelid-notify ]; then
        install -D -m 0644 "$REPO/init/openrc/eyelid-notify.confd" /etc/conf.d/eyelid-notify
    else
        echo "install.sh: keeping existing /etc/conf.d/eyelid-notify"
    fi
fi

# Adapter list: readable by the notifier (group eyelid), writable by root only
if [ ! -e /etc/eyelid/notify.toml ]; then
    install -D -m 0640 -o root -g eyelid "$REPO/init/notify.toml" /etc/eyelid/notify.toml
else
    echo "install.sh: keeping existing /etc/eyelid/notify.toml"
    if ! grep -q '^[[:space:]]*command[[:space:]]*=[[:space:]]*"/usr/local/libexec/eyelid/notify-file"' /etc/eyelid/notify.toml; then
        echo "install.sh: hint: to also write alerts to /var/log/eyelid-notify/alerts.jsonl, add the [adapter.file] table from $REPO/init/notify.toml to /etc/eyelid/notify.toml"
    fi
fi

if [ ! -e /etc/eyelid/eyelid.toml ]; then
    install -D -m 0644 "$REPO/init/eyelid.toml" /etc/eyelid/eyelid.toml
else
    echo "install.sh: keeping existing /etc/eyelid/eyelid.toml"
fi

if [ ! -e /etc/eyelid/whitelist.txt ]; then
    install -D -m 0644 "$REPO/init/whitelist.txt" /etc/eyelid/whitelist.txt
else
    echo "install.sh: keeping existing /etc/eyelid/whitelist.txt"
fi

if [ ! -e /etc/eyelid/rules.toml ]; then
    install -D -m 0644 "$REPO/init/rules.toml" /etc/eyelid/rules.toml
else
    echo "install.sh: keeping existing /etc/eyelid/rules.toml"
fi

if [ ! -e /etc/eyelid/blocklist.txt ]; then
    install -D -m 0644 "$REPO/init/blocklist.txt" /etc/eyelid/blocklist.txt
else
    echo "install.sh: keeping existing /etc/eyelid/blocklist.txt"
fi

# 6b. Ensure the trusted-binary whitelist is wired into existing configs (idempotent)
if ! grep -qE '^[[:space:]]*whitelist[[:space:]]*=' /etc/eyelid/eyelid.toml; then
    if grep -qE '^\[telemetry\][[:space:]]*$' /etc/eyelid/eyelid.toml; then
        sed -i -E '/^\[telemetry\][[:space:]]*$/a whitelist = "/etc/eyelid/whitelist.txt"' /etc/eyelid/eyelid.toml
    else
        printf '\n[telemetry]\nwhitelist = "/etc/eyelid/whitelist.txt"\n' >> /etc/eyelid/eyelid.toml
    fi
    echo "install.sh: added whitelist = \"/etc/eyelid/whitelist.txt\" to /etc/eyelid/eyelid.toml"
fi

# 6c. Ensure the detection ruleset is wired into existing configs (idempotent)
if ! grep -qE '^[[:space:]]*rules[[:space:]]*=' /etc/eyelid/eyelid.toml; then
    if grep -qE '^\[telemetry\][[:space:]]*$' /etc/eyelid/eyelid.toml; then
        sed -i -E '/^\[telemetry\][[:space:]]*$/a rules = "/etc/eyelid/rules.toml"' /etc/eyelid/eyelid.toml
    else
        printf '\n[telemetry]\nrules = "/etc/eyelid/rules.toml"\n' >> /etc/eyelid/eyelid.toml
    fi
    echo "install.sh: added rules = \"/etc/eyelid/rules.toml\" to /etc/eyelid/eyelid.toml"
fi

# 7. Config validation with the new binary and the same options the service will use (conf.d + user/group)
# The service sends stdout to /dev/null, so an effective ansi format would record nothing: refuse it.
if [ "$INIT" = systemd ]; then
    # The unit fixes --format binary, so there is no ansi case to refuse
    if ! "$RELEASE/eyelidd" --config /etc/eyelid/eyelid.toml --format binary --user eyelid --group eyelid --check-caps >/dev/null; then
        restore_configs
        echo "install.sh: configuration failed validation (/etc/eyelid/eyelid.toml); previous configuration restored, nothing else was changed" >&2
        exit 1
    fi
else
    EFFECTIVE_FORMAT="$(
        set +u
        EYELID_OPTS=""
        # shellcheck disable=SC1091
        . /etc/conf.d/eyelidd
        opts="${EYELID_OPTS:---config /etc/eyelid/eyelid.toml --format binary}"
        fmt="$(printf '%s\n' "$opts" | sed -nE 's/.*--format[ =]+([A-Za-z]+).*/\1/p')"
        if [ -z "$fmt" ]; then
            fmt="$(sed -nE 's/^[[:space:]]*format[[:space:]]*=[[:space:]]*"([A-Za-z]+)".*/\1/p' /etc/eyelid/eyelid.toml | head -n 1)"
        fi
        printf '%s' "$fmt"
    )"
    if [ "${EFFECTIVE_FORMAT,,}" = ansi ]; then
        restore_configs
        echo "install.sh: the service's effective --format is ansi (/etc/conf.d/eyelidd or /etc/eyelid/eyelid.toml), but under OpenRC stdout is /dev/null, so nothing would be recorded; previous configuration restored, nothing else was changed. Set the format to \"binary\" and run install.sh again" >&2
        exit 1
    fi
    if ! (
        set +u
        EYELID_OPTS=""
        EYELID_USER=""
        EYELID_GROUP=""
        # shellcheck disable=SC1091
        . /etc/conf.d/eyelidd
        # shellcheck disable=SC2086
        "$RELEASE/eyelidd" ${EYELID_OPTS:---config /etc/eyelid/eyelid.toml --format binary} \
            --user "${EYELID_USER:-eyelid}" --group "${EYELID_GROUP:-eyelid}" --check-caps >/dev/null
    ); then
        restore_configs
        echo "install.sh: configuration failed validation (/etc/conf.d/eyelidd, /etc/eyelid/eyelid.toml); previous configuration restored, nothing else was changed" >&2
        exit 1
    fi
fi

# Dated copies are made before VALIDATED=1, so a failed copy still restores the originals
if [ "$DEFAULT_CONFIG" -eq 1 ]; then
    STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
    for f in $CONFIG_FILES; do
        if [ -e "$BACKUP/$(basename "$f")" ]; then
            cp -p "$BACKUP/$(basename "$f")" "$f.$STAMP"
            echo "install.sh: installed the default $f; previous file kept as $f.$STAMP"
        fi
    done
fi
VALIDATED=1

# 8. Code-owned files (always overwrite); only reached once the configuration validated
# A kept manifest lists the previous eyelid binaries. The daemon is stopped while they are replaced and
# their entries are refreshed (basis install:eyelid-<version>), so no new binary runs against the old
# entries; with pinned taps, execs in between are judged from the backlog against the refreshed manifest.
EYELID_PATHS="/usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /usr/local/bin/eyelid-notify $INIT_BIN"
# Early-boot loader: replaced atomically (the next boot may exec it as PID 1), after a test run. The
# temporary path is in no manifest, so the test run happens before the daemon is stopped.
INIT_BIN_STATE=""
if [ "$INSTALL_INIT" -eq 1 ]; then
    if [ -e "$INIT_BIN" ]; then INIT_BIN_STATE=updated; else INIT_BIN_STATE=installed; fi
    install -d -m 0755 -o root -g root "$(dirname "$INIT_BIN")"
    INIT_TMP="$(mktemp "$(dirname "$INIT_BIN")/.eyelid-init.XXXXXX")"
    install -m 0755 -o root -g root "$RELEASE/eyelid-init" "$INIT_TMP"
    if ! "$INIT_TMP" --version >/dev/null; then
        rm -f "$INIT_TMP"
        echo "install.sh: $RELEASE/eyelid-init does not run here; $INIT_BIN left unchanged" >&2
        exit 1
    fi
fi
REFRESH_SELF=0
if [ -e /etc/eyelid/manifest.b3 ]; then
    REFRESH_SELF=1
    if svc_is_running eyelidd; then
        STOPPED=1
        svc_stop eyelidd
    fi
fi
install -D -m 0755 -o root -g root "$RELEASE/eyelidd" /usr/local/bin/eyelidd
install -D -m 0755 -o root -g root "$RELEASE/eyelid-top" /usr/local/bin/eyelid-top
install -D -m 0755 -o root -g root "$RELEASE/eyelid-log" /usr/local/bin/eyelid-log
install -D -m 0755 -o root -g root "$RELEASE/eyelid-notify" /usr/local/bin/eyelid-notify
if [ "$INSTALL_INIT" -eq 1 ]; then
    mv -f "$INIT_TMP" "$INIT_BIN"
fi
if [ "$REFRESH_SELF" -eq 1 ]; then
    SELF_ARGS=()
    for p in $EYELID_PATHS; do
        [ -f "$p" ] && SELF_ARGS+=("$p")
    done
    VERSION="$(/usr/local/bin/eyelidd --version | awk '{ print $NF }')"
    if ! /usr/local/bin/eyelidd manifest refresh --installed --no-reload --reason "install.sh: eyelid $VERSION" "${SELF_ARGS[@]}"; then
        echo "install.sh: could not refresh eyelid's own entries in /etc/eyelid/manifest.b3; their execs raise hash_mismatch until fixed (eyelidd manifest diff)" >&2
    fi
fi
# Shipped notification adapters (code-owned; operators add their own next to them)
install -D -m 0755 -o root -g root "$REPO/init/adapters/notify-mako" /usr/local/libexec/eyelid/notify-mako
install -D -m 0755 -o root -g root "$REPO/init/adapters/notify-file" /usr/local/libexec/eyelid/notify-file
# Package-manager hook that refreshes verified manifest digests after upgrades (code-owned)
install -D -m 0755 -o root -g root "$REPO/init/hooks/manifest-refresh" /usr/local/libexec/eyelid/manifest-refresh
# Manual pages (code-owned)
install -D -m 0644 -o root -g root "$REPO/man/eyelidd.8" /usr/local/share/man/man8/eyelidd.8
install -D -m 0644 -o root -g root "$REPO/man/eyelid-log.1" /usr/local/share/man/man1/eyelid-log.1
install -D -m 0644 -o root -g root "$REPO/man/eyelid-notify.1" /usr/local/share/man/man1/eyelid-notify.1
install -D -m 0644 -o root -g root "$REPO/man/eyelid-top.1" /usr/local/share/man/man1/eyelid-top.1
if command -v mandb >/dev/null 2>&1; then
    mandb -q >/dev/null 2>&1 || true
fi
if [ "$INIT" = systemd ]; then
    install -D -m 0644 -o root -g root "$REPO/init/systemd/eyelidd.service" /usr/local/lib/systemd/system/eyelidd.service
    install -D -m 0644 -o root -g root "$REPO/init/systemd/eyelid-notify.service" /usr/local/lib/systemd/system/eyelid-notify.service
    install -D -m 0644 -o root -g root "$REPO/init/systemd/eyelid-notify-desktop.service" /usr/local/lib/systemd/user/eyelid-notify-desktop.service
    install -D -m 0644 -o root -g root "$REPO/init/systemd/eyelid.tmpfiles" /usr/local/lib/tmpfiles.d/eyelid.conf
    systemctl daemon-reload
    systemd-tmpfiles --create /usr/local/lib/tmpfiles.d/eyelid.conf
else
    install -D -m 0755 "$REPO/init/openrc/eyelidd.initd" /etc/init.d/eyelidd
    install -D -m 0755 "$REPO/init/openrc/eyelid-notify.initd" /etc/init.d/eyelid-notify
fi

# Seal state directory (root only); the seal key itself is created by `eyelid-log setup-keys`
install -d -m 0700 -o root -g root /var/lib/eyelid

# 8b. Integrity manifest for the hash_mismatch rule (only when absent: regenerating it would bless
# whatever is on disk now). Regular files of the system binary directories; a directory that is a
# symlink to one already listed (merged /usr) is skipped, symlinked and special files are not hashed.
if [ ! -e /etc/eyelid/manifest.b3 ]; then
    MANIFEST_DIRS=()
    SEEN_DIRS=""
    for d in /usr/bin /usr/sbin /bin /sbin /usr/local/bin; do
        [ -d "$d" ] && [ ! -L "$d" ] || continue
        real="$(readlink -f "$d")"
        case "$SEEN_DIRS" in *"|$real|"*) continue ;; esac
        SEEN_DIRS="$SEEN_DIRS|$real|"
        MANIFEST_DIRS+=("$d")
    done
    HASH_ARGS=()
    if [ "${#MANIFEST_DIRS[@]}" -gt 0 ]; then
        while IFS= read -r -d '' f; do
            HASH_ARGS+=(--hash "$f")
        done < <(find "${MANIFEST_DIRS[@]}" -maxdepth 1 -type f -print0 | sort -z)
    fi
    MANIFEST_TMP="$(mktemp /etc/eyelid/.manifest.XXXXXX)"
    # Files that vanish or cannot be read are reported on stderr and left out
    # (eyelidd without arguments would start the daemon, so never call it with an empty list)
    if [ "${#HASH_ARGS[@]}" -gt 0 ]; then
        /usr/local/bin/eyelidd "${HASH_ARGS[@]}" >"$MANIFEST_TMP" || echo "install.sh: some binaries could not be hashed (see above); they are not in the manifest" >&2
    fi
    chmod 0644 "$MANIFEST_TMP"
    chown root:root "$MANIFEST_TMP"
    mv "$MANIFEST_TMP" /etc/eyelid/manifest.b3
    echo "install.sh: generated /etc/eyelid/manifest.b3 ($(wc -l </etc/eyelid/manifest.b3) binaries)"
else
    echo "install.sh: keeping existing /etc/eyelid/manifest.b3"
fi

# 8b2. Hardware baseline for the device rules (only when absent: regenerating it would bless whatever
# is attached now). `eyelidd hardware accept --all` creates a missing file with basis "install"; later
# changes go through `eyelidd hardware accept|remove --reason`, which keep a .prev and are alerted on reload.
if [ ! -e /etc/eyelid/hardware.toml ]; then
    if /usr/local/bin/eyelidd hardware accept --all --reason "initial baseline by install.sh" --no-reload; then
        echo "install.sh: generated /etc/eyelid/hardware.toml (hardware baseline; review: eyelidd hardware show; accept later changes: eyelidd hardware accept --reason TEXT ID...)"
    else
        echo "install.sh: could not generate /etc/eyelid/hardware.toml; the device rules stay disabled until it exists (retry: eyelidd hardware accept --all --reason TEXT)" >&2
    fi
else
    echo "install.sh: keeping existing /etc/eyelid/hardware.toml"
fi
# A kept rules.toml predates the device rules and is never rewritten
if ! grep -qE '^[[:space:]]*\[(hardware_change|usb_[a-z_]+)\][[:space:]]*(#.*)?$' /etc/eyelid/rules.toml; then
    echo "install.sh: /etc/eyelid/rules.toml has no device rules; copy the [hardware_change] and [usb_*] sections from $REPO/init/rules.toml to enable hardware and USB monitoring, then: $RELOAD_CMD"
fi
# ...nor the DNS security rules
if ! grep -qE '^[[:space:]]*\[(dns_conflicting_response|dns_unlisted_resolver|dns_resolver_change)\][[:space:]]*(#.*)?$' /etc/eyelid/rules.toml; then
    echo "install.sh: /etc/eyelid/rules.toml has no DNS security rules; copy the [dns_conflicting_response], [dns_unlisted_resolver] and [dns_resolver_change] sections from $REPO/init/rules.toml (list your VPN and home resolvers in allow), then: $RELOAD_CMD"
fi
# ...nor the container rules
if ! grep -qE '^[[:space:]]*\[(foreign_exec|foreign_exec_dropped)\][[:space:]]*(#.*)?$' /etc/eyelid/rules.toml; then
    echo "install.sh: /etc/eyelid/rules.toml has no container rules; copy the [foreign_exec] and [foreign_exec_dropped] sections from $REPO/init/rules.toml, then: $RELOAD_CMD"
fi
# ...nor image_mismatch
if ! grep -qE '^[[:space:]]*\[image_mismatch\][[:space:]]*(#.*)?$' /etc/eyelid/rules.toml; then
    echo "install.sh: /etc/eyelid/rules.toml has no [image_mismatch] rule; copy the section from $REPO/init/rules.toml to check containers against audited image layers (audit with: eyelidd manifest image), then: $RELOAD_CMD"
fi
# ...nor stale_binary
if ! grep -qE '^[[:space:]]*\[stale_binary\][[:space:]]*(#.*)?$' /etc/eyelid/rules.toml; then
    echo "install.sh: /etc/eyelid/rules.toml has no [stale_binary] rule; copy the section from $REPO/init/rules.toml so processes outliving an upgrade are not reported as fileless_exec, then: $RELOAD_CMD"
fi

# 8c. Package-manager integration for manifest refresh (code-owned, idempotent). The hooks only refresh
# digests the package database confirms (eyelidd manifest refresh --verified-only); every change is
# alerted by the daemon on the next reload.
HOOK=/usr/local/libexec/eyelid/manifest-refresh
if [ -d /etc/apt/apt.conf.d ]; then
    cat >/etc/apt/apt.conf.d/80eyelid-manifest <<APT_EOF
DPkg::Post-Invoke { "[ -x $HOOK ] && $HOOK dpkg || true"; };
APT_EOF
    chmod 0644 /etc/apt/apt.conf.d/80eyelid-manifest
    echo "install.sh: apt hook installed (/etc/apt/apt.conf.d/80eyelid-manifest)"
fi
if [ -d /etc/portage ]; then
    BASHRC=/etc/portage/bashrc
    BEGIN_RE='^# BEGIN eyelid manifest refresh$'
    END_RE='^# END eyelid manifest refresh$'
    BASHRC_TMP="$(mktemp /etc/portage/.bashrc.XXXXXX)"
    # Our block is stripped (and so replaced) only when BEGIN and END each appear exactly once, in
    # that order; any other marker layout means hand edits, and the file is left untouched.
    BLOCK=none
    if [ -e "$BASHRC" ]; then
        BLOCK="$(awk -v b="$BEGIN_RE" -v e="$END_RE" '
            $0 ~ b { nb++; if (!bl) bl = NR }
            $0 ~ e { ne++; if (!el) el = NR }
            END {
                if (nb == 0 && ne == 0) print "none"
                else if (nb == 1 && ne == 1 && bl < el) print "ok"
                else print "bad"
            }' "$BASHRC")"
    fi
    HOOK_LINE="[ -x $HOOK ] && $HOOK portage \"\${CATEGORY}/\${PF}\" || true"
    WRITE_BASHRC=1
    if [ "$BLOCK" = bad ]; then
        WRITE_BASHRC=0
        echo "install.sh: $BASHRC has unpaired or repeated '# BEGIN/END eyelid manifest refresh' markers; leaving it untouched." >&2
        echo "install.sh: fix the markers by hand, or call this from your post_pkg_postinst to refresh the manifest after each merge:" >&2
        echo "install.sh:   $HOOK_LINE" >&2
    else
        # The file without our block (a previous install's block is replaced)
        if [ "$BLOCK" = ok ]; then
            awk -v b="$BEGIN_RE" -v e="$END_RE" '
                $0 ~ b { skip = 1; next }
                $0 ~ e { skip = 0; next }
                !skip { print }
            ' "$BASHRC" >"$BASHRC_TMP"
        elif [ -e "$BASHRC" ]; then
            cat "$BASHRC" >"$BASHRC_TMP"
        fi
        if grep -qE '^[[:space:]]*(function[[:space:]]+)?post_pkg_postinst[[:space:]]*(\(\))?[[:space:]]*(\{|$)' "$BASHRC_TMP"; then
            echo "install.sh: $BASHRC already defines post_pkg_postinst; not adding the eyelid hook. Call this from it to refresh the manifest after each merge:" >&2
            echo "install.sh:   $HOOK_LINE" >&2
        else
            cat >>"$BASHRC_TMP" <<BASHRC_EOF
# BEGIN eyelid manifest refresh
post_pkg_postinst() {
    [ -x $HOOK ] && $HOOK portage "\${CATEGORY}/\${PF}" || true
}
# END eyelid manifest refresh
BASHRC_EOF
            echo "install.sh: portage hook installed (block in $BASHRC)"
        fi
        echo "install.sh: note: a post_pkg_postinst defined in a file that $BASHRC sources is not detected; if you have one, call the line above from it and remove the eyelid block, or one of the two will override the other." >&2
    fi
    # Only replace the file when the content changed (keeps mode and ownership of an existing bashrc)
    if [ "$WRITE_BASHRC" -eq 0 ]; then
        rm -f "$BASHRC_TMP"
    elif [ ! -e "$BASHRC" ]; then
        chmod 0644 "$BASHRC_TMP"
        mv "$BASHRC_TMP" "$BASHRC"
    elif ! cmp -s "$BASHRC_TMP" "$BASHRC"; then
        cat "$BASHRC_TMP" >"$BASHRC"
        rm -f "$BASHRC_TMP"
    else
        rm -f "$BASHRC_TMP"
    fi
fi

# 9. Service start
svc_enable eyelidd
svc_start_or_restart eyelidd
STOPPED=0

sleep 1

if ! svc_is_running eyelidd; then
    echo "install.sh: eyelidd failed to start; service status:" >&2
    svc_status eyelidd >&2 || true
    if [ "$INIT" = systemd ]; then
        echo "install.sh: the daemon's errors go to the journal: journalctl -u eyelidd" >&2
    else
        echo "install.sh: the daemon's errors go to syslog (tag eyelidd, daemon.err)" >&2
    fi
    exit 1
fi

# 9b. Notifier (runs after the daemon so its log exists; it waits for the log anyway)
svc_enable eyelid-notify
svc_start_or_restart eyelid-notify

sleep 1

if ! svc_is_running eyelid-notify; then
    echo "install.sh: eyelid-notify failed to start; service status:" >&2
    svc_status eyelid-notify >&2 || true
    if [ "$INIT" = systemd ]; then
        echo "install.sh: its errors go to the journal: journalctl -u eyelid-notify" >&2
    else
        echo "install.sh: its errors go to syslog (tag eyelid-notify, daemon.warning)" >&2
    fi
    exit 1
fi

# 10. Summary
echo "install.sh: service status:"
svc_status eyelidd
svc_status eyelid-notify

# Seal state path: [daemon] seal_key of the installed config, else the default
SEAL_KEY="$(awk '
    /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); next }
    sec == "[daemon]" && /^[[:space:]]*seal_key[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "")
        gsub(/^"|"[[:space:]]*(#.*)?$/, "")
        print
        exit
    }' /etc/eyelid/eyelid.toml)"
if [ -z "$SEAL_KEY" ]; then
    SEAL_KEY=/var/lib/eyelid/seal.key
fi
HEARTBEAT_SECS="$(awk '
    /^[[:space:]]*\[/ { sec = $0; gsub(/[[:space:]]/, "", sec); next }
    sec == "[daemon]" && /^[[:space:]]*heartbeat_secs[[:space:]]*=/ {
        sub(/^[^=]*=[[:space:]]*/, "")
        sub(/[[:space:]]*(#.*)?$/, "")
        gsub(/"/, "")
        print
        exit
    }' /etc/eyelid/eyelid.toml)"
if [ ! -e "$SEAL_KEY" ]; then
    case "$HEARTBEAT_SECS" in
        '' | *[!0-9]*) ;;
        *)
            if [ "$HEARTBEAT_SECS" -eq 0 ] || [ "$HEARTBEAT_SECS" -gt 900 ]; then
                echo "install.sh: [daemon] heartbeat_secs = $HEARTBEAT_SECS in /etc/eyelid/eyelid.toml is incompatible with sealing (it must be between 1 and the seal epoch, 900 by default): set it (e.g. 60) BEFORE running setup-keys, or the daemon will refuse to start once a seal key exists" >&2
            fi
            ;;
    esac
    if [ "$SEAL_KEY" = /var/lib/eyelid/seal.key ]; then
        echo "install.sh: no seal key: logs are chained but unsealed. Run as root: eyelid-log setup-keys (store the printed seed off-host), then: $RESTART_DAEMON_CMD"
    else
        echo "install.sh: no seal key at $SEAL_KEY: logs are chained but unsealed. Run as root: eyelid-log setup-keys --path $SEAL_KEY (store the printed seed off-host), then: $RESTART_DAEMON_CMD"
    fi
fi
echo "install.sh: log directory: /var/log/eyelid (segments eyelidd-*.elog, current.elog)"
echo "install.sh: dashboard: eyelid-top (requires membership in group eyelid)"
echo "install.sh: reload whitelist without restart: $RELOAD_CMD"
echo "install.sh: detection rules: /etc/eyelid/rules.toml (reload: $RELOAD_CMD)"
echo "install.sh: DNS blocklist for the dns_blocklist rule: /etc/eyelid/blocklist.txt (one domain per line; reload: $RELOAD_CMD)"
echo "install.sh: integrity manifest: /etc/eyelid/manifest.b3; package upgrades refresh it through the apt/portage hook (verified against the package database); otherwise: eyelidd manifest diff, then eyelidd manifest refresh --reason TEXT PATH..."
echo "install.sh: hardware baseline: /etc/eyelid/hardware.toml; USB and hardware alerts are log-only (blocking is planned); inspect (as root): eyelidd hardware diff, accept: eyelidd hardware accept --reason TEXT ID..."
echo "install.sh: alerts are logged to $ALERT_LOG by eyelid-notify; add adapter programs (email, chat, ...) in /etc/eyelid/notify.toml, then: $RESTART_NOTIFY_CMD"
BOOT_INIT="$(cmdline_init)"
if [ -n "$INIT_BIN_STATE" ]; then
    if [ "$BOOT_INIT" = "$INIT_BIN" ]; then
        echo "install.sh: early boot: $INIT_BIN_STATE $INIT_BIN; the kernel command line runs it (init=$INIT_BIN), the new loader takes effect at the next boot"
    else
        echo "install.sh: early boot: $INIT_BIN_STATE $INIT_BIN; not active yet: boot once with init=$INIT_BIN added to the kernel command line, check: dmesg | grep eyelid-init, then make it permanent in the boot loader configuration (README, Quick Start step 6)"
    fi
    INIT_MOUNT="$(findmnt -n -o TARGET -T "$INIT_BIN" 2>/dev/null || true)"
    if [ -n "$INIT_MOUNT" ] && [ "$INIT_MOUNT" != / ]; then
        echo "install.sh: warning: $INIT_BIN is on $INIT_MOUNT, not on the root filesystem; the kernel or initramfs may not see it when it starts init" >&2
    fi
elif [ "$BOOT_INIT" = "$INIT_BIN" ]; then
    echo "install.sh: warning: the kernel command line has init=$INIT_BIN, which is not installed: an initramfs may fall back to its default init (ugrd does; this boot then ran without early monitoring), without one the kernel panics. Install it with: $REPO/scripts/install.sh --early-boot" >&2
fi
if [ "$INIT" = systemd ]; then
    echo "install.sh: logs: journalctl -u eyelidd -u eyelid-notify"
    echo "install.sh: desktop notifications (per user, inside the graphical session): systemctl --user enable --now eyelid-notify-desktop"
fi
echo "install.sh: uninstall: $REPO/scripts/uninstall.sh"
