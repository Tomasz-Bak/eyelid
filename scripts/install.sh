#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MARK='# eyelid-managed: route DNS through eyelidd'

SET_RESOLVER=0
VIEWER=""

# 1. Arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --set-resolver)
            SET_RESOLVER=1
            shift
            ;;
        --viewer)
            VIEWER="${2:-}"
            if [ -z "$VIEWER" ]; then
                echo "Usage: install.sh [--set-resolver] [--viewer USER]" >&2
                exit 2
            fi
            shift 2
            ;;
        -h|--help)
            echo "Usage: install.sh [--set-resolver] [--viewer USER]"
            exit 0
            ;;
        *)
            echo "Usage: install.sh [--set-resolver] [--viewer USER]" >&2
            exit 2
            ;;
    esac
done

# 2. Root check
if [ "$EUID" -ne 0 ]; then
    echo "install.sh: must run as root" >&2
    exit 1
fi

# 3. Pre-flight checks (no system changes yet)
if [ ! -f "$REPO/target/release/eyelidd" ]; then
    echo "install.sh: missing $REPO/target/release/eyelidd; build first: cargo build --release -p eyelid-daemon -p eyelid-tui" >&2
    exit 1
fi

if [ ! -f "$REPO/target/release/eyelid-top" ]; then
    echo "install.sh: missing $REPO/target/release/eyelid-top; build first: cargo build --release -p eyelid-daemon -p eyelid-tui" >&2
    exit 1
fi

for cmd in rc-service rc-update useradd groupadd getent install awk sed; do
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

if [ "$SET_RESOLVER" -eq 1 ]; then
    if [ -L /etc/resolv.conf ]; then
        echo "install.sh: /etc/resolv.conf is a symlink (managed elsewhere); configure the resolver manually" >&2
        exit 1
    elif [ ! -f /etc/resolv.conf ]; then
        echo "install.sh: /etc/resolv.conf is not a regular file; configure the resolver manually" >&2
        exit 1
    fi
fi

# 4. Account setup (idempotent)
if ! getent group eyelid >/dev/null 2>&1; then
    groupadd --system eyelid
fi

if ! getent passwd eyelid >/dev/null 2>&1; then
    useradd --system --gid eyelid --home-dir /var/empty --shell /sbin/nologin --comment "Eyelid daemon" eyelid
fi

if [ -n "$VIEWER" ]; then
    if ! id -nG "$VIEWER" | tr ' ' '\n' | grep -qx eyelid; then
        gpasswd -a "$VIEWER" eyelid >/dev/null
    fi
    echo "install.sh: $VIEWER can read telemetry (group eyelid); log in again or use: sg eyelid -c eyelid-top"
fi

# 5. Code-owned files (always overwrite)
install -D -m 0755 -o root -g root "$REPO/target/release/eyelidd" /usr/local/bin/eyelidd
install -D -m 0755 -o root -g root "$REPO/target/release/eyelid-top" /usr/local/bin/eyelid-top
install -D -m 0755 "$REPO/init/openrc/eyelidd.initd" /etc/init.d/eyelidd
install -D -m 0644 "$REPO/init/logrotate/eyelidd" /etc/logrotate.d/eyelidd

if ! command -v logrotate >/dev/null 2>&1; then
    echo "install.sh: warning: logrotate not installed; /var/log/eyelid will grow unbounded (emerge app-admin/logrotate)" >&2
fi

# 6. Config files (install only if absent)
install -d -m 0755 /etc/eyelid

if [ ! -e /etc/conf.d/eyelidd ]; then
    install -D -m 0644 "$REPO/init/openrc/eyelidd.confd" /etc/conf.d/eyelidd
else
    echo "install.sh: keeping existing /etc/conf.d/eyelidd"
fi

if [ ! -e /etc/eyelid/eyelid.toml ]; then
    install -D -m 0644 "$REPO/init/eyelid.toml" /etc/eyelid/eyelid.toml
else
    echo "install.sh: keeping existing /etc/eyelid/eyelid.toml"
fi

if [ ! -e /etc/eyelid/blocklist.txt ]; then
    install -D -m 0644 "$REPO/init/blocklist.txt" /etc/eyelid/blocklist.txt
else
    echo "install.sh: keeping existing /etc/eyelid/blocklist.txt"
fi

if [ ! -e /etc/eyelid/whitelist.txt ]; then
    install -D -m 0644 "$REPO/init/whitelist.txt" /etc/eyelid/whitelist.txt
else
    echo "install.sh: keeping existing /etc/eyelid/whitelist.txt"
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

# 7. Config validation
if ! /usr/local/bin/eyelidd --config /etc/eyelid/eyelid.toml --check-caps >/dev/null; then
    echo "install.sh: /etc/eyelid/eyelid.toml failed validation" >&2
    exit 1
fi

# 8. Upstream detection (only with --set-resolver; BEFORE modifying resolver files)
if [ "$SET_RESOLVER" -eq 1 ]; then
    ns=$(awk '$1=="nameserver" && $2 !~ /^127\./ && $2 != "::1" && $2 !~ /%/ {print $2; exit}' /etc/resolv.conf)
    if [ -z "$ns" ]; then
        echo "install.sh: warning: no non-loopback nameserver found; keeping configured upstream" >&2
    else
        if [[ "$ns" == *:* ]]; then
            addr="[$ns]:53"
        else
            addr="$ns:53"
        fi
        if grep -qE '^[[:space:]]*upstream[[:space:]]*=' /etc/eyelid/eyelid.toml; then
            sed -i -E "s|^[[:space:]]*upstream[[:space:]]*=.*|upstream = \"$addr\"|" /etc/eyelid/eyelid.toml
            if ! /usr/local/bin/eyelidd --config /etc/eyelid/eyelid.toml --check-caps >/dev/null; then
                echo "install.sh: /etc/eyelid/eyelid.toml failed validation after upstream update" >&2
                exit 1
            fi
            echo "install.sh: updated upstream to $addr"
        else
            echo "install.sh: warning: no 'upstream =' found in /etc/eyelid/eyelid.toml; keeping configured upstream" >&2
        fi
    fi
fi

# 9. Service start
if ! rc-update show default 2>/dev/null | grep -qw eyelidd; then
    rc-update add eyelidd default
fi

if rc-service eyelidd status >/dev/null 2>&1; then
    rc-service eyelidd restart
else
    rc-service eyelidd start
fi

sleep 1

if ! rc-service eyelidd status >/dev/null 2>&1; then
    echo "install.sh: eyelidd failed to start; last errors:" >&2
    if [ -f /var/log/eyelid/eyelidd.err ]; then
        tail -n 20 /var/log/eyelid/eyelidd.err >&2
    fi
    exit 1
fi

# 10. Resolver update (only with --set-resolver; idempotent, never duplicate)
if [ "$SET_RESOLVER" -eq 1 ]; then
    # /etc/resolv.conf.head
    if [ ! -f /etc/resolv.conf.head ] || ! grep -qxF "$MARK" /etc/resolv.conf.head 2>/dev/null; then
        tmp_head="$(mktemp)"
        trap 'rm -f "$tmp_head"' EXIT INT TERM
        printf '%s\nnameserver 127.0.0.1\n' "$MARK" > "$tmp_head"
        if [ -f /etc/resolv.conf.head ]; then
            cat /etc/resolv.conf.head >> "$tmp_head"
        fi
        cat "$tmp_head" > /etc/resolv.conf.head
        chmod 0644 /etc/resolv.conf.head
        rm -f "$tmp_head"
        trap - EXIT INT TERM
    fi

    # /etc/resolv.conf
    if ! grep -qxF "$MARK" /etc/resolv.conf; then
        tmp_conf="$(mktemp)"
        trap 'rm -f "$tmp_conf"' EXIT INT TERM
        awk -v mark="$MARK" '
        BEGIN { inserted = 0 }
        /^nameserver/ && !inserted {
            print mark
            print "nameserver 127.0.0.1"
            inserted = 1
        }
        { print }
        END {
            if (!inserted) {
                print mark
                print "nameserver 127.0.0.1"
            }
        }
        ' /etc/resolv.conf > "$tmp_conf"
        cat "$tmp_conf" > /etc/resolv.conf
        rm -f "$tmp_conf"
        trap - EXIT INT TERM
    fi
fi

# 11. Summary
echo "install.sh: service status:"
rc-service eyelidd status
echo "install.sh: log path: /var/log/eyelid/eyelidd.ndjson"
echo "install.sh: dashboard: eyelid-top (requires membership in group eyelid)"
echo "install.sh: reload blocklist without restart: rc-service eyelidd reload"
echo "install.sh: uninstall: $REPO/scripts/uninstall.sh"
