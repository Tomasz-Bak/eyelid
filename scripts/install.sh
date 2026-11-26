#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MARK='# eyelid-managed: route DNS through eyelidd'

VIEWER=""

# 1. Arguments
while [ $# -gt 0 ]; do
    case "$1" in
        --viewer)
            VIEWER="${2:-}"
            if [ -z "$VIEWER" ]; then
                echo "Usage: install.sh [--viewer USER]" >&2
                exit 2
            fi
            shift 2
            ;;
        -h|--help)
            echo "Usage: install.sh [--viewer USER]"
            exit 0
            ;;
        *)
            echo "Usage: install.sh [--viewer USER]" >&2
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
    echo "install.sh: missing $REPO/target/release/eyelidd; build first: cargo build --release -p eyelid-daemon -p eyelid-tui -p eyelid-log" >&2
    exit 1
fi

if [ ! -f "$REPO/target/release/eyelid-top" ]; then
    echo "install.sh: missing $REPO/target/release/eyelid-top; build first: cargo build --release -p eyelid-daemon -p eyelid-tui -p eyelid-log" >&2
    exit 1
fi

if [ ! -f "$REPO/target/release/eyelid-log" ]; then
    echo "install.sh: missing $REPO/target/release/eyelid-log; build first: cargo build --release -p eyelid-daemon -p eyelid-tui -p eyelid-log" >&2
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

# 4b. Legacy resolver cleanup. Earlier versions proxied DNS and, with --set-resolver, pointed
# resolv.conf at 127.0.0.1. eyelidd now only observes DNS and nothing listens there any more, so
# the entry must go BEFORE the new daemon starts or name resolution breaks.
for file in /etc/resolv.conf.head /etc/resolv.conf; do
    if [ -f "$file" ] && [ ! -L "$file" ] && grep -qxF "$MARK" "$file"; then
        tmp="$(mktemp)"
        trap 'rm -f "$tmp"' EXIT INT TERM
        awk -v mark="$MARK" '
        $0 == mark { skip = 1; next }
        skip && $0 ~ /^nameserver[[:space:]]+127\.0\.0\.1[[:space:]]*$/ { skip = 0; next }
        { skip = 0; print }
        ' "$file" > "$tmp"
        cat "$tmp" > "$file"
        rm -f "$tmp"
        trap - EXIT INT TERM
        echo "install.sh: removed the legacy eyelidd nameserver entry from $file (eyelidd no longer proxies DNS)"
    fi
done

if [ -f /etc/resolv.conf.head ] && [ ! -s /etc/resolv.conf.head ]; then
    rm -f /etc/resolv.conf.head
fi

if [ -f /etc/resolv.conf ] && ! grep -q '^nameserver' /etc/resolv.conf; then
    echo "install.sh: warning: /etc/resolv.conf has no nameserver left; restart your network service or edit it to restore name resolution" >&2
fi

# 5. Code-owned files (always overwrite)
install -D -m 0755 -o root -g root "$REPO/target/release/eyelidd" /usr/local/bin/eyelidd
install -D -m 0755 -o root -g root "$REPO/target/release/eyelid-top" /usr/local/bin/eyelid-top
install -D -m 0755 -o root -g root "$REPO/target/release/eyelid-log" /usr/local/bin/eyelid-log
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

# 6b2. Ensure the orphaned-output check knows the log path in existing configs (idempotent;
# an existing log_path, even a different one, is never overwritten)
if ! grep -qE '^[[:space:]]*log_path[[:space:]]*=' /etc/eyelid/eyelid.toml; then
    if grep -qE '^\[daemon\][[:space:]]*$' /etc/eyelid/eyelid.toml; then
        sed -i -E '/^\[daemon\][[:space:]]*$/a log_path = "/var/log/eyelid/eyelidd.ndjson"' /etc/eyelid/eyelid.toml
    else
        printf '\n[daemon]\nlog_path = "/var/log/eyelid/eyelidd.ndjson"\n' >> /etc/eyelid/eyelid.toml
    fi
    echo "install.sh: added log_path = \"/var/log/eyelid/eyelidd.ndjson\" to /etc/eyelid/eyelid.toml"
fi

# 7. Config validation
if ! /usr/local/bin/eyelidd --config /etc/eyelid/eyelid.toml --check-caps >/dev/null; then
    echo "install.sh: /etc/eyelid/eyelid.toml failed validation" >&2
    exit 1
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

# 11. Summary
echo "install.sh: service status:"
rc-service eyelidd status
echo "install.sh: log path: /var/log/eyelid/eyelidd.ndjson"
echo "install.sh: dashboard: eyelid-top (requires membership in group eyelid)"
echo "install.sh: reload blocklist without restart: rc-service eyelidd reload"
echo "install.sh: uninstall: $REPO/scripts/uninstall.sh"
