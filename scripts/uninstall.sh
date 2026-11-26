#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MARK='# eyelid-managed: route DNS through eyelidd'

PURGE=0

# 1. Arguments and root check
while [ $# -gt 0 ]; do
    case "$1" in
        --purge)
            PURGE=1
            shift
            ;;
        -h|--help)
            echo "Usage: uninstall.sh [--purge]"
            exit 0
            ;;
        *)
            echo "Usage: uninstall.sh [--purge]" >&2
            exit 2
            ;;
    esac
done

if [ "$EUID" -ne 0 ]; then
    echo "uninstall.sh: must run as root" >&2
    exit 1
fi

# 2. Resolver cleanup FIRST
for file in /etc/resolv.conf.head /etc/resolv.conf; do
    if [ -f "$file" ] && grep -qxF "$MARK" "$file"; then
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
    fi
done

if [ -f /etc/resolv.conf.head ] && [ ! -s /etc/resolv.conf.head ]; then
    rm -f /etc/resolv.conf.head
fi

# 3. Service shutdown
if [ -e /etc/init.d/eyelidd ]; then
    if rc-service eyelidd status >/dev/null 2>&1; then
        rc-service eyelidd stop
    fi
    if rc-update show default 2>/dev/null | grep -qw eyelidd; then
        rc-update del eyelidd default
    fi
fi

# 4. Code-owned file removal
rm -f /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /etc/init.d/eyelidd /etc/logrotate.d/eyelidd

# 5. State handling
if [ "$PURGE" -eq 1 ]; then
    # The NDJSON log and its first archive may be append-only; clear the flag so rm can work.
    chattr -R -a /var/log/eyelid 2>/dev/null || true
    rm -rf /etc/eyelid /var/log/eyelid /run/eyelidd
    rm -f /etc/conf.d/eyelidd
    if getent passwd eyelid >/dev/null 2>&1; then
        userdel eyelid
    fi
    if getent group eyelid >/dev/null 2>&1; then
        groupdel eyelid
    fi
else
    echo "uninstall.sh: kept /etc/eyelid, /etc/conf.d/eyelidd, /var/log/eyelid and user eyelid (use --purge to remove)"
fi
