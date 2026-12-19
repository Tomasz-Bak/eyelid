#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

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

# 2. Service shutdown (the notifier first: it follows the daemon's log)
if [ -e /etc/init.d/eyelid-notify ]; then
    if rc-service eyelid-notify status >/dev/null 2>&1; then
        rc-service eyelid-notify stop
    fi
    if rc-update show default 2>/dev/null | grep -qw eyelid-notify; then
        rc-update del eyelid-notify default
    fi
fi

if [ -e /etc/init.d/eyelidd ]; then
    if rc-service eyelidd status >/dev/null 2>&1; then
        rc-service eyelidd stop
    fi
    if rc-update show default 2>/dev/null | grep -qw eyelidd; then
        rc-update del eyelidd default
    fi
fi

# 3. Code-owned file removal
rm -f /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /usr/local/bin/eyelid-notify /etc/init.d/eyelidd /etc/init.d/eyelid-notify /etc/logrotate.d/eyelidd
# Shipped adapters; the directory stays when it holds operator-added adapters
rm -f /usr/local/libexec/eyelid/notify-mako
rmdir /usr/local/libexec/eyelid 2>/dev/null || true

# 4. State handling
if [ "$PURGE" -eq 1 ]; then
    # Log segments (and legacy NDJSON logs) may be append-only; clear the flag so rm can work.
    chattr -R -a /var/log/eyelid 2>/dev/null || true
    rm -rf /etc/eyelid /var/log/eyelid /var/lib/eyelid /run/eyelidd
    rm -f /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /run/eyelid-notify.pid
    if getent passwd eyelid-notify >/dev/null 2>&1; then
        userdel eyelid-notify
    fi
    if getent passwd eyelid >/dev/null 2>&1; then
        userdel eyelid
    fi
    if getent group eyelid >/dev/null 2>&1; then
        groupdel eyelid
    fi
else
    echo "uninstall.sh: kept /etc/eyelid (rules.toml, manifest.b3, notify.toml), /etc/conf.d/eyelidd, /etc/conf.d/eyelid-notify, /var/log/eyelid, /var/lib/eyelid and users eyelid, eyelid-notify (use --purge to remove)"
fi
