#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PURGE=0
FORCE=0
INIT=""
USAGE="Usage: uninstall.sh [--init openrc|systemd] [--purge] [--force]"
INIT_BIN=/usr/local/sbin/eyelid-init

# cmdline_init: the init= value the running kernel was booted with (last one before "--"), or empty.
cmdline_init() {
    awk '{ for (i = 1; i <= NF && $i != "--"; i++) if ($i ~ /^init=/) v = substr($i, 6) } END { print v }' /proc/cmdline 2>/dev/null || true
}

# 1. Arguments and root check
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
        --purge)
            PURGE=1
            shift
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            echo "$USAGE"
            echo "  --init: service manager (default: systemd when /run/systemd/system is a directory, else openrc)"
            echo "  --force: remove $INIT_BIN although the running kernel was booted with init=$INIT_BIN"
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

if [ "$EUID" -ne 0 ]; then
    echo "uninstall.sh: must run as root" >&2
    exit 1
fi

# The early-boot loader may still be the kernel's init=: removing it would make the next boot fall
# back to the initramfs' default init, or panic without an initramfs. Checked before any change.
if [ -e "$INIT_BIN" ] && [ "$(cmdline_init)" = "$INIT_BIN" ]; then
    if [ "$FORCE" -eq 0 ]; then
        echo "uninstall.sh: the running kernel was booted with init=$INIT_BIN; nothing was changed." >&2
        echo "uninstall.sh: remove init=$INIT_BIN from the boot loader configuration first, then rerun with --force (/proc/cmdline shows the parameter until the next boot)." >&2
        exit 1
    fi
    echo "uninstall.sh: --force: removing $INIT_BIN although this boot used init=$INIT_BIN; the boot loader configuration must no longer contain it." >&2
fi

# 2. Service shutdown (the notifier first: it follows the daemon's log)
if [ "$INIT" = systemd ]; then
    for svc in eyelid-notify eyelidd; do
        if [ -e "/usr/local/lib/systemd/system/$svc.service" ]; then
            systemctl disable --now "$svc.service"
        fi
    done
else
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
fi

# 3. Code-owned file removal
rm -f /usr/local/bin/eyelidd /usr/local/bin/eyelid-top /usr/local/bin/eyelid-log /usr/local/bin/eyelid-notify /etc/init.d/eyelidd /etc/init.d/eyelid-notify
rm -f "$INIT_BIN"
rm -f /usr/local/lib/systemd/system/eyelidd.service /usr/local/lib/systemd/system/eyelid-notify.service
if [ "$INIT" = systemd ]; then
    systemctl daemon-reload
fi
# Shipped adapters; the directory stays when it holds operator-added adapters
rm -f /usr/local/libexec/eyelid/notify-mako /usr/local/libexec/eyelid/notify-file /usr/local/libexec/eyelid/manifest-refresh
# Package-manager hooks: the apt drop-in and the portage bashrc block (the rest of bashrc is kept)
rm -f /etc/apt/apt.conf.d/80eyelid-manifest
if [ -f /etc/portage/bashrc ] && grep -q '^# \(BEGIN\|END\) eyelid manifest refresh$' /etc/portage/bashrc; then
    # Strip the block only when BEGIN and END each appear exactly once, in that order
    BLOCK="$(awk '
        /^# BEGIN eyelid manifest refresh$/ { nb++; if (!bl) bl = NR }
        /^# END eyelid manifest refresh$/ { ne++; if (!el) el = NR }
        END { print (nb == 1 && ne == 1 && bl < el) ? "ok" : "bad" }
    ' /etc/portage/bashrc)"
    if [ "$BLOCK" = ok ]; then
        BASHRC_TMP="$(mktemp /etc/portage/.bashrc.XXXXXX)"
        awk '
            /^# BEGIN eyelid manifest refresh$/ { skip = 1; next }
            /^# END eyelid manifest refresh$/ { skip = 0; next }
            !skip { print }
        ' /etc/portage/bashrc >"$BASHRC_TMP"
        cat "$BASHRC_TMP" >/etc/portage/bashrc
        rm -f "$BASHRC_TMP"
    else
        echo "uninstall.sh: /etc/portage/bashrc has unpaired or repeated eyelid markers; leaving it untouched." >&2
        echo "uninstall.sh: remove the '# BEGIN eyelid manifest refresh' ... '# END eyelid manifest refresh' block by hand." >&2
    fi
fi
# Manual pages
rm -f /usr/local/share/man/man8/eyelidd.8 /usr/local/share/man/man1/eyelid-log.1 /usr/local/share/man/man1/eyelid-notify.1 /usr/local/share/man/man1/eyelid-top.1
rmdir /usr/local/libexec/eyelid 2>/dev/null || true

# 4. State handling
if [ "$PURGE" -eq 1 ]; then
    # Log segments may be append-only; clear the flag so rm can work.
    chattr -R -a /var/log/eyelid 2>/dev/null || true
    rm -f /usr/local/lib/tmpfiles.d/eyelid.conf /usr/local/lib/systemd/user/eyelid-notify-desktop.service
    rm -rf /etc/eyelid /var/log/eyelid /var/log/eyelid-notify /var/lib/eyelid /run/eyelidd
    rm -f /etc/conf.d/eyelidd /etc/conf.d/eyelid-notify /etc/conf.d/eyelidd.2*Z /etc/conf.d/eyelid-notify.2*Z /run/eyelid-notify.pid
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
    if [ "$INIT" = systemd ]; then
        echo "uninstall.sh: kept /etc/eyelid (rules.toml, blocklist.txt, manifest.b3, images/, hardware.toml, notify.toml), /var/log/eyelid, /var/log/eyelid-notify, /var/lib/eyelid, the tmpfiles entry, the desktop user unit and users eyelid, eyelid-notify (use --purge to remove)"
    else
        echo "uninstall.sh: kept /etc/eyelid (rules.toml, blocklist.txt, manifest.b3, images/, hardware.toml, notify.toml), /etc/conf.d/eyelidd, /etc/conf.d/eyelid-notify, /var/log/eyelid, /var/log/eyelid-notify, /var/lib/eyelid and users eyelid, eyelid-notify (use --purge to remove)"
    fi
fi
