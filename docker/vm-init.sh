#!/bin/bash
# Init of the test VM (scripts/docker-test.sh boots the host kernel with this as init=; it is
# installed into the root filesystem image as /usr/sbin/eyelid-vm-init). Mounts the disks, runs
# docker/stages.sh <stage> from /src, prints `EYELID-VM-RC=<rc>` on the console and powers off.
# Stage `systemd`: this script execs systemd as PID 1 and a one-shot unit runs the stage.
#
# Disks, in the order qemu attaches them:
#   vda root (the stage's Docker image)  vdb inputs (src/, registry/)  vdc /lib/modules/<release>
#   vdd persistent cache (target/)       vde /out artifacts             vdf scratch ext4 for stages.sh
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export EYELID_VM=1 EYELID_APPEND_DEV=/dev/vdf
# The image's ENV (PATH, CARGO_HOME, ...), which a kernel-started init does not inherit.
set -a
. /etc/eyelid-vm-env
set +a

# poweroff RC: sentinel for docker-test.sh, flush, power off (reboot is the fallback: qemu runs -no-reboot).
poweroff_vm() {
    printf '\nEYELID-VM-RC=%s\n' "$1"
    sync
    echo s >/proc/sysrq-trigger
    echo u >/proc/sysrq-trigger
    echo o >/proc/sysrq-trigger
    sleep 5
    echo b >/proc/sysrq-trigger
    sleep 60
}

run_stage() { # STAGE
    local rc=0
    bash /src/docker/stages.sh "$1" </dev/null || rc=$?
    poweroff_vm "$rc"
}

# The stage runs as a unit of the booted system, once systemd reports `running`.
run_systemd_stage() {
    local state
    state="$(timeout 120 systemctl is-system-running --wait 2>&1 || true)"
    if [ "$state" != running ]; then
        echo "eyelid-vm-init: boot ended in state '$state'" >&2
        systemctl --failed --no-pager >&2 || true
        poweroff_vm 1
        return
    fi
    run_stage systemd
}

case "${1:-}" in
    systemd-stage) run_systemd_stage; exit 0 ;;
esac

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mountpoint -q /dev || mount -t devtmpfs devtmpfs /dev
mkdir -p /dev/pts /dev/shm
ln -sf /proc/self/fd /dev/fd
ln -sf /proc/self/fd/0 /dev/stdin
ln -sf /proc/self/fd/1 /dev/stdout
ln -sf /proc/self/fd/2 /dev/stderr
mount -t devpts devpts /dev/pts
mount -t tmpfs tmpfs /dev/shm

stage="$(sed -n 's/.*eyelid\.stage=\([a-z0-9]*\).*/\1/p' /proc/cmdline)"
rel="$(uname -r)"
mkdir -p /in /src /out "/lib/modules/$rel" /target /cache
mount -o ro /dev/vdb /in
mount --bind /in/src /src
mount -o ro /dev/vdc "/lib/modules/$rel"
mount /dev/vdd /cache
mkdir -p /cache/target
chown 1000:1000 /cache/target
mount --bind /cache/target /target
mount /dev/vde /out
# Cargo writes into the registry directory; the inputs disk is read-only.
cp -a /in/registry/. /usr/local/cargo/registry/
chown -R 1000:1000 /usr/local/cargo/registry

cd /src
hostname eyelid-vm
echo '127.0.0.1 localhost eyelid-vm' >/etc/hosts
ip link set lo up

# /run stays on the root filesystem (as in a container) for OpenRC, whose state directories the
# image ships there; systemd gets a tmpfs.
if [ "$stage" = systemd ]; then
    mount -t tmpfs -o mode=0755 tmpfs /run
    install -d /run/systemd/system/multi-user.target.wants
    cat >/run/systemd/system/vmstage.service <<EOF
[Unit]
Description=Test VM stage runner
After=multi-user.target

[Service]
Type=simple
EnvironmentFile=/etc/eyelid-vm-env
Environment=EYELID_VM=1 EYELID_APPEND_DEV=$EYELID_APPEND_DEV
ExecStart=/usr/sbin/eyelid-vm-init systemd-stage
WorkingDirectory=/src
StandardInput=null
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console

[Install]
WantedBy=multi-user.target
EOF
    ln -s ../vmstage.service /run/systemd/system/multi-user.target.wants/vmstage.service
    exec /lib/systemd/systemd
fi

mount -t cgroup2 cgroup2 /sys/fs/cgroup
case "$stage" in
    e2e|install) run_stage "$stage" ;;
    *) echo "eyelid-vm-init: no stage on the kernel command line" >&2; poweroff_vm 2 ;;
esac
