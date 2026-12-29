#!/usr/bin/env bash
# Runs the test stages, so the root-only checks (eBPF taps, privilege drop, the log keeper's
# append-only flag, fanotify, seal key handling) need no root on the host. `unit` runs in an
# unprivileged container. The privileged stages (daemon, install, systemd) run as root in a qemu
# VM that boots the host's own kernel, so an eyelidd installed on the host never sees them; the
# root filesystem is the stage's Docker image. `--no-vm` runs them in privileged containers on
# the host kernel instead. Needs the Docker daemon (membership in group `docker` is enough) and,
# for the VM, access to /dev/kvm and a kernel image: /boot/vmlinuz-$(uname -r), copied into the VM
# cache on first use, so later runs boot the cached copy when /boot is unavailable.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="eyelid-test:latest"
USAGE="Usage: docker-test.sh [--no-vm] [unit|e2e|daemon|install|systemd]...   (default: all)
  --no-vm  run the privileged stages in privileged containers on the host kernel (the host's eyelidd sees them)
  unit     non-root: warning-free build and the whole unit test suite
  e2e      the three privileged stages below
  daemon   root in a VM: eyelidd with eBPF taps, log keeper, sealing, rotation, retention, verify, hardware inventory, USB hotplug monitoring, eyelid-top snapshots and alert export, eyelid-log alerts
  install  root in a VM under OpenRC: install.sh (fresh, re-install, refusals, hardware baseline, --early-boot, man pages, viewer eyelid-top) and uninstall.sh
  systemd  root in a VM under systemd: install.sh --init systemd, units, readiness, watchdog, journal priorities, sandbox"

stages=()
vm=1
for arg in "$@"; do
    case "$arg" in
        --no-vm) vm=0 ;;
        -h|--help) echo "$USAGE"; exit 0 ;;
        unit|daemon|install|systemd) stages+=("$arg") ;;
        e2e) stages+=(daemon install systemd) ;;
        *) echo "$USAGE" >&2; exit 2 ;;
    esac
done
[ "${#stages[@]}" -gt 0 ] || stages=(unit daemon install systemd)

command -v docker >/dev/null || { echo "docker-test.sh: docker not installed" >&2; exit 1; }
docker info >/dev/null 2>&1 || {
    echo "docker-test.sh: docker daemon not reachable; start it once as root: rc-service docker start (at boot: rc-update add docker default)" >&2
    exit 1
}

# Image build and crate download use the host network: the bridge network cannot reach a
# resolver that is only routable from the host (VPN or local DNS). The stages then run offline.
docker build -q --network host -t "$IMAGE" -f "$REPO/docker/Dockerfile" "$REPO/docker" >/dev/null

common=(--rm -v "$REPO:/src:ro" -w /src -v eyelid-test-target:/target
        -v eyelid-test-cargo-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target)
docker run "${common[@]}" --network host --user tester "$IMAGE" cargo fetch --locked -q
common+=(-e CARGO_NET_OFFLINE=true)
# --no-vm only. --pid=host: the taps report init-namespace pids, which the e2e assertions compare with $$.
priv=(--privileged --pid=host --user root)
# The daemon stage's hotplug checks load kernel modules of the host's running kernel (README,
# "Prerequisites"); each missing module makes its check print a SKIP line.
HOTPLUG_MODULES=(dummy_hcd libcomposite usb_f_hid usb_f_mass_storage scsi_debug netdevsim)
kmods="/lib/modules/$(uname -r)"
if [ -d "$kmods" ]; then priv+=(-v "$kmods:$kmods:ro"); fi

# missing_modules: the HOTPLUG_MODULES neither built in nor present as a module file.
missing_modules() {
    local m alt missing=()
    for m in "${HOTPLUG_MODULES[@]}"; do
        alt="${m//_/-}"
        if [ -d "$kmods" ] && { grep -qE "/($m|$alt)\.ko" "$kmods/modules.builtin" 2>/dev/null \
            || [ -n "$(find "$kmods" \( -name "$m.ko*" -o -name "$alt.ko*" \) -print -quit 2>/dev/null)" ]; }; then
            continue
        fi
        missing+=("$m")
    done
    echo "${missing[*]}"
}

# systemd stage, --no-vm: boots the systemd image as PID 1 in a detached container, runs the stage with
# `docker exec` and always removes the container. Returns the stage's exit code.
run_systemd_stage() {
    local name="eyelid-test-systemd-$$" rc=0
    mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
    docker run -d --name "$name" "${common[@]}" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock \
        -v "$EYELID_E2E_OUT:/out" eyelid-test-systemd:latest >/dev/null
    trap 'docker rm -f '"$name"' >/dev/null 2>&1 || true' EXIT
    trap 'exit 130' INT TERM
    local up=0
    for _ in $(seq 1 300); do
        if docker exec "$name" test -S /run/systemd/private 2>/dev/null; then up=1; break; fi
        sleep 0.2
    done
    [ "$up" -eq 1 ] || { docker logs "$name" >&2 || true; echo "docker-test.sh: systemd did not come up in the container" >&2; return 1; }
    local state
    state="$(docker exec "$name" timeout 120 systemctl is-system-running --wait 2>&1 || true)"
    if [ "$state" != running ]; then
        echo "docker-test.sh: container boot ended in state '$state'" >&2
        docker exec "$name" systemctl --failed --no-pager >&2 || true
        return 1
    fi
    docker exec "$name" bash /src/docker/stages.sh systemd || rc=$?
    docker rm -f "$name" >/dev/null 2>&1 || true
    trap - EXIT INT TERM
    return "$rc"
}

# --- VM mode -------------------------------------------------------------------------------
# Disks (docker/vm-init.sh): root = the stage's image, inputs = the working tree (tracked and
# untracked, not ignored) and the cargo registry, the host's /lib/modules/<release>, a persistent
# cache holding /target, /out for failure artifacts, a scratch ext4 for the append-only log
# directory (the kernel need not have loop devices). Root images and the cache live in $VM_CACHE;
# everything else in a per-run temp dir.
VM_CACHE="${EYELID_VM_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/eyelid-vm}"
# Kernel release the VM boots: the running one unless EYELID_VM_RELEASE names a cached one.
VM_REL="${EYELID_VM_RELEASE:-$(uname -r)}"
VM_TIMEOUT="${EYELID_VM_TIMEOUT:-2400}"
VM_MEM="${EYELID_VM_MEM:-4G}"
VM_CPUS="$(n="$(nproc)"; echo $((n > 8 ? 8 : n)))"
vm_tmp=""

vm_unavailable() {
    echo "docker-test.sh: VM mode unavailable: $1" >&2
    echo "docker-test.sh: use --no-vm to run the privileged stages in containers on the host kernel (the host's eyelidd then sees them)" >&2
    exit 1
}

vm_check() {
    local t
    for t in qemu-system-x86_64 qemu-img mke2fs debugfs git; do
        command -v "$t" >/dev/null || vm_unavailable "$t not installed"
    done
    [ -r /dev/kvm ] && [ -w /dev/kvm ] || vm_unavailable "no read/write access to /dev/kvm"
    mkdir -p "$VM_CACHE"
    vm_kernel
    vm_tmp="$(mktemp -d)"
    trap 'rm -rf "$vm_tmp"' EXIT
    trap 'exit 130' INT TERM
}

# vm_kernel: VM_KERNEL is the cached image of $VM_REL. A readable /boot/vmlinuz-$VM_REL refreshes
# the copy; without one the cached copy is used, and the modules image must be cached too.
vm_kernel() {
    local boot="/boot/vmlinuz-$VM_REL"
    VM_KERNEL="$VM_CACHE/vmlinuz-$VM_REL"
    if [ -r "$boot" ]; then
        if ! cmp -s "$boot" "$VM_KERNEL"; then
            cp "$boot" "$VM_KERNEL.tmp" && mv "$VM_KERNEL.tmp" "$VM_KERNEL"
            echo "docker-test.sh: cached the kernel image $boot in the VM cache directory"
        fi
    elif [ -f "$VM_KERNEL" ]; then
        echo "docker-test.sh: $boot is not readable; booting the cached copy"
    else
        vm_unavailable "no kernel image for $VM_REL: $boot is not readable and the VM cache ($VM_CACHE) has none"
    fi
    if [ ! -f "$VM_CACHE/modules-$VM_REL.img" ] && [ ! -d "/lib/modules/$VM_REL" ]; then
        vm_unavailable "no modules for $VM_REL: /lib/modules/$VM_REL does not exist and the VM cache has no modules image"
    fi
}

# mke2fs_dir IMG DIR EXTRA_MB: an ext4 image holding DIR (unprivileged: files are owned by the invoking user).
mke2fs_dir() {
    local kb
    kb="$(du -sk "$2" | cut -f1)"
    truncate -s "$((kb / 1024 * 11 / 10 + $3))M" "$1"
    mke2fs -q -t ext4 -i 8192 -d "$2" "$1"
}

# vm_rootfs KIND IMAGE: sets VM_ROOT to the root filesystem image of IMAGE (built once per image
# and init script version; the image's ENV goes to /etc/eyelid-vm-env). Docker exports the image; a root container writes the ext4 image,
# since an unprivileged mke2fs cannot keep ownership.
vm_rootfs() {
    local kind="$1" img="$2" id sum
    id="$(docker image inspect -f '{{.Id}}' "$img")"
    id="${id#sha256:}"
    sum="$(sha256sum "$REPO/docker/vm-init.sh")"
    VM_ROOT="$VM_CACHE/rootfs-$kind-${id:0:12}-${sum:0:8}.img"
    [ -f "$VM_ROOT" ] && return 0
    echo "docker-test.sh: building the VM root filesystem for $img (cached in the VM cache directory)"
    rm -f "$VM_CACHE/rootfs-$kind-"*
    local cid env
    cid="$(docker create "$img")"
    env="$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$img")"
    docker export "$cid" | docker run -i --rm --user root -e "HOST_UID=$(id -u)" -e "OUT=rootfs-$kind.tmp" -e "IMG_ENV=$env" \
        -v "$VM_CACHE:/o" -v "$REPO/docker/vm-init.sh:/vm-init.sh:ro" "$img" sh -ec '
            mkdir /r
            tar -C /r -xpf -
            install -m 0755 /vm-init.sh /r/usr/sbin/eyelid-vm-init
            printf "%s\n" "$IMG_ENV" >/r/etc/eyelid-vm-env
            mb=$(( $(du -sk /r | cut -f1) / 1024 * 12 / 10 + 768 ))
            truncate -s ${mb}M /o/$OUT
            mke2fs -q -t ext4 -i 8192 -d /r /o/$OUT
            chown "$HOST_UID" /o/$OUT' || { docker rm "$cid" >/dev/null; rm -f "$VM_CACHE/rootfs-$kind.tmp"; return 1; }
    docker rm "$cid" >/dev/null
    mv "$VM_CACHE/rootfs-$kind.tmp" "$VM_ROOT"
}

# vm_inputs IMAGE: $vm_tmp/in.img with the working tree and the cargo registry.
vm_inputs() {
    local d="$vm_tmp/in"
    mkdir -p "$d/src" "$d/registry"
    git -C "$REPO" ls-files -z -co --exclude-standard | tar -C "$REPO" --null -T - --ignore-failed-read -cf - 2>/dev/null \
        | tar -C "$d/src" --no-same-owner -xf -
    docker run --rm -v eyelid-test-cargo-registry:/r:ro --user tester "$1" tar -C /r -cf - . \
        | tar -C "$d/registry" --no-same-owner -xf -
    mke2fs_dir "$vm_tmp/in.img" "$d" 32
    rm -rf "$d"
}

# vm_static_images: the host's modules (per release) and the persistent /target cache.
vm_static_images() {
    VM_MODULES="$VM_CACHE/modules-$VM_REL.img"
    if [ ! -f "$VM_MODULES" ]; then
        echo "docker-test.sh: building the VM modules image from /lib/modules/$VM_REL"
        mke2fs_dir "$VM_MODULES.tmp" "/lib/modules/$VM_REL" 64
        mv "$VM_MODULES.tmp" "$VM_MODULES"
    fi
    VM_TARGET="$VM_CACHE/target.img"
    if [ ! -f "$VM_TARGET" ]; then
        truncate -s 24G "$VM_TARGET.tmp"
        mke2fs -q -t ext4 -m 0 -i 32768 -L eyelid-target "$VM_TARGET.tmp"
        mv "$VM_TARGET.tmp" "$VM_TARGET"
    fi
}

# run_vm_stage KIND IMAGE VMSTAGE: boots the VM and returns the stage's exit code. A VM that ends
# without the sentinel line fails. Failure artifacts of the stage land in $EYELID_E2E_OUT/e2e.
run_vm_stage() {
    local kind="$1" img="$2" vstage="$3" rc log="$vm_tmp/console.log" qrc
    vm_rootfs "$kind" "$img"
    vm_inputs "$img"
    vm_static_images
    qemu-img create -q -f qcow2 -b "$VM_ROOT" -F raw "$vm_tmp/root.qcow2"
    truncate -s 256M "$vm_tmp/out.img"
    mke2fs -q -t ext4 "$vm_tmp/out.img"
    truncate -s 128M "$vm_tmp/scratch.img"
    mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
    echo "docker-test.sh: booting the host kernel in a VM for stage $vstage ($VM_CPUS cpus, $VM_MEM)"
    set +e
    timeout --foreground "$VM_TIMEOUT" qemu-system-x86_64 -enable-kvm -cpu host -m "$VM_MEM" -smp "$VM_CPUS" \
        -kernel "$VM_KERNEL" \
        -append "console=ttyS0 quiet loglevel=3 root=/dev/vda rootfstype=ext4 rw init=/usr/sbin/eyelid-vm-init panic=1 eyelid.stage=$vstage" \
        -nodefaults -display none -chardev stdio,id=con,signal=off -serial chardev:con -no-reboot -nic none \
        -device qemu-xhci,id=xhci -device usb-kbd,bus=xhci.0 \
        -drive "file=$vm_tmp/root.qcow2,if=virtio,format=qcow2" \
        -drive "file=$vm_tmp/in.img,if=virtio,format=raw,readonly=on" \
        -drive "file=$VM_MODULES,if=virtio,format=raw,readonly=on" \
        -drive "file=$VM_TARGET,if=virtio,format=raw" \
        -drive "file=$vm_tmp/out.img,if=virtio,format=raw" \
        -drive "file=$vm_tmp/scratch.img,if=virtio,format=raw" \
        </dev/null 2>&1 | tee "$log"
    qrc="${PIPESTATUS[0]}"
    set -e
    rc="$(grep -a -o 'EYELID-VM-RC=[0-9]*' "$log" | tail -1 | cut -d= -f2)"
    mkdir -p "$vm_tmp/outx"
    debugfs -R "rdump / $vm_tmp/outx" "$vm_tmp/out.img" >/dev/null 2>&1 || true
    if [ -d "$vm_tmp/outx/e2e" ]; then
        rm -rf "$EYELID_E2E_OUT/e2e"
        mv "$vm_tmp/outx/e2e" "$EYELID_E2E_OUT/e2e"
    fi
    if [ -z "$rc" ]; then
        cp "$log" "$EYELID_E2E_OUT/vm-console.log"
        echo "docker-test.sh: the VM ended without a result (qemu exit $qrc; 124 = timeout of ${VM_TIMEOUT}s); console log: \$EYELID_E2E_OUT/vm-console.log" >&2
        rc=1
    fi
    rm -rf "$vm_tmp/outx" "$vm_tmp"/*.img "$vm_tmp/root.qcow2" "$vm_tmp/console.log"
    return "$rc"
}

# build_systemd_image: the systemd stage's image.
build_systemd_image() {
    docker build -q --network host -t eyelid-test-systemd:latest -f "$REPO/docker/Dockerfile.systemd" "$REPO/docker" >/dev/null
}

privileged=0
for stage in "${stages[@]}"; do [ "$stage" = unit ] || privileged=1; done
if [ "$privileged" -eq 1 ]; then
    if [ "$vm" -eq 1 ]; then
        vm_check
    else
        echo "docker-test.sh: --no-vm: the privileged stages run on the host kernel; an eyelidd installed on the host logs their devices, execs and alerts (README, Prerequisites)" >&2
    fi
fi

for stage in "${stages[@]}"; do
    start=$SECONDS
    case "$stage" in
        unit) docker run "${common[@]}" --user tester "$IMAGE" bash /src/docker/stages.sh unit ;;
        daemon)
            # The VM boots $VM_REL; without its /lib/modules (cached modules image only) nothing to list.
            [ "$vm" -eq 0 ] || kmods="/lib/modules/$VM_REL"
            if [ -d "$kmods" ]; then
                missing="$(missing_modules)"
                [ -z "$missing" ] || echo "docker-test.sh: kernel ${kmods##*/} lacks hotplug test modules: $missing (their checks will SKIP; see README, Prerequisites)" >&2
            fi
            if [ "$vm" -eq 1 ]; then
                run_vm_stage openrc "$IMAGE" e2e || exit $?
            else
                mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
                docker run "${common[@]}" "${priv[@]}" -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh e2e
            fi ;;
        install)
            if [ "$vm" -eq 1 ]; then
                run_vm_stage openrc "$IMAGE" install || exit $?
            else
                # Own pid namespace: OpenRC and supervise-daemon manage the service inside the container.
                mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
                docker run "${common[@]}" --privileged --user root -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh install
            fi ;;
        systemd)
            build_systemd_image
            if [ "$vm" -eq 1 ]; then
                run_vm_stage systemd eyelid-test-systemd:latest systemd || exit $?
            else
                run_systemd_stage || exit $?
            fi ;;
    esac
    echo "docker-test.sh: stage $stage: $((SECONDS - start)) s"
done
echo "docker-test.sh: PASSED: ${stages[*]}"
