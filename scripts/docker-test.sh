#!/usr/bin/env bash
# Runs the test stages in containers, so the root-only checks (eBPF taps, privilege drop, the log
# keeper's append-only flag, fanotify, seal key handling) need no root on the host. Only the
# Docker daemon itself must be running; membership in group `docker` is enough to use it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="eyelid-test:latest"
USAGE="Usage: docker-test.sh [unit|e2e|daemon|install|systemd]...   (default: all)
  unit     non-root: warning-free build and the whole unit test suite
  e2e      the three privileged stages below
  daemon   root: eyelidd with eBPF taps, log keeper, sealing, rotation, retention, verify, hardware inventory, USB hotplug monitoring, eyelid-top snapshots and alert export, eyelid-log alerts
  install  root under OpenRC: install.sh (fresh, re-install, refusals, hardware baseline, --early-boot, man pages, viewer eyelid-top) and uninstall.sh
  systemd  root under systemd (booted container): install.sh --init systemd, units, readiness, watchdog, journal priorities, sandbox"

stages=()
for arg in "$@"; do
    case "$arg" in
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
# --pid=host: the taps report init-namespace pids, which the e2e assertions compare with $$.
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

# systemd stage: boots the systemd image as PID 1 in a detached container, runs the stage with
# `docker exec` and always removes the container. Returns the stage's exit code.
run_systemd_stage() {
    local name="eyelid-test-systemd-$$" rc=0
    mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
    docker build -q --network host -t eyelid-test-systemd:latest -f "$REPO/docker/Dockerfile.systemd" "$REPO/docker" >/dev/null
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

for stage in "${stages[@]}"; do
    case "$stage" in
        unit) docker run "${common[@]}" --user tester "$IMAGE" bash /src/docker/stages.sh unit ;;
        daemon)
            missing="$(missing_modules)"
            [ -z "$missing" ] || echo "docker-test.sh: kernel $(uname -r) lacks hotplug test modules: $missing (their checks will SKIP; see README, Prerequisites)" >&2
            mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
            docker run "${common[@]}" "${priv[@]}" -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh e2e ;;
        install)
            # Own pid namespace: OpenRC and supervise-daemon manage the service inside the container.
            mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
            docker run "${common[@]}" --privileged --user root -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh install ;;
        systemd) run_systemd_stage || exit $? ;;
    esac
done
echo "docker-test.sh: PASSED: ${stages[*]}"
