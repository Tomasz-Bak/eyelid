#!/usr/bin/env bash
# Runs the test stages in containers, so the root-only checks (eBPF taps, privilege drop, the log
# keeper's append-only flag, fanotify, seal key handling) need no root on the host. Only the
# Docker daemon itself must be running; membership in group `docker` is enough to use it.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="eyelid-test:latest"
USAGE="Usage: docker-test.sh [unit|e2e|daemon|install]...   (default: all)
  unit     non-root: warning-free build and the whole unit test suite
  e2e      both privileged stages below
  daemon   root: eyelidd with eBPF taps, log keeper, sealing, rotation, retention, verify
  install  root under OpenRC: install.sh (fresh, re-install, refusals, NDJSON upgrade) and uninstall.sh"

stages=()
for arg in "$@"; do
    case "$arg" in
        -h|--help) echo "$USAGE"; exit 0 ;;
        unit|daemon|install) stages+=("$arg") ;;
        e2e) stages+=(daemon install) ;;
        *) echo "$USAGE" >&2; exit 2 ;;
    esac
done
[ "${#stages[@]}" -gt 0 ] || stages=(unit daemon install)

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

for stage in "${stages[@]}"; do
    case "$stage" in
        unit) docker run "${common[@]}" --user tester "$IMAGE" bash /src/docker/stages.sh unit ;;
        daemon)
            mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
            docker run "${common[@]}" "${priv[@]}" -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh e2e ;;
        install)
            # Own pid namespace: OpenRC and supervise-daemon manage the service inside the container.
            mkdir -p "${EYELID_E2E_OUT:=/tmp/eyelid-e2e}"
            docker run "${common[@]}" --privileged --user root -v "$EYELID_E2E_OUT:/out" "$IMAGE" bash /src/docker/stages.sh install ;;
    esac
done
echo "docker-test.sh: PASSED: ${stages[*]}"
