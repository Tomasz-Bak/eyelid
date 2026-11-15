#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="eyelid-test:latest"

target_vol="eyelid-test-target"
modeenv=()
coverage=0
mutants=0

if [ "$#" -eq 1 ]; then
    case "$1" in
        -h|--help)
            echo "Usage: docker-test.sh [--coverage|--mutants]"
            echo "Stages: unit (non-root build + tests), taps (root eBPF tests), e2e (root daemon smoke), report (coverage summary; --coverage only), mutants (cargo-mutants mutation testing; --mutants only)"
            exit 0
            ;;
        --coverage)
            target_vol="eyelid-test-cov-target"
            modeenv=(-e EYELID_COVERAGE=1)
            coverage=1
            ;;
        --mutants)
            mutants=1
            ;;
        *)
            echo "Usage: docker-test.sh [--coverage|--mutants]" >&2
            echo "Stages: unit (non-root build + tests), taps (root eBPF tests), e2e (root daemon smoke), report (coverage summary; --coverage only), mutants (cargo-mutants mutation testing; --mutants only)" >&2
            exit 2
            ;;
    esac
elif [ "$#" -gt 1 ]; then
    echo "Usage: docker-test.sh [--coverage|--mutants]" >&2
    echo "Stages: unit (non-root build + tests), taps (root eBPF tests), e2e (root daemon smoke), report (coverage summary; --coverage only), mutants (cargo-mutants mutation testing; --mutants only)" >&2
    exit 2
fi

command -v docker >/dev/null || { echo "docker-test.sh: docker not installed" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "docker-test.sh: docker daemon not reachable; start it once as root: rc-service docker start (boot: rc-update add docker default)" >&2; exit 1; }

docker build -t "$IMAGE" -f "$REPO/docker/Dockerfile" "$REPO/docker"

common=(--rm -v "$REPO:/src:ro" -w /src -v "$target_vol:/target" -v eyelid-test-cargo-registry:/usr/local/cargo/registry -e CARGO_TARGET_DIR=/target "${modeenv[@]}")
priv=(--privileged --pid=host --user root)

if [ "$mutants" -eq 1 ]; then
    docker run "${common[@]}" \
        --memory="${EYELID_MUTANTS_MEM:-6g}" --memory-swap="${EYELID_MUTANTS_MEM:-6g}" \
        --cpus="${EYELID_MUTANTS_CPUS:-4}" \
        -e CARGO_BUILD_JOBS="${EYELID_MUTANTS_CPUS:-4}" \
        -v eyelid-test-mutants:/mutants -e EYELID_MUTANTS_ARGS="${EYELID_MUTANTS_ARGS:-}" --sysctl net.ipv4.ip_unprivileged_port_start=1024 --user tester "$IMAGE" bash /src/docker/stages.sh mutants
    echo "docker-test.sh: MUTANTS REPORT COMPLETE"
    exit 0
fi

docker run "${common[@]}" --sysctl net.ipv4.ip_unprivileged_port_start=1024 --user tester "$IMAGE" bash /src/docker/stages.sh unit
docker run "${common[@]}" "${priv[@]}" "$IMAGE" bash /src/docker/stages.sh taps
docker run "${common[@]}" "${priv[@]}" "$IMAGE" bash /src/docker/stages.sh e2e

if [ "$coverage" -eq 1 ]; then
    docker run "${common[@]}" --user tester "$IMAGE" bash /src/docker/stages.sh report
    echo "docker-test.sh: COVERAGE REPORT COMPLETE"
else
    echo "docker-test.sh: ALL STAGES PASSED"
fi
