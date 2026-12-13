#!/bin/bash
#
# Exercise the statically linked Linux mothx-runner binary inside an Alpine
# rootfs with podman. Two container shapes are tested:
#
#   bwrap      --privileged, so bwrap can create its namespaces and mount
#              /proc; selftest must be 12/12 with full enforcement.
#   landlock   default restricted container, where bwrap cannot mount proc;
#              the chain must fall back to landlock and report its gaps.
#   none       explicit mode=none, to prove the unsandboxed path is honest.
#
# Environment overrides: PODMAN, IMAGE, ALPINE_BASE, APK_MIRROR, GOARCH, BIN.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

PODMAN=${PODMAN:-podman}
IMAGE=${IMAGE:-localhost/mothx-runner-test:alpine}
ALPINE_BASE=${ALPINE_BASE:-docker.m.daocloud.io/library/alpine:3.20}
APK_MIRROR=${APK_MIRROR:-https://mirrors.aliyun.com/alpine}
GOARCH=${GOARCH:-$(go env GOARCH)}
BIN=${BIN:-dist/mothx-runner-linux-$GOARCH}

if ! command -v "$PODMAN" >/dev/null 2>&1; then
	echo "podman is required: $PODMAN not found" >&2
	exit 1
fi

echo "==> building static Linux binary ($GOARCH)"
mkdir -p "$(dirname "$BIN")"
CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH" \
	go build -trimpath -o "$BIN" ./cmd/mothx-runner

echo "==> building Alpine test image ($IMAGE)"
"$PODMAN" build \
	--build-arg "RUNNER_BIN=$BIN" \
	--build-arg "APK_MIRROR=$APK_MIRROR" \
	--build-arg "ALPINE_BASE=$ALPINE_BASE" \
	-f hack/podman-linux-test/Containerfile \
	-t "$IMAGE" .

run_profile() {
	local profile=$1
	shift
	echo
	echo "===== profile: $profile"
	"$PODMAN" run --rm \
		-e PROFILE="$profile" \
		--entrypoint /bin/bash \
		"$@" \
		"$IMAGE" /usr/local/bin/mothx-runner-checks
}

# bwrap needs mount and PID namespaces inside the container. Podman's default
# sandbox denies that, so this profile is intentionally privileged. The
# restricted landlock profile is the one that resembles a locked-down host.
run_profile bwrap --privileged
run_profile landlock
run_profile none
