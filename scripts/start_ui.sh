#!/usr/bin/env bash
# start_ui.sh — start the local web UI (Task 12).
#
#   scripts/start_ui.sh            # then open http://127.0.0.1:8000/
#   PORT=8080 scripts/start_ui.sh
#
# Builds docker/Dockerfile.ui (cached after the first run) and runs it with:
#   -p 127.0.0.1:PORT:8000   reachable from this machine only (host loopback)
#   the docker socket         so the pipeline can start the hardened scanner containers
#   the repo at the SAME path the Docker daemon sees, so out/ (and out/.work, the intake
#   work dir) is visible to the daemon; if not, staging integrity makes a scan NotRated.
# Submitted code is only read; scanners run in agent-trust-scanners with --network none.
# Build that image first with scripts/build_scanner_image.sh.

set -euo pipefail

PORT="${PORT:-8000}"
IMAGE="agent-trust-ui:latest"
REPO="$(cd "$(dirname "$0")/.." && pwd -P)"

if command -v cygpath >/dev/null 2>&1; then
  # Git Bash on Windows + Docker Desktop: the daemon sees C:\... as /run/desktop/mnt/host/c/...
  export MSYS_NO_PATHCONV=1
  BUILD_CTX="$(cygpath -w "$REPO/docker")"
  DOCKERFILE="$(cygpath -w "$REPO/docker/Dockerfile.ui")"
  DAEMON_PATH="/run/desktop/mnt/host${REPO}"
else
  BUILD_CTX="$REPO/docker"
  DOCKERFILE="$REPO/docker/Dockerfile.ui"
  DAEMON_PATH="$REPO"
fi

if ! docker image inspect agent-trust-scanners:phase1 >/dev/null 2>&1; then
  echo "scanner image agent-trust-scanners:phase1 not found: run scripts/build_scanner_image.sh first" >&2
  exit 1
fi

docker build -q -f "$DOCKERFILE" -t "$IMAGE" "$BUILD_CTX" >/dev/null

echo "Agent Trust Pipeline UI -> http://127.0.0.1:${PORT}/   (Ctrl+C to stop)"
exec docker run --rm --init --name atp-ui \
  -p 127.0.0.1:"${PORT}":8000 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "${DAEMON_PATH}:${DAEMON_PATH}" \
  -w "${DAEMON_PATH}" \
  "$IMAGE"
