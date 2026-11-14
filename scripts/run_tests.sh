#!/usr/bin/env bash
# run_tests.sh — run the pipeline's own test suite in a throwaway container.
# For machines without a local Python. The repo is mounted read-only; tests write only
# to /tmp (tmpfs). Nothing under targets/ or fixtures/ is executed (pytest is
# configured not to collect from them, and intake only ever reads submitted files).
#
#   scripts/run_tests.sh [pytest args...]

set -euo pipefail

IMAGE_TAG="agent-trust-tests:latest"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
if command -v cygpath >/dev/null 2>&1; then
  REPO="$(cygpath -w "$REPO")"
  export MSYS_NO_PATHCONV=1
fi

# Build the pinned test image (cached after the first run).
docker build -q -f "${REPO}/docker/Dockerfile.test" -t "$IMAGE_TAG" "${REPO}/docker" >/dev/null

# /tmp is mounted exec (NOT the default noexec) so the git hook-suppression test can
# install and run an executable hook. This applies ONLY to the test container; scanner
# containers keep their hardened flags and never get exec tmpfs.
docker run --rm -v "${REPO}:/repo:ro" -w /repo \
  --tmpfs /tmp:rw,exec \
  -e PYTHONDONTWRITEBYTECODE=1 \
  "$IMAGE_TAG" \
  python -m pytest -p no:cacheprovider "$@"
