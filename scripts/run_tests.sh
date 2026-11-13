#!/usr/bin/env bash
# run_tests.sh — run the pipeline's own test suite in a throwaway Python container.
# For machines without a local Python. The repo is mounted read-only; nothing under
# targets/ or fixtures/ is executed (pytest is configured not to collect from them).
#
#   scripts/run_tests.sh [pytest args...]

set -euo pipefail

PYTHON_IMAGE="python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df"
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# Git Bash on Windows: give Docker a Windows path and stop MSYS rewriting /repo.
if command -v cygpath >/dev/null 2>&1; then
  REPO="$(cygpath -w "$REPO")"
  export MSYS_NO_PATHCONV=1
fi

docker run --rm -v "${REPO}:/repo:ro" -w /repo \
  -e PYTHONDONTWRITEBYTECODE=1 -e PIP_DISABLE_PIP_VERSION_CHECK=1 \
  "$PYTHON_IMAGE" sh -c \
  'pip install -q --root-user-action=ignore pytest==9.2.0 jsonschema==4.26.0 pyyaml==6.0.3 \
   && python -m pytest -p no:cacheprovider "$@"' -- "$@"
