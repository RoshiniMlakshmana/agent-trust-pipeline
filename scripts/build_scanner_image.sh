#!/usr/bin/env bash
# build_scanner_image.sh — build the pinned scanner image and label it with every tool's
# version and the Grype DB build date.
#
#   scripts/build_scanner_image.sh [image-tag]      (default agent-trust-scanners:phase1)
#
# 1. docker build docker/Dockerfile.scanners -> <tag>-base. Its last build step runs
#    docker/collect_versions.py, writing /versions.json (fails the build if any version
#    or the DB build date is unknown).
# 2. Copy /versions.json out WITHOUT starting a container: docker create + docker cp.
# 3. Build <tag> FROM <tag>-base with the label org.agent-trust.versions=<that JSON>.
#    The pipeline reads it via `docker image inspect` (scanners/runner.py), so no
#    version or db-status probe container runs at scan time.
# 4. Check the label on <tag> matches the file.
#
# Rebuild regularly (at least weekly): the Grype vulnerability DB is baked in at build
# time, and every report shows its build date from this label.

set -euo pipefail

IMAGE="${1:-agent-trust-scanners:phase1}"
BASE="${IMAGE}-base"
LABEL="org.agent-trust.versions"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
if command -v cygpath >/dev/null 2>&1; then export MSYS_NO_PATHCONV=1; fi

cid=""
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT

echo "[1/4] building $BASE"
docker build -f "$(host_path "$REPO/docker/Dockerfile.scanners")" -t "$BASE" "$(host_path "$REPO")"

echo "[2/4] reading /versions.json (docker create + docker cp; nothing is started)"
cid="$(docker create "$BASE")"
docker cp "$cid:/versions.json" "$(host_path "$TMP/versions.json")"
docker rm -f "$cid" >/dev/null
cid=""
VERSIONS="$(tr -d '\r\n' < "$TMP/versions.json")"
if [[ -z "$VERSIONS" || "$VERSIONS" != \{*\} ]]; then
  echo "build_scanner_image: /versions.json is empty or not a JSON object" >&2
  exit 1
fi
echo "      $VERSIONS"

echo "[3/4] labelling $IMAGE"
printf 'FROM %s\n' "$BASE" | docker build --label "$LABEL=$VERSIONS" -t "$IMAGE" -

echo "[4/4] checking the label"
got="$(docker image inspect --format "{{ index .Config.Labels \"$LABEL\" }}" "$IMAGE")"
if [[ "$got" != "$VERSIONS" ]]; then
  echo "build_scanner_image: label on $IMAGE does not match /versions.json" >&2
  exit 1
fi
echo "OK: $IMAGE labelled $LABEL"
