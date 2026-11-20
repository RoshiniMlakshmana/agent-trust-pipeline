#!/usr/bin/env bash
# start_ui_full.sh -- start the local web UI so every scan runs the FULL flow:
#   quarantine -> Phase 1 -> advisory AI judge -> Phase 2 sandbox (gVisor) -> final gate -> listing state
#
#   bash scripts/start_ui_full.sh          # from Git Bash on Windows, or from inside the Ubuntu WSL distro
#   PORT=8080 bash scripts/start_ui_full.sh
#   (PowerShell: wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/start_ui_full.sh)
#
# Then open http://127.0.0.1:8000/ . WSL2 forwards that loopback port to Windows.
#
# Why the UI runs inside the Ubuntu WSL distro: the Phase 2 sandbox needs the native Docker engine that has the
# gVisor runtime (docs/sandbox-setup.md), and that engine is only reachable from inside the distro. The sandbox is
# what isolates submitted code, and it is unchanged: gVisor, no direct network (a logging, default-deny proxy),
# read-only root, no capabilities, canary secrets only. The UI itself only reads files; it listens on 127.0.0.1
# only, with the same Host/Origin checks and CSP as before. (The container-based scripts/start_ui.sh cannot
# reach the sandbox engine: its scans end in Needs review.)
#
# The NVIDIA_API_KEY for the judge is passed through the environment only (WSLENV); it is never written anywhere.

set -euo pipefail

PORT="${PORT:-8000}"
DISTRO="${ATP_WSL_DISTRO:-Ubuntu}"
REPO="$(cd "$(dirname "$0")/.." && pwd -P)"

die() { echo "start_ui_full: $*" >&2; exit 1; }

in_wsl() { [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; }

# ---- on Windows: run this same script inside the Ubuntu distro, as root (the docker sockets need it) ----------
if ! in_wsl; then
  command -v wsl.exe >/dev/null 2>&1 || die "neither inside WSL nor able to find wsl.exe; run this from Git Bash or from the Ubuntu distro"
  # Git Bash path /c/Users/... -> WSL path /mnt/c/Users/...
  WREPO="$(printf '%s' "$REPO" | sed -E 's#^/([a-zA-Z])/#/mnt/\L\1/#')"
  export PORT
  export WSLENV="NVIDIA_API_KEY/u:PORT/u:ATP_UI_VENV/u${WSLENV:+:$WSLENV}"
  export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
  exec wsl.exe -d "$DISTRO" -u root -- bash "$WREPO/scripts/start_ui_full.sh"
fi

# ---- inside the Ubuntu distro ----------------------------------------------------------------------------------
cd "$REPO"
# Phase 1 uses Docker Desktop's engine (default socket); the sandbox picks its own native engine
# (unix:///run/docker-native.sock, sandbox/config.py). Neither override may be set.
unset DOCKER_HOST ATP_DOCKER_HOST

docker info >/dev/null 2>&1 || die "docker is not reachable from this distro (enable Docker Desktop's WSL integration)"
docker image inspect agent-trust-scanners:phase1 >/dev/null 2>&1 \
  || die "scanner image agent-trust-scanners:phase1 not found: run scripts/build_scanner_image.sh first"
if docker -H unix:///run/docker-native.sock info --format '{{json .Runtimes}}' 2>/dev/null | grep -q '"runsc-trace"'; then
  echo "sandbox: gVisor runtime runsc-trace is available on the native engine"
else
  echo "WARNING: runtime runsc-trace is not available on the native engine (docs/sandbox-setup.md)." >&2
  echo "         Scans will end in Needs review with that reason, never Passed." >&2
fi

# The UI's Python environment lives outside the repo; deps are hash-locked, as in docker/Dockerfile.ui.
VENV="${ATP_UI_VENV:-$HOME/.atp-ui-venv}"
[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
if ! "$VENV/bin/python" -c "import fastapi, uvicorn, jsonschema, yaml" >/dev/null 2>&1; then
  echo "installing the UI's hash-locked dependencies into $VENV (once)"
  "$VENV/bin/pip" install --quiet --require-hashes -r "$REPO/docker/locks/ui.txt"
  "$VENV/bin/pip" install --quiet jsonschema==4.26.0 pyyaml==6.0.3
fi

# Deterministic git identity; never read host git config (intake clones submissions with hooks disabled).
export GIT_AUTHOR_NAME=atp GIT_AUTHOR_EMAIL=atp@example.invalid \
       GIT_COMMITTER_NAME=atp GIT_COMMITTER_EMAIL=atp@example.invalid \
       GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null PYTHONDONTWRITEBYTECODE=1

echo "Agent Trust Pipeline UI (full flow) -> http://127.0.0.1:${PORT}/   (Ctrl+C to stop)"
exec "$VENV/bin/python" -m web --host 127.0.0.1 --port "$PORT"
