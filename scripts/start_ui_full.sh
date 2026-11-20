#!/usr/bin/env bash
# start_ui_full.sh -- start the local web UI so every scan runs the FULL flow:
#   quarantine -> Phase 1 -> advisory AI judge -> Phase 2 sandbox (gVisor) -> final gate -> listing state
#
#   bash scripts/start_ui_full.sh          # from Git Bash on Windows, or from inside the Ubuntu WSL distro
#   PORT=8080 bash scripts/start_ui_full.sh
#   (PowerShell: wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/start_ui_full.sh)
#
# Then open http://127.0.0.1:8000/ . WSL2 forwards that loopback port to Windows. Stop it with Ctrl+C or
# `wsl -d Ubuntu -u root -- systemctl stop atp-ui-web`.
#
# Why inside the Ubuntu WSL distro: the Phase 2 sandbox needs the native Docker engine that has the gVisor runtime
# (docs/sandbox-setup.md), reachable only from inside the distro. The sandbox is what isolates submitted code and is
# unchanged (gVisor, no direct network, read-only root, no capabilities, canary secrets only).
#
# Who runs the UI: this script runs as root only to set things up. The UI itself runs as a dedicated system user
# (default atp-ui: no login shell, no password, no extra groups except docker) inside a systemd unit with
# NoNewPrivileges, an empty capability set, a read-only filesystem (the repository is read-only too), and exactly
# one writable place: the output root (on a Windows drive it is mounted again with the UI user's uid; see below). The docker group is what lets it start the hardened scanner containers and
# the sandbox; on both engines that is equivalent to root over docker, so keep the UI local and single-user.
# Its Python environment is root-owned, so the UI cannot change its own code or dependencies.
#
# The NVIDIA_API_KEY for the judge and the COSIGN_PASSWORD for signing results (docs/attestation.md) are passed through the
# environment only (WSLENV, then the unit by name); they are never written anywhere.

set -euo pipefail

PORT="${PORT:-8000}"
DISTRO="${ATP_WSL_DISTRO:-Ubuntu}"
REPO="$(cd "$(dirname "$0")/.." && pwd -P)"

die() { echo "start_ui_full: $*" >&2; exit 1; }

in_wsl() { [ -n "${WSL_DISTRO_NAME:-}" ] || grep -qi microsoft /proc/version 2>/dev/null; }

# ---- on Windows: run this same script inside the Ubuntu distro, as root for the setup ------------------------------
if ! in_wsl; then
  command -v wsl.exe >/dev/null 2>&1 || die "neither inside WSL nor able to find wsl.exe; run this from Git Bash or from the Ubuntu distro"
  # Git Bash path /c/Users/... -> WSL path /mnt/c/Users/...
  WREPO="$(printf '%s' "$REPO" | sed -E 's#^/([a-zA-Z])/#/mnt/\L\1/#')"
  export PORT
  export WSLENV="NVIDIA_API_KEY/u:COSIGN_PASSWORD/u:ATP_SIGNING_KEY/u:PORT/u:ATP_UI_VENV/u:ATP_UI_USER/u:ATP_OUT/u${WSLENV:+:$WSLENV}"
  export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'
  exec wsl.exe -d "$DISTRO" -u root -- bash "$WREPO/scripts/start_ui_full.sh"
fi

# ---- inside the Ubuntu distro: setup as root ---------------------------------------------------------------------------
[ "$(id -u)" = 0 ] || die "run this as root inside the distro (wsl -u root); the UI itself is started as an unprivileged user"
cd "$REPO"
# Phase 1 uses Docker Desktop's engine (default socket); the sandbox picks its own native engine
# (unix:///run/docker-native.sock, sandbox/config.py). Neither override may be set.
unset DOCKER_HOST ATP_DOCKER_HOST

UI_USER="${ATP_UI_USER:-atp-ui}"
UI_HOME="/var/lib/$UI_USER"
UNIT="atp-ui-web"

getent group docker >/dev/null || die "no docker group in this distro (enable Docker Desktop's WSL integration)"
if ! id "$UI_USER" >/dev/null 2>&1; then
  echo "creating the dedicated user $UI_USER (system user, no login)"
  useradd --system --user-group --no-create-home --home-dir "$UI_HOME" --shell /usr/sbin/nologin "$UI_USER"
fi
usermod -aG docker "$UI_USER"
install -d -o "$UI_USER" -g "$UI_USER" -m 700 "$UI_HOME"

# The signing key lives in the UI user's private directory inside the distro, never in the repository (docs/attestation.md).
# ATP_SIGNING_KEY overrides the path (a path inside the distro). Only the path is passed to the unit, never the key.
SIGNING_KEY="${ATP_SIGNING_KEY:-$UI_HOME/signing/cosign.key}"
install -d -o "$UI_USER" -g "$UI_USER" -m 700 "$(dirname "$SIGNING_KEY")"
if [ -f "$SIGNING_KEY" ]; then
  chown "$UI_USER:$UI_USER" "$SIGNING_KEY" "${SIGNING_KEY%.key}.pub" 2>/dev/null || true
  chmod 600 "$SIGNING_KEY"
else
  echo "NOTE: no signing key at $SIGNING_KEY; results will be recorded as not signed (see docs/attestation.md to create one)." >&2
fi

# Run a command as the UI user with only the docker group, no new privileges and no capabilities.
as_ui() {
  setpriv --reuid="$UI_USER" --regid="$UI_USER" --groups=docker --no-new-privs --inh-caps=-all --bounding-set=-all \
    env HOME="$UI_HOME" "$@"
}

as_ui docker info >/dev/null 2>&1 || die "$UI_USER cannot reach docker (is Docker Desktop's WSL integration on?)"
as_ui docker image inspect agent-trust-scanners:phase1 >/dev/null 2>&1 \
  || die "scanner image agent-trust-scanners:phase1 not found: run scripts/build_scanner_image.sh first"
if as_ui docker -H unix:///run/docker-native.sock info --format '{{json .Runtimes}}' 2>/dev/null | grep -q '"runsc-trace"'; then
  echo "sandbox: gVisor runtime runsc-trace is available on the native engine (as $UI_USER)"
else
  echo "WARNING: runtime runsc-trace is not reachable by $UI_USER on the native engine (docs/sandbox-setup.md)." >&2
  echo "         Scans will end in Needs review with that reason, never Passed." >&2
fi

# The UI's Python environment is root-owned: the UI user can read it but not change it.
VENV="${ATP_UI_VENV:-/opt/atp-ui-venv}"
[ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
if ! "$VENV/bin/python" -c "import fastapi, uvicorn, jsonschema, yaml" >/dev/null 2>&1; then
  echo "installing the UI's hash-locked dependencies into $VENV (once)"
  "$VENV/bin/pip" install --quiet --require-hashes -r "$REPO/docker/locks/ui.txt"
  "$VENV/bin/pip" install --quiet jsonschema==4.26.0 pyyaml==6.0.3
fi
chmod -R go-w "$VENV" 2>/dev/null || true

# The one writable place: the output root. If it is not writable by the UI user (older entries written through
# Docker Desktop are root-owned and cannot be re-owned on this mount), use a fresh one.
probe() { as_ui bash -c 'mkdir -p "$1/.work/tmp" && touch "$1/.write-probe" && rm -f "$1/.write-probe"' _ "$1" 2>/dev/null; }
OUT="${ATP_OUT:-$REPO/out}"
install -d -o "$UI_USER" -g "$UI_USER" -m 755 "$OUT" 2>/dev/null || true
case "$OUT" in
  /mnt/[a-z]/*)
    # On a Windows drive every file shows one owner (uid 1000) and chown/chmod do nothing, so a non-owner user
    # cannot chmod/utime what it copies (shutil.copytree fails). Mount ONLY the output root again, as drvfs, with the
    # UI user's uid. The rest of the drive and the repository are not touched. Idempotent.
    UI_UID="$(id -u "$UI_USER")"; UI_GID="$(id -g "$UI_USER")"
    if ! findmnt -no OPTIONS --mountpoint "$OUT" 2>/dev/null | grep -q "uid=$UI_UID;.*metadata\|metadata.*uid=$UI_UID;"; then
      mountpoint -q "$OUT" && umount "$OUT"
      # "metadata" lets chown/chmod work here; entries written earlier through Docker Desktop are root-owned and
      # would otherwise block the UI user, so the output root is claimed once, right after it is mounted.
      mount -t drvfs "$(wslpath -w "$OUT")" "$OUT" -o "metadata,uid=$UI_UID,gid=$UI_GID,noatime"         || die "could not mount $OUT for $UI_USER"
      chown -R "$UI_USER:$UI_USER" "$OUT"
      echo "output root $OUT mounted for $UI_USER (uid $UI_UID); nothing else on the drive is changed"
    fi
    ;;
esac
if ! probe "$OUT"; then
  echo "NOTE: $OUT is not writable by $UI_USER (root-owned entries from earlier container runs)." >&2
  OUT="$REPO/out-ui"
  echo "      The UI will keep its scans and listings in $OUT instead." >&2
  install -d -o "$UI_USER" -g "$UI_USER" -m 755 "$OUT"
  probe "$OUT" || die "$OUT is not writable by $UI_USER either"
fi

# Deterministic git identity; never read host git config (intake clones submissions with hooks disabled).
systemctl stop "$UNIT" >/dev/null 2>&1 || true
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
trap 'systemctl stop "$UNIT" >/dev/null 2>&1 || true' EXIT INT TERM

RUN=(systemd-run --quiet --collect --wait --pipe --unit="$UNIT" --uid="$UI_USER" --gid="$UI_USER"
  --property=SupplementaryGroups=docker --property=NoNewPrivileges=yes --property=CapabilityBoundingSet=
  --property=ProtectSystem=strict --property=ProtectKernelModules=yes --property=ProtectControlGroups=yes
  --property="RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6" --property=RestrictSUIDSGID=yes
  --property=LockPersonality=yes
  --working-directory="$REPO"
  --property=ReadOnlyPaths="$REPO" --property=ReadWritePaths="$OUT" --property=ReadWritePaths="$UI_HOME"
  --setenv=HOME="$UI_HOME" --setenv=TMPDIR="$OUT/.work/tmp" --setenv=PYTHONDONTWRITEBYTECODE=1
  --setenv=GIT_AUTHOR_NAME=atp --setenv=GIT_AUTHOR_EMAIL=atp@example.invalid
  --setenv=GIT_COMMITTER_NAME=atp --setenv=GIT_COMMITTER_EMAIL=atp@example.invalid
  --setenv=GIT_CONFIG_NOSYSTEM=1 --setenv=GIT_CONFIG_GLOBAL=/dev/null
  --setenv=NVIDIA_API_KEY --setenv=COSIGN_PASSWORD --setenv=ATP_SIGNING_KEY="$SIGNING_KEY")

echo "Agent Trust Pipeline UI (full flow, as $UI_USER) -> http://127.0.0.1:${PORT}/   (Ctrl+C to stop)"
"${RUN[@]}" "$VENV/bin/python" -m web --host 127.0.0.1 --port "$PORT" --out "$OUT"
