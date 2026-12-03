#!/usr/bin/env bash
# start_ui_full.sh -- start the local web UI so every scan runs the FULL flow:
#   quarantine -> Phase 1 -> advisory AI judge -> Phase 2 sandbox (gVisor) -> final gate -> listing state
#
#   bash scripts/start_ui_full.sh          # from Git Bash on Windows, or from inside the Ubuntu WSL distro
#   PORT=8080 bash scripts/start_ui_full.sh
#   (PowerShell: wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/start_ui_full.sh)
#
# Then open http://127.0.0.1:8000/ . WSL2 forwards that loopback port to Windows. The UI is a permanent, enabled systemd unit
# (atp-ui-web): it keeps running after this script ends and starts with WSL. Stop it with
# `wsl -d Ubuntu -u root -- systemctl stop atp-ui-web`.
#
# Why inside the Ubuntu WSL distro: the Phase 2 sandbox needs the native Docker engine that has the gVisor runtime
# (docs/sandbox-setup.md), reachable only from inside the distro. The sandbox is what isolates submitted code and is
# unchanged (gVisor, no direct network, read-only root, no capabilities, canary secrets only).
#
# Who runs the UI: this script runs as root only to set things up. The UI itself runs as a dedicated system user
# (default atp-ui: no login shell, no password, no extra groups except docker) inside a systemd unit with
# NoNewPrivileges, an empty capability set, a read-only filesystem (the repository is read-only too), and exactly
# one writable place: the output root, on the distro's own disk (never a Windows drive; see below). The docker group is what lets it start the hardened scanner containers and
# the sandbox; on both engines that is equivalent to root over docker, so keep the UI local and single-user.
# Its Python environment is root-owned, so the UI cannot change its own code or dependencies.
#
# The NVIDIA_API_KEY for the judge is read by systemd from /etc/atp-ui/judge.env (root, mode 600; EnvironmentFile=), like
# the signing settings in /etc/atp-ui/signing.env (docs/attestation.md, below). It never passes through the Windows
# environment, the unit's own Environment= lines, a command line or the repository, so `systemctl cat` does not show it.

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
  export WSLENV="PORT/u:ATP_UI_VENV/u:ATP_UI_USER/u:ATP_OUT/u${WSLENV:+:$WSLENV}"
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

# Signing settings (ATP_SIGNING_KEY = the path of the private key, COSIGN_PASSWORD = its password) live in
# /etc/atp-ui/signing.env: owned by root, mode 600, never in the repository, never printed or logged. systemd reads it
# (EnvironmentFile=) when it starts the unit, so the UI user cannot read the file itself and nothing passes through
# the Windows environment. Created once, with an empty password, if it is missing; never overwritten. Add your password
# with scripts/set_signing_password.sh. The key itself stays in the UI user's private directory inside the distro.
SIGNING_ENV="${ATP_SIGNING_ENV:-/etc/atp-ui/signing.env}"
# The judge key lives in its own root-owned file, created once with an empty value (a comment line shows where it goes) and
# never overwritten. Add yours by hand: wsl -d Ubuntu -u root -- nano /etc/atp-ui/judge.env  (docs: QUICKSTART section 4). Never printed here.
JUDGE_ENV="${ATP_JUDGE_ENV:-/etc/atp-ui/judge.env}"
if [ ! -e "$JUDGE_ENV" ]; then
  install -d -o root -g root -m 700 "$(dirname "$JUDGE_ENV")"
  ( umask 077
    printf '# The AI judge key: put it after the = sign on the next line, no quotes, no spaces.\nNVIDIA_API_KEY=\n' > "$JUDGE_ENV" )
  chown root:root "$JUDGE_ENV"
  chmod 600 "$JUDGE_ENV"
  echo "created $JUDGE_ENV (root, mode 600) with an empty NVIDIA_API_KEY; the judge reports 'AI judge unavailable' until you add yours" >&2
fi
SIGNING_KEY="$UI_HOME/signing/cosign.key"
if [ ! -e "$SIGNING_ENV" ]; then
  install -d -o root -g root -m 700 "$(dirname "$SIGNING_ENV")"
  ( umask 077
    printf 'ATP_SIGNING_KEY=%s\nCOSIGN_PASSWORD=\n' "$SIGNING_KEY" > "$SIGNING_ENV" )
  chown root:root "$SIGNING_ENV"
  chmod 600 "$SIGNING_ENV"
  echo "created $SIGNING_ENV (root, mode 600) with an empty COSIGN_PASSWORD; add yours with scripts/set_signing_password.sh" >&2
fi
# the key path named in the file (read quietly: the password line is never read or shown)
SIGNING_KEY="$(sed -n 's/^ATP_SIGNING_KEY=//p' "$SIGNING_ENV" | head -n1 | tr -d '"')"
[ -n "$SIGNING_KEY" ] || die "$SIGNING_ENV has no ATP_SIGNING_KEY line"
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

# Right after the distro starts, Docker Desktop's integration socket can take a while to appear: wait for it (up to 2 minutes).
for _ in $(seq 1 60); do as_ui docker info >/dev/null 2>&1 && break; sleep 2; done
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

# The one writable place: the output root. It lives on the distro's own disk (default $UI_HOME/out = /var/lib/atp-ui/out),
# NEVER on a Windows drive: /mnt/<drive> refuses chmod/utime and random file copies ("Operation not permitted"), which
# made scans unreadable. Fail closed if ATP_OUT points under /mnt/. Move older results over once with
#   python3 scripts/migrate_out.py     (copies and verifies; the old folder is left for you to delete)
probe() { as_ui bash -c 'mkdir -p "$1/.work/tmp" && touch "$1/.write-probe" && rm -f "$1/.write-probe"' _ "$1" 2>/dev/null; }
OUT="${ATP_OUT:-$UI_HOME/out}"
case "$OUT" in /mnt|/mnt/*) die "ATP_OUT=$OUT is under /mnt/ (a Windows drive). Use a folder on the WSL disk, e.g. $UI_HOME/out." ;; esac
OUT="$(realpath -m "$OUT")"
case "$OUT" in /mnt|/mnt/*) die "ATP_OUT resolves to $OUT, under /mnt/ (a Windows drive). Use a folder on the WSL disk." ;; esac
install -d -o "$UI_USER" -g "$UI_USER" -m 755 "$OUT"
probe "$OUT" || die "$OUT is not writable by $UI_USER"
if [ -d "$REPO/out" ] && [ -z "$(ls -A "$OUT" 2>/dev/null | grep -v '^\.work$')" ]; then
  echo "NOTE: $OUT is empty but $REPO/out has older results; copy them once with: python3 $REPO/scripts/migrate_out.py" >&2
fi

# The UI runs as a PERMANENT, enabled systemd unit (/etc/systemd/system/atp-ui-web.service), not a transient
# one-shot transient unit: a transient unit lives only as long as the shell that started it and vanished with it (the UI "kept
# dying"). The unit starts whenever the distro boots (WantedBy=multi-user.target), restarts on failure, and keeps running
# after this script and its terminal exit. Same hardening as before: unprivileged user, no new privileges, empty capability
# set, read-only filesystem except the output root, judge/signing settings from the root-owned EnvironmentFile= files.
# Deterministic git identity; never read host git config (intake clones submissions with hooks disabled).
UNIT_FILE="/etc/systemd/system/$UNIT.service"
systemctl stop "$UNIT" >/dev/null 2>&1 || true            # also clears an old transient unit of the same name
systemctl reset-failed "$UNIT" >/dev/null 2>&1 || true
cat > "$UNIT_FILE.new" <<EOF
[Unit]
Description=Agent Trust Pipeline web UI (full flow)
After=network.target local-fs.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=$UI_USER
Group=$UI_USER
SupplementaryGroups=docker
WorkingDirectory=$REPO
EnvironmentFile=$SIGNING_ENV
EnvironmentFile=$JUDGE_ENV
Environment=HOME=$UI_HOME
Environment=TMPDIR=$OUT/.work/tmp
Environment=ATP_OUT=$OUT
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=GIT_AUTHOR_NAME=atp
Environment=GIT_AUTHOR_EMAIL=atp@example.invalid
Environment=GIT_COMMITTER_NAME=atp
Environment=GIT_COMMITTER_EMAIL=atp@example.invalid
Environment=GIT_CONFIG_NOSYSTEM=1
Environment=GIT_CONFIG_GLOBAL=/dev/null
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
RestrictSUIDSGID=yes
LockPersonality=yes
ReadOnlyPaths=$REPO
ReadWritePaths=$OUT $UI_HOME
ExecStart=$VENV/bin/python -m web --host 127.0.0.1 --port $PORT --out $OUT
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
mv -f "$UNIT_FILE.new" "$UNIT_FILE"
chmod 644 "$UNIT_FILE"
systemctl daemon-reload
systemctl enable "$UNIT" >/dev/null 2>&1 || die "could not enable $UNIT"
systemctl restart "$UNIT" || die "could not start $UNIT (see: journalctl -u $UNIT -n 50)"

for _ in $(seq 1 40); do
  if python3 -c "import sys,urllib.request as u; sys.exit(0 if u.urlopen('http://127.0.0.1:${PORT}/', timeout=3).status == 200 else 1)" 2>/dev/null; then
    echo "Agent Trust Pipeline UI (full flow, as $UI_USER) is running as the enabled systemd unit $UNIT -> http://127.0.0.1:${PORT}/"
    echo "It keeps running after this terminal closes and starts with WSL. Stop it: systemctl stop $UNIT; disable: systemctl disable $UNIT"
    exit 0
  fi
  sleep 1
done
die "the UI did not answer on http://127.0.0.1:${PORT}/ within 40 seconds (journalctl -u $UNIT -n 50)"
