#!/usr/bin/env bash
# sandbox_setup_gvisor.sh — set up gVisor (runsc) on Ubuntu's OWN Docker Engine in WSL2,
# for the Phase 2 sandbox. Docker Desktop is never touched.
#
#   wsl -d Ubuntu -u root -- bash scripts/sandbox_setup_gvisor.sh
#
# What it does (idempotent; see docs/sandbox-setup.md):
#   1. Native engine on its own socket /run/docker-native.sock (Docker Desktop's WSL
#      integration keeps /var/run/docker.sock). Restarts the engine ONLY if this changes.
#   2. Installs runsc from gVisor's official apt repository, pinned to one dated release,
#      with Ubuntu's own (old) runsc package forbidden by an apt pin. FAILS if the signing
#      key's fingerprint differs from the recorded reference.
#   3. Registers runsc as a runtime on the native engine only (/etc/docker/daemon.json)
#      and restarts that engine if the file changed.
# Containers with restart=unless-stopped come back after a restart; check them afterwards.

set -euo pipefail

GVISOR_RELEASE="20261102"                 # dated apt suite (only this version is offered)
RUNSC_VERSION="20261102.0"
KEY_URL="https://gvisor.dev/archive.key"
# Reference fingerprint, accepted 2026-11-17 (gVisor publishes none): the key from
# gvisor.dev matched the copy in github.com/google/gvisor (website/archive.key) byte for
# byte, and it gives a Good signature on the ${GVISOR_RELEASE} InRelease file.
KEY_FINGERPRINT="6F1DF85E3A71C24918E727D56FC6D554E32BD943"
KEYRING="/usr/share/keyrings/gvisor-archive-keyring.gpg"
NATIVE_SOCK="/run/docker-native.sock"

[ "$(id -u)" = 0 ] || { echo "run as root (wsl -d Ubuntu -u root ...)" >&2; exit 1; }

restart_engine=0

# --- 1. native engine on its own socket ------------------------------------------------
dropin=/etc/systemd/system/docker.socket.d/10-native-socket.conf
want_dropin=$(printf '[Socket]\nListenStream=\nListenStream=%s\nSocketMode=0660\nSocketGroup=docker\n' "$NATIVE_SOCK")
if [ "$(cat "$dropin" 2>/dev/null)" != "$want_dropin" ]; then
  mkdir -p "$(dirname "$dropin")"
  printf '%s\n' "$want_dropin" > "$dropin"
  systemctl daemon-reload
  systemctl stop docker.service docker.socket
  systemctl start docker.socket docker.service
  echo "step 1: native engine moved to $NATIVE_SOCK"
else
  echo "step 1: native socket already configured"
fi

# --- 2. runsc from gVisor's apt repository, pinned, key fingerprint enforced -----------
apt-get update -qq
apt-get install -y -qq ca-certificates curl gnupg >/dev/null

tmpkey=$(mktemp)
trap 'rm -f "$tmpkey"' EXIT
curl -fsSL "$KEY_URL" -o "$tmpkey"
got=$(gpg --show-keys --with-colons "$tmpkey" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
if [ "$got" != "$KEY_FINGERPRINT" ]; then
  echo "FATAL: gVisor key fingerprint mismatch: got '${got:-none}', expected $KEY_FINGERPRINT" >&2
  exit 2
fi
echo "step 2: key fingerprint OK ($got), key sha256 $(sha256sum "$tmpkey" | cut -d' ' -f1)"
gpg --dearmor --yes -o "$KEYRING" "$tmpkey"
# Re-check what apt will actually trust.
inst=$(gpg --show-keys --with-colons "$KEYRING" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')
[ "$inst" = "$KEY_FINGERPRINT" ] || { echo "FATAL: installed keyring fingerprint mismatch: $inst" >&2; exit 2; }

echo "deb [arch=amd64 signed-by=$KEYRING] https://storage.googleapis.com/gvisor/releases $GVISOR_RELEASE main" \
  > /etc/apt/sources.list.d/gvisor.list
printf 'Package: runsc\nPin: origin storage.googleapis.com\nPin-Priority: 1001\n\nPackage: runsc\nPin: release o=Ubuntu\nPin-Priority: -1\n' \
  > /etc/apt/preferences.d/gvisor-runsc
apt-get update -qq
cand=$(apt-cache policy runsc | awk '/Candidate:/ {print $2}')
[ "$cand" = "$RUNSC_VERSION" ] || { echo "FATAL: apt candidate is '$cand', expected $RUNSC_VERSION" >&2; exit 3; }
apt-mark unhold runsc >/dev/null 2>&1 || true
apt-get install -y -qq --allow-downgrades "runsc=$RUNSC_VERSION" >/dev/null
apt-mark hold runsc >/dev/null
echo "step 2: $(runsc --version | head -1)"

# --- 3. runsc runtime on the native engine only --------------------------------------
# Two runsc runtimes: plain "runsc" (the sandbox default) and "runsc-trace", which adds
# --strace for a focused set of syscalls and writes a per-sandbox strace log under
# /var/log/runsc-trace/%ID%/ (B3 file/process/network trace). %ID% is the sandbox id.
TRACE_SYSCALLS="open,openat,openat2,creat,execve,execveat,clone,clone3,fork,vfork,socket,connect,sendto,sendmsg"
read -r -d '' want_json <<EOF || true
{
  "runtimes": {
    "runsc": { "path": "/usr/bin/runsc" },
    "runsc-trace": {
      "path": "/usr/bin/runsc",
      "runtimeArgs": [
        "--strace",
        "--strace-syscalls=${TRACE_SYSCALLS}",
        "--debug-log=/var/log/runsc-trace/%ID%/",
        "--debug-log-format=text"
      ]
    }
  }
}
EOF
mkdir -p /var/log/runsc-trace
if [ "$(cat /etc/docker/daemon.json 2>/dev/null)" != "$want_json" ]; then
  if [ -f /etc/docker/daemon.json ]; then
    echo "step 3: existing /etc/docker/daemon.json (replaced):"; cat /etc/docker/daemon.json
  fi
  mkdir -p /etc/docker
  printf '%s\n' "$want_json" > /etc/docker/daemon.json
  restart_engine=1
fi
if [ "$restart_engine" = 1 ]; then
  systemctl restart docker.service
  echo "step 3: native engine restarted with runsc + runsc-trace registered"
else
  echo "step 3: runsc + runsc-trace already registered"
fi
for rt in runsc runsc-trace; do
  docker --host "unix://$NATIVE_SOCK" info --format '{{json .Runtimes}}' | grep -q "\"$rt\"" \
    || { echo "FATAL: runtime $rt not registered on the native engine" >&2; exit 4; }
done
echo "done: runsc and runsc-trace registered on $NATIVE_SOCK"
