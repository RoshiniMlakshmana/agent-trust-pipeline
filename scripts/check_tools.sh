#!/usr/bin/env bash
# check_tools.sh — runs INSIDE the scanner container.
#
#   docker run --rm --network none --read-only --tmpfs /tmp \
#     agent-trust-scanners:phase1 check_tools.sh
#
# 1. Prints the version of every Phase 1 scanner and checks it equals the pinned
#    version baked into the image (ATP_PIN_* env vars).
# 2. Confirms the container is running as a non-root user.
# 3. Confirms the container has no network: only the loopback interface exists,
#    DNS does not resolve, and outbound TCP connections fail.
#
# Exit code 0 only if every check passes. Any failure -> exit 1.

set -uo pipefail

fail=0
ok()   { printf '  [ OK ] %s\n' "$*"; }
bad()  { printf '  [FAIL] %s\n' "$*"; fail=1; }

# first_version <text>: first x.y.z found in text
first_version() { grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$1" | head -n1; }

# check_tool <label> <pinned-version> <command...>
check_tool() {
  local label="$1" pinned="$2"; shift 2
  local out rc ver
  out="$(timeout 60 "$@" 2>&1)"; rc=$?
  ver="$(first_version "$out")"
  if [[ $rc -ne 0 ]]; then
    bad "$(printf '%-14s exit %s running: %s' "$label" "$rc" "$*")"
    printf '         %s\n' "$(head -n3 <<<"$out")"
  elif [[ -z "$ver" ]]; then
    bad "$(printf '%-14s no version found in output of: %s' "$label" "$*")"
  elif [[ "$ver" != "$pinned" ]]; then
    bad "$(printf '%-14s %s (expected pinned %s)' "$label" "$ver" "$pinned")"
  else
    ok "$(printf '%-14s %s' "$label" "$ver")"
  fi
}

echo "== Scanner versions"
check_tool gitleaks       "$ATP_PIN_GITLEAKS"      gitleaks version
check_tool osv-scanner    "$ATP_PIN_OSV_SCANNER"   osv-scanner --version
check_tool syft           "$ATP_PIN_SYFT"          syft version
check_tool grype          "$ATP_PIN_GRYPE"         grype version
check_tool aguara         "$ATP_PIN_AGUARA"        aguara version
# ClamAV and YARA come from Debian packages (versions recorded in the image label, not pinned here); check they start,
# that the baked-in database is readable and that the signature-base rules were compiled.
if clamscan --version | grep -q '^ClamAV [0-9.]*/[0-9]*/'; then ok "clamav         $(clamscan --version | head -n1)"; else bad "clamav         no database found (clamscan --version)"; fi
if yara --version >/dev/null 2>&1 && test -s /opt/yara/sb.yarc; then ok "yara          $(yara --version) + compiled signature-base rules"; else bad "yara          missing yara or /opt/yara/sb.yarc"; fi
check_tool semgrep        "$ATP_PIN_SEMGREP"       semgrep --version
check_tool bandit         "$ATP_PIN_BANDIT"        bandit --version
check_tool skill-scanner  "$ATP_PIN_SKILL_SCANNER" skill-scanner --version
# SkillSpector documents no version subcommand; read the installed package metadata
# from its own venv (this reads metadata only, it does not scan anything).
check_tool skillspector   "$ATP_PIN_SKILLSPECTOR" \
  /opt/venvs/skillspector/bin/python -c 'import importlib.metadata as m; print(m.version("skillspector"))'
# ...and make sure its CLI entry point actually starts.
if timeout 60 skillspector --help >/dev/null 2>&1; then
  ok "skillspector   CLI entry point starts (--help)"
else
  bad "skillspector   CLI entry point failed (skillspector --help)"
fi

echo
echo "== Grype vulnerability DB (baked in at image build time)"
if db="$(timeout 60 grype db status 2>&1)"; then
  sed 's/^/         /' <<<"$db"
else
  bad "grype db status failed"
  sed 's/^/         /' <<<"$db"
fi

echo
echo "== User"
uid="$(id -u)"
if [[ "$uid" -ne 0 ]]; then ok "running as non-root uid $uid ($(id -un 2>/dev/null || echo '?'))"
else bad "running as root"; fi

echo
echo "== Network isolation"
ifaces="$(ls /sys/class/net 2>/dev/null | tr '\n' ' ')"
non_lo="$(ls /sys/class/net 2>/dev/null | grep -vx lo || true)"
if [[ -z "$non_lo" ]]; then ok "only loopback interface present (${ifaces% })"
else bad "non-loopback interfaces present: $(tr '\n' ' ' <<<"$non_lo")"; fi

# DNS + TCP probes with Python's standard library (always present in the base image).
python3 - <<'PY'
import socket, sys
failed = False
def ok(m):  print(f"  [ OK ] {m}")
def bad(m):
    global failed; failed = True; print(f"  [FAIL] {m}")

for host in ("api.osv.dev", "github.com"):
    try:
        addr = socket.getaddrinfo(host, 443)[0][4][0]
        bad(f"DNS resolved {host} -> {addr}")
    except OSError as e:
        ok(f"DNS lookup of {host} fails ({type(e).__name__})")

for ip in ("1.1.1.1", "8.8.8.8"):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect((ip, 443))
        bad(f"TCP connect to {ip}:443 succeeded")
    except OSError as e:
        ok(f"TCP connect to {ip}:443 fails ({type(e).__name__})")
    finally:
        s.close()
sys.exit(1 if failed else 0)
PY
[[ $? -eq 0 ]] || fail=1

echo
if [[ $fail -eq 0 ]]; then
  echo "RESULT: all checks passed"
else
  echo "RESULT: one or more checks FAILED"
fi
exit $fail
