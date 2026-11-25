#!/usr/bin/env bash
# set_signing_password.sh -- put YOUR signing-key password into /etc/atp-ui/signing.env (root-owned, mode 600).
#
#   wsl -d Ubuntu -u root -- bash /mnt/c/Users/<you>/agent-trust-pipeline/scripts/set_signing_password.sh
#
# It asks for the password at the terminal without showing it, rewrites only the COSIGN_PASSWORD line and leaves the
# ATP_SIGNING_KEY line and the file's owner and mode (root, 600) alone. The password is never printed, logged or put on
# a command line. Restart the UI afterwards (scripts/start_ui_full.sh) so the service picks it up.
# The file must already exist: scripts/start_ui_full.sh creates it (with an empty password) on first run.

set -euo pipefail

ENV_FILE="${ATP_SIGNING_ENV:-/etc/atp-ui/signing.env}"

die() { echo "set_signing_password: $*" >&2; exit 1; }

[ "${ATP_SKIP_ROOT_CHECK:-}" = 1 ] || [ "$(id -u)" = 0 ] || die "run this as root: wsl -d Ubuntu -u root -- bash <this script>"
[ -f "$ENV_FILE" ] || die "$ENV_FILE does not exist yet; run scripts/start_ui_full.sh once to create it"

if [ -t 0 ]; then
  IFS= read -rsp "Signing key password (not shown): " PW; echo >&2
else
  IFS= read -r PW || true
fi
[ -n "$PW" ] || die "the password is empty; nothing changed"
case "$PW" in *$'\n'*|*$'\r'*) die "the password cannot contain a line break; nothing changed" ;; esac

# systemd EnvironmentFile: inside double quotes only backslash and double quote need escaping; $ is literal.
ESC="${PW//\\/\\\\}"
ESC="${ESC//\"/\\\"}"
unset PW

umask 077
TMP="$(mktemp "${ENV_FILE}.XXXXXX")"
trap 'rm -f "$TMP"' EXIT
grep -v '^COSIGN_PASSWORD=' "$ENV_FILE" > "$TMP" || true
printf 'COSIGN_PASSWORD="%s"\n' "$ESC" >> "$TMP"
unset ESC
chmod 600 "$TMP"
if [ "$(id -u)" = 0 ]; then chown root:root "$TMP"; fi
mv -f "$TMP" "$ENV_FILE"
trap - EXIT
echo "COSIGN_PASSWORD updated in $ENV_FILE (mode 600). Restart the UI so it takes effect." >&2
