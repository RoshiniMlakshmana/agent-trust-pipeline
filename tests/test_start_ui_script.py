"""P3-10: scripts/start_ui_full.sh -- one command to start the UI so scans use the full flow.

The UI runs inside the Ubuntu WSL distro (where the gVisor engine is); from Windows the script re-runs itself
there with wsl.exe. These tests check the script's text and syntax (they cannot start WSL or docker).
"""
import os

import pytest
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "start_ui_full.sh"
TEXT = SCRIPT.read_text(encoding="utf-8") if SCRIPT.exists() else ""


def test_the_script_exists_and_has_valid_bash_syntax():
    assert SCRIPT.is_file()
    r = subprocess.run(["bash", "-n", "scripts/start_ui_full.sh"], capture_output=True, text=True, cwd=REPO)
    assert r.returncode == 0, r.stderr


def test_it_is_strict_and_lf_only():
    assert "set -euo pipefail" in TEXT and b"\r" not in SCRIPT.read_bytes()


def test_from_windows_it_reruns_inside_the_ubuntu_distro_as_root():
    assert "wsl.exe" in TEXT and "ATP_WSL_DISTRO" in TEXT and "-u root" in TEXT
    assert "/mnt/" in TEXT                                           # converts the repo path for WSL


def test_the_judge_key_comes_from_a_root_only_env_file_never_from_the_windows_environment():
    assert "NVIDIA_API_KEY" in TEXT and 'JUDGE_ENV="${ATP_JUDGE_ENV:-/etc/atp-ui/judge.env}"' in TEXT
    assert "NVIDIA_API_KEY/u" not in TEXT                                      # not passed through WSLENV any more
    assert not re.search(r"NVIDIA_API_KEY=[^\s\\]", TEXT)                      # never assigned a value (only the empty line)
    assert "nvapi-" not in TEXT and ">>" not in TEXT.replace(">>/dev/null", "")


def test_the_ui_listens_on_loopback_only_and_uses_hash_locked_deps():
    assert "--host 127.0.0.1" in TEXT and "0.0.0.0" not in TEXT
    assert "--require-hashes" in TEXT and "docker/locks/ui.txt" in TEXT
    assert "pyyaml==" in TEXT.lower() and "jsonschema==" in TEXT.lower()


def test_it_checks_both_engines_and_the_sandbox_runtime_before_starting():
    assert "docker-native.sock" in TEXT and "runsc-trace" in TEXT and "agent-trust-scanners:phase1" in TEXT


def test_it_starts_the_web_module_and_never_runs_submitted_code():
    assert "python -m web" in TEXT or "-m web" in TEXT
    for bad in ("pip install -e", "setup.py", "targets/", "fixtures/"):
        assert bad not in TEXT


def test_docs_give_the_one_command():
    docs = (REPO / "docs" / "listings.md").read_text(encoding="utf-8") + (REPO / "README.md").read_text(encoding="utf-8")
    assert "scripts/start_ui_full.sh" in docs


# ---- the UI runs as a dedicated non-root user (P3-11) ---------------------------------------------------------------------------

def test_a_dedicated_system_user_is_created_with_no_login_and_only_the_docker_group():
    assert "ATP_UI_USER" in TEXT and "atp-ui" in TEXT
    assert "useradd --system" in TEXT and "/usr/sbin/nologin" in TEXT and "usermod -aG docker" in TEXT
    for bad in ("sudo", "wheel", "adm", "NOPASSWD", "/etc/sudoers"):
        assert not re.search(rf"\b{bad}\b", TEXT.replace("sudo-free", "")), bad


def test_the_ui_is_started_confined_not_as_root():
    assert "User=$UI_USER" in TEXT and "Group=$UI_USER" in TEXT                    # the permanent unit runs as the UI user
    for prop in ("SupplementaryGroups=docker", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
                 "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"):
        assert prop in TEXT, prop
    assert re.search(r"^ExecStart=\$VENV/bin/python -m web ", TEXT, re.M)          # the web module is started by the unit
    assert 'exec "$VENV/bin/python"' not in TEXT                     # never started directly as root


def test_the_repo_is_read_only_for_the_ui_and_only_the_output_root_is_writable():
    assert re.search(r'ReadOnlyPaths="?\$REPO"?', TEXT) and re.search(r'ReadWritePaths="?\$OUT"?', TEXT)
    assert TEXT.count("ReadWritePaths=") <= 2                         # the output root and the user's own home
    assert "--out" in TEXT and "$OUT" in TEXT


def test_the_python_environment_is_root_owned_so_the_ui_cannot_change_its_own_code():
    assert "/opt/atp-ui-venv" in TEXT
    install = TEXT.index("--require-hashes")
    assert install < TEXT.index('cat > "$UNIT_FILE.new"')              # installed by root before the unit is written


def test_an_unwritable_output_root_stops_the_start_instead_of_falling_back_to_the_repository():
    assert "is not writable by $UI_USER" in TEXT and "out-ui" not in TEXT       # no fallback folder in the repo (a Windows drive)


def test_docker_access_is_checked_as_the_ui_user_before_starting():
    assert "setpriv" in TEXT and TEXT.index("setpriv") < TEXT.index('cat > "$UNIT_FILE.new"')


def test_the_unit_loads_the_judge_key_by_environment_file_and_has_no_environment_line_for_it():
    assert "EnvironmentFile=$JUDGE_ENV" in TEXT
    assert "Environment=NVIDIA_API_KEY" not in TEXT and "--setenv=NVIDIA_API_KEY" not in TEXT   # so `systemctl cat` cannot show it


def test_the_judge_env_file_is_created_root_owned_mode_600_empty_and_never_overwritten():
    i = TEXT.index('if [ ! -e "$JUDGE_ENV" ]')
    block = TEXT[i:i + 700]
    assert "install -d -o root -g root -m 700" in block and "umask 077" in block
    assert "chmod 600" in block and "chown root:root" in block and "NVIDIA_API_KEY=\\n" in block
    assert "echo" in block and "NVIDIA_API_KEY=$" not in block


def test_the_unit_is_permanent_enabled_and_not_stopped_when_the_script_exits():
    """Changed from the transient systemd-run unit (stopped by a trap when the launching shell ended) to a permanent unit."""
    assert "systemctl enable" in TEXT and "WantedBy=multi-user.target" in TEXT and "atp-ui-web" in TEXT
    assert "trap " not in TEXT and "systemd-run" not in TEXT


def test_the_unit_starts_in_the_repository_so_the_web_module_is_found():
    assert re.search(r"^WorkingDirectory=\$REPO$", TEXT, re.M)


def test_the_output_root_is_on_the_wsl_disk_and_a_windows_drive_is_refused():
    """A Windows drive refuses chmod/utime and random copies, so the root is /var/lib/atp-ui/out (or ATP_OUT) and nothing
    is remounted: no drvfs mount, and ATP_OUT under /mnt/ fails closed."""
    assert 'OUT="${ATP_OUT:-$UI_HOME/out}"' in TEXT
    assert "mount -t drvfs" not in TEXT and "umount" not in TEXT
    assert re.search(r'case "\$OUT" in /mnt\|/mnt/\*\) die', TEXT)
    assert TEXT.index('realpath -m "$OUT"') < TEXT.index("install -d -o \"$UI_USER\" -g \"$UI_USER\" -m 755 \"$OUT\"")


def test_the_unit_gets_the_output_root_by_environment_and_it_is_the_one_writable_place():
    assert "Environment=ATP_OUT=$OUT" in TEXT and "ReadWritePaths=$OUT " in TEXT


def test_the_script_points_at_the_one_time_migration_of_older_results():
    assert "scripts/migrate_out.py" in TEXT and (REPO / "scripts" / "migrate_out.py").is_file()


# ---- signing settings come from /etc/atp-ui/signing.env, loaded by systemd; never from the repo, never printed -------------

def test_the_unit_loads_signing_settings_from_the_root_owned_env_file():
    assert "/etc/atp-ui/signing.env" in TEXT
    assert "EnvironmentFile=$SIGNING_ENV" in TEXT


def test_the_env_file_is_created_root_owned_mode_600_with_an_empty_password_and_never_overwritten():
    assert "install -d -o root -g root -m 700" in TEXT and 'SIGNING_ENV="${ATP_SIGNING_ENV:-/etc/atp-ui/signing.env}"' in TEXT
    assert "umask 077" in TEXT
    assert "COSIGN_PASSWORD=\\n" in TEXT                                        # written empty (printf format)
    assert "chmod 600" in TEXT and "chown root:root" in TEXT
    assert "[ -e " in TEXT or "[ -f " in TEXT                                  # only created if missing


def test_the_script_does_not_pass_the_key_or_password_through_the_environment_any_more():
    assert "COSIGN_PASSWORD/u" not in TEXT and "ATP_SIGNING_KEY/u" not in TEXT
    assert "--setenv=COSIGN_PASSWORD" not in TEXT and "--setenv=ATP_SIGNING_KEY" not in TEXT


def test_nothing_prints_or_logs_the_password_or_the_env_file_contents():
    for bad in ("cat /etc/atp-ui", "cat \"$SIGNING_ENV\"", 'echo "$COSIGN', "echo $COSIGN", "printenv COSIGN", "set -x"):
        assert bad not in TEXT, bad


def test_the_repository_never_holds_the_env_file():
    gi = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert not (REPO / "signing.env").exists() and "signing.env" in gi


# ---- scripts/set_signing_password.sh: the user adds their own password ---------------------------------------------------------

PWD_SCRIPT = REPO / "scripts" / "set_signing_password.sh"


def _run_pwd(tmp_path, password, existing="ATP_SIGNING_KEY=/var/lib/atp-ui/signing/cosign.key\nCOSIGN_PASSWORD=\n"):
    import os
    envfile = tmp_path / "signing.env"
    envfile.write_text(existing, encoding="utf-8")
    os.chmod(envfile, 0o600) if os.name != "nt" else None
    r = subprocess.run(["bash", str(PWD_SCRIPT)], input=password + "\n", capture_output=True, text=True,
                       env={**os.environ, "ATP_SIGNING_ENV": str(envfile), "ATP_SKIP_ROOT_CHECK": "1"}, cwd=REPO)
    return r, envfile


def test_the_password_script_exists_with_valid_syntax_and_lf_only():
    assert PWD_SCRIPT.is_file()
    assert subprocess.run(["bash", "-n", "scripts/set_signing_password.sh"], capture_output=True, cwd=REPO).returncode == 0
    assert b"\r" not in PWD_SCRIPT.read_bytes()


@pytest.mark.skipif(os.name == "nt", reason="runs the script with bash and POSIX paths; covered in the test container")
def test_the_password_script_sets_only_the_password_line_and_prints_nothing_secret(tmp_path):
    r, f = _run_pwd(tmp_path, "hunter2-secret")
    assert r.returncode == 0, r.stderr
    text = f.read_text(encoding="utf-8")
    assert text.splitlines()[0] == "ATP_SIGNING_KEY=/var/lib/atp-ui/signing/cosign.key"
    assert 'COSIGN_PASSWORD="hunter2-secret"' in text and text.count("COSIGN_PASSWORD") == 1
    assert "hunter2-secret" not in r.stdout + r.stderr


@pytest.mark.skipif(os.name == "nt", reason="runs the script with bash and POSIX paths; covered in the test container")
def test_the_password_script_handles_quotes_backslashes_and_dollar_signs(tmp_path):
    r, f = _run_pwd(tmp_path, 'a"b\\c$d e#f')                       # the password: a"b\c$d e#f
    assert r.returncode == 0, r.stderr
    # systemd quoting: " and \ are escaped, $ is literal
    assert 'COSIGN_PASSWORD="a\\"b\\\\c$d e#f"' in f.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="runs the script with bash and POSIX paths; covered in the test container")
def test_the_password_script_keeps_mode_600_and_refuses_an_empty_password(tmp_path):
    import os
    r, f = _run_pwd(tmp_path, "pw")
    if os.name != "nt":
        assert (f.stat().st_mode & 0o777) == 0o600
    r2, f2 = _run_pwd(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path, "")
    assert r2.returncode != 0 and "empty" in (r2.stdout + r2.stderr).lower()


@pytest.mark.skipif(os.name == "nt", reason="runs the script with bash and POSIX paths; covered in the test container")
def test_the_password_script_fails_clearly_when_the_file_does_not_exist(tmp_path):
    import os
    r = subprocess.run(["bash", str(PWD_SCRIPT)], input="pw\n", capture_output=True, text=True,
                       env={**os.environ, "ATP_SIGNING_ENV": str(tmp_path / "nope.env"), "ATP_SKIP_ROOT_CHECK": "1"}, cwd=REPO)
    assert r.returncode != 0 and "start_ui_full.sh" in (r.stdout + r.stderr)
