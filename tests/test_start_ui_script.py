"""P3-10: scripts/start_ui_full.sh -- one command to start the UI so scans use the full flow.

The UI runs inside the Ubuntu WSL distro (where the gVisor engine is); from Windows the script re-runs itself
there with wsl.exe. These tests check the script's text and syntax (they cannot start WSL or docker).
"""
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


def test_it_passes_the_api_key_by_environment_only():
    assert "NVIDIA_API_KEY" in TEXT and "WSLENV" in TEXT
    assert not re.search(r"NVIDIA_API_KEY\s*=\s*\S", TEXT)           # never assigned a value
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
    assert "systemd-run" in TEXT and "--uid=" in TEXT and "--gid=" in TEXT
    for prop in ("SupplementaryGroups=docker", "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
                 "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6"):
        assert prop in TEXT, prop
    last = [l for l in TEXT.splitlines() if l.strip() and not l.lstrip().startswith("#")][-1]
    assert last.startswith('"${RUN[@]}"') and "-m web" in last        # the final command runs through the unit
    assert 'exec "$VENV/bin/python"' not in TEXT                     # never started directly as root


def test_the_repo_is_read_only_for_the_ui_and_only_the_output_root_is_writable():
    assert re.search(r'ReadOnlyPaths="?\$REPO"?', TEXT) and re.search(r'ReadWritePaths="?\$OUT"?', TEXT)
    assert TEXT.count("ReadWritePaths=") <= 2                         # the output root and the user's own home
    assert "--out" in TEXT and "$OUT" in TEXT


def test_the_python_environment_is_root_owned_so_the_ui_cannot_change_its_own_code():
    assert "/opt/atp-ui-venv" in TEXT
    install = TEXT.index("--require-hashes")
    assert install < TEXT.index("systemd-run")                         # installed by root before the drop


def test_an_unwritable_output_root_falls_back_to_a_fresh_one_with_a_notice():
    assert "out-ui" in TEXT and "not writable" in TEXT.lower()
    assert "out-ui" in (REPO / ".gitignore").read_text(encoding="utf-8")


def test_docker_access_is_checked_as_the_ui_user_before_starting():
    assert "setpriv" in TEXT and TEXT.index("setpriv") < TEXT.index("systemd-run")


def test_the_api_key_is_forwarded_into_the_unit_by_name_only():
    assert "--setenv=NVIDIA_API_KEY" in TEXT and "--setenv=NVIDIA_API_KEY=" not in TEXT


def test_the_script_cleans_up_the_unit_on_exit():
    assert "systemctl stop" in TEXT and "trap" in TEXT and "atp-ui-web" in TEXT


def test_the_unit_starts_in_the_repository_so_the_web_module_is_found():
    assert re.search(r'--working-directory="?\$REPO"?', TEXT)


def test_only_the_output_root_is_remounted_with_the_ui_users_uid():
    """On a Windows drive every file is owned by one uid, so a non-owner cannot chmod/utime what it copies (copytree
    fails). Only the output root is mounted again, as drvfs, with the UI user's uid; never the repository or the drive."""
    assert "mount -t drvfs" in TEXT and 'wslpath -w "$OUT"' in TEXT
    assert "uid=$UI_UID" in TEXT and "gid=$UI_GID" in TEXT
    assert re.search(r"/mnt/\[a-z\]/\*\)", TEXT)                      # only for paths on a Windows drive
    assert re.search(r'mount -t drvfs "\$\(wslpath -w "\$OUT"\)" "\$OUT"', TEXT)
    assert not re.search(r"mount -t drvfs\s+['\"]?[A-Za-z]:['\"]?\s+/mnt", TEXT)        # never the whole drive
    assert 'mount -t drvfs "$(wslpath -w "$REPO")"' not in TEXT


def test_the_remount_is_idempotent():
    assert "findmnt" in TEXT and "umount" in TEXT


def test_the_remount_uses_metadata_so_ownership_can_be_set_and_claims_the_output_root_once():
    assert "metadata,uid=$UI_UID,gid=$UI_GID" in TEXT
    assert re.search(r'chown -R "\$UI_USER:\$UI_USER" "\$OUT"', TEXT)
    assert "metadata" in TEXT[TEXT.index("findmnt"):TEXT.index("findmnt") + 200]     # an old mount without it is replaced
