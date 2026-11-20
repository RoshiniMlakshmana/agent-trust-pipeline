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
