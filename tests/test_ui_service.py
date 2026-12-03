"""The UI runs as a permanent, enabled systemd unit (not a transient `systemd-run` one that died with the launching shell),
and scripts/start_all.ps1 brings the whole thing up after a reboot."""
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SH = (REPO / "scripts" / "start_ui_full.sh").read_text(encoding="utf-8")
PS = (REPO / "scripts" / "start_all.ps1").read_text(encoding="utf-8")


def test_the_unit_is_a_permanent_file_that_is_enabled_not_a_transient_systemd_run_unit():
    assert "systemd-run" not in SH and "--wait" not in SH and "--collect" not in SH
    assert '/etc/systemd/system/$UNIT.service' in SH
    assert 'systemctl enable "$UNIT"' in SH and 'systemctl restart "$UNIT"' in SH and "systemctl daemon-reload" in SH
    assert "WantedBy=multi-user.target" in SH and "Restart=always" in SH
    assert "trap " not in SH or "systemctl stop" not in SH.split("trap ", 1)[1].split("\n", 1)[0]   # no stop-on-exit trap


def test_the_unit_keeps_the_judge_and_signing_env_files_the_wsl_disk_output_root_and_the_hardening():
    assert "EnvironmentFile=$SIGNING_ENV" in SH and "EnvironmentFile=$JUDGE_ENV" in SH
    assert 'OUT="${ATP_OUT:-$UI_HOME/out}"' in SH and "ReadWritePaths=$OUT $UI_HOME" in SH
    for line in ("User=$UI_USER", "SupplementaryGroups=docker", "NoNewPrivileges=yes", "CapabilityBoundingSet=",
                 "ProtectSystem=strict", "ReadOnlyPaths=$REPO", "--host 127.0.0.1"):
        assert line in SH
    assert "NVIDIA_API_KEY=" not in SH.split("[Unit]", 1)[1]            # the key is never written into the unit


def test_the_script_returns_after_the_ui_answers_200_so_the_launching_shell_can_exit():
    assert "urlopen('http://127.0.0.1:${PORT}/'" in SH and "exit 0" in SH


def test_start_all_starts_docker_waits_keeps_wsl_alive_checks_200_and_opens_the_browser():
    assert "Docker Desktop.exe" in PS and "docker info" in PS
    assert "sleep" in PS and "infinity" in PS                       # a hidden keep-alive wsl process
    assert "start_ui_full.sh" in PS
    assert "StatusCode -eq 200" in PS and "Start-Process $url" in PS
