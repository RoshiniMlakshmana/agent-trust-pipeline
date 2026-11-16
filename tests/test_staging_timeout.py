"""A hung docker step must never block the run (CLAUDE.md rule 4).

Docker Desktop can leave a container "running" after its process has exited, so
`docker run` never returns. Every docker step therefore has a timeout, and on timeout
the container (and, for staging, the volume) it left behind is force-removed. A staging
hang makes every engine not_evaluated; the run still completes and writes its outputs.

No live docker: subprocess.run in scanners.runner is replaced by a recorder.
"""
import subprocess

import pytest

import run as pipeline
from scanners import runner
from scanners.runner import ToolError, ToolTimeout, docker_scan, stage_target_volume
from tests.test_pipeline_e2e import REPO

GREETER = REPO / "fixtures" / "benign" / "greeter"
ENGINES = {"gitleaks", "semgrep", "bandit", "skillspector", "aguara", "cisco-skill-scanner",
           "osv-scanner", "syft", "grype"}


class Recorder:
    """Stand-in for subprocess.run. `hang` decides which commands time out."""

    def __init__(self, hang=lambda cmd: False, fail=lambda cmd: False):
        self.calls, self.hang, self.fail = [], hang, fail

    def __call__(self, cmd, *args, timeout=None, check=False, **kw):
        self.calls.append((list(cmd), timeout))
        if self.hang(cmd):
            raise subprocess.TimeoutExpired(cmd, timeout)
        if self.fail(cmd) and check:
            raise subprocess.CalledProcessError(1, cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def cmds(self):
        return [c for c, _ in self.calls]


def _name_of(cmd):
    return cmd[cmd.index("--name") + 1]


def _is_docker_run(cmd):
    return cmd[:2] == ["docker", "run"]


# ---------------------------------------------------------------------------
# stage_target_volume
# ---------------------------------------------------------------------------

def test_staging_steps_have_a_timeout(monkeypatch, tmp_path):
    rec = Recorder()
    monkeypatch.setattr(runner.subprocess, "run", rec)
    vol = stage_target_volume(tmp_path, image="img", timeout=42.0)
    assert vol.startswith("atp-stage-")
    assert rec.calls and all(t == 42.0 for _, t in rec.calls)
    assert any(_is_docker_run(c) and "--name" in c for c in rec.cmds())


def test_staging_timeout_force_removes_container_and_volume(monkeypatch, tmp_path):
    rec = Recorder(hang=_is_docker_run)
    monkeypatch.setattr(runner.subprocess, "run", rec)
    with pytest.raises(ToolTimeout):
        stage_target_volume(tmp_path, image="img", name="atp-stage-t1", timeout=5.0)
    run_cmd = next(c for c in rec.cmds() if _is_docker_run(c))
    assert ["docker", "rm", "-f", _name_of(run_cmd)] in rec.cmds()
    assert ["docker", "volume", "rm", "-f", "atp-stage-t1"] in rec.cmds()


def test_staging_failure_removes_volume_and_raises_tool_error(monkeypatch, tmp_path):
    rec = Recorder(fail=_is_docker_run)
    monkeypatch.setattr(runner.subprocess, "run", rec)
    with pytest.raises(ToolError):
        stage_target_volume(tmp_path, image="img", name="atp-stage-t2", timeout=5.0)
    assert ["docker", "volume", "rm", "-f", "atp-stage-t2"] in rec.cmds()


# ---------------------------------------------------------------------------
# docker_scan
# ---------------------------------------------------------------------------

def test_scan_container_is_named():
    cmd = runner._scan_command(["gitleaks"], "/x", "img", "none", "/target", None, None,
                               name="atp-scan-abc")
    assert cmd[cmd.index("--name") + 1] == "atp-scan-abc"
    assert cmd.index("--name") < cmd.index("img")


def test_scan_timeout_force_removes_its_container(monkeypatch, tmp_path):
    rec = Recorder(hang=_is_docker_run)
    monkeypatch.setattr(runner.subprocess, "run", rec)
    with pytest.raises(ToolTimeout):
        docker_scan(["aguara", "version"], tmp_path, 1.0, image="img")
    run_cmd = next(c for c in rec.cmds() if _is_docker_run(c))
    assert ["docker", "rm", "-f", _name_of(run_cmd)] in rec.cmds()


def test_scan_without_timeout_does_not_remove(monkeypatch, tmp_path):
    rec = Recorder()
    monkeypatch.setattr(runner.subprocess, "run", rec)
    docker_scan(["aguara", "version"], tmp_path, 1.0, image="img")
    assert not [c for c in rec.cmds() if c[:2] == ["docker", "rm"]]


def test_cleanup_itself_hanging_still_raises_tool_timeout(monkeypatch, tmp_path):
    rec = Recorder(hang=lambda c: True)          # even `docker rm -f` hangs
    monkeypatch.setattr(runner.subprocess, "run", rec)
    with pytest.raises(ToolTimeout):
        docker_scan(["aguara", "version"], tmp_path, 1.0, image="img")
    assert all(t is not None for _, t in rec.calls)


# ---------------------------------------------------------------------------
# pipeline: a staging hang -> every engine not_evaluated, run completes
# ---------------------------------------------------------------------------

def test_pipeline_completes_when_staging_hangs(monkeypatch, tmp_path):
    def hung_stage(*a, **kw):
        raise ToolTimeout("timeout after 120.0s")

    def no_docker(*a, **kw):
        raise AssertionError("no scanner may run after staging failed")

    monkeypatch.setattr(pipeline, "check_docker_visible", lambda *a, **k: None)
    monkeypatch.setattr(pipeline, "stage_target_volume", hung_stage)
    monkeypatch.setattr(runner.subprocess, "run", no_docker)

    out_dir, score, report_md = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "out"),
        scanned_at="2026-11-16 00:00 UTC", source_name="greeter")

    for f in ("intake.json", "findings.json", "score.json", "report.md"):
        assert (out_dir / f).exists()
    ne = {e["engine"]: e["reason"] for e in score["not_evaluated"]}
    assert set(ne) == ENGINES
    assert all(r.startswith("target staging timeout:") for r in ne.values())
    assert score["gate"] != "Passed"
    assert "No blocking issues found by tools" not in report_md
