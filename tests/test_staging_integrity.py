"""Staging integrity and launch independence (CLAUDE.md rules 3 and 4).

A live run once staged an EMPTY volume: intake's work dir was a /tmp path inside the
runner container, invisible to the Docker daemon, so every scanner scanned nothing and
the result looked like a clean pass. Now:

  1. After staging, the volume's file list and SHA-256 hashes must exactly match
     intake.json (files + rejected_files). Any mismatch, or an empty volume, makes every
     engine not_evaluated -> NotRated "incomplete scan: staging integrity".
  2. If every engine that reports a scanned-file count reports 0 while intake accepted
     files, the scan is incomplete -- never a pass.
  3. run.py puts intake's work dir under <out_root>/.work and checks that Docker can see
     it; if not, the pipeline refuses to run.

No live docker: subprocess.run in scanners.runner is replaced by fakes.
"""
import json
import os
import subprocess
import sys

import pytest

import run as pipeline
from intake import run_intake
from scanners import runner
from scanners.aguara import adapter as aguara
from scanners.runner import (StagingIntegrityError, ToolTimeout, WorkDirNotVisible,
                             MANIFEST_SCRIPT, verify_manifest)
from scanners.semgrep_bandit import bandit_adapter, semgrep_adapter
from scoring import score_submission
from tests.test_pipeline_e2e import CACHE, REPO
from tests.test_scoring import file_entry, intake

GREETER = REPO / "fixtures" / "benign" / "greeter"
ENGINES = {"gitleaks", "semgrep", "bandit", "skillspector", "aguara", "cisco-skill-scanner",
           "osv-scanner", "syft", "grype"}
H1, H2, H3 = "1" * 64, "2" * 64, "3" * 64


# ---------------------------------------------------------------------------
# 1. manifest comparison
# ---------------------------------------------------------------------------

def test_exact_match_passes():
    verify_manifest({"a.py": H1, "SKILL.md": H2}, {"SKILL.md": H2, "a.py": H1})


def test_empty_volume_fails():
    with pytest.raises(StagingIntegrityError, match="empty"):
        verify_manifest({"a.py": H1}, {})


@pytest.mark.parametrize("actual,word", [
    ({"a.py": H1}, "missing"),                                  # b.py not staged
    ({"a.py": H1, "b.py": H2, "c.py": H3}, "unexpected"),       # extra file
    ({"a.py": H1, "b.py": H3}, "hash mismatch"),                # changed content
])
def test_mismatch_fails(actual, word):
    with pytest.raises(StagingIntegrityError, match=word):
        verify_manifest({"a.py": H1, "b.py": H2}, actual)


def test_manifest_script_matches_intake_hashes(tmp_path):
    """The in-volume manifest uses intake's own rules: skip .git, hash symlink targets."""
    src = tmp_path / "src"
    (src / "scripts").mkdir(parents=True)
    (src / ".git").mkdir()
    (src / ".git" / "HEAD").write_text("ref: x\n", encoding="utf-8")
    (src / "SKILL.md").write_text("---\nname: x\n---\nhi\r\n", encoding="utf-8")
    (src / "scripts" / "a.py").write_text("print(1)\n", encoding="utf-8")
    (src / "blob.bin").write_bytes(b"\x00\x01")
    try:
        os.symlink("scripts/a.py", src / "link.py")
    except (OSError, NotImplementedError):
        pass
    data = run_intake(str(src), work_dir=tmp_path / "work").data
    expected = {e["path"]: e["sha256"] for e in data["files"] + data["rejected_files"]}

    out = subprocess.run([sys.executable, "-I", "-c", MANIFEST_SCRIPT, str(tmp_path / "work")],
                         capture_output=True, text=True, check=True)
    assert json.loads(out.stdout) == expected
    verify_manifest(expected, json.loads(out.stdout))


# ---------------------------------------------------------------------------
# 1b. stage_target_volume runs the check and cleans up on failure
# ---------------------------------------------------------------------------

class FakeDocker:
    def __init__(self, manifest):
        self.manifest, self.cmds = manifest, []

    def __call__(self, cmd, *a, timeout=None, check=False, **kw):
        cmd = list(cmd)
        self.cmds.append(cmd)
        out = json.dumps(self.manifest) if "-c" in cmd and MANIFEST_SCRIPT in cmd else ""
        return subprocess.CompletedProcess(cmd, 0, out, "")


def test_stage_verifies_and_returns_volume_on_match(monkeypatch, tmp_path):
    fake = FakeDocker({"a.py": H1})
    monkeypatch.setattr(runner.subprocess, "run", fake)
    vol = runner.stage_target_volume(tmp_path, image="img", name="atp-stage-v1",
                                     expected={"a.py": H1})
    assert vol == "atp-stage-v1"
    manifest_cmd = next(c for c in fake.cmds if MANIFEST_SCRIPT in c)
    assert "--network" in manifest_cmd and "none" in manifest_cmd
    assert "atp-stage-v1:/target:ro" in manifest_cmd


def test_stage_empty_volume_raises_and_removes_volume(monkeypatch, tmp_path):
    fake = FakeDocker({})
    monkeypatch.setattr(runner.subprocess, "run", fake)
    with pytest.raises(StagingIntegrityError):
        runner.stage_target_volume(tmp_path, image="img", name="atp-stage-v2",
                                   expected={"a.py": H1})
    assert ["docker", "volume", "rm", "-f", "atp-stage-v2"] in fake.cmds


# ---------------------------------------------------------------------------
# 1c. pipeline: integrity failure -> every engine not_evaluated -> NotRated
# ---------------------------------------------------------------------------

def _visible(monkeypatch):
    monkeypatch.setattr(pipeline, "check_docker_visible", lambda *a, **k: None)


def test_pipeline_staging_integrity_failure_is_incomplete_scan(monkeypatch, tmp_path):
    _visible(monkeypatch)

    def bad_stage(*a, **kw):
        raise StagingIntegrityError("staged volume is empty (expected 2 files)")
    monkeypatch.setattr(pipeline, "stage_target_volume", bad_stage)
    monkeypatch.setattr(runner.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no scanner may run")))

    out_dir, score, report_md = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "out"), scanned_at="x", source_name="greeter")
    ne = {e["engine"]: e["reason"] for e in score["not_evaluated"]}
    assert set(ne) == ENGINES
    assert all(r.startswith("staging integrity:") for r in ne.values())
    assert score["gate"] == "NotRated"
    assert score["gate_reason"]["triggers"] == ["incomplete scan: staging integrity"]
    assert "No blocking issues found by tools" not in report_md


def test_pipeline_passes_intake_hashes_to_staging(monkeypatch, tmp_path):
    _visible(monkeypatch)
    seen = {}

    def capture(workdir, **kw):
        seen.update(kw)
        raise ToolTimeout("stop here")
    monkeypatch.setattr(pipeline, "stage_target_volume", capture)
    pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"), scanned_at="x")
    intake_doc = json.loads(next((tmp_path / "out").glob("*/intake.json")).read_text(encoding="utf-8"))
    assert seen["expected"] == {e["path"]: e["sha256"]
                                for e in intake_doc["files"] + intake_doc["rejected_files"]}


# ---------------------------------------------------------------------------
# 2. "all engines scanned 0 files" is an incomplete scan
# ---------------------------------------------------------------------------

def _t():
    return intake(files=[file_entry("SKILL.md"), file_entry("main.py"), file_entry("requirements.txt")])


def test_all_engines_zero_files_is_incomplete():
    d = score_submission([], _t(), summaries={"files_scanned": {"aguara": 0, "semgrep": 0, "bandit": 0}})
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["triggers"] == [
        "incomplete scan: engines scanned 0 files (aguara, bandit, semgrep)"]


def test_one_engine_scanning_files_is_not_incomplete():
    d = score_submission([], _t(), summaries={"files_scanned": {"aguara": 3, "semgrep": 0, "bandit": 0}})
    assert d["gate"] == "Passed"


def test_no_counts_reported_does_not_trigger():
    assert score_submission([], _t(), summaries={})["gate"] == "Passed"


def test_zero_files_with_no_accepted_intake_files_does_not_trigger():
    d = score_submission([], intake(files=[]), summaries={"files_scanned": {"aguara": 0}})
    assert d["gate"] == "Passed"


def test_adapters_report_files_scanned_from_real_output():
    entry = CACHE["benign.json-pretty"]
    assert aguara._summary(json.loads(entry["aguara"]))["files_scanned"] == {"aguara": 2}
    assert semgrep_adapter.files_scanned(json.loads(entry["semgrep"])) == 1
    assert bandit_adapter.files_scanned(json.loads(entry["bandit"])) == 0
    py = CACHE["malicious.env-exfil-inline"]
    assert bandit_adapter.files_scanned(json.loads(py["bandit"])) >= 1


def test_pipeline_collects_files_scanned_into_scoring(tmp_path):
    from tests.test_pipeline_e2e import _scan_fn_for
    _, score, _ = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "o"), scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
        scanned_at="x", source_name="greeter")
    assert score["files_scanned"]["aguara"] >= 1
    assert set(score["files_scanned"]) == {"aguara", "semgrep", "bandit"}


# ---------------------------------------------------------------------------
# 3. host-visible work dir, or refuse to run
# ---------------------------------------------------------------------------

def test_pipeline_refuses_when_work_dir_not_visible_to_docker(monkeypatch, tmp_path):
    calls = []

    def daemon_sees_nothing(cmd, *a, **kw):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 1, "", "cat: /probe/x: No such file")
    monkeypatch.setattr(runner.subprocess, "run", daemon_sees_nothing)

    with pytest.raises(WorkDirNotVisible, match="not visible to the Docker daemon"):
        pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"), scanned_at="x")
    assert len(calls) == 1                         # only the probe; no staging, no scans
    assert not list((tmp_path / "out").glob("*/score.json"))


def test_visibility_probe_reads_a_marker_through_docker(monkeypatch, tmp_path):
    seen = []

    def echo_marker(cmd, *a, **kw):
        cmd = list(cmd)
        seen.append(cmd)
        mount = next(c for c in cmd if c.endswith(":/probe:ro"))
        host_dir = mount[:-len(":/probe:ro")]
        name = cmd[-1].rsplit("/", 1)[-1]
        token = open(os.path.join(host_dir, name), encoding="utf-8").read()
        return subprocess.CompletedProcess(cmd, 0, token, "")
    monkeypatch.setattr(runner.subprocess, "run", echo_marker)
    runner.check_docker_visible(tmp_path, image="img")       # no raise
    assert "--network" in seen[0] and "none" in seen[0]
    assert not list(tmp_path.glob(".atp-visible-*"))         # marker cleaned up


def test_visibility_probe_wrong_token_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(runner.subprocess, "run",
                        lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, "other", ""))
    with pytest.raises(WorkDirNotVisible):
        runner.check_docker_visible(tmp_path, image="img")


def test_visibility_probe_timeout_fails_loudly(monkeypatch, tmp_path):
    def hang(cmd, *a, timeout=None, **k):
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(runner.subprocess, "run", hang)
    with pytest.raises(WorkDirNotVisible, match="timed out"):
        runner.check_docker_visible(tmp_path, image="img")


def test_pipeline_work_dir_is_under_out_root(monkeypatch, tmp_path):
    _visible(monkeypatch)
    seen = {}

    def capture(workdir, **kw):
        seen["workdir"] = str(workdir)
        raise ToolTimeout("stop here")
    monkeypatch.setattr(pipeline, "stage_target_volume", capture)
    pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"), scanned_at="x")
    assert seen["workdir"].startswith(str((tmp_path / "out" / ".work").resolve()))
    assert not os.path.exists(seen["workdir"])                # cleaned up after the run
