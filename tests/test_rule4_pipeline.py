"""Rule 4 through the real pipeline: if Docker disappears mid-scan, the result is NotRated, never Passed.

Every scanner call raises (ToolError, as when the Docker daemon is gone) and the image metadata is not
readable. run_pipeline must still complete, write its outputs, and give NotRated "incomplete scan: ..."
with no grade, for a target that would otherwise pass.
"""
import json
from pathlib import Path

import run as pipeline
from scanners.runner import ToolError

REPO = Path(__file__).resolve().parent.parent


def _docker_gone(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
    raise ToolError("docker: failed to connect to the Docker API (daemon not running)")


def test_all_engines_failing_is_notrated_not_passed(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "image_metadata", lambda image: None)
    out_dir, score, report_md = pipeline.run_pipeline(
        str(REPO / "fixtures" / "benign" / "greeter"), out_root=str(tmp_path / "o"),
        scan_fn=_docker_gone, scanned_at="2026-11-24 00:00 UTC", source_name="greeter")
    assert score["gate"] == "NotRated"
    assert score["composite_grade"] is None
    assert "incomplete_scan" in score["gate_reason"]["rules"]
    assert any(t.startswith("incomplete scan: ") for t in score["gate_reason"]["triggers"])
    assert all(v == "NotRated" for v in score["subscores"].values())
    assert "No blocking issues found" not in report_md
    assert json.loads((out_dir / "score.json").read_text(encoding="utf-8"))["gate"] == "NotRated"


def test_docker_dies_after_the_version_probe(tmp_path, monkeypatch):
    """Image metadata was readable (so versions are known) but every scan call then fails."""
    tools = {e: "1.0" for e in ("gitleaks", "semgrep", "bandit", "skillspector", "aguara", "cisco",
                                "osv", "syft", "grype")}
    monkeypatch.setattr(pipeline, "image_metadata", lambda image: {"tools": tools})
    _, score, _ = pipeline.run_pipeline(
        str(REPO / "fixtures" / "benign" / "greeter"), out_root=str(tmp_path / "o"),
        scan_fn=_docker_gone, scanned_at="2026-11-24 00:00 UTC", source_name="greeter")
    assert score["gate"] == "NotRated" and score["composite_grade"] is None
