"""Tests for the SkillSpector adapter.

Driven by real golden output in tests/golden/skillspector/ (captured from SkillSpector
2.13.4 --no-llm in the scanner container). No live docker: the normaliser runs on the
golden JSON; run()'s success and failure paths use injected fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.skillspector import normalize_findings, run
from scanners.skillspector.adapter import DEPENDENCY_CHECK_REASON
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden" / "skillspector"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
VERSION = "2.13.4"


def _v():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Normaliser against golden
# ---------------------------------------------------------------------------

def test_benign_golden_no_issues():
    assert normalize_findings(_load("benign.json"), VERSION) == []


def test_with_findings_normalise_and_validate():
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    assert len(findings) == len(raw["issues"]) == 12
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "skillspector"
        assert f["engine_version"] == VERSION


def test_severity_mapping_upper_to_lower():
    findings = normalize_findings(_load("with-findings.json"), VERSION)
    sevs = {f["severity"] for f in findings}
    assert sevs <= {"critical", "high", "medium", "low", "info"}
    # golden has HIGH and MEDIUM issues
    assert "high" in sevs and "medium" in sevs


def test_message_excludes_matched_snippet():
    # The SkillSpector 'finding' field holds the matched text (which can be the
    # injected payload); it must not appear in our message.
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    snippets = [i.get("finding") for i in raw["issues"] if i.get("finding")]
    for f in findings:
        for snip in snippets:
            assert snip not in f["message"]
        assert f["message"].startswith("SkillSpector ")


def test_rule_id_and_file_line_present():
    findings = normalize_findings(_load("with-findings.json"), VERSION)
    assert all(f["rule_id"] for f in findings)
    assert any(f["file"] and f["line"] for f in findings)
    assert all(not f["file"].startswith("/target") for f in findings)


def test_version_recorded_in_every_finding():
    findings = normalize_findings(_load("with-findings.json"), "9.9.9")
    assert findings and all(f["engine_version"] == "9.9.9" for f in findings)


# ---------------------------------------------------------------------------
# run(): success path, verdict/score summary, dependency-check not_evaluated
# ---------------------------------------------------------------------------

def _scan(stdout, returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        assert network == "none"
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_run_benign_safe_and_dependency_not_evaluated(tmp_path):
    stdout = (GOLDEN / "benign.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout))
    assert isinstance(result, ScanResult)
    assert result.findings == []
    # dependency check is always recorded as not_evaluated when offline
    assert len(result.not_evaluated) == 1
    dep = result.not_evaluated[0]
    assert dep["engine"] == "skillspector"
    assert dep["check"] == "dependency_check"
    assert dep["reason"] == DEPENDENCY_CHECK_REASON
    # risk score + verdict recorded in summary
    assert result.summary["risk_score"] == 0
    assert result.summary["recommendation"] == "SAFE"


def test_run_with_findings_records_score_and_verdict(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout, returncode=1))  # exits 1 with issues
    assert len(result.findings) == 12
    for f in result.findings:
        _v().validate(f)
    assert result.summary["risk_score"] == 100
    assert result.summary["recommendation"] == "DO_NOT_INSTALL"
    # findings reported AND dependency check still not_evaluated
    assert any(ne.get("check") == "dependency_check" for ne in result.not_evaluated)


def test_nonzero_exit_with_valid_json_is_not_a_crash(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout, returncode=1))
    assert len(result.findings) == 12
    assert all("scan not completed" not in ne["reason"] for ne in result.not_evaluated)


def test_timeout_becomes_not_evaluated_no_findings(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout after 1s")
    result = run(tmp_path, scan_fn=scan_fn)
    assert result.findings == []
    assert len(result.not_evaluated) == 1
    assert "not completed" in result.not_evaluated[0]["reason"]
    # on total failure we do NOT also claim a dependency fallback happened
    assert result.not_evaluated[0].get("check") != "dependency_check"


def test_launch_error_becomes_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolError("docker not found")
    result = run(tmp_path, scan_fn=scan_fn)
    assert result.findings == []
    assert "could not run scanner" in result.not_evaluated[0]["reason"]


def test_unparsable_output_becomes_not_evaluated(tmp_path):
    result = run(tmp_path, scan_fn=_scan("not json", returncode=2, stderr="traceback"))
    assert result.findings == []
    assert "no JSON output" in result.not_evaluated[0]["reason"]


def test_execution_unsuccessful_is_not_evaluated(tmp_path):
    bad = json.dumps({"risk_assessment": {"score": 0}, "issues": [], "execution_successful": False})
    result = run(tmp_path, scan_fn=_scan(bad))
    assert result.findings == []
    assert "execution_successful" in result.not_evaluated[0]["reason"]
