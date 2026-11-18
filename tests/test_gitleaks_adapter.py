"""Tests for the gitleaks adapter.

Driven by the real golden outputs in tests/golden/gitleaks/ (captured from gitleaks
8.30.1 in the scanner container). No live docker needed: the normaliser runs on the
golden JSON, and run()'s failure handling is exercised with injected fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.gitleaks import normalize_findings, run
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden" / "gitleaks"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
VERSION = "8.30.1"


def _validator():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Normaliser against the golden files
# ---------------------------------------------------------------------------

def test_benign_golden_yields_no_findings():
    assert normalize_findings(_load("benign.json"), VERSION) == []


def test_with_findings_golden_normalises_and_validates():
    findings = normalize_findings(_load("with-findings.json"), VERSION)
    assert len(findings) == len(_load("with-findings.json")) == 2
    v = _validator()
    for f in findings:
        v.validate(f)
        assert f["engine"] == "gitleaks"
        assert f["engine_version"] == VERSION
        assert f["taxonomy"] == ["CWE-798"]


def test_severity_mapping():
    by_rule = {f["rule_id"]: f for f in normalize_findings(_load("with-findings.json"), VERSION)}
    assert by_rule["private-key"]["severity"] == "critical"
    assert by_rule["generic-api-key"]["severity"] == "high"


def test_mount_prefix_stripped_from_file_path():
    files = {f["file"] for f in normalize_findings(_load("with-findings.json"), VERSION)}
    assert files == {"id_rsa", "creds.py"}
    assert not any(f.startswith("/target") for f in files)


def test_message_does_not_contain_the_secret():
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    secrets = [item["Secret"] for item in raw if item.get("Secret")]
    assert secrets  # golden really does carry secret values
    for f in findings:
        for secret in secrets:
            assert secret not in f["message"]


def test_line_is_positive_int_or_null():
    for f in normalize_findings(_load("with-findings.json"), VERSION):
        assert f["line"] is None or (isinstance(f["line"], int) and f["line"] >= 1)


def test_version_recorded_in_every_finding():
    findings = normalize_findings(_load("with-findings.json"), "9.9.9")
    assert findings and all(f["engine_version"] == "9.9.9" for f in findings)


# ---------------------------------------------------------------------------
# run(): success path and failure handling (injected fakes, no docker)
# ---------------------------------------------------------------------------

def _fake_scan(stdout="[]", returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target"):
        # version query path
        if argv[:2] == ["gitleaks", "version"]:
            return ToolRun(0, "8.30.1\n", "")
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_run_success_parses_and_normalises(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_fake_scan(stdout=stdout))
    assert isinstance(result, ScanResult)
    assert len(result.findings) == 2
    assert result.not_evaluated == []
    _validator()  # findings already validated above; shape re-checked here
    for f in result.findings:
        Draft202012Validator(FINDING_SCHEMA).validate(f)


def test_run_empty_is_clean_not_error(tmp_path):
    result = run(tmp_path, scan_fn=_fake_scan(stdout="[]"), version_fn=lambda: VERSION)
    assert result.findings == []
    assert result.not_evaluated == []


def test_timeout_becomes_not_evaluated_not_empty_pass(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target"):
        raise ToolTimeout("timeout after 1s")
    result = run(tmp_path, scan_fn=scan_fn, version_fn=lambda: VERSION)
    assert result.findings == []
    assert len(result.not_evaluated) == 1
    assert result.not_evaluated[0]["engine"] == "gitleaks"
    assert "not completed" in result.not_evaluated[0]["reason"]


def test_crash_becomes_not_evaluated(tmp_path):
    result = run(tmp_path, scan_fn=_fake_scan(returncode=2, stderr="boom\n"),
                 version_fn=lambda: VERSION)
    assert result.findings == []
    assert len(result.not_evaluated) == 1
    assert "exit code 2" in result.not_evaluated[0]["reason"]


def test_launch_error_becomes_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target"):
        raise ToolError("docker not found")
    result = run(tmp_path, scan_fn=scan_fn, version_fn=lambda: VERSION)
    assert result.findings == []
    assert "could not run scanner" in result.not_evaluated[0]["reason"]


def test_unparsable_output_becomes_not_evaluated(tmp_path):
    result = run(tmp_path, scan_fn=_fake_scan(stdout="not json"), version_fn=lambda: VERSION)
    assert result.findings == []
    assert "unparsable JSON" in result.not_evaluated[0]["reason"]


# gitleaks always prints "[]" when there are no leaks, so no output at all means the stream
# was lost or the tool misbehaved. That must never read as "no leaks" (CLAUDE.md rule 4).
@pytest.mark.parametrize("stdout", ["", None, "   \n"])
def test_empty_or_missing_stdout_is_not_evaluated_never_clean(tmp_path, stdout):
    result = run(tmp_path, scan_fn=_fake_scan(stdout=stdout), version_fn=lambda: VERSION)
    assert result.findings == []
    assert len(result.not_evaluated) == 1
    assert result.not_evaluated[0]["engine"] == "gitleaks"
    assert "no output" in result.not_evaluated[0]["reason"]


def test_a_real_empty_report_is_still_clean(tmp_path):
    result = run(tmp_path, scan_fn=_fake_scan(stdout="[]\n"), version_fn=lambda: VERSION)
    assert result.findings == [] and result.not_evaluated == []
