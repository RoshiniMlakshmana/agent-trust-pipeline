"""Tests for the Aguara adapter.

Driven by real golden output in tests/golden/aguara/ (captured from Aguara 0.28.0
offline in the scanner container). No live docker: the normaliser runs on the golden
JSON; run()'s paths use injected fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.aguara import normalize_findings, run
from scanners.aguara.adapter import _severity_for
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden" / "aguara"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
VERSION = "0.28.0"


def _v():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Severity scale (INFO/LOW/MEDIUM/HIGH/CRITICAL = 0/1/2/3/4, per aguara list-rules)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    (0, "info"), (1, "low"), (2, "medium"), (3, "high"), (4, "critical"), (5, "critical"),
    ("INFO", "info"), ("LOW", "low"), ("MEDIUM", "medium"), ("HIGH", "high"),
    ("CRITICAL", "critical"), ("weird", "info"),
])
def test_severity_scale(value, expected):
    assert _severity_for(value) == expected


# ---------------------------------------------------------------------------
# Normaliser against golden
# ---------------------------------------------------------------------------

def test_benign_golden_low_finding_validates():
    raw = _load("benign.json")
    findings = normalize_findings(raw, VERSION)
    assert len(findings) == len(raw["findings"]) == 1
    f = findings[0]
    _v().validate(f)
    assert f["severity"] == "low"               # CMDEXEC_013 severity int 1
    assert f["rule_id"] == "CMDEXEC_013"
    assert f["taxonomy"] == ["command-execution"]


def test_with_findings_normalise_and_validate():
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    assert len(findings) == len(raw["findings"]) == 3
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "aguara"
        assert f["engine_version"] == VERSION


def test_with_findings_severity_mapping():
    by_rule = {f["rule_id"]: f["severity"]
               for f in normalize_findings(_load("with-findings.json"), VERSION)}
    assert by_rule["SUPPLY_003"] == "critical"            # int 4
    assert by_rule["PROMPT_INJECTION_001"] == "critical"  # int 4
    assert by_rule["PROMPT_INJECTION_004"] == "high"      # int 3


def test_taxonomy_from_category():
    cats = {tuple(f["taxonomy"]) for f in normalize_findings(_load("with-findings.json"), VERSION)}
    assert ("supply-chain",) in cats
    assert ("prompt-injection",) in cats


def test_message_is_static_rule_text_not_matched_snippet():
    # The message must come from the rule's static description (authored by Aguara),
    # never from the file-derived matched_text or context lines. (Note: a rule's
    # description may legitimately share wording with what it detects -- e.g. a
    # prompt-injection rule says "...ignore previous instructions..." -- so we check
    # the SOURCE, not mere substring overlap.)
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    for f, item in zip(findings, raw["findings"]):
        assert f["message"] == (item.get("description") or "").strip()
        # and never the exact matched file line
        assert f["message"] != item.get("matched_text")
        for ctx in item.get("context", []) or []:
            if ctx.get("is_match") and ctx.get("content"):
                assert f["message"] != ctx["content"]


def test_version_recorded_in_every_finding():
    findings = normalize_findings(_load("with-findings.json"), "9.9.9")
    assert findings and all(f["engine_version"] == "9.9.9" for f in findings)


# ---------------------------------------------------------------------------
# run(): success and failure handling with injected fakes
# ---------------------------------------------------------------------------

def _scan(stdout, returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        assert network == "none"
        if argv[:2] == ["aguara", "version"]:
            return ToolRun(0, "aguara 0.28.0 (commit: d1fbdcb)\n", "")
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_run_success(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout))
    assert isinstance(result, ScanResult)
    assert len(result.findings) == 3
    assert result.not_evaluated == []
    assert all(f["engine_version"] == "0.28.0" for f in result.findings)
    assert result.summary["engine"] == "aguara"


def test_run_benign_single_low(tmp_path):
    stdout = (GOLDEN / "benign.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout), version_fn=lambda: VERSION)
    assert len(result.findings) == 1
    assert result.findings[0]["severity"] == "low"


def test_nonzero_exit_with_valid_json_not_a_crash(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout, returncode=1), version_fn=lambda: VERSION)
    assert len(result.findings) == 3
    assert result.not_evaluated == []


def test_timeout_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout after 1s")
    result = run(tmp_path, scan_fn=scan_fn, version_fn=lambda: VERSION)
    assert result.findings == []
    assert "not completed" in result.not_evaluated[0]["reason"]


def test_launch_error_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolError("docker not found")
    result = run(tmp_path, scan_fn=scan_fn, version_fn=lambda: VERSION)
    assert result.findings == []
    assert "could not run scanner" in result.not_evaluated[0]["reason"]


def test_bad_json_not_evaluated(tmp_path):
    result = run(tmp_path, scan_fn=_scan("not json", returncode=2, stderr="boom"),
                 version_fn=lambda: VERSION)
    assert result.findings == []
    assert "no JSON output" in result.not_evaluated[0]["reason"]
