"""Tests for the Cisco skill-scanner adapter.

Driven by real golden output in tests/golden/cisco_skill/ (captured from
skill-scanner 2.3.2 with keyless analyzers offline in the scanner container). No live
docker: the normaliser runs on the golden JSON; run()'s paths use injected fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.cisco_skill import normalize_findings, run
from scanners.cisco_skill.adapter import _severity_for
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden" / "cisco_skill"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
VERSION = "2.3.2"


def _v():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


def _count_findings(raw):
    return sum(len(r.get("findings", [])) for r in raw.get("results", []))


# ---------------------------------------------------------------------------
# Severity mapping
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    ("INFO", "info"), ("LOW", "low"), ("MEDIUM", "medium"),
    ("HIGH", "high"), ("CRITICAL", "critical"), ("weird", "info"),
])
def test_severity_mapping(value, expected):
    assert _severity_for(value) == expected


# ---------------------------------------------------------------------------
# Normaliser against golden
# ---------------------------------------------------------------------------

def test_benign_golden_normalises_and_validates():
    raw = _load("benign.json")
    findings = normalize_findings(raw, VERSION)
    assert len(findings) == _count_findings(raw)
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "cisco-skill-scanner"
        assert f["engine_version"] == VERSION
    # benign set is mostly INFO policy findings (e.g. missing license)
    assert all(f["severity"] in {"info", "low", "medium", "high", "critical"} for f in findings)


def test_with_findings_normalise_validate_and_high_present():
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    assert len(findings) == _count_findings(raw) == 4
    for f in findings:
        _v().validate(f)
    sevs = {f["severity"] for f in findings}
    assert "high" in sevs      # the prompt-injection finding
    assert "info" in sevs      # policy_violation findings


def test_taxonomy_from_category():
    findings = normalize_findings(_load("with-findings.json"), VERSION)
    cats = {t for f in findings for t in f["taxonomy"]}
    assert "prompt_injection" in cats or "policy_violation" in cats


def test_message_excludes_snippet():
    raw = _load("with-findings.json")
    findings = normalize_findings(raw, VERSION)
    snippets = []
    for r in raw["results"]:
        for item in r.get("findings", []):
            if item.get("snippet"):
                snippets.append(item["snippet"])
    # message is sourced from title/description (static), not the snippet
    for f, (_, item) in zip(findings, [(r["skill_name"], it) for r in raw["results"] for it in r["findings"]]):
        assert f["message"] == (item.get("title") or item.get("description") or "").strip()
    for f in findings:
        for snip in snippets:
            if snip and snip.strip():
                assert snip not in f["message"]


def test_version_recorded_in_every_finding():
    findings = normalize_findings(_load("with-findings.json"), "9.9.9")
    assert findings and all(f["engine_version"] == "9.9.9" for f in findings)


# ---------------------------------------------------------------------------
# run(): is_safe in summary, failure handling
# ---------------------------------------------------------------------------

def _scan(stdout, returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        assert network == "none"
        if argv[:2] == ["skill-scanner", "--version"]:
            return ToolRun(0, "skill-scanner 2.3.2\n", "")
        # ensure we never enable keyed/networked analyzers
        assert "--use-llm" not in argv and "--use-osv" not in argv
        assert "--use-virustotal" not in argv and "--use-aidefense" not in argv
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_run_with_findings_keeps_is_safe_false(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout))
    assert len(result.findings) == 4
    assert result.not_evaluated == []
    # one skill is unsafe -> overall is_safe False
    assert result.summary["engine"] == "cisco-skill-scanner"
    assert result.summary["is_safe"] is False


def test_run_benign_is_safe_true(tmp_path):
    stdout = (GOLDEN / "benign.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout), version_fn=lambda: VERSION)
    assert result.summary["is_safe"] is True


def test_nonzero_exit_with_valid_json_not_a_crash(tmp_path):
    stdout = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
    result = run(tmp_path, scan_fn=_scan(stdout, returncode=1), version_fn=lambda: VERSION)
    assert len(result.findings) == 4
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
