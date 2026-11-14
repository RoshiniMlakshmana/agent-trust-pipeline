"""Tests for the deps adapter (osv-scanner + Syft + Grype).

Driven by real golden output in tests/golden/deps/ (osv-scanner 2.7.1, grype 0.121.3,
syft 1.57.1). No live docker: normalisers run on golden JSON; run() paths use fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.deps import grype_adapter, osv_adapter, run as deps_run, syft_adapter
from scanners.deps.osv_adapter import cvss_band
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden" / "deps"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))


def _v():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(rel):
    return json.loads((GOLDEN / rel).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# osv-scanner
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("score,expected", [
    ("9.8", "critical"), ("9.0", "critical"), ("8.6", "high"), ("7.0", "high"),
    ("6.9", "medium"), ("4.0", "medium"), ("3.9", "low"), ("0.1", "low"),
    ("0", "info"), ("", "info"), (None, "info"), ("not-a-number", "info"),
])
def test_cvss_band(score, expected):
    assert cvss_band(score) == expected


def test_osv_empty_goldens():
    assert osv_adapter.normalize_findings(_load("osv/time.json"), "2.7.1") == []
    assert osv_adapter.normalize_findings(_load("osv/benign.json"), "2.7.1") == []


def test_osv_with_findings_validate_and_severity():
    findings = osv_adapter.normalize_findings(_load("osv/with-findings.json"), "2.7.1")
    assert findings
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "osv-scanner"
        assert f["engine_version"] == "2.7.1"
    sevs = {f["severity"] for f in findings}
    assert "critical" in sevs            # pyyaml 5.1
    # CVE ids appear in taxonomy
    assert any(any(t.startswith("CVE-") for t in f["taxonomy"]) for f in findings)


def test_osv_message_has_no_code_and_names_package():
    findings = osv_adapter.normalize_findings(_load("osv/with-findings.json"), "2.7.1")
    for f in findings:
        assert f["message"].startswith("Vulnerable dependency ")


# ---------------------------------------------------------------------------
# grype
# ---------------------------------------------------------------------------

def test_grype_empty_goldens():
    assert grype_adapter.normalize_findings(_load("grype/time.json"), "0.121.3") == []
    assert grype_adapter.normalize_findings(_load("grype/benign.json"), "0.121.3") == []


def test_grype_with_findings_validate_severity_and_cve():
    findings = grype_adapter.normalize_findings(_load("grype/with-findings.json"), "0.121.3")
    assert findings
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "grype"
    sevs = {f["severity"] for f in findings}
    assert "critical" in sevs
    assert all(s in {"info", "low", "medium", "high", "critical"} for s in sevs)
    # every match carries at least one CVE or vuln id in taxonomy
    assert all(f["taxonomy"] for f in findings)
    assert any(any(t.startswith("CVE-") for t in f["taxonomy"]) for f in findings)


# ---------------------------------------------------------------------------
# syft (SBOM)
# ---------------------------------------------------------------------------

def _syft_scan(sbom_json):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        assert network == "none"
        if argv[:2] == ["syft", "version"]:
            return ToolRun(0, "Version: 1.57.1\n", "")
        return ToolRun(0, sbom_json, "")
    return scan_fn


def test_syft_produces_sbom_artifact():
    sbom = (GOLDEN / "syft" / "time.json").read_text(encoding="utf-8")
    result = syft_adapter.run("/x", scan_fn=_syft_scan(sbom))
    assert result.findings == []
    assert result.summary["sbom_format"] == "syft-json"
    assert result.summary["package_count"] == 60
    assert result.summary["sbom"]["artifacts"]        # the SBOM is kept as an artifact
    assert result.summary["engine_version"] == "1.57.1"


def test_syft_benign_zero_packages():
    sbom = (GOLDEN / "syft" / "benign.json").read_text(encoding="utf-8")
    result = syft_adapter.run("/x", scan_fn=_syft_scan(sbom), version_fn=lambda: "1.57.1")
    assert result.summary["package_count"] == 0


def test_syft_timeout_not_evaluated():
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout")
    result = syft_adapter.run("/x", scan_fn=scan_fn)
    assert result.findings == [] and result.summary == {}
    assert "not completed" in result.not_evaluated[0]["reason"]


# ---------------------------------------------------------------------------
# osv run(): network + not_evaluated on no network
# ---------------------------------------------------------------------------

def test_osv_run_uses_network_bridge():
    seen = {}
    stdout = (GOLDEN / "osv" / "with-findings.json").read_text(encoding="utf-8")

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        if argv[:2] == ["osv-scanner", "--version"]:
            return ToolRun(0, "osv-scanner version: 2.7.1\n", "")
        seen["network"] = network
        return ToolRun(1, stdout, "")  # osv exits 1 when vulns found

    result = osv_adapter.run("/x", scan_fn=scan_fn)
    assert seen["network"] == "bridge"
    assert result.findings and result.not_evaluated == []


def test_osv_no_json_is_not_evaluated_not_pass():
    # Simulates network unavailable: osv prints an error, no JSON.
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        if argv[:2] == ["osv-scanner", "--version"]:
            return ToolRun(0, "2.7.1", "")
        return ToolRun(127, "", "could not resolve deps.dev: network unreachable")

    result = osv_adapter.run("/x", scan_fn=scan_fn, version_fn=lambda: "2.7.1")
    assert result.findings == []
    assert len(result.not_evaluated) == 1
    assert "network may be unavailable" in result.not_evaluated[0]["reason"]


def test_osv_timeout_not_evaluated():
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout")
    result = osv_adapter.run("/x", scan_fn=scan_fn, version_fn=lambda: "2.7.1")
    assert result.findings == []
    assert "not completed" in result.not_evaluated[0]["reason"]


# ---------------------------------------------------------------------------
# grype run(): offline, DB build date in summary
# ---------------------------------------------------------------------------

def test_grype_run_records_db_build_date():
    matches = (GOLDEN / "grype" / "with-findings.json").read_text(encoding="utf-8")
    db = json.dumps({"built": "2026-11-13T15:40:34Z", "schemaVersion": "v6.1.10", "valid": True})

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        assert network == "none"
        if argv[:2] == ["grype", "version"]:
            return ToolRun(0, "Version: 0.121.3\n", "")
        if argv[:3] == ["grype", "db", "status"]:
            return ToolRun(0, db, "")
        return ToolRun(1, matches, "")

    result = grype_adapter.run("/x", scan_fn=scan_fn)
    assert result.summary["grype_db"]["built"] == "2026-11-13T15:40:34Z"
    assert result.summary["grype_db"]["schema_version"] == "v6.1.10"
    assert len(result.findings) == 9


# ---------------------------------------------------------------------------
# combined deps.run()
# ---------------------------------------------------------------------------

def test_combined_run_merges_and_builds_summary():
    osv = (GOLDEN / "osv" / "with-findings.json").read_text(encoding="utf-8")
    grype = (GOLDEN / "grype" / "with-findings.json").read_text(encoding="utf-8")
    syft = (GOLDEN / "syft" / "time.json").read_text(encoding="utf-8")
    db = json.dumps({"built": "2026-11-13T15:40:34Z", "schemaVersion": "v6.1.10", "valid": True})

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        a = argv
        if a[:2] == ["osv-scanner", "--version"]:
            return ToolRun(0, "2.7.1", "")
        if a[0] == "osv-scanner":
            assert network == "bridge"
            return ToolRun(1, osv, "")
        if a[:2] == ["grype", "version"]:
            return ToolRun(0, "0.121.3", "")
        if a[:3] == ["grype", "db", "status"]:
            return ToolRun(0, db, "")
        if a[0] == "grype":
            assert network == "none"
            return ToolRun(1, grype, "")
        if a[:2] == ["syft", "version"]:
            return ToolRun(0, "1.57.1", "")
        if a[0] == "syft":
            assert network == "none"
            return ToolRun(0, syft, "")
        raise AssertionError(a)

    result = deps_run("/x", scan_fn=scan_fn)
    assert isinstance(result, ScanResult)
    engines = {f["engine"] for f in result.findings}
    assert engines == {"osv-scanner", "grype"}
    assert result.summary["grype_db"]["built"] == "2026-11-13T15:40:34Z"
    assert result.summary["package_count"] == 60
    assert result.summary["sbom"]["artifacts"]
