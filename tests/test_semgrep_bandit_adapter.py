"""Tests for the Semgrep + Bandit adapter.

Driven by real golden output in tests/golden/{semgrep,bandit}/ (captured from
semgrep 1.185.0 and bandit 1.9.4 in the scanner container). No live docker: the
normalisers run on the golden JSON; run()'s failure handling uses injected fakes.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scanners.semgrep_bandit import bandit_adapter, run, semgrep_adapter
from scanners.runner import ScanResult, ToolError, ToolRun, ToolTimeout

REPO = Path(__file__).resolve().parent.parent
GOLDEN = REPO / "tests" / "golden"
FINDING_SCHEMA = json.loads((REPO / "schemas" / "finding.schema.json").read_text(encoding="utf-8"))
RULESET = (Path(__file__).resolve().parent.parent / "scanners" / "semgrep" / "rules" / "VERSION"
           ).read_text(encoding="utf-8").strip()      # follows the live ruleset (intel.approve-rule bumps it)


def _v():
    return Draft202012Validator(FINDING_SCHEMA)


def _load(name):
    return json.loads((GOLDEN / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Semgrep normaliser
# ---------------------------------------------------------------------------

def test_semgrep_benign_no_findings():
    assert semgrep_adapter.normalize_findings(_load("semgrep/benign.json"), "1.185.0", RULESET) == []


def test_semgrep_with_findings_validate_and_shape():
    raw = _load("semgrep/with-findings.json")
    findings = semgrep_adapter.normalize_findings(raw, "1.185.0", RULESET)
    assert len(findings) == len(raw["results"]) == 4
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "semgrep"
        assert f["engine_version"] == "1.185.0"
        assert f["ruleset_version"] == RULESET
    # check_id prefix "rules." is stripped
    assert all(not f["rule_id"].startswith("rules.") for f in findings)
    assert "atp-python-os-system" in {f["rule_id"] for f in findings}


def test_semgrep_severity_mapping():
    findings = semgrep_adapter.normalize_findings(_load("semgrep/with-findings.json"), "1.185.0", RULESET)
    by_rule = {f["rule_id"]: f["severity"] for f in findings}
    assert by_rule["atp-python-os-system"] == "high"        # ERROR -> high
    assert by_rule["atp-python-outbound-request"] == "medium"  # WARNING -> medium


def test_semgrep_info_maps_to_low():
    # Our vendored rules emit no INFO, so exercise the mapping with a minimal doc.
    doc = {"results": [{
        "check_id": "rules.example", "path": "/target/x.py",
        "start": {"line": 3},
        "extra": {"severity": "INFO", "message": "note", "metadata": {"cwe": "CWE-200"}},
    }], "version": "1.185.0"}
    f = semgrep_adapter.normalize_findings(doc, "1.185.0", RULESET)[0]
    assert f["severity"] == "low"
    assert f["taxonomy"] == ["CWE-200"]
    assert f["file"] == "x.py"
    _v().validate(f)


def test_semgrep_taxonomy_from_metadata_cwe():
    findings = semgrep_adapter.normalize_findings(_load("semgrep/with-findings.json"), "1.185.0", RULESET)
    os_sys = next(f for f in findings if f["rule_id"] == "atp-python-os-system")
    assert os_sys["taxonomy"] == ["CWE-78"]


def test_semgrep_atp_severity_metadata_overrides_to_critical():
    # The taint rule is ERROR in Semgrep but marked atp_severity: critical.
    doc = {"results": [{
        "check_id": "rules.atp-python-secret-exfiltration", "path": "/target/x.py",
        "start": {"line": 9},
        "extra": {"severity": "ERROR", "message": "exfil",
                  "metadata": {"cwe": "CWE-200", "atp_severity": "critical"}},
    }], "version": "1.185.0"}
    f = semgrep_adapter.normalize_findings(doc, "1.185.0", RULESET)[0]
    assert f["severity"] == "critical"       # honoured, not the ERROR->high default
    assert f["taxonomy"] == ["CWE-200"]
    _v().validate(f)


def test_semgrep_taint_rule_on_inline_exfil_is_critical():
    # Single-function (intrafile) exfil IS within reach of OSS Semgrep taint.
    raw = _load("semgrep/env-exfil-inline.json")
    findings = semgrep_adapter.normalize_findings(raw, "1.185.0", "atp-semgrep-rules 0.2.0")
    taint = [f for f in findings if f["rule_id"] == "atp-python-secret-exfiltration"]
    assert taint, "taint rule should fire on the inline exfil"
    for f in taint:
        _v().validate(f)
        assert f["severity"] == "critical"
        assert f["taxonomy"] == ["CWE-200"]
        assert f["ruleset_version"] == "atp-semgrep-rules 0.2.0"


def test_semgrep_taint_misses_cross_function_exfil():
    # Known gap: OSS Semgrep taint is intra-function, so the cross-function env-exfil
    # fixture is NOT caught by the taint rule -- only the dotenv/outbound WARNINGs fire.
    raw = _load("semgrep/env-exfil.json")
    findings = semgrep_adapter.normalize_findings(raw, "1.185.0", "atp-semgrep-rules 0.2.0")
    rules = {f["rule_id"] for f in findings}
    assert "atp-python-secret-exfiltration" not in rules
    assert "atp-python-references-dotenv" in rules
    assert "atp-python-outbound-request" in rules
    assert all(f["severity"] != "critical" for f in findings)


def test_semgrep_atp_severity_invalid_falls_back_to_default_mapping():
    doc = {"results": [{
        "check_id": "rules.x", "path": "/target/x.py", "start": {"line": 1},
        "extra": {"severity": "WARNING", "message": "m",
                  "metadata": {"atp_severity": "banana"}},
    }], "version": "1.185.0"}
    f = semgrep_adapter.normalize_findings(doc, "1.185.0", RULESET)[0]
    assert f["severity"] == "medium"         # WARNING -> medium, ignoring bad override


def test_semgrep_ruleset_version_read_from_file():
    v = semgrep_adapter.read_ruleset_version()
    assert v == RULESET  # scanners/semgrep/rules/VERSION


# ---------------------------------------------------------------------------
# Bandit normaliser
# ---------------------------------------------------------------------------

def test_bandit_benign_no_findings():
    assert bandit_adapter.normalize_findings(_load("bandit/benign.json"), "1.9.4") == []


def test_bandit_with_findings_validate_and_shape():
    raw = _load("bandit/with-findings.json")
    findings = bandit_adapter.normalize_findings(raw, "1.9.4")
    assert len(findings) == len(raw["results"]) == 4
    for f in findings:
        _v().validate(f)
        assert f["engine"] == "bandit"
        assert f["engine_version"] == "1.9.4"
        assert "ruleset_version" not in f  # bandit has built-in checks, no vendored rules
    assert {"B602", "B324", "B105", "B404"} <= {f["rule_id"] for f in findings}


def test_bandit_severity_from_severity_and_confidence():
    findings = {f["rule_id"]: f["severity"]
                for f in bandit_adapter.normalize_findings(_load("bandit/with-findings.json"), "1.9.4")}
    assert findings["B602"] == "high"    # HIGH severity + HIGH confidence
    assert findings["B324"] == "high"    # HIGH + HIGH
    assert findings["B105"] == "low"     # LOW severity + MEDIUM confidence
    assert findings["B404"] == "low"     # LOW + HIGH


@pytest.mark.parametrize("sev,conf,expected", [
    ("HIGH", "HIGH", "high"), ("HIGH", "LOW", "medium"),
    ("MEDIUM", "HIGH", "medium"), ("MEDIUM", "LOW", "low"),
    ("LOW", "HIGH", "low"), ("LOW", "LOW", "info"),
])
def test_bandit_severity_matrix(sev, conf, expected):
    assert bandit_adapter.map_severity(sev, conf) == expected


def test_bandit_taxonomy_from_issue_cwe():
    findings = bandit_adapter.normalize_findings(_load("bandit/with-findings.json"), "1.9.4")
    b602 = next(f for f in findings if f["rule_id"] == "B602")
    assert b602["taxonomy"] == ["CWE-78"]


def test_bandit_mount_prefix_stripped():
    files = {f["file"] for f in bandit_adapter.normalize_findings(_load("bandit/with-findings.json"), "1.9.4")}
    assert all(not f.startswith("/target") for f in files)
    assert "insecure.py" in files


# ---------------------------------------------------------------------------
# run(): success and failure handling with injected fakes
# ---------------------------------------------------------------------------

def _semgrep_scan(stdout, returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target",
                extra_mounts=None):
        assert extra_mounts and any(c == "/rules" for _, c in extra_mounts)
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_semgrep_run_success(tmp_path):
    stdout = (GOLDEN / "semgrep" / "with-findings.json").read_text(encoding="utf-8")
    result = semgrep_adapter.run(tmp_path, scan_fn=_semgrep_scan(stdout))
    assert len(result.findings) == 4 and result.not_evaluated == []
    for f in result.findings:
        _v().validate(f)
        assert f["ruleset_version"] == RULESET


def test_semgrep_timeout_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout after 1s")
    result = semgrep_adapter.run(tmp_path, scan_fn=scan_fn)
    assert result.findings == []
    assert result.not_evaluated[0]["engine"] == "semgrep"
    assert "not completed" in result.not_evaluated[0]["reason"]


def test_semgrep_crash_not_evaluated(tmp_path):
    result = semgrep_adapter.run(tmp_path, scan_fn=_semgrep_scan("", returncode=2, stderr="boom"))
    assert result.findings == []
    assert "exit code 2" in result.not_evaluated[0]["reason"]


def test_semgrep_bad_json_not_evaluated(tmp_path):
    result = semgrep_adapter.run(tmp_path, scan_fn=_semgrep_scan("not json"))
    assert result.findings == []
    assert "unparsable JSON" in result.not_evaluated[0]["reason"]


def _bandit_scan(stdout, returncode=0, stderr=""):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        if argv[:2] == ["bandit", "--version"]:
            return ToolRun(0, "bandit 1.9.4\n", "")
        return ToolRun(returncode, stdout, stderr)
    return scan_fn


def test_bandit_run_success(tmp_path):
    stdout = (GOLDEN / "bandit" / "with-findings.json").read_text(encoding="utf-8")
    result = bandit_adapter.run(tmp_path, scan_fn=_bandit_scan(stdout))
    assert len(result.findings) == 4 and result.not_evaluated == []
    assert all(f["engine_version"] == "1.9.4" for f in result.findings)


def test_bandit_timeout_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolTimeout("timeout after 1s")
    result = bandit_adapter.run(tmp_path, scan_fn=scan_fn, version_fn=lambda: "1.9.4")
    assert result.findings == []
    assert "not completed" in result.not_evaluated[0]["reason"]


def test_bandit_launch_error_not_evaluated(tmp_path):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        raise ToolError("docker not found")
    result = bandit_adapter.run(tmp_path, scan_fn=scan_fn, version_fn=lambda: "1.9.4")
    assert result.findings == []
    assert "could not run scanner" in result.not_evaluated[0]["reason"]


def test_combined_run_merges_both(tmp_path):
    semgrep_out = (GOLDEN / "semgrep" / "with-findings.json").read_text(encoding="utf-8")
    bandit_out = (GOLDEN / "bandit" / "with-findings.json").read_text(encoding="utf-8")

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        if argv[0] == "semgrep":
            return ToolRun(0, semgrep_out, "")
        if argv[:2] == ["bandit", "--version"]:
            return ToolRun(0, "bandit 1.9.4\n", "")
        if argv[0] == "bandit":
            return ToolRun(0, bandit_out, "")
        raise AssertionError(argv)

    result = run(tmp_path, scan_fn=scan_fn)
    assert isinstance(result, ScanResult)
    engines = {f["engine"] for f in result.findings}
    assert engines == {"semgrep", "bandit"}
    assert len(result.findings) == 8
