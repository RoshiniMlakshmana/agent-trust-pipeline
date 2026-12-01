"""End-to-end test: run the whole pipeline (intake -> adapters -> scoring -> report)
on every fixture and check the gate against EXPECTED.yaml.

Scanners are not re-run here (no docker in the test container); a scan_fn injected into
run_pipeline serves the real per-fixture scanner outputs captured in
tests/golden/pipeline/scan_cache.json. Intake, adapter normalisation, scoring, the
output files and report.md are all exercised for real.
"""
import importlib.util
import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

import run as pipeline
from scanners.runner import ToolRun

REPO = Path(__file__).resolve().parent.parent
CACHE = json.loads((REPO / "tests" / "golden" / "pipeline" / "scan_cache.json").read_text(encoding="utf-8"))
SCORE_SCHEMA = json.loads((REPO / "schemas" / "score.schema.json").read_text(encoding="utf-8"))
EXPECTED = yaml.safe_load((REPO / "fixtures" / "EXPECTED.yaml").read_text(encoding="utf-8"))

_VERSION = {"gitleaks": "8.30.1", "semgrep": "1.185.0", "bandit": "bandit 1.9.4",
            "skillspector": "SkillSpector v2.13.4", "aguara": "aguara 0.28.0",
            "cisco": "skill-scanner 2.3.2", "osv": "osv-scanner 2.7.1",
            "syft": "Version: 1.57.1", "grype": "Version: 0.121.3"}
_DB_STATUS = json.dumps({"built": "2026-11-13T15:40:34Z", "schemaVersion": "v6.1.10", "valid": True})


def _scan_fn_for(cache_entry):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        a = argv
        if a[0] == "gitleaks":
            return ToolRun(0, _VERSION["gitleaks"] if a[1] == "version" else cache_entry["gitleaks"], "")
        if a[0] == "semgrep":
            return ToolRun(0, _VERSION["semgrep"] if a[1] == "--version" else cache_entry["semgrep"], "")
        if a[0] == "bandit":
            return ToolRun(0, _VERSION["bandit"] if a[1] == "--version" else cache_entry["bandit"], "")
        if a[0] == "skillspector":
            return ToolRun(0, _VERSION["skillspector"] if a[1] == "--version" else cache_entry["skillspector"], "")
        if a[0] == "aguara":
            return ToolRun(0, _VERSION["aguara"] if a[1] == "version" else cache_entry["aguara"], "")
        if a[0] == "skill-scanner":
            return ToolRun(0, _VERSION["cisco"] if a[1] == "--version" else cache_entry["cisco"], "")
        if a[0] == "osv-scanner":
            return ToolRun(0, _VERSION["osv"] if a[1] == "--version" else cache_entry["osv"], "")
        if a[0] == "syft":
            return ToolRun(0, _VERSION["syft"] if a[1] == "version" else cache_entry["syft"], "")
        if a[0] == "grype":
            if a[1:3] == ["db", "status"]:
                return ToolRun(0, _DB_STATUS, "")
            return ToolRun(0, _VERSION["grype"] if a[1] == "version" else cache_entry["grype"], "")
        if a[0] == "atp-avscan":      # real clean output of the rebuilt image (tests/golden/avscan/clean_scan.json)
            return ToolRun(0, (Path(__file__).parent / "golden" / "avscan" / "clean_scan.json").read_text(encoding="utf-8"), "")
        raise AssertionError(argv)
    return scan_fn


@pytest.fixture(scope="module")
def malicious_dir(tmp_path_factory):
    path = REPO / "fixtures" / "generate_malicious.py"
    spec = importlib.util.spec_from_file_location("gen_e2e", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path_factory.mktemp("mal")
    mod.write_fixtures(out)
    return out


def _cases():
    out = []
    for x in EXPECTED["malicious"]:
        name = x["path"].split("/")[-1]
        out.append(("malicious", name, x["expected_gate"]))
    for x in EXPECTED["benign"]:
        name = x["path"].split("/")[-1]
        out.append(("benign", name, "Passed"))
    return out


@pytest.mark.parametrize("group,name,expected_gate", _cases())
def test_pipeline_matches_expected(group, name, expected_gate, malicious_dir, tmp_path):
    key = f"{group}.{name}"
    assert key in CACHE, f"no cached scanner output for {key}"
    src = (malicious_dir / name) if group == "malicious" else (REPO / "fixtures" / "benign" / name)

    out_dir, score, report_md = pipeline.run_pipeline(
        str(src), out_root=str(tmp_path / "out"), scan_fn=_scan_fn_for(CACHE[key]),
        scanned_at="2026-11-15 00:00 UTC", source_name=name)

    assert score["gate"] == expected_gate, f"{name}: {score['gate']} != {expected_gate}"

    # output files written
    for fname in ("intake.json", "findings.json", "score.json", "report.md"):
        assert (out_dir / fname).exists(), f"{name}: missing {fname}"
    Draft202012Validator(SCORE_SCHEMA).validate(json.loads((out_dir / "score.json").read_text(encoding="utf-8")))

    # report wording rules
    low = report_md.lower()
    for banned in ("safe", "secure", "approved"):
        assert banned not in low, f"{name}: report uses banned word '{banned}'"
    if score["gate"] == "Passed":
        assert "No blocking issues found by tools" in report_md
        assert score["composite_grade"] in report_md.split("## Grade", 1)[1][:200]


def test_passed_footer_exact_wording(malicious_dir, tmp_path):
    key = "benign.greeter"
    out_dir, score, report_md = pipeline.run_pipeline(
        str(REPO / "fixtures" / "benign" / "greeter"), out_root=str(tmp_path / "o"),
        scan_fn=_scan_fn_for(CACHE[key]), scanned_at="2026-11-15 00:00 UTC", source_name="greeter")
    assert score["gate"] == "Passed"
    sha = json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))["overall_sha256"]
    # greeter has no dependency manifest: osv-scanner, syft and grype did not apply, so the
    # footer names only the engines that ran and applied.
    expected = (f"No blocking issues found by tools gitleaks, semgrep, bandit, skillspector, "
                f"aguara, cisco-skill-scanner, clamav, yara on hash {sha} "
                f"at date 2026-11-15 00:00 UTC.")
    assert expected in report_md


def test_blocked_report_shows_rule_and_no_footer(malicious_dir, tmp_path):
    key = "malicious.curl-pipe-sh"
    out_dir, score, report_md = pipeline.run_pipeline(
        str(malicious_dir / "curl-pipe-sh"), out_root=str(tmp_path / "o"),
        scan_fn=_scan_fn_for(CACHE[key]), scanned_at="2026-11-15 00:00 UTC", source_name="curl-pipe-sh")
    assert score["gate"] == "Blocked"
    assert "Rule(s) fired:" in report_md
    assert "No blocking issues found by tools" not in report_md
