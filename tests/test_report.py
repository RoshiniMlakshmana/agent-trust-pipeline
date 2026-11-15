"""Tests for report.build_report, focused on the findings-table collapse rule:
show all runtime findings and all medium+ findings in full; collapse low/info findings
in non-runtime files into one summary line per (engine, rule_id).
"""
from scoring import load_rubric
from report import build_report

RUBRIC = load_rubric()


def _finding(engine, file, severity, rule_id="R", line=1, message="msg"):
    return {"engine": engine, "engine_version": "x", "rule_id": rule_id, "file": file,
            "line": line, "severity": severity, "message": message, "taxonomy": []}


def _score(gate="Passed", grade="A"):
    return {"gate": gate,
            "subscores": {"artifact_security": 100, "provenance": "NotRated",
                          "maintenance": "NotRated", "behaviour": "NotRated", "disclosure": "NotRated"},
            "composite_grade": grade, "not_evaluated": [], "rubric_version": "v1.2",
            "gate_reason": {"rules": [], "triggers": []}}


def _build(findings, roles, score=None):
    intake = {"overall_sha256": "a" * 64,
              "source": {"kind": "local", "location": ".", "commit": None},
              "files": [], "rejected_files": []}
    return build_report(
        intake=intake, findings=findings, score=score or _score(),
        summaries={}, versions={}, roles=roles, rubric=RUBRIC,
        scanned_at="2026-11-15 00:00 UTC", source_name="t",
        semgrep_ruleset="atp-semgrep-rules 0.2.0", grype_db={"built": "2026-11-13"})


def _findings_section(md):
    body = md.split("## Findings", 1)[1]
    return body.split("## Scanners disagreed", 1)[0]


def test_runtime_findings_all_shown():
    roles = {"main.py": {"role": "runtime"}}
    findings = [_finding("bandit", "main.py", "low", rule_id="B101"),
                _finding("semgrep", "main.py", "high", rule_id="H1")]
    sec = _findings_section(_build(findings, roles))
    assert "| main.py | 1 | low | bandit | B101 |" in sec
    assert "| main.py | 1 | high | semgrep | H1 |" in sec


def test_medium_plus_in_non_runtime_shown_in_full():
    roles = {"tests/x.py": {"role": "non-runtime"}}
    findings = [_finding("skillspector", "tests/x.py", "medium", rule_id="AST4")]
    sec = _findings_section(_build(findings, roles))
    assert "tests/x.py" in sec and "AST4" in sec and "non-runtime" in sec


def test_low_info_in_non_runtime_collapsed():
    roles = {"tests/a.py": {"role": "non-runtime"}, "tests/b.py": {"role": "non-runtime"}}
    findings = [
        _finding("bandit", "tests/a.py", "low", rule_id="B101", line=1, message="Use of assert detected"),
        _finding("bandit", "tests/a.py", "low", rule_id="B101", line=2, message="Use of assert detected"),
        _finding("bandit", "tests/b.py", "low", rule_id="B101", line=3, message="Use of assert detected"),
        _finding("bandit", "tests/a.py", "info", rule_id="B404", line=9, message="import subprocess"),
    ]
    sec = _findings_section(_build(findings, roles))
    # individual B101 rows are NOT in the table
    assert "| tests/a.py | 1 | low | bandit | B101 |" not in sec
    # one collapse summary line per (engine, rule_id)
    assert "bandit B101" in sec
    assert "3 occurrences in 2 non-runtime files" in sec
    assert "bandit B404" in sec
    assert "1 occurrences in 1 non-runtime files" in sec


def test_runtime_low_not_collapsed():
    roles = {"README.md": {"role": "runtime"}}
    findings = [_finding("aguara", "README.md", "low", rule_id="EXTDL_008")]
    sec = _findings_section(_build(findings, roles))
    assert "| README.md | 1 | low | aguara | EXTDL_008 |" in sec
    assert "occurrences in" not in sec   # nothing collapsed


def test_collapse_counts_unique_file_line():
    roles = {"tests/a.py": {"role": "non-runtime"}}
    # duplicate (same engine,rule,file,line) should not inflate occurrences
    findings = [_finding("bandit", "tests/a.py", "low", rule_id="B101", line=5),
                _finding("bandit", "tests/a.py", "low", rule_id="B101", line=5)]
    sec = _findings_section(_build(findings, roles))
    assert "1 occurrences in 1 non-runtime files" in sec
