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


# ---------------------------------------------------------------------------
# "not applicable" vs "not evaluated" (report label only; scoring unchanged)
# ---------------------------------------------------------------------------

CISCO_NO_SKILLS = {"engine": "cisco-skill-scanner",
                   "reason": "no JSON output (exit 1): No skills found to scan."}
SS_DEP = {"engine": "skillspector", "check": "dependency_check", "reason": "offline"}


def _section(md, title):
    body = md.split(f"## {title}", 1)[1]
    return body.split("\n## ", 1)[0]


def _na_score(not_applicable, not_evaluated, gate="Passed", grade="A"):
    s = _score(gate, grade)
    s["not_applicable"] = not_applicable
    s["not_evaluated"] = not_evaluated
    return s


def test_cisco_without_skill_md_is_labelled_not_applicable():
    md = _build([], {}, _na_score(["cisco-skill-scanner"], [CISCO_NO_SKILLS, SS_DEP]))
    na = _section(md, "Not applicable")
    assert "**cisco-skill-scanner**" in na
    assert "not applicable" in na and "SKILL.md" in na
    assert "No skills found to scan." in na             # the scanner's own message kept
    ne = _section(md, "Not evaluated")
    assert "cisco-skill-scanner" not in ne
    assert "**skillspector** (dependency_check): offline" in ne


def test_dependency_engines_not_applicable_name_the_reason():
    md = _build([], {}, _na_score(["grype", "osv-scanner", "syft"], []))
    na = _section(md, "Not applicable")
    for eng in ("grype", "osv-scanner", "syft"):
        assert f"**{eng}**" in na
    assert "manifest or lockfile" in na
    assert "Nothing was skipped." in _section(md, "Not evaluated")


def test_applicable_engine_failure_stays_not_evaluated():
    fail = {"engine": "cisco-skill-scanner", "reason": "scan not completed: timeout after 300.0s"}
    md = _build([], {}, _na_score([], [fail], gate="NotRated", grade=None))
    assert "**cisco-skill-scanner**: scan not completed" in _section(md, "Not evaluated")
    assert "## Not applicable" not in md


def test_partial_check_of_not_applicable_engine_stays_not_evaluated():
    chk = {"engine": "osv-scanner", "check": "lookup", "reason": "offline"}
    md = _build([], {}, _na_score(["osv-scanner"], [chk]))
    assert "**osv-scanner** (lookup): offline" in _section(md, "Not evaluated")
    assert "**osv-scanner**" in _section(md, "Not applicable")


def test_score_without_not_applicable_key_still_renders():
    s = _score()
    s["not_evaluated"] = [CISCO_NO_SKILLS]
    md = _build([], {}, s)
    assert "cisco-skill-scanner" in _section(md, "Not evaluated")
    assert "## Not applicable" not in md


def test_report_never_calls_not_applicable_a_pass_word():
    md = _build([], {}, _na_score(["cisco-skill-scanner"], [CISCO_NO_SKILLS])).lower()
    for banned in ("safe", "secure", "approved"):
        assert banned not in md


# ---------------------------------------------------------------------------
# Passed footer: only engines that actually ran and applied
# ---------------------------------------------------------------------------

from report.report import passed_footer

ALL9 = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara", "cisco-skill-scanner",
        "osv-scanner", "syft", "grype", "clamav", "yara"]


def _passed(not_applicable=(), not_evaluated=()):
    s = _score()
    s["not_applicable"] = list(not_applicable)
    s["not_evaluated"] = list(not_evaluated)
    return s


def _tools(footer):
    return footer.split("found by tools ", 1)[1].split(" on hash ", 1)[0].split(", ")


def test_footer_lists_every_engine_when_all_ran_and_applied():
    f = passed_footer(_passed(), "a" * 64, "D")
    assert f == f"No blocking issues found by tools {', '.join(ALL9)} on hash {'a' * 64} at date D."


def test_footer_omits_not_applicable_engines():
    f = passed_footer(_passed(["cisco-skill-scanner"],
                              [{"engine": "cisco-skill-scanner", "reason": "No skills found"}]), "h", "D")
    assert "cisco-skill-scanner" not in _tools(f)
    assert _tools(f) == [e for e in ALL9 if e != "cisco-skill-scanner"]


def test_footer_omits_dependency_engines_without_a_manifest():
    f = passed_footer(_passed(["grype", "osv-scanner", "syft"]), "h", "D")
    assert _tools(f) == ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                         "cisco-skill-scanner", "clamav", "yara"]


def test_footer_omits_an_engine_that_did_not_run():
    f = passed_footer(_passed(not_evaluated=[{"engine": "aguara", "reason": "scan not completed"}]),
                      "h", "D")
    assert "aguara" not in _tools(f)


def test_footer_keeps_an_engine_with_only_a_partial_check_skipped():
    ne = [{"engine": "skillspector", "check": "dependency_check", "reason": "offline"},
          {"engine": "semgrep", "file": "x.py", "reason": "unparsable"}]
    f = passed_footer(_passed(not_evaluated=ne), "h", "D")
    assert "skillspector" in _tools(f) and "semgrep" in _tools(f)


def test_footer_in_report_and_none_when_not_passed():
    md = _build([], {}, _passed(["grype", "osv-scanner", "syft"]))
    assert "found by tools gitleaks, semgrep, bandit, skillspector, aguara, cisco-skill-scanner, clamav, yara on hash" in md
    assert passed_footer(_score("Blocked", None), "h", "D") is None
