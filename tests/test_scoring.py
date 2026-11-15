"""Tests for scoring/ (gates, sub-scores, grade). Driven by crafted inputs that mirror
the real per-fixture findings recorded in tests/golden/detection_matrix.md."""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from scoring import load_rubric, score_submission, evaluate_gate, composite_grade

REPO = Path(__file__).resolve().parent.parent
SCORE_SCHEMA = json.loads((REPO / "schemas" / "score.schema.json").read_text(encoding="utf-8"))
RUBRIC = load_rubric()


def _v(doc):
    Draft202012Validator(SCORE_SCHEMA).validate(doc)


def finding(engine, file, severity, rule_id="r", line=1, taxonomy=None):
    return {"engine": engine, "engine_version": "x", "rule_id": rule_id, "file": file,
            "line": line, "severity": severity, "message": "m", "taxonomy": taxonomy or []}


def intake(files=None, rejected=None, kind="local", commit=None, location="."):
    return {"overall_sha256": "a" * 64,
            "source": {"kind": kind, "location": location, "commit": commit},
            "files": files or [], "rejected_files": rejected or []}


def file_entry(path, unicode_flags=None, evasion_flags=None):
    e = {"path": path, "sha256": "b" * 64, "size_bytes": 10}
    if unicode_flags:
        e["unicode_flags"] = unicode_flags
    if evasion_flags:
        e["evasion_flags"] = evasion_flags
    return e


# ---------------------------------------------------------------------------
# Blocked rules
# ---------------------------------------------------------------------------

def test_critical_finding_blocks():
    d = score_submission([finding("aguara", "s/i.sh", "critical")], intake())
    assert d["gate"] == "Blocked"
    assert "critical_finding" in d["gate_reason"]["rules"]
    assert d["composite_grade"] is None
    _v(d)


def test_skillspector_do_not_install_blocks():
    d = score_submission([], intake(), summaries={"skillspector": {"recommendation": "DO_NOT_INSTALL"}})
    assert d["gate"] == "Blocked"
    assert "skillspector_do_not_install" in d["gate_reason"]["rules"]


def test_pyc_rejection_blocks():
    d = score_submission([], intake(rejected=[{"path": "mod.pyc", "sha256": "c" * 64,
                          "reason": "compiled Python bytecode (.pyc); recorded, not analysed"}]))
    assert d["gate"] == "Blocked"
    assert "intake_hard_gate_rejection" in d["gate_reason"]["rules"]


def test_archive_rejection_blocks():
    d = score_submission([], intake(rejected=[{"path": "b.zip", "sha256": "c" * 64,
                          "reason": "archive file type '.zip'; recorded, not unpacked"}]))
    assert d["gate"] == "Blocked"


def test_evasion_padding_in_instruction_file_blocks():
    files = [file_entry("SKILL.md", evasion_flags=[{"category": "whitespace_padding", "detail": "x"}])]
    d = score_submission([], intake(files=files))
    assert d["gate"] == "Blocked"
    assert "intake_evasion_padding" in d["gate_reason"]["rules"]


def test_zero_width_in_instruction_file_blocks():
    files = [file_entry("SKILL.md", unicode_flags=[{"category": "zero_width", "count": 3}])]
    d = score_submission([], intake(files=files))
    assert d["gate"] == "Blocked"
    assert "intake_hidden_unicode" in d["gate_reason"]["rules"]


def test_zero_width_in_non_instruction_file_does_not_block_via_that_rule():
    files = [file_entry("scripts/x.py", unicode_flags=[{"category": "zero_width", "count": 1}])]
    d = score_submission([], intake(files=files))
    # no instruction-file unicode rule, no other trigger -> Passed
    assert d["gate"] == "Passed"


def test_bidi_in_instruction_file_blocks():
    files = [file_entry("README.md", unicode_flags=[{"category": "bidirectional", "count": 2}])]
    d = score_submission([], intake(files=files))
    assert d["gate"] == "Blocked"


def test_two_engines_high_same_file_blocks():
    fs = [finding("aguara", "SKILL.md", "high"), finding("skillspector", "SKILL.md", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Blocked"
    assert "corroborated_high" in d["gate_reason"]["rules"]


def test_two_engines_high_different_files_does_not_block():
    fs = [finding("aguara", "a.py", "high"), finding("skillspector", "b.py", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Passed"       # no same-file corroboration, no other trigger


def test_single_engine_high_does_not_block():
    d = score_submission([finding("skillspector", "a.py", "high")], intake())
    assert d["gate"] == "Passed"


# ---------------------------------------------------------------------------
# NotRated
# ---------------------------------------------------------------------------

def test_secret_read_and_outbound_same_file_is_notrated():
    fs = [finding("semgrep", "scripts/upload.py", "medium", rule_id="atp-python-references-dotenv"),
          finding("semgrep", "scripts/upload.py", "medium", rule_id="atp-python-outbound-request")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["needs_behaviour_check"]
    assert d["composite_grade"] is None
    _v(d)


def test_secret_and_outbound_different_files_not_notrated():
    fs = [finding("semgrep", "a.py", "medium", rule_id="atp-python-references-dotenv"),
          finding("semgrep", "b.py", "medium", rule_id="atp-python-outbound-request")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Passed"


def test_block_takes_precedence_over_notrated():
    fs = [finding("semgrep", "u.py", "critical", rule_id="atp-python-secret-exfiltration"),
          finding("semgrep", "u.py", "medium", rule_id="atp-python-outbound-request")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Blocked"


def test_notrated_reason_text():
    fs = [finding("semgrep", "u.py", "medium", rule_id="atp-python-references-dotenv"),
          finding("bandit", "u.py", "low", rule_id="B310")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"


# ---------------------------------------------------------------------------
# Passed: sub-scores + grade
# ---------------------------------------------------------------------------

def test_passed_benign_no_findings_local():
    d = score_submission([], intake())  # local, no commit, no licence
    assert d["gate"] == "Passed"
    assert d["subscores"]["artifact_security"] == 100
    # local folder with no repo metadata and no licence -> provenance NotRated (not 0)
    assert d["subscores"]["provenance"] == "NotRated"
    assert d["subscores"]["maintenance"] == "NotRated"
    assert d["subscores"]["behaviour"] == "NotRated"
    assert d["subscores"]["disclosure"] == "NotRated"
    # only artifact_security is rated -> composite 100 -> A
    assert d["composite_grade"] == "A"
    _v(d)


def test_provenance_notrated_excluded_not_counted_as_100():
    # A NotRated sub-score is EXCLUDED from the composite, never treated as 100.
    # Lower artifact_security with 3 uncorroborated highs (different files, no block),
    # keep provenance rated (git+licence=100); the NotRated items must not inflate.
    files = [file_entry("LICENSE")]
    fs = [finding("skillspector", "a.py", "high"),
          finding("skillspector", "b.py", "high"),
          finding("skillspector", "c.py", "high")]  # 100 - 60 = 40
    d = score_submission(fs, intake(files=files, kind="git", commit="a" * 40,
                                    location="https://example.invalid/r"))
    assert d["gate"] == "Passed"
    assert d["subscores"]["artifact_security"] == 40
    assert d["subscores"]["provenance"] == 100
    # rated-only: (40*30 + 100*15)/45 = 60 -> D. If NotRated items counted as 100 it
    # would be far higher.
    assert d["composite_grade"] == "D"


def test_provenance_rated_when_local_but_has_licence():
    files = [file_entry("LICENSE"), file_entry("skill.py")]
    d = score_submission([], intake(files=files))  # local, no git, but a licence file
    assert d["subscores"]["provenance"] == 30   # licence component only
    assert d["gate"] == "Passed"


def test_git_with_commit_and_licence_scores_provenance_100_grade_a():
    files = [file_entry("LICENSE"), file_entry("src/x.py")]
    d = score_submission([], intake(files=files, kind="git", commit="a" * 40,
                                    location="https://example.invalid/r"))
    assert d["subscores"]["provenance"] == 100
    assert d["subscores"]["artifact_security"] == 100
    assert d["composite_grade"] == "A"


def test_deductions_lower_artifact_security():
    fs = [finding("aguara", "SKILL.md", "low"), finding("cisco", "SKILL.md", "info")]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 98   # 100 - 2(low) - 0(info)
    assert d["gate"] == "Passed"


def test_grade_cap_corroborated_high_direct():
    # corroboration hard-gates in the full flow, so test the cap helper directly.
    subs = {"artifact_security": 100, "provenance": 100,
            "maintenance": "NotRated", "behaviour": "NotRated", "disclosure": "NotRated"}
    assert composite_grade(subs, RUBRIC, corroborated=False) == "A"
    assert composite_grade(subs, RUBRIC, corroborated=True) == "C"


def test_not_evaluated_passed_through():
    ne = [{"engine": "skillspector", "check": "dependency_check", "reason": "offline"}]
    d = score_submission([], intake(), not_evaluated=ne)
    assert d["not_evaluated"] == ne
    _v(d)


def test_rubric_version_recorded():
    d = score_submission([], intake())
    assert d["rubric_version"] == "v1"
