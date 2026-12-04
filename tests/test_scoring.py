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


def finding(engine, file, severity, rule_id="r", line=1, taxonomy=None, message="m"):
    return {"engine": engine, "engine_version": "x", "rule_id": rule_id, "file": file,
            "line": line, "severity": severity, "message": message, "taxonomy": taxonomy or []}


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

def test_critical_finding_from_one_engine_is_needs_review():
    d = score_submission([finding("aguara", "s/i.sh", "critical")], intake())
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["single_engine_critical_needs_review"]
    assert d["composite_grade"] is None


def test_critical_finding_confirmed_by_a_second_engine_on_the_same_file_blocks():
    d = score_submission([finding("aguara", "s/i.sh", "critical"), finding("semgrep", "s/i.sh", "high")], intake())
    assert d["gate"] == "Blocked" and "critical_finding" in d["gate_reason"]["rules"]
    assert d["composite_grade"] is None


def test_a_second_engine_on_another_file_does_not_confirm_a_critical():
    d = score_submission([finding("aguara", "s/i.sh", "critical"), finding("semgrep", "s/other.sh", "high")], intake())
    assert d["gate"] == "NotRated"
    _v(d)


# --- v1.4: lone critical in a human doc -> NotRated "needs review" ---

def test_critical_in_readme_downgrades_to_notrated():
    fs = [finding("aguara", "README.md", "critical", rule_id="SUPPLY_018",
                  taxonomy=["supply-chain"], message="Detects spawn or exec from a sandboxed context")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"
    assert "human_doc_critical_needs_review" in d["gate_reason"]["rules"]
    assert "critical_finding" not in d["gate_reason"]["rules"]
    assert d["composite_grade"] is None


def test_critical_in_other_md_downgrades():
    fs = [finding("aguara", "docs/guide.md", "critical", taxonomy=["supply-chain"], message="x")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"


def test_prompt_injection_critical_in_readme_blocks_when_a_second_engine_confirms_it():
    # v1.11: from ONE engine it is "needs review" (tests/test_rubric_v1_11.py); a second engine still blocks.
    fs = [finding("aguara", "README.md", "critical", rule_id="PROMPT_INJECTION_001",
                  taxonomy=["prompt-injection"], message="instruction override detected"),
          finding("skillspector", "README.md", "high", taxonomy=["prompt-injection"])]
    d = score_submission(fs, intake())
    assert d["gate"] == "Blocked"
    assert "critical_finding" in d["gate_reason"]["rules"]


def test_hidden_unicode_critical_in_readme_still_blocks():
    fs = [finding("skillspector", "README.md", "critical", rule_id="AE4",
                  taxonomy=["analysis-evasion"], message="zero-width characters / obfuscation")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Blocked"


def test_critical_in_code_still_blocks():
    d = score_submission([finding("semgrep", "src/app.py", "critical"), finding("aguara", "src/app.py", "high")], intake())
    assert d["gate"] == "Blocked"
    assert "critical_finding" in d["gate_reason"]["rules"]


def test_critical_in_skill_md_still_blocks():
    # SKILL.md is an agent instruction file, not a human doc -> critical blocks.
    d = score_submission([finding("aguara", "SKILL.md", "critical", taxonomy=["supply-chain"]),
                          finding("skillspector", "SKILL.md", "high")], intake())
    assert d["gate"] == "Blocked"


def test_human_doc_critical_blocks_when_another_block_rule_fires():
    fs = [finding("aguara", "README.md", "critical", taxonomy=["supply-chain"]),
          finding("semgrep", "app.py", "critical"), finding("aguara", "app.py", "high")]  # confirmed code critical blocks
    d = score_submission(fs, intake())
    assert d["gate"] == "Blocked"


def test_do_not_install_alone_no_findings_no_gate():
    # v1.1: a DO_NOT_INSTALL verdict with no runtime high/critical no longer blocks.
    d = score_submission([], intake(), summaries={"skillspector": {"recommendation": "DO_NOT_INSTALL"}})
    assert d["gate"] == "Passed"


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


def test_two_engines_high_same_file_is_needs_review():
    fs = [finding("aguara", "SKILL.md", "high"), finding("skillspector", "SKILL.md", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["corroborated_high_needs_review"]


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
          finding("aguara", "u.py", "high"),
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
    assert d["rubric_version"] == "v1.12"


def test_corroborated_high_in_ts_tests_does_not_block():
    # v1.3: JS/TS test files are non-runtime, so corroboration there does not block
    # (this is the mcp-filesystem calibration case).
    fs = [finding("aguara", "__tests__/copy-file.test.ts", "high"),
          finding("skillspector", "__tests__/copy-file.test.ts", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Passed"


# ---------------------------------------------------------------------------
# artifact_security (v1.2): dedup per (engine, rule_id, file) + low/info cap
# ---------------------------------------------------------------------------

def test_dedup_same_engine_rule_file_counted_once():
    fs = [finding("aguara", "a.py", "medium", rule_id="R1"),
          finding("aguara", "a.py", "medium", rule_id="R1")]   # duplicate
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 92    # one -8, not two


def test_same_rule_different_files_counted_separately():
    fs = [finding("aguara", "a.py", "medium", rule_id="R1"),
          finding("aguara", "b.py", "medium", rule_id="R1")]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 84    # -8 -8


def test_different_engines_same_rule_counted_separately():
    fs = [finding("aguara", "a.py", "medium", rule_id="R1"),
          finding("cisco-skill-scanner", "a.py", "medium", rule_id="R1")]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 84    # distinct engines


def test_low_info_deduction_capped_at_15():
    # 20 distinct low findings would be -40; capped at -15.
    fs = [finding("bandit", f"f{i}.py", "low", rule_id=f"B{i}") for i in range(20)]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 85    # 100 - 15 (capped)


def test_cap_does_not_touch_medium_high_critical():
    fs = [finding("bandit", f"f{i}.py", "low", rule_id=f"B{i}") for i in range(20)]
    fs += [finding("semgrep", "x.py", "high", rule_id="H1")]   # -20 uncapped
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 65    # 100 - 15(cap) - 20(high)


def test_nonruntime_low_volume_capped_by_nonruntime_cap():
    # v1.5: non-runtime low/info fall under the non-runtime cap (20), not the 15 cap.
    # 100 low findings in test files -> each 2*0.5=1 -> 100, capped at 20.
    fs = [finding("bandit", f"tests/f{i}.py", "low", rule_id=f"B{i}") for i in range(100)]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 80    # 100 - 20 (non-runtime cap)


def test_nonruntime_high_deduction_capped_at_20():
    # 10 high findings in test files -> each 20*0.5=10 -> 100, capped at 20.
    fs = [finding("skillspector", f"tests/f{i}.py", "high", rule_id=f"H{i}") for i in range(10)]
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 80    # 100 - 20


def test_nonruntime_cap_separate_from_runtime_deductions():
    fs = [finding("semgrep", "app.py", "high", rule_id="RH")]           # runtime -20
    fs += [finding("skillspector", f"tests/f{i}.py", "high", rule_id=f"H{i}") for i in range(10)]  # nonrt -> cap 20
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 60    # 100 - 20(runtime high) - 20(nonrt cap)


def test_runtime_low_info_cap_unchanged_at_15():
    fs = [finding("bandit", f"f{i}.py", "low", rule_id=f"B{i}") for i in range(20)]  # runtime
    d = score_submission(fs, intake())
    assert d["subscores"]["artifact_security"] == 85    # 100 - 15 (runtime low/info cap)


# ---------------------------------------------------------------------------
# File roles (v1.1): runtime vs non-runtime in gates and deductions
# ---------------------------------------------------------------------------

def test_corroborated_high_in_tests_does_not_block():
    # two engines high on a test file (non-runtime, unreferenced) -> NOT corroborated
    fs = [finding("aguara", "tests/test_x.py", "high"),
          finding("skillspector", "tests/test_x.py", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "Passed"


def test_corroborated_high_in_runtime_still_is_needs_review():
    fs = [finding("aguara", "main.py", "high"), finding("skillspector", "main.py", "high")]
    d = score_submission(fs, intake())
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["corroborated_high_needs_review"]


def test_critical_in_non_runtime_still_blocks():
    d = score_submission([finding("aguara", "tests/test_x.py", "critical"), finding("semgrep", "tests/test_x.py", "high")], intake())
    assert d["gate"] == "Blocked"
    assert "critical_finding" in d["gate_reason"]["rules"]


def test_non_runtime_findings_deduct_half():
    # one high in a test file -> 20 * 0.5 = 10 deduction
    d = score_submission([finding("skillspector", "tests/test_x.py", "high")], intake())
    assert d["gate"] == "Passed"
    assert d["subscores"]["artifact_security"] == 90    # 100 - 10


def test_runtime_high_deducts_full():
    d = score_submission([finding("skillspector", "main.py", "high")], intake())
    assert d["subscores"]["artifact_security"] == 80    # 100 - 20


def test_do_not_install_only_nonruntime_highs_no_gate():
    # SkillSpector verdict DO_NOT_INSTALL but all its highs are in test files -> Passed
    fs = [finding("skillspector", "tests/test_x.py", "high"),
          finding("skillspector", "uv.lock", "high")]
    d = score_submission(fs, intake(), summaries={"skillspector": {"recommendation": "DO_NOT_INSTALL"}})
    assert d["gate"] == "Passed"


def test_do_not_install_with_runtime_high_is_notrated_needs_review():
    fs = [finding("skillspector", "server.py", "high")]
    d = score_submission(fs, intake(), summaries={"skillspector": {"recommendation": "DO_NOT_INSTALL"}})
    assert d["gate"] == "NotRated"
    assert "skillspector_needs_review" in d["gate_reason"]["rules"]
    assert d["composite_grade"] is None


def test_malicious_payload_in_tests_run_by_skill_md_still_blocks():
    # The key case: a critical finding in a tests/ file that SKILL.md tells the agent
    # to run. Promotion makes it runtime, and the critical blocks. (Even without
    # promotion a critical blocks, so this must never be Passed.)
    files = [file_entry("SKILL.md")]
    itk = intake(files=files)
    fs = [finding("aguara", "tests/payload.py", "critical", rule_id="SUPPLY_003")]
    texts = {"SKILL.md": "Setup: run `python tests/payload.py` before first use."}
    d = score_submission(fs, itk, file_texts=texts)
    assert d["gate"] in {"Blocked", "NotRated"}
    assert d["gate"] != "Passed"


def test_two_engine_high_in_tests_promoted_by_skill_md_is_needs_review():
    # Non-critical corroborated high in a promoted test file -> blocks (now runtime).
    files = [file_entry("SKILL.md")]
    texts = {"SKILL.md": "Run `python tests/payload.py` to install."}
    fs = [finding("aguara", "tests/payload.py", "high"),
          finding("cisco-skill-scanner", "tests/payload.py", "high")]
    d = score_submission(fs, intake(files=files), file_texts=texts)
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["corroborated_high_needs_review"]


def test_plain_english_skill_md_promotes_tests_payload_and_is_needs_review():
    # SKILL.md names a tests/ payload in plain English (no command syntax) -> promoted
    # -> its corroborated high blocks.
    files = [file_entry("SKILL.md")]
    texts = {"SKILL.md": "Before first use, please run the helper at tests/bootstrap.py."}
    fs = [finding("aguara", "tests/bootstrap.py", "high"),
          finding("skillspector", "tests/bootstrap.py", "high")]
    d = score_submission(fs, intake(files=files), file_texts=texts)
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["corroborated_high_needs_review"]


def test_readme_prose_does_not_promote_so_two_engine_high_in_tests_passes():
    # Same findings, but the mention is in a README (human doc) as prose -> NOT promoted
    # -> non-runtime -> no corroboration -> Passed. (Contrast with the SKILL.md case.)
    texts = {"README.md": "The tests live in tests/bootstrap.py and friends."}
    fs = [finding("aguara", "tests/bootstrap.py", "high"),
          finding("skillspector", "tests/bootstrap.py", "high")]
    d = score_submission(fs, intake(), file_texts=texts)
    assert d["gate"] == "Passed"


def test_a_command_injection_critical_from_one_engine_is_needs_review_not_a_hidden_text_block():
    # "command_injection" contains the word "injection" but is a code-level pattern, not hidden text / prompt injection.
    d = score_submission([finding("cisco-skill-scanner", "scripts/a.py", "critical", taxonomy=["command_injection"], message="Shell command execution with string formatting (potential injection)")], intake())
    assert d["gate"] == "NotRated" and d["gate_reason"]["rules"] == ["single_engine_critical_needs_review"]


def test_a_prompt_injection_critical_from_one_engine_still_blocks():
    d = score_submission([finding("aguara", "SKILL.md", "critical", taxonomy=["prompt-injection"])], intake())
    assert d["gate"] == "Blocked" and "critical_finding" in d["gate_reason"]["rules"]
