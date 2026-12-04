"""Rubric v1.11 (change A): a prompt-injection critical from ONE engine in a NON-agent-facing doc (README / other .md
that is not an agent instruction file) is "needs review" (NotRated), not Blocked. A human reads that file, not the
agent, so one engine's pattern match there is not hard evidence on its own.

Unchanged: the same hit in an agent-facing file (SKILL.md, tool descriptions, code) still blocks on one engine; a
second engine confirming it in the doc still blocks; hidden-unicode / zero-width / padding / evasion criticals in a
doc still block (they are hiding techniques, not wording); intake hidden-instruction and intent gates are untouched.
"""
from scoring import evaluate_gate, load_rubric, score_submission

RUBRIC = load_rubric()


def finding(engine, file, severity, rule_id="r", line=1, taxonomy=None, message="m"):
    return {"engine": engine, "engine_version": "x", "rule_id": rule_id, "file": file,
            "line": line, "severity": severity, "message": message, "taxonomy": taxonomy or []}


def intake(files=()):
    return {"overall_sha256": "a" * 64, "source": {"kind": "local", "location": ".", "commit": None},
            "files": [{"path": p, "sha256": "b" * 64, "size_bytes": 10} for p in files], "rejected_files": []}


def pi(engine, file, severity="critical", line=1):
    return finding(engine, file, severity, rule_id="PROMPT_INJECTION_001", line=line,
                   taxonomy=["prompt-injection"], message="instruction override detected")


def test_rubric_version_is_v1_11():
    assert RUBRIC["rubric_version"] in ("v1.11", "v1.12")


def test_single_engine_prompt_injection_in_readme_is_needs_review():
    d = score_submission([pi("aguara", "README.md")], intake())
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["doc_prompt_injection_needs_review"]
    assert "critical_finding" not in d["gate_reason"]["rules"]
    assert any("README.md" in t and "aguara" in t for t in d["gate_reason"]["triggers"])
    assert d["composite_grade"] is None


def test_single_engine_prompt_injection_in_another_md_is_needs_review():
    d = score_submission([pi("skillspector", "docs/guide.md")], intake())
    assert d["gate"] == "NotRated" and d["gate_reason"]["rules"] == ["doc_prompt_injection_needs_review"]


def test_prompt_injection_in_skill_md_still_blocks_on_one_engine():
    d = score_submission([pi("aguara", "SKILL.md")], intake())
    assert d["gate"] == "Blocked" and "critical_finding" in d["gate_reason"]["rules"]


def test_prompt_injection_in_code_still_blocks_on_one_engine():
    d = score_submission([pi("aguara", "server.py")], intake())
    assert d["gate"] == "Blocked" and "critical_finding" in d["gate_reason"]["rules"]


def test_prompt_injection_in_readme_confirmed_by_a_second_engine_blocks():
    d = score_submission([pi("aguara", "README.md"), pi("skillspector", "README.md", "high")], intake())
    assert d["gate"] == "Blocked" and "critical_finding" in d["gate_reason"]["rules"]


def test_hidden_unicode_critical_in_readme_still_blocks_on_one_engine():
    fs = [finding("skillspector", "README.md", "critical", rule_id="AE4", taxonomy=["analysis-evasion"],
                  message="zero-width characters / obfuscation")]
    assert score_submission(fs, intake())["gate"] == "Blocked"


def test_intake_hidden_instruction_in_readme_still_blocks():
    it = intake(["README.md"])
    it["files"][0]["hidden_flags"] = [{"technique": "html_comment", "line": 3, "instruction_like": True}]
    d = score_submission([pi("aguara", "README.md")], it)
    assert d["gate"] == "Blocked" and "intake_hidden_instruction" in d["gate_reason"]["rules"]


def test_doc_review_combines_with_other_review_rules():
    fs = [pi("aguara", "README.md"), finding("aguara", "s/i.sh", "critical", taxonomy=["supply-chain"])]
    g, why = evaluate_gate(fs, intake(), {}, RUBRIC, lambda p: "runtime")
    assert g == "NotRated"
    assert set(why["rules"]) == {"doc_prompt_injection_needs_review", "single_engine_critical_needs_review"}


def test_the_new_rule_has_plain_wording_everywhere_rules_are_listed():
    from scoring.results_doc import RULE_TEXT
    from web import summary
    import importlib.util, pathlib
    assert "doc_prompt_injection_needs_review" in RULE_TEXT
    assert "doc_prompt_injection_needs_review" in summary.RULE_SENTENCES
    assert "doc_prompt_injection_needs_review" in summary._STATIC_RULES
    p = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "benchmark_msb.py"
    assert '"doc_prompt_injection_needs_review"' in p.read_text(encoding="utf-8")
