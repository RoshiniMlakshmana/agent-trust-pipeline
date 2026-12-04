"""Rubric v1.12 (change B): what counts as a SECOND ENGINE confirming a critical.

Before: any other engine with a high-or-worse finding anywhere in the same file. Now the other engine's high-or-worse
finding must be in the same file AND either
  - at the same location: within `confirmation.line_window` (5) lines, or
  - in the same risk category (rubric `confirmation.categories`, matched on taxonomy tags and rule id).
This applies to the v1.8 single-engine critical rule and to the v1.11 doc prompt-injection rule. Hard-evidence
categories (hidden unicode, padding, evasion) still block without a second engine.
"""
from scoring import evaluate_gate, load_rubric, score_submission
from scoring.score import risk_categories

RUBRIC = load_rubric()


def finding(engine, file, severity, line=1, taxonomy=None, rule_id="r", message="m"):
    return {"engine": engine, "engine_version": "x", "rule_id": rule_id, "file": file,
            "line": line, "severity": severity, "message": message, "taxonomy": taxonomy or []}


def intake():
    return {"overall_sha256": "a" * 64, "source": {"kind": "local", "location": ".", "commit": None},
            "files": [], "rejected_files": []}


def gate(fs):
    d = score_submission(fs, intake())
    return d["gate"], d["gate_reason"]["rules"]


def test_rubric_version_is_v1_12():
    assert RUBRIC["rubric_version"] == "v1.12"
    assert RUBRIC["confirmation"]["line_window"] == 5


def test_second_engine_within_five_lines_confirms():
    g, rules = gate([finding("aguara", "s/i.sh", "critical", 10, ["supply-chain"]),
                     finding("semgrep", "s/i.sh", "high", 15, ["CWE-200"])])
    assert g == "Blocked" and "critical_finding" in rules


def test_second_engine_six_lines_away_in_another_category_does_not_confirm():
    g, rules = gate([finding("aguara", "s/i.sh", "critical", 10, ["supply-chain"]),
                     finding("semgrep", "s/i.sh", "high", 16, ["CWE-200"])])
    # (the existing v1.8 corroborated-high review rule may also fire: two engines with a high on one file)
    assert g == "NotRated" and "single_engine_critical_needs_review" in rules and "critical_finding" not in rules


def test_second_engine_far_away_in_the_same_category_confirms():
    g, rules = gate([finding("aguara", "s/i.sh", "critical", 10, ["command-execution"]),
                     finding("cisco-skill-scanner", "s/i.sh", "high", 200, ["command_injection"])])
    assert g == "Blocked" and "critical_finding" in rules


def test_same_category_in_another_file_does_not_confirm():
    g, _ = gate([finding("aguara", "s/i.sh", "critical", 10, ["command-execution"]),
                 finding("cisco-skill-scanner", "s/other.sh", "high", 10, ["command_injection"])])
    assert g == "NotRated"


def test_the_same_engine_never_confirms_itself():
    g, _ = gate([finding("aguara", "s/i.sh", "critical", 10, ["command-execution"]),
                 finding("aguara", "s/i.sh", "high", 10, ["command-execution"])])
    assert g == "NotRated"


def test_a_medium_never_confirms():
    g, _ = gate([finding("aguara", "s/i.sh", "critical", 10, ["command-execution"]),
                 finding("semgrep", "s/i.sh", "medium", 10, ["CWE-78"])])
    assert g == "NotRated"


def test_missing_line_numbers_can_still_confirm_by_category_but_not_by_location():
    g1, _ = gate([finding("aguara", "s/i.sh", "critical", None, ["supply-chain"]),
                  finding("semgrep", "s/i.sh", "high", None, ["CWE-200"])])
    g2, _ = gate([finding("aguara", "s/i.sh", "critical", None, ["supply-chain"]),
                  finding("skillspector", "s/i.sh", "high", None, ["Supply Chain"])])
    assert g1 == "NotRated" and g2 == "Blocked"


def test_doc_prompt_injection_needs_a_near_or_same_category_second_engine():
    pi = finding("aguara", "README.md", "critical", 3, ["prompt-injection"], rule_id="PROMPT_INJECTION_001")
    far_other = finding("skillspector", "README.md", "high", 80, ["Supply Chain"])
    far_same = finding("skillspector", "README.md", "high", 80, ["Prompt Injection"])
    near_other = finding("skillspector", "README.md", "high", 6, ["Supply Chain"])
    g, rules = gate([pi, far_other])
    assert g == "NotRated" and "doc_prompt_injection_needs_review" in rules and "critical_finding" not in rules
    assert gate([pi, far_same])[0] == "Blocked"
    assert gate([pi, near_other])[0] == "Blocked"


def test_hard_evidence_categories_still_block_without_a_second_engine():
    fs = [finding("skillspector", "README.md", "critical", 1, ["analysis-evasion"], message="zero-width characters")]
    assert gate(fs)[0] == "Blocked"


def test_risk_categories_normalise_engine_vocabularies():
    def cats(*tags):
        return risk_categories(finding("x", "f", "high", 1, list(tags)), RUBRIC)
    assert cats("prompt-injection") & cats("Prompt Injection") & cats("prompt_injection")
    assert cats("command-execution") & cats("command_injection") & cats("CWE-78")
    assert cats("Data Exfiltration") & cats("data_exfiltration") & cats("credential-leak")
    assert cats("supply-chain") & cats("Supply Chain") & cats("supply_chain_attack")
    assert not (cats("supply-chain") & cats("CWE-200"))
    assert cats("something-unknown") == set()


def test_evaluate_gate_trigger_says_how_it_was_confirmed():
    g, why = evaluate_gate([finding("aguara", "s/i.sh", "critical", 10, ["supply-chain"]),
                            finding("semgrep", "s/i.sh", "high", 12, ["CWE-200"])], intake(), {}, RUBRIC,
                           lambda p: "runtime")
    assert g == "Blocked" and any("s/i.sh" in t and "second engine" in t for t in why["triggers"])


def test_two_dependency_scanners_on_the_same_vulnerability_confirm_each_other():
    # real shape (benign-vulndep): osv-scanner and grype, no line numbers, CVE/GHSA tags, same lockfile
    osv = finding("osv-scanner", "uv.lock", "critical", None, ["CVE-2020-14343"], rule_id="PYSEC-2021-142")
    grype = finding("grype", "uv.lock", "critical", None, ["CVE-2020-14343", "CWE-20"], rule_id="GHSA-8q59-q68h-6hv4")
    assert gate([osv, grype])[0] == "Blocked"
    assert gate([osv])[0] == "NotRated"
