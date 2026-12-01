"""v1.9: coverage gate (fail closed). If the main languages in the runtime code have no engine that analyses them
(C, C++, C#, Go, Rust, Java, compiled binaries ...), or under 50% of runtime code files were analysed, the gate is
NotRated "Most of this code could not be analysed by our scanners - needs human review". Never Passed; a Blocked
result from findings still wins. Intake refuses most of these files, so refused code files count as not analysed."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from scoring import load_rubric, score_submission
from scoring.coverage import coverage
from tests.test_scoring import file_entry, finding, intake
from web import summary
from tests.test_ui_summary import scan

REPO = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((REPO / "schemas" / "score.schema.json").read_text(encoding="utf-8"))
RUBRIC = load_rubric()
RULE = "insufficient_code_coverage"
REASON = "Most of this code could not be analysed by our scanners - needs human review"


def rejected(path, reason="disallowed file type; not on the allowlist"):
    return {"path": path, "reason": reason}


def c_only():
    return intake(files=[file_entry("README.md")],
                  rejected=[rejected(f"src/m{i}.c") for i in range(6)] + [rejected("src/m.h")])


def python_repo():
    return intake(files=[file_entry("README.md"), file_entry("SKILL.md")] + [file_entry(f"src/m{i}.py") for i in range(5)])


def mixed_repo(py, c):
    return intake(files=[file_entry("README.md")] + [file_entry(f"src/m{i}.py") for i in range(py)],
                  rejected=[rejected(f"native/n{i}.cpp") for i in range(c)])


def test_c_only_repo_is_notrated_with_the_reason_and_the_language():
    d = score_submission([], c_only())
    Draft202012Validator(SCHEMA).validate(d)
    assert d["gate"] == "NotRated" and d["composite_grade"] is None
    assert RULE in d["gate_reason"]["rules"]
    assert any(t.startswith(REASON) and "C" in t for t in d["gate_reason"]["triggers"])
    cov = d["code_coverage"]
    assert cov["analysed"] == 0 and cov["runtime_code_files"] == 7 and cov["languages"][0]["name"] == "C"
    assert cov["languages"][0]["analysed"] is False


def test_python_repo_is_unchanged():
    d = score_submission([], python_repo())
    assert d["gate"] == "Passed" and RULE not in d["gate_reason"]["rules"]
    assert d["code_coverage"]["pct"] == 100


def test_docs_only_target_has_no_code_to_analyse_and_is_unchanged():
    d = score_submission([], intake(files=[file_entry("SKILL.md"), file_entry("README.md")]))
    assert d["gate"] == "Passed" and "code_coverage" not in d


def test_mixed_repo_under_half_is_notrated():
    d = score_submission([], mixed_repo(py=3, c=7))                    # 30% analysed
    assert d["gate"] == "NotRated" and RULE in d["gate_reason"]["rules"]
    assert d["code_coverage"]["pct"] == 30


def test_exactly_half_analysed_is_not_below_the_line():
    d = score_submission([], mixed_repo(py=5, c=5))
    assert d["gate"] == "Passed"


def test_main_language_without_an_engine_fails_even_above_half():
    # Go is the largest language (5 files) and has no engine, although 6 of 11 files (55%) are Python/JS
    it2 = intake(files=[file_entry("README.md")] + [file_entry(f"a{i}.py") for i in range(3)] + [file_entry(f"j{i}.js") for i in range(3)],
                 rejected=[rejected(f"g{i}.go") for i in range(5)])
    d = score_submission([], it2)
    assert d["code_coverage"]["pct"] > 50 and d["gate"] == "NotRated"
    assert any("largest language" in t or "Go" in t for t in d["gate_reason"]["triggers"])


def test_compiled_binaries_count_as_code_that_was_not_analysed():
    it = intake(files=[file_entry("README.md")], rejected=[rejected("Win32/tool.exe"), rejected("x64/tool.dll"),
                                                           rejected("x64/drv.sys"), rejected("debian/changelog",
                                                           "no file extension; not on the allowlist")])
    d = score_submission([], it)
    assert d["gate"] == "NotRated" and d["code_coverage"]["runtime_code_files"] == 3        # the changelog is not code


def test_test_files_do_not_count_as_runtime_code():
    it = intake(files=[file_entry("README.md"), file_entry("main.py")], rejected=[rejected("tests/helper.c")])
    assert score_submission([], it)["gate"] == "Passed"


def test_blocked_still_wins_and_is_never_softened():
    d = score_submission([finding("aguara", "src/m0.c", "critical"), finding("skillspector", "src/m0.c", "critical")], c_only())
    assert d["gate"] == "Blocked"


def test_an_already_notrated_gate_keeps_its_rules_and_gains_this_one():
    d = score_submission([], c_only(), not_evaluated=[{"engine": "gitleaks", "reason": "scan not completed: timeout"}])
    assert d["gate"] == "NotRated" and {"incomplete_scan", RULE} <= set(d["gate_reason"]["rules"])


def test_coverage_helper_lists_languages_most_files_first():
    cov = coverage(mixed_repo(py=2, c=4), RUBRIC, lambda p: "runtime")
    assert [l["name"] for l in cov["languages"]] == ["C++", "Python"]
    assert cov["languages"][1]["analysed"] is True


def test_phase2_never_clears_this_rule():
    from scoring.phase2 import load_rubric_v2
    v2 = load_rubric_v2()
    assert RULE not in v2["phase2"]["clearable_phase1_rules"]


def test_result_page_says_it_in_plain_words_with_the_languages():
    s = scan(sc={"gate": "NotRated", "gate_reason": {"rules": [RULE], "triggers": ["x"]}, "composite_grade": None,
                 "subscores": {}, "rubric_version": "v1.9", "not_evaluated": [],
                 "code_coverage": {"runtime_code_files": 7, "analysed": 0, "pct": 0,
                                   "languages": [{"name": "C", "files": 6, "analysed": False},
                                                 {"name": "Python", "files": 1, "analysed": True}]}})
    v = summary.verdict(s)
    assert v["gate"] == "NotRated" and REASON in v["sentence"]
    assert "C" in v["sentence"] and "Python" not in v["sentence"].split("analysed:")[-1]
    low = v["sentence"].lower()
    assert "safe" not in low and "secure" not in low and "approved" not in low


def test_phase_bar_is_not_green():
    css = (REPO / "web" / "static" / "app.css")
    text = css.read_text(encoding="utf-8") if css.exists() else "".join(p.read_text(encoding="utf-8") for p in (REPO / "web" / "static").glob("*.css"))
    line = next(l for l in text.splitlines() if l.startswith(".card.complete"))
    assert "done-bg" not in line and "done-fg" not in line


def test_rubric_version_bumped():
    assert RUBRIC["rubric_version"] == "v1.10"
