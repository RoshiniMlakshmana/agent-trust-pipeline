"""Judge notes display + prompt (no rule, gate or verdict change): full summary text, file roles in the prompt,
test-code notes labelled and listed last, at most 3 notes shown then 'Show N more', judge severities labelled."""
from judge.judge import _merge
from judge.prompt import SYSTEM, build_messages
from report.report import judge_section_md, judge_view
from web import scanpage, summary
from tests.test_ui_summary import scan

LONG = "This skill does many things. " * 40          # ~1100 chars, well over the old 300 cap


def _rec(summary_text, missed=(), provider="nemotron"):
    return {"provider": provider, "model": "m", "status": "evaluated", "role": "primary", "timestamp": "t",
            "prompt_sha256": "p", "verdict": {"summary": summary_text, "finding_assessments": [],
                                              "manifest_mismatches": [], "missed_issues": list(missed)}}


def _doc(*recs, file_roles=None):
    d = {"judges": list(recs), "findings_shown": [], "hypotheses": [], "claims_dropped": []}
    if file_roles is not None:
        d["file_roles"] = file_roles
    return d


def _missed(file, sev="high", desc="odd thing"):
    return {"file": file, "line": 3, "severity": sev, "description": desc}


# 1) full summary text -------------------------------------------------------------------------------------------
def test_merged_summary_has_no_part_labels_and_no_cut():
    calls = [{"status": "evaluated", "verdict": {"summary": LONG, "finding_assessments": [], "manifest_mismatches": [],
                                                 "missed_issues": []}, "provider": "p", "model": "m"} for _ in range(2)]
    rec = _merge(calls, ["1/2", "2/2"])
    s = rec["verdict"]["summary"]
    assert "[part" not in s and s == (LONG + " " + LONG) and len(s) > 1200


def test_view_and_notes_show_the_whole_summary():
    d = _doc(_rec(LONG))
    assert judge_view(d)["judges"][0]["summary"] == " ".join(LONG.split())
    line = summary.judge_notes(scan(judge=d))["lines"][0]
    assert "…" not in line and " ".join(LONG.split()) in line
    assert " ".join(LONG.split()) in "\n".join(judge_section_md(d))


# 2) file roles in the prompt, labels and ordering ------------------------------------------------------------------
def test_prompt_carries_file_roles_as_data():
    msgs = build_messages(findings_table=[], manifest=None, excerpts={}, intake_flags=[],
                          file_roles={"tests/test_a.py": "non-runtime", "src/a.py": "runtime"})
    user = msgs[1]["content"]
    assert "FILE ROLES" in user and '"tests/test_a.py": "non-runtime"' in user and '"src/a.py": "runtime"' in user
    assert "test" in msgs[0]["content"].lower() and "FILE ROLES" in msgs[0]["content"]
    assert "FILE ROLES" not in build_messages(findings_table=[], manifest=None, excerpts={}, intake_flags=[])[1]["content"]


def test_test_code_notes_are_labelled_and_listed_after_runtime_notes():
    d = _doc(_rec("s", [_missed("tests/test_x.py", desc="T"), _missed("src/run.py", "low", "R")]),
             file_roles={"tests/test_x.py": "non-runtime", "src/run.py": "runtime"})
    m = judge_view(d)["missed"]
    assert [x["file"] for x in m] == ["src/run.py", "tests/test_x.py"] and [x["in_test"] for x in m] == [False, True]
    lines = summary.judge_notes(scan(judge=d))["lines"]
    extra = [x for x in lines if x.startswith("Possible extra issue")]
    assert "(in test code)" not in extra[0] and "(in test code)" in extra[1] and "tests/test_x.py" in extra[1]


def test_roles_also_come_from_the_scan_roles():
    d = _doc(_rec("s", [_missed("tests/test_x.py")]))
    s = scan(judge=d)
    s["roles"] = {"tests/test_x.py": {"role": "non-runtime", "reason": "under tests/"}}
    assert any("(in test code)" in x for x in summary.judge_notes(s)["lines"])


# 4) severity wording ----------------------------------------------------------------------------------------------
def test_judge_severity_is_labelled_as_an_opinion():
    d = _doc(_rec("s", [_missed("src/run.py", "high")]))
    assert "judge's opinion: high" in " ".join(summary.judge_notes(scan(judge=d))["lines"])
    assert "judge's opinion: high" in "\n".join(judge_section_md(d))


# 3) at most 3 notes, then "Show N more" -----------------------------------------------------------------------------
def _page(n_missed):
    d = _doc(_rec("sum", [_missed(f"src/f{i}.py", desc=f"issue{i}") for i in range(n_missed)]))
    return scanpage.judge_card_html(summary.judge_notes(scan(judge=d)), None)


def test_three_notes_or_fewer_have_no_expander():
    h = _page(2)                                  # summary + 2 missed = 3 notes
    assert "Show" not in h and "<details" not in h and h.count("<li>") == 3


def test_more_than_three_notes_are_collapsed_behind_show_n_more():
    h = _page(5)                                  # summary + 5 missed = 6 notes
    before, _, after = h.partition("<details")
    assert before.count("<li>") == 3 and "Show 3 more" in h and after.count("<li>") == 3
    assert "issue4" in after and "issue4" not in before
