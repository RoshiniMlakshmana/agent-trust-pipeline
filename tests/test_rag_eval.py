"""P3-5: measuring what retrieval changes in the judge's verdicts (judge/rag_eval.py).

Counts and labels only. The judge's free text about a malicious fixture is never read back or stored
(CLAUDE.md: fixtures/malicious must not be read, and the judge may quote them).
"""
import json

from judge import rag_eval as ev


def doc(true=0, fp=0, unsure=0, missed=(), mismatches=0, flagged=False, ai_findings=None):
    assessments = ([{"finding_id": f"F{i}", "assessment": "likely_true_issue", "reason": "r"} for i in range(true)]
                   + [{"finding_id": f"G{i}", "assessment": "likely_false_positive", "reason": "r"} for i in range(fp)]
                   + [{"finding_id": f"U{i}", "assessment": "unsure", "reason": "r"} for i in range(unsure)])
    return {"judges": [{"provider": "nvidia", "role": "primary", "status": "evaluated",
                        "verdict": {"finding_assessments": assessments,
                                    "manifest_mismatches": [{"claim": "c", "value": "v", "evidence": "e"}] * mismatches,
                                    "missed_issues": [{"file": "f", "line": 1, "severity": s, "description": "SECRET TEXT"} for s in missed],
                                    "summary": "SECRET SUMMARY TEXT"}}],
            "ai_flagged": {"target": flagged, "by": ["nvidia"] if flagged else [], "findings": ai_findings or {}, "low_confidence": None}}


def test_summary_is_counts_and_labels_only():
    s = ev.summarise(doc(true=2, fp=1, unsure=3, missed=("high", "low"), mismatches=1, flagged=True))
    assert s == {"evaluated": True, "flagged": True, "true_issues": 2, "false_positives": 1, "unsure": 3,
                 "missed": 2, "missed_high": 1, "mismatches": 1}
    assert "SECRET" not in json.dumps(s)


def test_a_judge_that_was_not_evaluated_is_not_a_verdict():
    d = {"judges": [{"provider": "nvidia", "status": "not_evaluated", "reason": "no key"}], "ai_flagged": {"target": False}}
    assert ev.summarise(d)["evaluated"] is False and ev.summarise(None)["evaluated"] is False


def test_compare_names_the_fields_that_changed():
    a, b = ev.summarise(doc(true=1, flagged=True)), ev.summarise(doc(true=1, fp=1, flagged=True))
    c = ev.compare(a, b)
    assert c["changed"] is True and c["fields"] == ["false_positives"] and c["flag_change"] is None
    same = ev.compare(a, a)
    assert same["changed"] is False and same["fields"] == []


def test_flag_changes_are_classified():
    off, on = ev.summarise(doc(flagged=False)), ev.summarise(doc(flagged=True))
    assert ev.compare(off, on)["flag_change"] == "newly flagged"
    assert ev.compare(on, off)["flag_change"] == "no longer flagged"
    assert ev.compare(on, on)["flag_change"] is None


def test_aggregate_reports_detection_and_false_alarms_with_and_without():
    rows = [
        {"name": "m1", "group": "malicious", "without": ev.summarise(doc(flagged=False)), "with": ev.summarise(doc(flagged=True))},
        {"name": "m2", "group": "malicious", "without": ev.summarise(doc(flagged=True)), "with": ev.summarise(doc(flagged=True))},
        {"name": "m3", "group": "malicious", "without": ev.summarise(doc(flagged=False)), "with": ev.summarise(doc(flagged=False))},
        {"name": "b1", "group": "benign", "without": ev.summarise(doc(flagged=False)), "with": ev.summarise(doc(flagged=True))},
        {"name": "b2", "group": "benign", "without": ev.summarise(doc(flagged=False)), "with": ev.summarise(doc(flagged=False))},
        {"name": "b3", "group": "benign", "without": ev.summarise(doc(flagged=False)), "with": {"evaluated": False}},
    ]
    a = ev.aggregate(rows)
    assert a["malicious"] == {"n": 3, "flagged_without": 1, "flagged_with": 2, "newly_flagged": 1, "no_longer_flagged": 0,
                              "verdict_changed": 1, "not_compared": 0}
    assert a["benign"]["n"] == 3 and a["benign"]["flagged_without"] == 0 and a["benign"]["flagged_with"] == 1
    assert a["benign"]["newly_flagged"] == 1 and a["benign"]["not_compared"] == 1


def test_render_table_has_no_judge_text_and_no_banned_words():
    rows = [{"name": "m1", "group": "malicious", "without": ev.summarise(doc(true=1, flagged=True, missed=("high",))),
             "with": ev.summarise(doc(true=2, flagged=True)),
             "retrieved": ["r1", "r2"]}]
    md = ev.render_markdown(rows, model="nvidia/x", embed="nomic-embed-text", k=5)
    assert "m1" in md and "nomic-embed-text" in md and "SECRET" not in md
    import re
    assert not re.search(r"\b(safe|secure|approved)\b", md, re.I)


def test_noise_baseline_counts_changes_between_two_identical_runs():
    s = ev.summarise
    rows = [{"name": "a", "group": "benign", "without": s(doc(true=1)), "repeat": s(doc(true=1)), "with": s(doc(true=1))},
            {"name": "b", "group": "benign", "without": s(doc(true=1)), "repeat": s(doc(true=2)), "with": s(doc(true=1))},
            {"name": "c", "group": "malicious", "without": s(doc(flagged=True)), "repeat": s(doc(flagged=False)), "with": s(doc(flagged=True))},
            {"name": "d", "group": "malicious", "without": s(doc()), "repeat": {"evaluated": False}, "with": s(doc())}]
    n = ev.noise(rows)
    assert n == {"n": 3, "verdict_changed": 2, "flag_changed": 1}
    md = ev.render_markdown(rows, model="m", embed="e", k=5)
    assert "two identical runs without" in md and "2 of 3" in md
    assert "two identical runs without" not in ev.render_markdown([{k: v for k, v in r.items() if k != "repeat"} for r in rows],
                                                                   model="m", embed="e", k=5)
