"""Display-only fixes to the result page: wording and layout hooks. No rule, gate or verdict is touched."""
import re

from web import scanpage, steps, summary


def test_every_intent_rule_has_a_plain_sentence_with_no_scanned_text():
    for intent in ("secrets_exfil", "undeclared_target", "conceal", "persistence", "disable_safety",
                   "override_instructions", "modify_other", "run_downloaded_code"):
        s = summary.describe_rule(f"atp-intent-{intent}")
        assert s and not s.startswith("Flagged by rule")


def test_unknown_rule_falls_back_to_the_rule_name():
    assert summary.describe_rule("zzz-9") == "Flagged by rule zzz-9"
    assert "Flagged by a rule" in summary.describe_rule("")


def test_explain_shows_two_then_and_n_more_with_file_and_line():
    fs = [{"rule_id": "atp-intent-secrets_exfil", "file": "a.py", "line": 11},
          {"rule_id": "atp-intent-conceal", "file": "a.py", "line": 11},
          {"rule_id": "atp-intent-override_instructions", "file": "b.md", "line": 3},
          {"rule_id": "atp-intent-secrets_exfil", "file": "a.py", "line": 11}]       # duplicate
    t = summary.explain(fs)
    assert "(a.py:11)" in t and t.count("(") == 2 and t.endswith("and 1 more.")


def test_explain_never_uses_the_banned_words():
    for rid in ["atp-intent-secrets_exfil", "x-command-injection", "hardcoded-secret", "weak-crypto", "zzz"]:
        assert not re.search(r"\b(safe|secure|approved)\b", summary.describe_rule(rid), re.I)


def test_new_statuses_have_labels():
    assert steps.pill_text("blocked", None) == "Done: blocked at gate"
    assert steps.pill_text("notsetup", None) == "Not set up"


def test_placeholder_only_while_no_verdict():
    m = steps.build(steps.idle_job(), 0.0)
    assert "Result appears here" in scanpage.flowchart(m)
    assert "Result appears here" not in scanpage.flowchart(m, placeholder=False)


def test_table_cells_carry_labels_for_the_phone_card_layout():
    rows = [{"what": "w", "tool": "t", "risk": "no", "risk_word": "No", "meaning": "m", "where": "a/very/long/path.py:1"}]
    h = scanpage._table(rows)
    for lab in ("Check", "Tool", "Risk found?", "What it means", "Where"):
        assert f'data-label="{lab}"' in h


class _Job:
    def __init__(self, ev):
        self.events, self.status, self.started, self.finished, self.judge = ev, "done", 100.0, 123.0, True


_EV = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"), (111.0, "stage", "judge"),
       (120.0, "stage", "report"), (121.0, "stage", "signing"), (122.0, "stage", "listing")]


def _phase(m, key):
    return next(p for p in m["phases"] if p["key"] == key)


def test_blocked_gate_shows_done_blocked_at_gate_and_no_key_shows_not_set_up():
    f = {"blocked_before_sandbox": True, "judge_ran": True, "signed": False, "tools": {}, "gate": "Blocked",
         "signing_configured": False}
    m = steps.build(_Job(_EV), 500.0, f)
    assert _phase(m, "scoring")["status"] == "blocked" and _phase(m, "signing")["status"] == "notsetup"
    assert m["left"] == 0 and m["done"] == m["total"]


def test_a_configured_key_that_did_not_sign_still_shows_skipped_and_other_gates_show_done():
    f = {"blocked_before_sandbox": False, "judge_ran": True, "signed": False, "tools": {}, "gate": "Passed",
         "signing_configured": True, "sandbox": {"ok": True}}
    m = steps.build(_Job(_EV), 500.0, f)
    assert _phase(m, "scoring")["status"] == "done" and _phase(m, "signing")["status"] == "skipped"


# ---- the filled-in map ----------------------------------------------------------------------------------------------

def test_every_exact_rule_sentence_is_plain_and_avoids_the_banned_words():
    assert len(summary._RULE_IDS) >= 90
    for rid, s in summary._RULE_IDS.items():
        assert s and len(s) < 90 and not s.startswith("Flagged"), rid
        assert not re.search(r"\b(safe|secure|approved)\b", s, re.I), rid
        assert summary.describe_rule(rid) == s


def test_new_entries_per_scanner():
    d = summary.describe_rule
    assert d("CRED_002") == "Contains what looks like an AWS access key"
    assert d("B101").startswith("Uses assert") and d("B602") == "Starts a process through a shell"
    assert d("PE3") == "Accesses credentials" and d("AR3").startswith("Tells the agent to ignore")
    assert d("BYTECODE_NO_SOURCE") == "Ships compiled code without its source"
    assert d("atp-python-references-dotenv") == "Python code reads a .env file"


def test_vulnerability_ids_from_any_database_get_one_sentence():
    for rid in ("PYSEC-2026-4298", "GHSA-xxxx-yyyy-zzzz", "CVE-2024-33663"):
        assert summary.describe_rule(rid) == "Uses a package with a known vulnerability"


def test_unknown_ids_still_fall_back_to_the_rule_name():
    assert summary.describe_rule("NEW_RULE_777") == "Flagged by rule NEW_RULE_777"


# ---- the AI judge: always runs, advisory, and never shown as Done when it could not run ----------------------------------

_EVALUATED = {"judges": [{"provider": "nemotron", "model": "m", "status": "evaluated", "role": "primary", "timestamp": "t",
                          "prompt_sha256": "p", "verdict": {"summary": "Explains the finding.", "finding_assessments": [],
                                                            "missed_issues": []}}],
              "findings_shown": [], "hypotheses": [], "claims_dropped": []}
_DOWN = {"judges": [{"provider": "nemotron", "model": "m", "status": "not_evaluated", "role": "primary", "timestamp": "t",
                     "prompt_sha256": "p", "reason": "no API key"}], "findings_shown": [], "hypotheses": [], "claims_dropped": []}


def test_judge_evaluated_needs_a_judge_that_really_evaluated():
    assert summary.judge_evaluated(_EVALUATED) and not summary.judge_evaluated(_DOWN)
    assert not summary.judge_evaluated(None) and not summary.judge_evaluated({"judges": []})


def _scan(doc, gate="Blocked"):
    from tests.test_ui_summary import scan, score
    return scan(score(gate, ["critical_finding"] if gate == "Blocked" else []), judge=doc)


def test_overlay_marks_an_unavailable_judge_and_a_working_one():
    from tests.test_ui_summary import RUBRIC
    down = summary.final_overlay(_scan(_DOWN), RUBRIC, judge_requested=True)
    assert down["judge_unavailable"] is True and down["judge_ran"] is False
    missing = summary.final_overlay(_scan(None), RUBRIC, judge_requested=True)
    assert missing["judge_unavailable"] is True
    ok = summary.final_overlay(_scan(_EVALUATED), RUBRIC, judge_requested=True)
    assert ok["judge_unavailable"] is False and ok["judge_ran"] is True


def test_an_unavailable_judge_step_says_so_and_is_never_done():
    f = {"blocked_before_sandbox": True, "judge_ran": False, "judge_unavailable": True, "signed": True, "tools": {},
         "gate": "Blocked"}
    m = steps.build(_Job(_EV), 500.0, f)
    ph = _phase(m, "judge")
    assert ph["status"] == "unavailable" and steps.pill_text("unavailable", 0.0) == "AI judge unavailable"
    ok = steps.build(_Job(_EV), 500.0, {**f, "judge_ran": True, "judge_unavailable": False})
    assert _phase(ok, "judge")["status"] == "done"


def test_notes_on_a_blocked_scan_explain_and_an_unavailable_judge_is_stated_not_faked():
    s = _scan(_EVALUATED)
    s["judge_requested"] = True
    n = summary.judge_notes(s)
    assert n["pill"] == summary.JUDGE_PILL and "Explains the finding." in " ".join(n["lines"])
    d = _scan(_DOWN)
    d["judge_requested"] = True
    n = summary.judge_notes(d)
    assert n["pill"] == "AI judge unavailable" and "no API key" in " ".join(n["lines"])
    m = _scan(None)
    m["judge_requested"] = True
    assert summary.judge_notes(m)["pill"] == "AI judge unavailable"
