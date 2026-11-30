"""Sandbox honesty: when the sandbox had nothing to run (unsupported target type, no entry point, empty runs) the
sandbox step and its sub-steps say "Not run" with the reason, the three sandbox rows in "What we checked" say
"Not checked" (never a green "No"), and the gate is behaviour_not_evaluated (never Passed). A normal agent is unchanged."""
from scoring import load_rubric
from scoring.phase2 import load_rubric_v2
from tests.test_ui_steps import child, job, phase
from tests.test_ui_summary import behaviour, phase2, scan, score
from web import steps, summary

RUBRIC = load_rubric()
REASON = "This type of code can't be run in our sandbox (no Python/Node agent to start)."
NOT_EVAL = [{"item": "runs", "reason": "not a skill (no SKILL.md) or an MCP server (no pyproject.toml or package.json); nothing to run"}]


def unsupported():
    b = behaviour(not_evaluated=NOT_EVAL)
    b.update(target_type="unsupported", runs=[])
    return scan(score("NotRated", rules=["behaviour_not_evaluated"]),
                phase2=phase2("NotRated", rules=["behaviour_not_evaluated"], b=b))


def normal():
    return scan(score("Passed"), phase2=phase2("Passed", b=behaviour()))


def _rows(s):
    return {r["key"]: r for r in summary.checks(s, RUBRIC) if r["key"] in summary.SANDBOX_KEYS}


def test_unsupported_target_rows_are_not_checked_never_no():
    rows = _rows(unsupported())
    assert set(rows) == {"net", "canary", "files"}
    for r in rows.values():
        assert r["risk"] == "notchecked" and r["risk_word"] == "Not checked"
        assert "can't be run" in r["meaning"] and "observed" in r["meaning"]


def test_unsupported_target_is_not_passed_and_the_rule_is_named_on_the_page():
    s = unsupported()
    assert summary.verdict(s)["gate"] == "NotRated" and summary.verdict(s)["title"] != "Ready to list"
    text = " ".join(summary.sandbox_bullets(s, RUBRIC))
    assert REASON in text and "behaviour_not_evaluated" in text


def test_the_real_gate_treats_empty_runs_as_behaviour_not_evaluated():
    from scoring import phase2 as sp2
    b = behaviour()
    b.update(target_type="unsupported", runs=[])
    assert sp2._evaluated(b)[0] is False                      # -> behaviour_not_evaluated (see test_scoring_phase2)
    b2 = behaviour()
    b2["runs"] = []
    assert sp2._evaluated(b2)[0] is False


def test_overlay_flags_nothing_to_run_and_a_normal_agent_does_not():
    assert summary.final_overlay(unsupported(), RUBRIC, judge_requested=True)["nothing_to_run"] is True
    assert summary.final_overlay(normal(), RUBRIC, judge_requested=True)["nothing_to_run"] is False


def test_steps_show_not_run_with_the_reason():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
          (111.0, "stage", "judge"), (120.0, "stage", "report"), (121.0, "stage", "sandbox"), (123.0, "stage", "final gate"),
          (124.0, "stage", "signing"), (125.0, "stage", "listing")]
    ov = summary.final_overlay(unsupported(), RUBRIC, judge_requested=True)
    m = steps.build(job(ev, status="done", finished=126.0), 500.0, final=ov)
    sb = phase(m, "sandbox")
    assert sb["status"] == "notrun" and steps.pill_text("notrun", None) == "Not run"
    assert {c["status"] for c in sb["children"]} == {"notrun"}
    assert REASON in sb["detail"] and steps.SANDBOX_SUBTITLE not in sb["detail"]
    assert m["left"] == 0


def test_normal_agent_is_unchanged():
    s = normal()
    rows = _rows(s)
    assert all(r["risk"] == "no" for r in rows.values())
    ov = summary.final_overlay(s, RUBRIC, judge_requested=True)
    assert ov["nothing_to_run"] is False
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
          (111.0, "stage", "judge"), (120.0, "stage", "report"), (121.0, "stage", "sandbox"), (130.0, "stage", "final gate"),
          (131.0, "stage", "signing"), (132.0, "stage", "listing")]
    m = steps.build(job(ev, status="done", finished=133.0), 500.0, final=ov)
    assert phase(m, "sandbox")["status"] == "done" and steps.SANDBOX_SUBTITLE in phase(m, "sandbox")["detail"]
    assert {c["status"] for c in phase(m, "sandbox")["children"]} == {"done"}
    assert "behaviour_not_evaluated" not in " ".join(summary.sandbox_bullets(s, RUBRIC))
