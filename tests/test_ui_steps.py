"""The flowchart model (web/steps.py): 7 phases with a status and a time, from a job's progress events."""
from types import SimpleNamespace

from web import steps


def job(events, *, status="running", started=100.0, finished=None, judge=True):
    return SimpleNamespace(events=events, status=status, started=started, finished=finished, judge=judge)


def phase(model, key):
    return next(p for p in model["phases"] if p["key"] == key)


def child(model, key, child_key):
    return next(c for c in phase(model, key)["children"] if c["key"] == child_key)


def test_seven_phases_in_order_and_ten_tools_and_five_sandbox_steps():
    m = steps.build(job([]), 100.0)
    assert [p["label"] for p in m["phases"]] == [
        "Upload received", "Intake checks", "Static scans", "AI judge", "Sandbox", "Scoring", "Signing the result"]
    assert [c["label"] for c in phase(m, "static")["children"]] == [
        "SkillSpector", "Aguara", "Cisco skill-scanner", "Semgrep", "Bandit", "gitleaks", "osv-scanner",
        "Syft + Grype", "Hidden-text check", "Intent rules"]
    assert [c["label"] for c in phase(m, "sandbox")["children"]] == [
        "Start sandbox", "Run the agent", "Network check", "Fake-secret check", "File and process trace"]
    assert "gVisor" in phase(m, "sandbox")["detail"] and "no direct internet" in phase(m, "sandbox")["detail"]


def test_intake_running_then_static_with_per_tool_status_and_time():
    ev = [(100.0, "stage", "fetching"), (101.0, "stage", "intake"), (103.0, "stage", "staging"),
          (104.0, "stage", "scanning"), (104.0, "engine_start", "aguara"), (104.0, "engine_start", "gitleaks"),
          (106.0, "engine_done", "gitleaks")]
    m = steps.build(job(ev), 130.0)
    assert phase(m, "upload")["status"] == "done"
    assert (phase(m, "intake")["status"], round(phase(m, "intake")["secs"])) == ("done", 2)
    assert phase(m, "static")["status"] == "running"
    assert child(m, "static", "aguara")["status"] == "running" and round(child(m, "static", "aguara")["secs"]) == 26
    assert (child(m, "static", "gitleaks")["status"], round(child(m, "static", "gitleaks")["secs"])) == ("done", 2)
    assert child(m, "static", "cisco")["status"] == "waiting"
    assert child(m, "static", "hidden")["status"] == "done"            # it ran inside intake
    assert child(m, "static", "intent")["status"] == "waiting"
    assert phase(m, "sandbox")["status"] == "waiting" and phase(m, "judge")["status"] == "waiting"


def test_group_events_light_up_both_tools_of_a_group():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (103.0, "engine_start", "semgrep_bandit"),
          (105.0, "engine_done", "semgrep_bandit"), (103.0, "engine_start", "deps")]
    m = steps.build(job(ev), 110.0)
    assert child(m, "static", "semgrep")["status"] == child(m, "static", "bandit")["status"] == "done"
    assert child(m, "static", "osv")["status"] == child(m, "static", "syftgrype")["status"] == "running"


def test_intent_rules_run_after_all_scanners_and_before_scoring():
    groups = ["gitleaks", "semgrep_bandit", "skillspector", "aguara", "cisco", "deps"]
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning")]
    ev += [(103.0, "engine_start", g) for g in groups] + [(104.0, "engine_done", g) for g in groups]
    assert child(steps.build(job(ev), 105.0), "static", "intent")["status"] == "running"
    ev.append((106.0, "stage", "scoring"))
    m = steps.build(job(ev), 107.0)
    assert child(m, "static", "intent")["status"] == "done" and phase(m, "static")["status"] == "done"


def test_judge_skipped_when_off_and_sandbox_follows():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
          (111.0, "stage", "report"), (112.0, "stage", "sandbox")]
    m = steps.build(job(ev, judge=False), 115.0)
    assert phase(m, "judge")["status"] == "skipped"
    assert phase(m, "sandbox")["status"] == "running" and round(phase(m, "sandbox")["secs"]) == 3
    assert phase(m, "scoring")["status"] == "waiting"


def test_judge_running_and_done():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
          (111.0, "stage", "judge")]
    assert phase(steps.build(job(ev), 120.0), "judge")["status"] == "running"
    ev.append((125.0, "stage", "report"))
    m = steps.build(job(ev), 130.0)
    assert (phase(m, "judge")["status"], round(phase(m, "judge")["secs"])) == ("done", 14)


def _all_events():
    return [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
            (111.0, "stage", "judge"), (120.0, "stage", "report"), (121.0, "stage", "sandbox"),
            (140.0, "stage", "final gate"), (141.0, "stage", "signing"), (143.0, "stage", "listing")]


def test_finished_scan_has_every_phase_done_and_zero_left():
    m = steps.build(job(_all_events(), status="done", finished=144.0), 500.0,
                    final={"blocked_before_sandbox": False, "judge_ran": True, "signed": True,
                           "sandbox": {"ok": True}, "tools": {}})
    assert all(p["status"] == "done" for p in m["phases"]), [(p["key"], p["status"]) for p in m["phases"]]
    assert m["left"] == 0 and m["done"] == m["total"] == 20 and m["phase_no"] == 7
    assert round(m["elapsed"]) == 44                                    # frozen at the finish time, not `now`


def test_blocked_before_sandbox_skips_the_sandbox_and_its_steps():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (110.0, "stage", "scoring"),
          (111.0, "stage", "judge"), (120.0, "stage", "report"), (121.0, "stage", "signing"), (122.0, "stage", "listing")]
    m = steps.build(job(ev, status="done", finished=123.0), 500.0,
                    final={"blocked_before_sandbox": True, "judge_ran": True, "signed": True, "tools": {}})
    assert phase(m, "sandbox")["status"] == "skipped"
    assert {c["status"] for c in phase(m, "sandbox")["children"]} == {"skipped"}
    assert m["left"] == 0


def test_not_applicable_and_failed_tools_come_from_the_result():
    m = steps.build(job(_all_events(), status="done", finished=144.0), 500.0,
                    final={"blocked_before_sandbox": False, "judge_ran": True, "signed": True, "sandbox": {"ok": True},
                           "tools": {"osv": "na", "syftgrype": "na", "cisco": "failed"}})
    assert child(m, "static", "osv")["status"] == "na" and child(m, "static", "cisco")["status"] == "failed"
    assert m["left"] == 0


def test_a_failed_job_marks_the_active_phase_failed_and_the_rest_skipped():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (103.0, "engine_start", "aguara")]
    m = steps.build(job(ev, status="error", finished=110.0), 500.0)
    assert phase(m, "static")["status"] == "failed"
    assert phase(m, "sandbox")["status"] == "notrun" and phase(m, "signing")["status"] == "notrun"
    assert phase(m, "upload")["status"] == "done" and phase(m, "intake")["status"] == "done"


def test_header_counts_while_running():
    ev = [(101.0, "stage", "intake"), (103.0, "stage", "scanning"), (103.0, "engine_start", "aguara")]
    m = steps.build(job(ev), 110.0)
    assert m["phase_no"] == 3 and m["total"] == 20 and m["done"] + m["left"] == 20 and m["left"] > 10


def test_pill_text():
    assert steps.pill_text("done", 2.4) == "Done · 2s"
    assert steps.pill_text("running", 20) == "Running · 20s"
    assert steps.pill_text("running", 125) == "Running · 2m 05s"
    assert steps.pill_text("waiting", None) == "Waiting"
    assert steps.pill_text("na", None) == "Not applicable"
    assert steps.pill_text("failed", 3) == "Failed · 3s"
    assert steps.pill_text("skipped", None) == "Skipped"


def test_a_job_that_failed_before_any_stage_marks_step_1_failed_and_the_rest_not_run():
    m = steps.build(job([], status="error", finished=101.0), 500.0)
    assert phase(m, "upload")["status"] == "failed" and phase(m, "upload")["subtitle"] == "Failed: couldn't download repo"
    assert phase(m, "intake")["status"] == "notrun" and phase(m, "static")["status"] == "notrun"
    assert child(m, "static", "hidden")["status"] == "notrun"


def test_failed_phase_follows_the_last_stage():
    assert steps.failed_phase([]) == "upload"
    assert steps.failed_phase([(1.0, "stage", "fetching")]) == "upload"
    assert steps.failed_phase([(1.0, "stage", "fetching"), (2.0, "stage", "intake")]) == "intake"
    assert steps.failed_phase([(1.0, "stage", "scanning")]) == "static"
    assert steps.failed_phase([(1.0, "stage", "sandbox")]) == "sandbox"


def test_not_run_label():
    assert steps.pill_text("notrun", None) == "Not run"
