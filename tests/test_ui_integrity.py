"""The result page's headline comes ONLY from the current scan's own final gate and files (listing/runmark.py),
never from a leftover score file in the shared output folder. Anything missing or disagreeing -> "Needs human review"
(fail closed), never "Ready to list"."""
import json
import re
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from listing import lifecycle, runmark  # noqa: E402
from sandbox import exercise  # noqa: E402
from tests.test_listing_flow import SCORE_BLOCKED  # noqa: E402
from tests.test_rescore import behaviour  # noqa: E402
from tests.test_web_full_flow import env, scan, text  # noqa: E402,F401

STALE_PASS = {"gate": "Passed", "phase1_gate": "Passed", "phase2_gate": "Passed", "composite_grade": "A",
              "coverage_pct": 100, "rubric_version": "v2.0", "cleared_needs_review": False,
              "gate_reason": {"rules": [], "triggers": []}, "subscores": {}, "not_rated_reasons": {},
              "phase2": {"gate_reason": {"rules": [], "triggers": []}, "behaviour_subscore": 100,
                         "disclosure_subscore": "NotRated"}}


def plant_stale_pass(out, files_dir):
    """What an earlier scan of the same files left behind: a passing score_v2.json and its behaviour.json."""
    sha = lifecycle.files_hash(files_dir)
    d = out / sha / "no-manifest"
    d.mkdir(parents=True, exist_ok=True)
    (d / "score_v2.json").write_text(json.dumps({**STALE_PASS, "files_sha256": sha}), encoding="utf-8")
    exercise.write_behaviour(behaviour(files_sha256=sha), out)
    return d


def headline(page):
    t = text(page)
    return [v for v in ("Ready to list", "Needs human review", "Do not list") if f"{v} " in t.split("Other possible verdicts")[0]]


def test_a_stale_passing_score_and_a_current_blocked_result_show_do_not_list(env):
    client, app, fk, out, fetched = env
    fk.score = SCORE_BLOCKED
    files = out.parent / "fixtures" / "malicious" / "env-exfil"
    stale = plant_stale_pass(out, files)
    job, page = scan(env, kind="folder", folder="fixtures/malicious/env-exfil")
    assert job.gate == "Blocked"
    assert headline(page) == ["Do not list"]
    assert not (stale / "score_v2.json").exists()                  # cleared when the new scan started


def test_a_stale_pass_is_never_shown_even_by_a_runner_that_has_no_run_id(env, monkeypatch):
    """The page ignores a sandbox file it cannot tie to the scan: here the Phase 1 result is Blocked."""
    client, app, fk, out, fetched = env
    fk.score = SCORE_BLOCKED
    files = out.parent / "fixtures" / "malicious" / "env-exfil"
    job, page = scan(env, kind="folder", folder="fixtures/malicious/env-exfil")
    d = out / job.result_hash / job.result_manifest
    (d / "score_v2.json").write_text(json.dumps({**STALE_PASS, "files_sha256": job.result_hash}), encoding="utf-8")
    job.run_id = None                                              # as if the runner recorded no run id
    assert headline(client.get(f"/scans/{job.id}").text) == ["Do not list"]


def good_scan(env):
    client, app, fk, out, fetched = env
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert job.gate == "Passed" and headline(page) == ["Ready to list"]
    return client, job, out / job.result_hash / job.result_manifest


def page_of(client, job):
    return client.get(f"/scans/{job.id}").text


@pytest.mark.parametrize("tamper", ["run id changed", "run.json deleted", "run.json unreadable", "sandbox file deleted",
                                    "sandbox file from another run", "sandbox gate edited", "final gate edited",
                                    "static result deleted"])
def test_anything_missing_or_disagreeing_fails_closed_to_needs_human_review(env, tamper):
    client, job, d = good_scan(env)
    mark = json.loads((d / runmark.MARK).read_text())
    v2 = json.loads((d / "score_v2.json").read_text())
    if tamper == "run id changed":
        (d / runmark.MARK).write_text(json.dumps({**mark, "run_id": "x" * 32}))
    elif tamper == "run.json deleted":
        (d / runmark.MARK).unlink()
    elif tamper == "run.json unreadable":
        (d / runmark.MARK).write_text("{not json")
    elif tamper == "sandbox file deleted":
        (d / "score_v2.json").unlink()
    elif tamper == "sandbox file from another run":
        (d / "score_v2.json").write_text(json.dumps({**v2, "run_id": "y" * 32}))
    elif tamper == "sandbox gate edited":
        (d / "score_v2.json").write_text(json.dumps({**v2, "gate": "Blocked"}))
    elif tamper == "final gate edited":
        (d / runmark.MARK).write_text(json.dumps({**mark, "final_gate": "Blocked"}))
    elif tamper == "static result deleted":
        (d / "score.json").unlink()
    page = page_of(client, job)
    assert headline(page) == ["Needs human review"], tamper
    assert "Ready to list" not in text(page).split("Other possible verdicts")[0]


def test_the_review_page_says_why_in_fixed_words_and_hides_the_tables(env):
    client, job, d = good_scan(env)
    (d / runmark.MARK).unlink()
    t = text(page_of(client, job))
    assert "could not be matched to this scan" in t and "What we checked" not in t
    assert "SKILL" not in t and "Quarantine:" in t                  # nothing from the files; the listing line is still shown


def test_sandbox_down_is_needs_human_review_even_though_phase1_passed(env):
    client, app, fk, out, fetched = env

    def down(scan_dir, sha):
        raise ConnectionError("docker engine not reachable")
    fk_sandbox = fk.sandbox
    fk.sandbox = down
    import web.listing_runner as lr  # noqa: F401  (the fixture's runner already holds fk.sandbox; patch via the app)
    app.state.jobs._runner = lr.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=down, fetch_fn=lambda *a: None)
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert job.gate == "NotRated" and headline(page) == ["Needs human review"]
    assert "Hygiene grade: none" in text(page) and "Ready to list" not in text(page).split("Other possible verdicts")[0]


def test_a_normal_pass_still_shows_everything(env):
    client, job, d = good_scan(env)
    t = text(page_of(client, job))
    assert "What we checked" in t and "What it did in the sandbox" in t
