"""P3-8: the full flow behind a listing: Phase 1 -> AI judge (advisory) -> Phase 2 sandbox -> final gate,
then the listing state is set from the FINAL gate (listing/flow.py).

Fakes stand in for the docker scanners and the sandbox (no docker here); the final gate is the real
scoring.phase2.final_score. If the sandbox cannot run, the listing goes to needs_review with that reason.
"""
import json
from pathlib import Path

import pytest

from listing import flow, lifecycle
from listing.store import ListingStore
from tests.test_listing_core import make_upload
from tests.test_rescore import behaviour

SCORE_PASSED = {"gate": "Passed", "gate_reason": {"rules": [], "triggers": []}, "composite_grade": "A",
                "rubric_version": "v1.7", "not_evaluated": [], "not_applicable": [],
                "subscores": {"artifact_security": 100.0, "provenance": 70.0, "maintenance": "NotRated",
                              "behaviour": "NotRated", "disclosure": "NotRated"}}
SCORE_BLOCKED = {"gate": "Blocked", "gate_reason": {"rules": ["secret_exfil"], "triggers": ["env sent out"]},
                 "composite_grade": None, "rubric_version": "v1.7", "not_evaluated": [], "not_applicable": [],
                 "subscores": {}}
JUDGE = {"advisory": True, "judges": [{"provider": "nvidia", "status": "evaluated", "role": "primary"}],
         "ai_flagged": []}


class Fakes:
    def __init__(self, tmp, score=SCORE_PASSED, judge_doc=JUDGE, **b_over):
        self.tmp, self.score, self.judge_doc, self.b_over = tmp, score, judge_doc, b_over
        self.calls = []

    def run_pipeline(self, source, *, out_root, judge=False, source_name=None, **kw):
        sha = lifecycle.files_hash(source)
        out = Path(out_root) / sha / "no-manifest"
        out.mkdir(parents=True, exist_ok=True)
        (out / "score.json").write_text(json.dumps(self.score))
        (out / "findings.json").write_text("[]")
        (out / "intake.json").write_text(json.dumps({"files": [], "rejected_files": [], "overall_sha256": sha}))
        (out / "meta.json").write_text(json.dumps({"roles": {}}))
        if judge and self.judge_doc is not None:
            (out / "judge.json").write_text(json.dumps(self.judge_doc))
        self.calls.append(("phase1", {"judge": judge}))
        self.kw = {"source_name": source_name, **kw}
        if kw.get("progress"):
            kw["progress"]("stage", "scanning")
            kw["progress"]("stage", "done")                     # run_pipeline's own final event
        return out, self.score, ""

    def sandbox(self, scan_dir, sha):
        self.calls.append(("phase2", sha))
        return behaviour(files_sha256=sha, **self.b_over)

    def runner(self, **kw):
        return flow.full_runner(self.tmp / "out", run_pipeline=self.run_pipeline, sandbox_fn=self.sandbox, **kw)


@pytest.fixture
def env(tmp_path):
    store = ListingStore(tmp_path / "store")
    return store, make_upload(tmp_path / "up"), tmp_path


def go(env, **kw):
    store, up, tmp = env
    fk = Fakes(tmp, **kw)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, fk.runner())
    return store, lid, fk


def locations(store, lid):
    return store.quarantine.exists(lid), store.listed.exists(lid)


# ---- order and state ---------------------------------------------------------------------------------------------------

def test_phase1_then_judge_then_phase2_then_final_gate(env):
    store, lid, fk = go(env)
    assert [c[0] for c in fk.calls] == ["phase1", "phase2"]
    assert fk.calls[0][1]["judge"] is True                    # the judge runs inside Phase 1, after scoring
    ev = store.log(lid)[-1]["evidence"]
    assert [s["stage"] for s in ev["stages"]] == ["phase1", "judge", "phase2", "final"]
    assert ev["stages"][0]["gate"] == "Passed" and ev["stages"][2]["gate"] == "Passed"


def test_clean_run_is_passed_and_listed(env):
    store, lid, fk = go(env)
    assert store.get(lid)["state"] == "passed" and locations(store, lid) == (False, True)
    e = store.log(lid)[-1]
    assert e["evidence"]["gate"] == "Passed" and e["evidence"]["phase1_gate"] == "Passed"
    assert e["evidence"]["phase2_gate"] == "Passed"


def test_results_are_written_beside_the_phase1_result(env):
    store, lid, fk = go(env)
    sha = store.get(lid)["files_sha256"]
    assert (fk.tmp / "out" / sha / "behaviour.json").is_file()
    v2 = json.loads((fk.tmp / "out" / sha / "no-manifest" / "score_v2.json").read_text())
    assert v2["gate"] == "Passed" and v2["phase1_gate"] == "Passed"


def test_a_phase1_block_skips_the_sandbox_and_quarantines(env):
    store, lid, fk = go(env, score=SCORE_BLOCKED)
    assert [c[0] for c in fk.calls] == ["phase1"]            # known-bad code is not run
    assert store.get(lid)["state"] == "blocked" and locations(store, lid) == (True, False)
    e = store.log(lid)[-1]
    assert e["evidence"]["gate_reason"]["rules"] == ["secret_exfil"] and "not run" in json.dumps(e["evidence"]["stages"])


def test_a_phase2_block_blocks_the_listing(env):
    store, lid, fk = go(env, leaks=[{"canary": "C", "where": "proxy"}])
    assert store.get(lid)["state"] == "blocked" and locations(store, lid) == (True, False)
    assert store.log(lid)[-1]["evidence"]["phase2_gate"] == "Blocked"


# ---- the sandbox cannot run: needs_review, never passed ---------------------------------------------------------------------

def test_sandbox_not_evaluated_means_needs_review_with_that_reason(env):
    down = [{"item": "sandbox", "reason": "runtime runsc-trace is not available on this engine; nothing was run"}]
    store, lid, fk = go(env, runs=[], not_evaluated=down)
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)
    e = store.log(lid)[-1]
    assert "sandbox could not run" in e["reason"] and "runsc-trace" in e["reason"]


def test_a_crashing_sandbox_means_needs_review_with_the_error(env):
    store, up, tmp = env
    fk = Fakes(tmp)

    def boom(scan_dir, sha):
        raise ConnectionError("engine down")

    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline, sandbox_fn=boom))
    e = store.log(lid)[-1]
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)
    assert "sandbox could not run" in e["reason"] and "ConnectionError" in e["reason"]


def test_a_sandbox_result_for_other_files_is_not_used(env):
    store, up, tmp = env
    fk = Fakes(tmp)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline,
                                                sandbox_fn=lambda d, sha: behaviour(files_sha256="f" * 64)))
    assert store.get(lid)["state"] == "needs_review" and "different files" in store.log(lid)[-1]["reason"]


def test_phase1_not_rated_is_not_cleared_by_a_sandbox_pass_into_a_listing(env):
    nr = dict(SCORE_PASSED, gate="NotRated", gate_reason={"rules": ["incomplete_scan"], "triggers": ["x"]})
    store, lid, fk = go(env, score=nr)
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)


# ---- the judge is advisory ----------------------------------------------------------------------------------------------------

def test_judge_failure_or_absence_does_not_change_the_gate(env):
    store, lid, fk = go(env, judge_doc=None)
    assert store.get(lid)["state"] == "passed"
    ev = store.log(lid)[-1]["evidence"]
    assert next(s for s in ev["stages"] if s["stage"] == "judge")["status"] == "not run or no result"


def test_judge_flags_are_recorded_but_cannot_block_or_pass(env):
    flagged = dict(JUDGE, ai_flagged=[{"finding": "F1"}])
    store, lid, fk = go(env, judge_doc=flagged)
    assert store.get(lid)["state"] == "passed"                   # advisory only (CLAUDE.md Phase 2 rule 5)
    st = next(s for s in store.log(lid)[-1]["evidence"]["stages"] if s["stage"] == "judge")
    assert st["advisory"] is True and st["ai_flagged"] == 1 and st["providers"] == ["nvidia: evaluated"]
    store2, lid2, fk2 = go((ListingStore(fk.tmp / "store2"), make_upload(fk.tmp / "up2"), fk.tmp), judge_doc=dict(JUDGE, judges=[]),
                           score=SCORE_BLOCKED)
    assert store2.get(lid2)["state"] == "blocked"                # and an empty judge cannot lift a block


def test_the_judge_can_be_switched_off(env):
    store, up, tmp = env
    fk = Fakes(tmp)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, fk.runner(judge=False))
    assert fk.calls[0][1]["judge"] is False


# ---- reasons in the log ---------------------------------------------------------------------------------------------------------

def test_result_reason_is_added_to_the_log_reason():
    store_reason = lifecycle.transition_reason("NotRated", {"reason": "sandbox could not run: engine down"})
    assert store_reason.startswith("gate NotRated; needs review") and "engine down" in store_reason


# ---- source name, manifest, progress (P3-10: the web UI runs this flow) ------------------------------------------------------------

def test_source_name_and_manifest_reach_the_pipeline_and_the_final_gate(env, tmp_path):
    from tests.test_rescore import MANIFEST
    store, up, tmp = env
    m = tmp_path / "m.json"
    m.write_text(json.dumps(MANIFEST), encoding="utf-8")
    fk = Fakes(tmp)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox,
                                                 manifest=str(m), source_name="owner/repo"))
    assert fk.kw["source_name"] == "owner/repo" and fk.kw["manifest"] == str(m)
    assert store.get(lid)["state"] == "passed"


def test_an_unreadable_manifest_is_not_rated_never_ignored(env, tmp_path):
    store, up, tmp = env
    fk = Fakes(tmp)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox,
                                                 manifest=str(tmp_path / "missing.json")))
    assert store.get(lid)["state"] == "needs_review" and "manifest" in store.log(lid)[-1]["reason"]


def test_progress_events_cover_phase1_sandbox_and_final_gate_without_an_early_done(env):
    store, up, tmp = env
    fk = Fakes(tmp)
    events = []
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox,
                                                 progress=lambda ev, v: events.append((ev, v))))
    stages = [v for ev, v in events if ev == "stage"]
    assert stages == ["scanning", "sandbox", "final gate", "signing"]      # signing: phase 7 of the web UI flowchart
