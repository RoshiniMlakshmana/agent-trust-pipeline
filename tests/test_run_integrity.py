"""The result shown for a scan comes ONLY from that scan's own files (listing/runmark.py).

Every scan gets a run id. The flow clears the previous run's score_v2.json and run.json from the output folder when it
starts, stamps the new score_v2.json with the run id, and writes run.json (run id, Phase 1 gate, final gate, whether a
sandbox result exists) last. The page accepts a score file only if its run id matches the scan's and its gate matches
the scan's final gate; if anything is missing or disagrees the result is "Needs human review" (fail closed)."""
import json
from pathlib import Path

import pytest

from listing import flow, lifecycle, runmark
from listing.store import ListingStore
from tests.test_listing_core import make_upload
from tests.test_listing_flow import SCORE_BLOCKED, SCORE_PASSED, Fakes

RUN = "r" * 32


def folder(tmp_path, *, p1="Passed", mark=True, v2=None, mark_over=None):
    d = tmp_path / "out" / ("a" * 64) / "no-manifest"
    d.mkdir(parents=True)
    (d / "score.json").write_text(json.dumps({"gate": p1}), encoding="utf-8")
    if mark:
        m = {"run_id": RUN, "files_sha256": "a" * 64, "phase1_gate": p1, "final_gate": p1,
             "has_phase2": v2 is not None, "final_rules": []}
        m.update(mark_over or {})
        (d / runmark.MARK).write_text(json.dumps(m), encoding="utf-8")
    if v2 is not None:
        (d / "score_v2.json").write_text(json.dumps(v2), encoding="utf-8")
    return d


# ---- verify() ----------------------------------------------------------------------------------------------------------

def test_a_matching_run_with_a_sandbox_result_is_trusted(tmp_path):
    d = folder(tmp_path, v2={"run_id": RUN, "gate": "Passed"})
    c = runmark.verify(d, RUN, "Passed")
    assert c.ok and c.use_phase2 and c.reason == ""


def test_a_stale_passing_sandbox_file_is_ignored_when_this_run_has_none(tmp_path):
    d = folder(tmp_path, p1="Blocked")                                  # this run: Blocked in Phase 1, no sandbox
    (d / "score_v2.json").write_text(json.dumps({"run_id": "old" * 8, "gate": "Passed"}), encoding="utf-8")
    c = runmark.verify(d, RUN, "Blocked")
    assert c.ok and c.use_phase2 is False


def test_a_sandbox_file_from_another_run_fails_closed(tmp_path):
    d = folder(tmp_path, v2={"run_id": "other" * 6, "gate": "Passed"})
    c = runmark.verify(d, RUN, "Passed")
    assert not c.ok and "sandbox result" in c.reason


def test_a_sandbox_file_without_a_run_id_fails_closed(tmp_path):
    d = folder(tmp_path, v2={"gate": "Passed"})
    assert not runmark.verify(d, RUN, "Passed").ok


@pytest.mark.parametrize("what", ["no run.json", "wrong run id", "unreadable run.json", "no score.json"])
def test_missing_or_mismatched_files_fail_closed(tmp_path, what):
    d = folder(tmp_path, mark=(what != "no run.json"), mark_over={"run_id": "x" * 32} if what == "wrong run id" else None)
    if what == "unreadable run.json":
        (d / runmark.MARK).write_text("not json", encoding="utf-8")
    if what == "no score.json":
        (d / "score.json").unlink()
    c = runmark.verify(d, RUN, "Passed")
    assert not c.ok and c.reason


def test_the_files_must_agree_with_the_scans_final_gate(tmp_path):
    d = folder(tmp_path, v2={"run_id": RUN, "gate": "Passed"})
    assert not runmark.verify(d, RUN, "Blocked").ok                      # the scan says Blocked, the files say Passed
    d2 = folder(tmp_path / "b", mark_over={"phase1_gate": "Blocked"})   # run.json and score.json disagree
    assert not runmark.verify(d2, RUN, "Passed").ok


def test_a_scan_without_a_run_id_never_trusts_a_sandbox_file(tmp_path):
    d = folder(tmp_path, v2={"run_id": RUN, "gate": "Passed"})
    c = runmark.verify(d, None, "Passed")
    assert c.ok and c.use_phase2 is False
    assert not runmark.verify(d, None, "Blocked").ok                     # the Phase 1 file says Passed


def test_new_run_ids_are_unique_hex():
    a, b = runmark.new_run_id(), runmark.new_run_id()
    assert a != b and len(a) == 32 and int(a, 16) >= 0


def test_clear_removes_the_previous_runs_score_files_only(tmp_path):
    d = folder(tmp_path, v2={"run_id": RUN, "gate": "Passed"})
    (d / "report.md").write_text("x", encoding="utf-8")
    runmark.clear(d)
    assert not (d / "score_v2.json").exists() and not (d / runmark.MARK).exists()
    assert (d / "score.json").exists() and (d / "report.md").exists()


# ---- the flow stamps and clears -------------------------------------------------------------------------------------------

@pytest.fixture
def env(tmp_path):
    return ListingStore(tmp_path / "store"), make_upload(tmp_path / "up"), tmp_path


def run_flow(env, **kw):
    store, up, tmp = env
    fk = Fakes(tmp, **kw)
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, fk.runner())
    return store, lid, fk


def test_the_flow_stamps_the_run_id_everywhere_and_the_files_verify(env):
    store, lid, fk = run_flow(env)
    ev = store.log(lid)[-1]["evidence"]
    sha = store.get(lid)["files_sha256"]
    d = fk.tmp / "out" / sha / "no-manifest"
    run_id = ev["run_id"]
    assert len(run_id) == 32
    assert json.loads((d / "score_v2.json").read_text())["run_id"] == run_id
    mark = json.loads((d / runmark.MARK).read_text())
    assert mark["run_id"] == run_id and mark["final_gate"] == "Passed" and mark["has_phase2"] is True
    assert runmark.verify(d, run_id, "Passed").ok


def test_the_flow_clears_a_stale_passing_score_before_the_new_scan(env):
    store, up, tmp = env
    sha = lifecycle.files_hash(up)
    d = tmp / "out" / sha / "no-manifest"
    d.mkdir(parents=True)
    (d / "score_v2.json").write_text(json.dumps({"gate": "Passed", "run_id": "old" * 8}), encoding="utf-8")
    (d / runmark.MARK).write_text(json.dumps({"run_id": "old" * 8, "final_gate": "Passed"}), encoding="utf-8")
    store, lid, fk = run_flow(env, score=SCORE_BLOCKED)                 # this run: Blocked in Phase 1, no sandbox
    assert not (d / "score_v2.json").exists()                           # the stale pass is gone
    ev = store.log(lid)[-1]["evidence"]
    assert runmark.verify(d, ev["run_id"], "Blocked").ok
    assert json.loads((d / runmark.MARK).read_text())["has_phase2"] is False


def test_every_scan_gets_its_own_run_id(env):
    store, lid, fk = run_flow(env)
    first = store.log(lid)[-1]["evidence"]["run_id"]
    store2, lid2, fk2 = run_flow((ListingStore(env[2] / "store2"), make_upload(env[2] / "up2"), env[2]))
    assert store2.log(lid2)[-1]["evidence"]["run_id"] != first


def test_a_sandbox_failure_writes_a_mark_without_a_sandbox_result(env):
    store, up, tmp = env
    fk = Fakes(tmp)

    def down(scan_dir, sha):
        raise ConnectionError("engine down")
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp / "out", run_pipeline=fk.run_pipeline, sandbox_fn=down))
    ev = store.log(lid)[-1]["evidence"]
    sha = store.get(lid)["files_sha256"]
    d = tmp / "out" / sha / "no-manifest"
    mark = json.loads((d / runmark.MARK).read_text())
    assert mark["final_gate"] == "NotRated" and mark["has_phase2"] is False and mark["phase1_gate"] == "Passed"
    assert runmark.verify(d, ev["run_id"], "NotRated").ok               # Phase 1 passed, the final gate did not
