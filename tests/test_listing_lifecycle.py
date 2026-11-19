"""P3-7: the listing lifecycle (listing/lifecycle.py, listing/store.py).

submitted -> scanning -> Blocked (quarantined) / Needs review / Passed (listed) -> delisted.
The scan itself is a fake runner(scan_dir) -> result dict, so these tests need no docker.
"""
import json
from pathlib import Path

import pytest

from listing import lifecycle, states
from listing.quarantine import QuarantineError
from listing.store import ListingStore, TransitionError
from tests.test_listing_core import make_upload, tree

PASSED = {"gate": "Passed", "evidence": {"gate_reason": {"rules": [], "triggers": []}}}
BLOCKED = {"gate": "Blocked", "evidence": {"gate_reason": {"rules": ["secret_exfil"], "triggers": ["env sent out"]}}}
NOTRATED = {"gate": "NotRated", "evidence": {"gate_reason": {"rules": ["incomplete_scan"], "triggers": ["x"]}}}


@pytest.fixture
def env(tmp_path):
    up = make_upload(tmp_path / "up")
    store = ListingStore(tmp_path / "store")
    return store, up, tmp_path


def runner_returning(result, seen=None, store=None, lid=None):
    def run(scan_dir):
        if seen is not None:
            seen.append((store.get(lid)["state"], sorted(p.name for p in Path(scan_dir).iterdir())))
        files_sha = lifecycle.files_hash(scan_dir)
        return {**result, "files_sha256": files_sha, "manifest_key": "no-manifest"}
    return run


def submit(store, up, name="demo"):
    return lifecycle.submit(store, up, name=name)


def states_logged(store, lid):
    return [(e["from"], e["to"]) for e in store.log(lid) if e["kind"] == "state_change"]


def locations(store, lid):
    return store.quarantine.exists(lid), store.listed.exists(lid)


# ---- submit -------------------------------------------------------------------------------------------------------

def test_submit_quarantines_the_files_and_records_the_hash(env):
    store, up, tmp = env
    lid = submit(store, up)
    rec = store.get(lid)
    assert rec["state"] == "submitted" and rec["name"] == "demo" and rec["files_sha256"] == lifecycle.files_hash(up)
    assert locations(store, lid) == (True, False)
    e = store.log(lid)[0]
    assert e["to"] == "submitted" and e["reason"] and e["evidence"]["files_sha256"] == rec["files_sha256"]
    assert store.log_ok(lid)


def test_submit_refuses_an_empty_or_missing_upload(tmp_path):
    store = ListingStore(tmp_path / "store")
    (tmp_path / "empty").mkdir()
    for bad in (tmp_path / "empty", tmp_path / "nope"):
        with pytest.raises(lifecycle.SubmissionError):
            lifecycle.submit(store, bad, name="x")
    assert store.list() == []


# ---- scanning outcomes -----------------------------------------------------------------------------------------------

def test_passed_is_listed(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(PASSED))
    rec = store.get(lid)
    assert rec["state"] == "passed" and locations(store, lid) == (False, True)
    assert states_logged(store, lid) == [(None, "submitted"), ("submitted", "scanning"), ("scanning", "passed")]
    last = store.log(lid)[-1]
    assert last["reason"] and last["evidence"]["gate"] == "Passed" and last["evidence"]["files_sha256"] == rec["files_sha256"]
    assert store.listed_path(lid).is_dir()


def test_blocked_is_quarantined_and_never_listed(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(BLOCKED))
    assert store.get(lid)["state"] == "blocked" and locations(store, lid) == (True, False)
    last = store.log(lid)[-1]
    assert last["evidence"]["gate_reason"]["rules"] == ["secret_exfil"] and "Blocked" in last["reason"]
    with pytest.raises(QuarantineError):
        store.listed_path(lid)


def test_not_rated_needs_review_and_stays_quarantined(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(NOTRATED))
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)


def test_files_stay_quarantined_while_scanning(env):
    store, up, tmp = env
    lid = submit(store, up)
    seen = []

    def run(scan_dir):
        seen.append((store.get(lid)["state"], locations(store, lid)))
        return {**PASSED, "files_sha256": lifecycle.files_hash(scan_dir), "manifest_key": "no-manifest"}

    lifecycle.scan(store, lid, run)
    assert seen == [("scanning", (True, False))]


def test_a_crashing_scan_is_needs_review_never_passed(env):
    store, up, tmp = env

    def boom(scan_dir):
        raise RuntimeError("scanner exploded")

    lid = submit(store, up)
    lifecycle.scan(store, lid, boom)
    rec = store.get(lid)
    assert rec["state"] == "needs_review" and locations(store, lid) == (True, False)
    e = store.log(lid)[-1]
    assert "not completed" in e["reason"] and "RuntimeError" in e["evidence"]["error"]


@pytest.mark.parametrize("result", [
    {"gate": "Approved", "evidence": {"x": 1}}, {"gate": None, "evidence": {"x": 1}}, {"evidence": {"x": 1}}, "garbage"])
def test_an_unknown_or_missing_gate_never_passes(env, result):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, lambda d: result)
    assert store.get(lid)["state"] == "needs_review"


def test_a_result_for_different_files_never_passes(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, lambda d: {**PASSED, "files_sha256": "f" * 64, "manifest_key": "no-manifest"})
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)
    assert "hash" in store.log(lid)[-1]["reason"]


def test_integrity_failure_on_listing_means_needs_review(env):
    store, up, tmp = env
    lid = submit(store, up)
    blob = next((tmp / "store" / "quarantine" / lid / "blobs").iterdir())

    def run(scan_dir):
        blob.write_bytes(b"tampered after the scan copy was made")
        return {**PASSED, "files_sha256": store.get(lid)["files_sha256"], "manifest_key": "no-manifest"}

    lifecycle.scan(store, lid, run)
    assert store.get(lid)["state"] == "needs_review" and locations(store, lid) == (True, False)


def test_scan_only_starts_from_submitted(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(BLOCKED))
    with pytest.raises(TransitionError):
        lifecycle.scan(store, lid, runner_returning(PASSED))
    assert store.get(lid)["state"] == "blocked"


# ---- re-check and delisting ------------------------------------------------------------------------------------------------

def passed_listing(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(PASSED))
    return store, lid, up


def test_a_blocking_recheck_delists_and_quarantines_again(env):
    store, lid, up = passed_listing(env)
    lifecycle.recheck(store, lid, runner_returning(BLOCKED), reason="ruleset 0.3.0 detects secret exfiltration")
    assert store.get(lid)["state"] == "delisted" and locations(store, lid) == (True, False)
    e = store.log(lid)[-1]
    assert (e["from"], e["to"]) == ("passed", "delisted")
    assert "ruleset 0.3.0" in e["reason"] and e["evidence"]["gate"] == "Blocked"
    assert e["evidence"]["gate_reason"]["rules"] == ["secret_exfil"]
    with pytest.raises(QuarantineError):
        store.listed_path(lid)
    assert store.log_ok(lid)


def test_a_clean_recheck_keeps_it_listed_and_is_logged(env):
    store, lid, up = passed_listing(env)
    lifecycle.recheck(store, lid, runner_returning(PASSED), reason="weekly re-check")
    assert store.get(lid)["state"] == "passed" and locations(store, lid) == (False, True)
    e = store.log(lid)[-1]
    assert e["kind"] == "recheck" and e["to"] == "passed" and e["evidence"]["gate"] == "Passed"


def test_a_not_rated_recheck_does_not_delist_but_is_logged(env):
    store, lid, up = passed_listing(env)
    lifecycle.recheck(store, lid, runner_returning(NOTRATED), reason="weekly re-check")
    assert store.get(lid)["state"] == "passed"
    assert store.log(lid)[-1]["evidence"]["gate"] == "NotRated"


def test_a_crashing_recheck_does_not_delist_but_is_logged(env):
    store, lid, up = passed_listing(env)

    def boom(d):
        raise RuntimeError("x")

    lifecycle.recheck(store, lid, boom, reason="weekly")
    e = store.log(lid)[-1]
    assert store.get(lid)["state"] == "passed" and e["kind"] == "recheck" and "not completed" in e["reason"]


def test_listed_files_that_no_longer_match_are_delisted(env):
    store, lid, up = passed_listing(env)
    blob = next((store.root / "listed" / lid / "blobs").iterdir())
    blob.write_bytes(b"changed")
    lifecycle.recheck(store, lid, runner_returning(PASSED), reason="weekly")
    assert store.get(lid)["state"] == "delisted" and "no longer match" in store.log(lid)[-1]["reason"]


def test_only_passed_listings_can_be_rechecked(env):
    store, up, tmp = env
    lid = submit(store, up)
    with pytest.raises(TransitionError):
        lifecycle.recheck(store, lid, runner_returning(BLOCKED), reason="x")


def test_delisted_and_blocked_are_final(env):
    store, lid, up = passed_listing(env)
    lifecycle.recheck(store, lid, runner_returning(BLOCKED), reason="r")
    for to in states.ALL:
        with pytest.raises(TransitionError):
            store.transition(lid, to, reason="x", evidence={"a": 1})


# ---- needs review -> decision --------------------------------------------------------------------------------------------------

def needs_review(env):
    store, up, tmp = env
    lid = submit(store, up)
    lifecycle.scan(store, lid, runner_returning(NOTRATED))
    return store, lid


def test_a_reviewer_can_pass_or_block_a_needs_review_listing(env):
    store, lid = needs_review(env)
    lifecycle.review(store, lid, decision="passed", reviewer="reviewer-1", reason="manual check done")
    assert store.get(lid)["state"] == "passed" and locations(store, lid) == (False, True)
    e = store.log(lid)[-1]
    assert e["evidence"]["reviewer"] == "reviewer-1" and e["reason"] == "manual check done"


def test_a_review_needs_a_reviewer_and_a_reason_and_a_valid_decision(env):
    store, lid = needs_review(env)
    for kw in ({"reviewer": "", "reason": "r"}, {"reviewer": "x", "reason": ""}, {"reviewer": "x", "reason": "r", "decision": "delisted"}):
        with pytest.raises((lifecycle.ReviewError, TransitionError)):
            lifecycle.review(store, lid, **{"decision": "passed", **kw})
    assert store.get(lid)["state"] == "needs_review"


def test_review_can_block(env):
    store, lid = needs_review(env)
    lifecycle.review(store, lid, decision="blocked", reviewer="r", reason="looks malicious")
    assert store.get(lid)["state"] == "blocked" and locations(store, lid) == (True, False)


def test_review_only_applies_to_needs_review(env):
    store, up, tmp = env
    lid = submit(store, up)
    with pytest.raises(TransitionError):
        lifecycle.review(store, lid, decision="passed", reviewer="r", reason="x")


# ---- the real pipeline runner ----------------------------------------------------------------------------------------------------

def fake_pipeline(gate, tmp):
    def run_pipeline(source, **kw):
        out = tmp / "out" / ("a" * 64) / "no-manifest"
        out.mkdir(parents=True, exist_ok=True)
        return out, {"gate": gate, "gate_reason": {"rules": ["r"], "triggers": ["t"]}}
    return run_pipeline


def test_pipeline_runner_blocked_stays_blocked(env, monkeypatch):
    store, up, tmp = env
    r = lifecycle.pipeline_runner(tmp / "out", run_pipeline=fake_pipeline("Blocked", tmp))(up)
    assert r["gate"] == "Blocked" and r["files_sha256"] == "a" * 64 and r["evidence"]["gate_reason"]["rules"] == ["r"]


def test_phase1_pass_without_the_sandbox_check_is_not_rated(env):
    store, up, tmp = env
    r = lifecycle.pipeline_runner(tmp / "out", run_pipeline=fake_pipeline("Passed", tmp))(up)
    assert r["gate"] == "NotRated" and "Phase 2" in json.dumps(r["evidence"])


def test_a_final_gate_function_supplies_the_phase2_result(env):
    store, up, tmp = env
    seen = []

    def final(files_sha, manifest_key, scan_dir):
        seen.append(files_sha)
        return {"gate": "Passed", "evidence": {"phase2_gate": "Passed"}}

    r = lifecycle.pipeline_runner(tmp / "out", run_pipeline=fake_pipeline("Passed", tmp), final_fn=final)(up)
    assert r["gate"] == "Passed" and seen == ["a" * 64] and r["evidence"]["phase2_gate"] == "Passed"


# ---- work directory and CLI (P3-8) -----------------------------------------------------------------------------------------------

def test_scan_and_recheck_copy_into_the_given_work_root_and_clean_up(env):
    store, up, tmp = env
    work = tmp / "work"
    seen = []

    def run(scan_dir):
        seen.append(Path(scan_dir))
        return {**PASSED, "files_sha256": lifecycle.files_hash(scan_dir), "manifest_key": "no-manifest"}

    lid = submit(store, up)
    lifecycle.scan(store, lid, run, work_root=work)
    lifecycle.recheck(store, lid, run, reason="weekly", work_root=work)
    assert len(seen) == 2 and all(work in p.parents for p in seen)
    assert list(work.iterdir()) == []                         # nothing left behind


def test_cli_scans_a_directory_and_prints_the_state_and_log(env, monkeypatch, capsys):
    from listing import __main__ as cli
    store, up, tmp = env
    monkeypatch.setattr(cli, "make_runner", lambda out, judge, img=None: runner_returning(BLOCKED))
    rc = cli.main(["scan", str(up), "--name", "demo", "--store", str(tmp / "s2"), "--out", str(tmp / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "Blocked (quarantined)" in out and "gate Blocked" in out and "quarantined" in out.lower()
    assert ListingStore(tmp / "s2").list()[0]["state"] == "blocked"


def test_cli_exit_code_is_1_when_the_listing_is_not_passed_and_0_only_for_listed(env, monkeypatch, capsys):
    from listing import __main__ as cli
    store, up, tmp = env
    monkeypatch.setattr(cli, "make_runner", lambda out, judge, img=None: runner_returning(PASSED))
    assert cli.main(["scan", str(up), "--name", "ok", "--store", str(tmp / "s3"), "--out", str(tmp / "o"),
                     "--expect", "passed"]) == 0
    monkeypatch.setattr(cli, "make_runner", lambda out, judge, img=None: runner_returning(BLOCKED))
    assert cli.main(["scan", str(up), "--name", "bad", "--store", str(tmp / "s4"), "--out", str(tmp / "o"),
                     "--expect", "passed"]) == 1
