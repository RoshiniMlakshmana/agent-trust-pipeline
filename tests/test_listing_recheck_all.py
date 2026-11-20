"""P3-6: when the ruleset, the IOC list or the scanner image changes, every listed (passed) listing is re-checked;
a worse final gate delists it with a "detection update" event and evidence.

`python -m listing recheck-all` does it. Fakes stand in for the scanners and sandbox. A re-check that could not be
completed (sandbox down, crash) is NOT a worse gate: the listing stays listed, the event is logged, and it is
retried on the next run (its recorded versions are not updated).
"""
import json
from pathlib import Path

import pytest

from listing import detection, lifecycle, states
from listing.store import ListingStore
from tests.test_listing_core import make_upload
from tests.test_listing_lifecycle import BLOCKED, NOTRATED, PASSED

V1 = {"semgrep_ruleset": "atp-semgrep-rules 0.2.0", "behaviour_rules": "none", "ioc_list": "v1:aaaaaaaaaaaa",
      "scanner_image": "sha256:img1", "rubric": "v2.0"}


def versions(**over):
    return {**V1, **over}


def runner(result, calls=None, **extra):
    def run(scan_dir):
        if calls is not None:
            calls.append(scan_dir)
        return {**result, "files_sha256": lifecycle.files_hash(scan_dir), "manifest_key": "no-manifest", **extra}
    return run


@pytest.fixture
def env(tmp_path):
    return ListingStore(tmp_path / "store"), tmp_path


def listed(env, name="a", v=V1):
    store, tmp = env
    lid = lifecycle.submit(store, make_upload(tmp / f"up-{name}"), name=name)
    lifecycle.scan(store, lid, runner(PASSED, versions=v))
    return lid


def recheck_all(env, result, v, **kw):
    store, tmp = env
    return lifecycle.recheck_all(store, runner(result, kw.pop("calls", None), **kw.pop("extra", {})), v, **kw)


# ---- versions -----------------------------------------------------------------------------------------------------------

def test_listing_records_the_detection_versions_it_was_checked_with(env):
    store, tmp = env
    lid = listed(env)
    assert store.get(lid)["checked_with"] == V1


def test_current_versions_reads_ruleset_ioc_list_image_and_rubric(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scanners" / "semgrep" / "rules").mkdir(parents=True)
    (repo / "scanners" / "semgrep" / "rules" / "VERSION").write_text("atp-semgrep-rules 0.3.0\n")
    (repo / "sandbox" / "rules").mkdir(parents=True)
    (repo / "sandbox" / "rules" / "VERSION").write_text("atp-behaviour-rules 0.1.0\n")
    v = detection.current_versions(repo=repo, image_id_fn=lambda i: "sha256:abc", ioc_fn=lambda: ("v2", "b" * 64),
                                   rubric_fn=lambda: "v2.0")
    assert v == {"semgrep_ruleset": "atp-semgrep-rules 0.3.0", "behaviour_rules": "atp-behaviour-rules 0.1.0",
                 "ioc_list": "v2:bbbbbbbbbbbb", "scanner_image": "sha256:abc", "rubric": "v2.0"}


def test_missing_pieces_are_named_not_guessed(tmp_path):
    v = detection.current_versions(repo=tmp_path, image_id_fn=lambda i: "unknown", ioc_fn=lambda: None, rubric_fn=lambda: "v2.0")
    assert v["semgrep_ruleset"] == "unknown" and v["behaviour_rules"] == "none" and v["ioc_list"] == "none"


def test_changed_names_the_differing_parts():
    assert detection.changed(V1, V1) == []
    assert detection.changed(V1, versions(ioc_list="v2:bbbbbbbbbbbb", scanner_image="sha256:img2")) == ["ioc_list", "scanner_image"]
    assert detection.changed(None, V1) == sorted(V1)                       # nothing recorded: everything is "new"


# ---- which listings are re-checked --------------------------------------------------------------------------------------------

def test_nothing_changed_nothing_is_rechecked(env):
    lid = listed(env)
    calls = []
    rows = recheck_all(env, PASSED, V1, calls=calls)
    assert calls == [] and rows[0]["action"] == "up to date"


@pytest.mark.parametrize("what", [{"semgrep_ruleset": "atp-semgrep-rules 0.3.0"}, {"ioc_list": "v2:bbbbbbbbbbbb"},
                                  {"scanner_image": "sha256:img2"}, {"rubric": "v2.1"}, {"behaviour_rules": "atp-behaviour-rules 0.1.0"}])
def test_any_version_change_rechecks_and_a_clean_result_keeps_the_listing(env, what):
    store, tmp = env
    lid = listed(env)
    new = versions(**what)
    calls = []
    rows = recheck_all(env, PASSED, new, calls=calls)
    assert len(calls) == 1 and rows[0]["action"] == "re-checked, still listed"
    assert store.get(lid)["state"] == "passed" and store.get(lid)["checked_with"] == new
    e = store.log(lid)[-1]
    assert e["kind"] == "recheck" and list(what)[0] in e["reason"] and e["evidence"]["versions_after"] == new


def test_listings_without_recorded_versions_are_rechecked(env):
    store, tmp = env
    lid = listed(env)
    rec = store.get(lid)
    rec.pop("checked_with")
    store._write(rec)
    calls = []
    recheck_all(env, PASSED, V1, calls=calls)
    assert len(calls) == 1


def test_only_passed_listings_are_considered(env):
    store, tmp = env
    ok = listed(env, "ok")
    for gate, name in ((BLOCKED, "blocked"), (NOTRATED, "review")):
        lid = lifecycle.submit(store, make_upload(tmp / f"up-{name}"), name=name)
        lifecycle.scan(store, lid, runner(gate))
    calls = []
    rows = recheck_all(env, PASSED, versions(rubric="v2.1"), calls=calls)
    assert [r["id"] for r in rows] == [ok] and len(calls) == 1


def test_force_rechecks_even_when_nothing_changed(env):
    lid = listed(env)
    calls = []
    recheck_all(env, PASSED, V1, calls=calls, force=True)
    assert len(calls) == 1


def test_dry_run_reports_without_scanning_or_changing_anything(env):
    store, tmp = env
    lid = listed(env)
    calls = []
    log_len = len(store.log(lid))
    rows = recheck_all(env, BLOCKED, versions(ioc_list="v2:bbbbbbbbbbbb"), calls=calls, dry_run=True)
    assert calls == [] and rows[0]["action"] == "would re-check" and rows[0]["changed"] == ["ioc_list"]
    assert store.get(lid)["state"] == "passed" and len(store.log(lid)) == log_len


# ---- a worse final gate delists ------------------------------------------------------------------------------------------------

def test_a_blocked_result_delists_with_a_detection_update_event_and_evidence(env):
    store, tmp = env
    lid = listed(env)
    new = versions(semgrep_ruleset="atp-semgrep-rules 0.3.0")
    rows = recheck_all(env, BLOCKED, new)
    assert rows[0]["action"] == "delisted" and store.get(lid)["state"] == "delisted"
    assert store.quarantine.exists(lid) and not store.listed.exists(lid)
    log = store.log(lid)
    ev = next(e for e in log if e["kind"] == "detection_update")
    assert "detection update" in ev["reason"] and "semgrep_ruleset" in ev["reason"]
    assert "Passed" in ev["reason"] and "Blocked" in ev["reason"]
    d = ev["evidence"]
    assert d["versions_before"] == V1 and d["versions_after"] == new and d["changed"] == ["semgrep_ruleset"]
    assert d["gate_before"] == "Passed" and d["gate_after"] == "Blocked"
    assert d["gate_reason"]["rules"] == ["secret_exfil"] and d["files_sha256"] == store.get(lid)["files_sha256"]
    last = log[-1]
    assert (last["from"], last["to"]) == ("passed", "delisted") and "detection update" in last["reason"]
    assert log.index(ev) < log.index(last) and store.log_ok(lid)


def test_a_genuine_not_rated_result_is_worse_and_delists(env):
    store, tmp = env
    lid = listed(env)
    recheck_all(env, NOTRATED, versions(ioc_list="v2:bbbbbbbbbbbb"))
    assert store.get(lid)["state"] == "delisted"
    assert store.log(lid)[-2]["evidence"]["gate_after"] == "NotRated"


def test_an_incomplete_recheck_is_not_a_worse_gate_and_is_retried_later(env):
    store, tmp = env
    lid = listed(env)
    new = versions(scanner_image="sha256:img2")
    down = {"gate": "NotRated", "reason": "sandbox could not run: engine down", "incomplete": True, "evidence": {"stages": []}}
    rows = recheck_all(env, down, new)
    assert rows[0]["action"] == "re-check not completed" and store.get(lid)["state"] == "passed"
    assert store.get(lid)["checked_with"] == V1                          # not updated: the next run tries again
    e = store.log(lid)[-1]
    assert e["kind"] == "recheck" and "not completed" in e["reason"] and "sandbox could not run" in e["reason"]
    calls = []
    recheck_all(env, PASSED, new, calls=calls)
    assert len(calls) == 1 and store.get(lid)["checked_with"] == new


def test_a_crashing_runner_is_incomplete_not_a_delisting(env):
    store, tmp = env
    lid = listed(env)

    def boom(scan_dir):
        raise RuntimeError("engine exploded")

    rows = lifecycle.recheck_all(store, boom, versions(rubric="v2.1"))
    assert rows[0]["action"] == "re-check not completed" and store.get(lid)["state"] == "passed"


def test_listed_files_that_no_longer_match_are_delisted_as_a_detection_update_too(env):
    store, tmp = env
    lid = listed(env)
    next((store.root / "listed" / lid / "blobs").iterdir()).write_bytes(b"changed")
    rows = recheck_all(env, PASSED, versions(rubric="v2.1"))
    assert rows[0]["action"] == "delisted" and "no longer match" in store.log(lid)[-1]["reason"]


def test_mixed_results_are_reported_per_listing(env):
    store, tmp = env
    a, b = listed(env, "a"), listed(env, "b")
    results = iter([PASSED, BLOCKED])

    def run(scan_dir):
        return {**next(results), "files_sha256": lifecycle.files_hash(scan_dir), "manifest_key": "no-manifest"}

    rows = lifecycle.recheck_all(store, run, versions(rubric="v2.1"))
    assert sorted(r["action"] for r in rows) == ["delisted", "re-checked, still listed"]
    assert sorted(store.get(x)["state"] for x in (a, b)) == ["delisted", "passed"]


# ---- flow marks infrastructure failures as incomplete ------------------------------------------------------------------------------

def test_the_flow_flags_sandbox_failures_incomplete_and_returns_versions(tmp_path):
    from listing import flow
    from tests.test_listing_flow import Fakes
    fk = Fakes(tmp_path)

    def down(scan_dir, sha):
        raise ConnectionError("engine down")

    up = make_upload(tmp_path / "up")
    res = flow.full_runner(tmp_path / "out", run_pipeline=fk.run_pipeline, sandbox_fn=down,
                           versions_fn=lambda: V1)(up)
    assert res["gate"] == "NotRated" and res["incomplete"] is True and res["versions"] == V1
    fk2 = Fakes(tmp_path)
    ok = flow.full_runner(tmp_path / "out", run_pipeline=fk2.run_pipeline, sandbox_fn=fk2.sandbox, versions_fn=lambda: V1)(up)
    assert ok["gate"] == "Passed" and not ok.get("incomplete") and ok["versions"] == V1


# ---- CLI and docs ------------------------------------------------------------------------------------------------------------------------

def test_cli_recheck_all_prints_versions_and_one_line_per_listing(env, monkeypatch, capsys):
    from listing import __main__ as cli
    store, tmp = env
    lid = listed(env)
    monkeypatch.setattr(cli, "make_runner", lambda out, judge, img=None: runner(BLOCKED))
    monkeypatch.setattr(cli, "current_versions", lambda: versions(ioc_list="v2:bbbbbbbbbbbb"))
    rc = cli.main(["recheck-all", "--store", str(tmp / "store"), "--out", str(tmp / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "ioc_list" in out and lid in out and "delisted" in out and "1 delisted" in out


def test_cli_dry_run_changes_nothing(env, monkeypatch, capsys):
    from listing import __main__ as cli
    store, tmp = env
    lid = listed(env)
    monkeypatch.setattr(cli, "make_runner", lambda out, judge, img=None: runner(BLOCKED))
    monkeypatch.setattr(cli, "current_versions", lambda: versions(rubric="v2.1"))
    cli.main(["recheck-all", "--store", str(tmp / "store"), "--out", str(tmp / "o"), "--dry-run"])
    assert "would re-check" in capsys.readouterr().out and store.get(lid)["state"] == "passed"


def test_refresh_doc_lists_the_weekly_routine_in_order():
    text = (Path(__file__).resolve().parent.parent / "docs" / "refresh.md").read_text(encoding="utf-8")
    order = ["intel.collect", "intel.draft_rules", "intel.validate", "intel.approve-rule", "build_scanner_image.sh",
             "listing recheck-all"]
    pos = [text.index(x) for x in order]
    assert pos == sorted(pos)
    assert "never automated" in text or "only you" in text
