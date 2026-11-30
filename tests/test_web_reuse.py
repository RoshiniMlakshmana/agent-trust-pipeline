"""Reuse a completed scan by fingerprint (web/reuse.py, web/listing_runner.py).

The fingerprint is: files hash + manifest hash + both rubric versions + every scanner version (and the scanner image,
semgrep ruleset, behaviour rules) + the IOC list version. All equal to a COMPLETED scan -> the saved result is shown with
"Already scanned on <date>, same files, same rules" and a Re-scan button. Anything different, a failed or incomplete
scan, or a value that cannot be determined -> a normal scan. Fakes stand in for docker, as in test_web_full_flow.py.
"""
import json
import re
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from tests.test_listing_flow import Fakes  # noqa: E402
from web import listing_runner, reuse  # noqa: E402
from web.app import create_app  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
SKILL = {"SKILL.md": "---\nname: demo\n---\n# demo\n", "scripts/run.py": "print('hi')\n"}
MANIFEST_A = REPO / "manifests" / "benign" / "greeter.json"
MANIFEST_B = REPO / "manifests" / "benign" / "date-format.json"


def write(root: Path, files=SKILL):
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return root


def versions():
    return {"det": {"rubric": "v2.0", "scanner_image": "sha256:aaaa", "semgrep_ruleset": "0.2.0",
                    "behaviour_rules": "1", "ioc_list": "v1:abcdef123456"},
            "scanners": {"gitleaks": "8.30.1", "semgrep": "1.185.0", "grype": "0.121.3", "osv-scanner": "2.7.1"},
            "v1": "v1.9"}


@pytest.fixture
def env(tmp_path):
    fixtures = tmp_path / "fixtures"
    write(fixtures / "benign" / "greeter")
    out = tmp_path / "out"
    fk = Fakes(tmp_path)
    state = {**versions(), "sandbox_fails": False}

    def fingerprint(sha, manifest):
        return reuse.current_fingerprint(sha, manifest, versions_fn=lambda: dict(state["det"]),
                                         scanner_versions_fn=lambda: dict(state["scanners"]),
                                         rubric_v1_fn=lambda: state["v1"])

    def sandbox(scan_dir, sha):
        if state["sandbox_fails"]:
            raise RuntimeError("engine down")
        return fk.sandbox(scan_dir, sha)

    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=sandbox, fingerprint_fn=fingerprint)
    app = create_app(repo_root=REPO, targets_root=tmp_path / "targets", out_root=out, runner=runner,
                     extra_roots={"fixtures/benign": fixtures / "benign"})
    return TestClient(app, base_url=BASE), app, fk, out, state


def scan(env, path="/scan", **form):
    client, app = env[0], env[1]
    r = client.post(path, data=form, headers={"Origin": BASE}, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    job_id = r.headers["location"].rsplit("/", 1)[1]
    deadline = time.time() + 30
    while time.time() < deadline:
        j = app.state.jobs.get(job_id)
        if j.status in ("done", "error"):
            return j, re.sub(r"<[^>]+>", " ", client.get(f"/scans/{job_id}").text)
        time.sleep(0.05)
    raise AssertionError("job did not finish")


FORM = dict(kind="folder", folder="fixtures/benign/greeter")


def phase1_runs(fk):
    return [c for c in fk.calls if c[0] == "phase1"]


# ---- match ---------------------------------------------------------------------------------------------------------------

def test_the_same_files_and_rules_show_the_saved_result_without_scanning_again(env):
    client, app, fk, out, state = env
    first, page1 = scan(env, **FORM)
    assert first.reused is None and "Already scanned" not in page1 and len(phase1_runs(fk)) == 1
    second, page2 = scan(env, **FORM)
    assert len(phase1_runs(fk)) == 1 and len([c for c in fk.calls if c[0] == "phase2"]) == 1   # nothing ran again
    assert second.reused and second.gate == "Passed" and second.status == "done"
    assert second.result_key == first.result_key and second.run_id == first.run_id
    assert second.listing_id == first.listing_id and second.listing_state == "passed"
    assert "Already scanned on" in page2 and "same files, same rules" in page2 and "Re-scan" in page2
    assert "Passed (listed)" in page2 or "Ready to list" in page2
    assert "AI judge notes (from" in page2                       # the judge notes are reused, labelled with their date


def test_rescan_button_runs_a_normal_scan_again(env):
    client, app, fk, out, state = env
    scan(env, **FORM)
    second, _ = scan(env, **FORM)
    assert second.reused
    third, page3 = scan(env, path=f"/scans/{second.id}/rescan")
    assert len(phase1_runs(fk)) == 2 and third.reused is None and "Already scanned" not in page3
    fourth, _ = scan(env, **FORM)                                 # the new result is reusable in turn
    assert fourth.reused and len(phase1_runs(fk)) == 2


def test_rescan_refuses_a_cross_site_post(env):
    client = env[0]
    first, _ = scan(env, **FORM)
    r = client.post(f"/scans/{first.id}/rescan", headers={"Origin": "http://evil.example"}, follow_redirects=False)
    assert r.status_code == 403


# ---- a version change ----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("change", [
    lambda s: s["scanners"].update({"grype": "0.122.0"}),
    lambda s: s["scanners"].update({"osv-scanner": "2.8.0"}),
    lambda s: s["det"].update({"scanner_image": "sha256:bbbb"}),
    lambda s: s["det"].update({"semgrep_ruleset": "0.3.0"}),
    lambda s: s["det"].update({"ioc_list": "v2:abcdef123456"}),
    lambda s: s["det"].update({"rubric": "v2.1"}),
    lambda s: s.update({"v1": "v1.10"}),
])
def test_any_version_difference_is_a_normal_scan(env, change):
    client, app, fk, out, state = env
    scan(env, **FORM)
    change(state)
    second, page = scan(env, **FORM)
    assert second.reused is None and "Already scanned" not in page and len(phase1_runs(fk)) == 2


def test_an_undetermined_version_is_never_the_same(env):
    client, app, fk, out, state = env
    scan(env, **FORM)
    state["scanners"]["grype"] = "unknown"
    second, _ = scan(env, **FORM)
    assert second.reused is None and len(phase1_runs(fk)) == 2


def test_changed_files_are_a_new_scan(env, tmp_path):
    client, app, fk, out, state = env
    scan(env, **FORM)
    (tmp_path / "fixtures" / "benign" / "greeter" / "scripts" / "run.py").write_text("print('changed')\n")
    second, _ = scan(env, **FORM)
    assert second.reused is None and len(phase1_runs(fk)) == 2


# ---- failed and incomplete scans -----------------------------------------------------------------------------------------

def test_a_scan_whose_sandbox_could_not_run_is_never_reused(env):
    client, app, fk, out, state = env
    state["sandbox_fails"] = True
    first, _ = scan(env, **FORM)
    assert first.gate == "NotRated" and not list(out.glob("*/*/reuse.json"))
    state["sandbox_fails"] = False
    second, _ = scan(env, **FORM)
    assert second.reused is None and second.gate == "Passed" and len(phase1_runs(fk)) == 2


def test_a_crashed_scan_is_never_reused(tmp_path):
    out = tmp_path / "out"
    write(tmp_path / "f")
    fk = Fakes(tmp_path)
    st = versions()
    fp = lambda sha, m: reuse.current_fingerprint(sha, m, versions_fn=lambda: st["det"],        # noqa: E731
                                                   scanner_versions_fn=lambda: st["scanners"], rubric_v1_fn=lambda: "v1.9")

    def crash(*a, **k):
        raise RuntimeError("boom")
    crashing = listing_runner.make_runner(run_pipeline=crash, sandbox_fn=fk.sandbox, fingerprint_fn=fp)
    res = crashing(str(tmp_path / "f"), "", str(out), lambda *a: None, "demo", judge=True)
    assert res[1]["gate"] is None and res[3]["state"] == "needs_review" and not list(out.glob("*/*/reuse.json"))
    good = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fingerprint_fn=fp)
    info = good(str(tmp_path / "f"), "", str(out), lambda *a: None, "demo", judge=True)[3]
    assert "reused" not in info and len(phase1_runs(fk)) == 1


def test_a_scan_whose_judge_did_not_evaluate_is_not_reused(tmp_path):
    out = tmp_path / "out"
    fixtures = tmp_path / "fixtures"
    write(fixtures / "g")
    fk = Fakes(tmp_path, judge_doc={"advisory": True, "judges": [{"provider": "nvidia", "status": "not_evaluated"}]})
    st = versions()
    fp = lambda sha, m: reuse.current_fingerprint(sha, m, versions_fn=lambda: st["det"],        # noqa: E731
                                                   scanner_versions_fn=lambda: st["scanners"], rubric_v1_fn=lambda: "v1.9")
    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fingerprint_fn=fp)
    for _ in range(2):
        info = runner(str(fixtures / "g"), "", str(out), lambda *a: None, "demo", judge=True)[3]
        assert "reused" not in info
    assert len(phase1_runs(fk)) == 2 and not list(out.glob("*/*/reuse.json"))


def test_a_stale_record_is_removed_when_a_new_scan_of_the_same_files_starts(env):
    client, app, fk, out, state = env
    scan(env, **FORM)
    assert len(list(out.glob("*/*/reuse.json"))) == 1
    state["scanners"]["grype"] = "0.122.0"
    state["sandbox_fails"] = True
    scan(env, **FORM)                                              # new versions, and this scan is incomplete
    assert not list(out.glob("*/*/reuse.json"))                    # the old record can never match the half-new folder
    state["scanners"]["grype"] = "0.121.3"
    state["sandbox_fails"] = False
    again, _ = scan(env, **FORM)
    assert again.reused is None


def test_a_result_whose_files_no_longer_match_its_run_is_not_reused(env):
    client, app, fk, out, state = env
    scan(env, **FORM)
    run_json = next(out.glob("*/*/run.json"))
    doc = json.loads(run_json.read_text())
    doc["run_id"] = "someone-else"
    run_json.write_text(json.dumps(doc))
    second, _ = scan(env, **FORM)
    assert second.reused is None and len(phase1_runs(fk)) == 2


# ---- manifest change ------------------------------------------------------------------------------------------------------

def test_the_manifest_hash_is_part_of_the_fingerprint():
    kw = dict(versions_fn=lambda: versions()["det"], scanner_versions_fn=lambda: versions()["scanners"],
              rubric_v1_fn=lambda: "v1.9")
    none = reuse.current_fingerprint("a" * 64, None, **kw)
    a = reuse.current_fingerprint("a" * 64, str(MANIFEST_A), **kw)
    b = reuse.current_fingerprint("a" * 64, str(MANIFEST_B), **kw)
    assert none["manifest_key"] == "no-manifest"
    assert len({none["manifest_key"], a["manifest_key"], b["manifest_key"]}) == 3
    assert a == reuse.current_fingerprint("a" * 64, str(MANIFEST_A), **kw)


def test_a_record_is_not_found_for_a_different_manifest_or_files(tmp_path):
    kw = dict(versions_fn=lambda: versions()["det"], scanner_versions_fn=lambda: versions()["scanners"],
              rubric_v1_fn=lambda: "v1.9")
    fp = reuse.current_fingerprint("a" * 64, None, **kw)
    d = tmp_path / ("a" * 64) / "no-manifest"
    d.mkdir(parents=True)
    from listing import runmark
    (d / "score.json").write_text(json.dumps({"gate": "Passed"}))
    (d / "score_v2.json").write_text(json.dumps({"gate": "Passed", "run_id": "run1"}))      # a Passed needs its sandbox result
    runmark.write(d, "run1", files_sha256="a" * 64, phase1_gate="Passed", final_gate="Passed")
    assert reuse.record(tmp_path, fp, run_id="run1", gate="Passed", grade="A", listing_id="l1", scanned_at="2026-11-29 10:00 UTC",
                        source_name="x", result={"gate": "Passed"}, judge_ok=True)
    assert reuse.find(tmp_path, fp)["run_id"] == "run1"
    assert reuse.find(tmp_path, reuse.current_fingerprint("a" * 64, str(MANIFEST_A), **kw)) is None
    assert reuse.find(tmp_path, reuse.current_fingerprint("b" * 64, None, **kw)) is None
    assert reuse.find(tmp_path, {**fp, "ioc_list": "v2:zzz"}) is None


def test_with_a_manifest_the_result_is_reused_only_for_that_manifest(tmp_path):
    """Runner level: a manifest changes the result folder key, so a scan without it (or with another) is a normal scan."""
    out = tmp_path / "out"
    write(tmp_path / "f")
    fk = Fakes(tmp_path)
    st = versions()
    fp = lambda sha, m: reuse.current_fingerprint(sha, m, versions_fn=lambda: st["det"],        # noqa: E731
                                                   scanner_versions_fn=lambda: st["scanners"], rubric_v1_fn=lambda: "v1.9")
    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fingerprint_fn=fp)
    for manifest in (None, None, str(MANIFEST_A), str(MANIFEST_B)):
        runner(str(tmp_path / "f"), "", str(out), lambda *a: None, "demo", judge=True, manifest=manifest)
    # the no-manifest result was reused once; each manifest is its own key, never matched by another
    assert len(phase1_runs(fk)) == 3
