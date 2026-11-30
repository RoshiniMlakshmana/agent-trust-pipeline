"""P3-10: the web UI's scan path is the full flow (web/listing_runner.py): fetch -> quarantine -> Phase 1 ->
advisory AI judge -> Phase 2 sandbox -> final gate -> listing state. A scan of a benign skill ends Passed
(listed); a blocked one ends Blocked (quarantined, files isolated); if the sandbox cannot run it ends Needs review
with that reason. Fakes stand in for docker (tests/test_listing_flow.Fakes); the real thing is the live check.
"""
import json
import re
import shutil
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from listing.view import ListingView  # noqa: E402
from tests.test_listing_flow import SCORE_BLOCKED, SCORE_PASSED, Fakes  # noqa: E402
from web import listing_runner  # noqa: E402
from web.app import create_app  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
SKILL = {"SKILL.md": "---\nname: demo\n---\n# demo\n", "scripts/run.py": "print('hi')\n"}


def write(root: Path, files=SKILL):
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return root


@pytest.fixture
def env(tmp_path):
    fixtures = tmp_path / "fixtures"
    write(fixtures / "benign" / "greeter")
    write(fixtures / "malicious" / "env-exfil")
    targets = tmp_path / "targets"
    write(targets / "demo" / "skill")
    out = tmp_path / "out"
    fk = Fakes(tmp_path)
    fetched = []

    def fetch(source, commit, work_root):
        fetched.append((source, commit))
        return write(tmp_path / "cloned", SKILL)

    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fetch_fn=fetch)
    app = create_app(repo_root=REPO, targets_root=targets, out_root=out, runner=runner,
                     extra_roots={"fixtures/benign": fixtures / "benign", "fixtures/malicious": fixtures / "malicious"})
    return TestClient(app, base_url=BASE), app, fk, out, fetched


def scan(env, **form):
    client, app, fk, out, fetched = env
    r = client.post("/scan", data=form, headers={"Origin": BASE}, follow_redirects=False)
    assert r.status_code == 303, r.text[:300]
    job_id = r.headers["location"].rsplit("/", 1)[1]
    deadline = time.time() + 30
    while time.time() < deadline:
        j = app.state.jobs.get(job_id)
        if j.status in ("done", "error"):
            return j, client.get(f"/scans/{job_id}").text
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def text(html):
    return re.sub(r"<[^>]+>", " ", html)


# ---- the form offers the fixtures ----------------------------------------------------------------------------------------------

def test_home_offers_targets_and_fixture_folders(env):
    html = env[0].get("/").text
    for folder in ("demo/skill", "fixtures/benign/greeter", "fixtures/malicious/env-exfil"):
        assert f'value="{folder}"' in html


def test_there_is_no_judge_switch_because_the_judge_always_runs(env):
    t = env[0].get("/").text
    assert 'name="judge"' not in t and "AI judge: runs on every scan" in t


@pytest.mark.parametrize("bad", ["fixtures/benign/../../targets/demo/skill", "fixtures/benign", "fixtures/nope/x",
                                 "/etc", "fixtures/benign/greeter/../greeter", "../out"])
def test_only_listed_folders_can_be_scanned(env, bad):
    client = env[0]
    r = client.post("/scan", data={"kind": "folder", "folder": bad}, headers={"Origin": BASE}, follow_redirects=False)
    assert r.status_code == 400


# ---- outcomes ---------------------------------------------------------------------------------------------------------------------

def test_a_benign_scan_ends_passed_and_listed(env):
    client, app, fk, out, fetched = env
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert job.status == "done" and job.gate == "Passed" and job.listing_state == "passed"
    assert "Passed (listed)" in page and f'href="/listing/{job.listing_id}"' in page
    v = ListingView(out / "listings")
    assert v.get(job.listing_id)["state"] == "passed" and (out / "listings" / "listed" / job.listing_id).is_dir()
    assert not (out / "listings" / "quarantine" / job.listing_id).exists()
    assert [c[0] for c in fk.calls] == ["phase1", "phase2"]
    assert client.get(f"/listing/{job.listing_id}").status_code == 200


def test_a_blocked_scan_ends_blocked_and_quarantined(env):
    client, app, fk, out, fetched = env
    fk.score = SCORE_BLOCKED
    job, page = scan(env, kind="folder", folder="fixtures/malicious/env-exfil")
    assert job.gate == "Blocked" and job.listing_state == "blocked"
    assert "Blocked (quarantined)" in page
    assert (out / "listings" / "quarantine" / job.listing_id).is_dir()
    assert not (out / "listings" / "listed" / job.listing_id).exists()
    assert [c[0] for c in fk.calls] == ["phase1"]               # known-bad code was not run in the sandbox


def test_sandbox_down_ends_needs_review_with_the_reason_never_passed(env):
    client, app, fk, out, fetched = env

    def down(scan_dir, sha):
        raise ConnectionError("docker engine not reachable")

    fk.sandbox = down
    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=down, fetch_fn=lambda *a: None)
    app.state.jobs._runner = runner
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert job.listing_state == "needs_review" and job.gate in (None, "NotRated")
    assert "Needs review" in page and "sandbox could not run" in page and "ConnectionError" in page
    assert "Passed (listed)" not in page
    assert (out / "listings" / "quarantine" / job.listing_id).is_dir()


def test_judge_always_runs_and_the_chosen_manifest_reaches_the_flow(env, tmp_path):
    """The judge is always on (no checkbox): the flow gets judge=True whether or not the form carries a judge field.
    The chosen manifest reaches the pipeline. Different files per scan, so none is a reused result."""
    client, app, fk, out, fetched = env
    scan(env, kind="folder", folder="fixtures/benign/greeter", judge="1")           # a stale form field is ignored
    (tmp_path / "fixtures" / "malicious" / "env-exfil" / "extra.py").write_text("print('x')\n", encoding="utf-8")
    scan(env, kind="folder", folder="fixtures/malicious/env-exfil")                 # no judge field at all
    phase1 = [c for c in fk.calls if c[0] == "phase1"]
    assert len(phase1) == 2 and all(c[1]["judge"] is True for c in phase1)
    assert fk.kw.get("manifest") is None
    from web.validate import list_manifests
    choice = next(m for m in list_manifests(REPO / "manifests"))
    scan(env, kind="folder", folder="fixtures/benign/greeter", manifest=choice)     # same files, other manifest: new result
    assert str(fk.kw["manifest"]).replace("\\", "/").endswith(choice)


def test_job_label_becomes_the_source_name(env):
    client, app, fk, out, fetched = env
    scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert fk.kw["source_name"] == "fixtures/benign/greeter"


def test_a_git_submission_is_fetched_then_quarantined_then_scanned(env):
    client, app, fk, out, fetched = env
    job, page = scan(env, kind="git", url="https://github.com/owner/repo", commit="abc1234")
    assert fetched == [("https://github.com/owner/repo.git", "abc1234")] and job.listing_state == "passed"
    assert job.label == "owner/repo" and fk.kw["source_name"] == "owner/repo"


def test_a_fetch_failure_is_an_error_not_a_listing(env):
    client, app, fk, out, fetched = env

    def bad(source, commit, work_root):
        raise RuntimeError("clone failed")

    app.state.jobs._runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fetch_fn=bad)
    job, page = scan(env, kind="git", url="https://github.com/owner/repo")
    assert job.status == "error" and "clone failed" in page
    assert ListingView(out / "listings").list() == []


def test_a_crashing_scanner_is_needs_review_with_the_files_quarantined(env):
    client, app, fk, out, fetched = env

    def boom(source, **kw):
        raise RuntimeError("scanner exploded")

    app.state.jobs._runner = listing_runner.make_runner(run_pipeline=boom, sandbox_fn=fk.sandbox, fetch_fn=lambda *a: None)
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert job.status == "done" and job.listing_state == "needs_review" and "not completed" in page


def test_stage_names_include_the_listing_steps(env):
    client, app, fk, out, fetched = env
    seen = []
    orig = fk.run_pipeline

    def spy(source, **kw):
        return orig(source, **kw)

    stages = []
    runner = listing_runner.make_runner(run_pipeline=spy, sandbox_fn=fk.sandbox, fetch_fn=lambda *a: None)
    src = write(env[3].parent / "x")
    runner(str(src), "", str(out), lambda ev, v: stages.append((ev, v)), "x")
    names = [v for ev, v in stages if ev == "stage"]
    assert names[:2] == ["fetching", "quarantine"] and "sandbox" in names and names[-1] == "listing"


def test_ui_scans_appear_on_the_listings_page(env):
    client, app, fk, out, fetched = env
    scan(env, kind="folder", folder="fixtures/benign/greeter")
    assert "Passed (listed)" in client.get("/listings").text


def test_pages_use_no_banned_words(env):
    client, app, fk, out, fetched = env
    job, page = scan(env, kind="folder", folder="fixtures/benign/greeter")
    for w in ("safe", "secure", "approved"):
        assert not re.search(rf"\b{w}\b", text(page).lower())


def test_the_default_runner_of_the_app_is_the_full_flow(monkeypatch, tmp_path):
    from web import app as webapp
    calls = []

    def fake_make_runner(**kw):
        calls.append(kw)
        return lambda *a, **k: ("OUT", {"gate": "Passed"}, "", {"listing_id": "x" * 16, "state": "passed"})

    monkeypatch.setattr(listing_runner, "make_runner", fake_make_runner)
    out = webapp.default_runner("src", "", str(tmp_path), lambda *a: None, "label")
    assert out[3]["state"] == "passed" and calls
    app = create_app(repo_root=REPO, out_root=tmp_path / "o")
    assert app.state.jobs._runner is webapp.default_runner
