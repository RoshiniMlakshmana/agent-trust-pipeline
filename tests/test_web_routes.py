"""Routes of the local web UI (web/app.py).

The app is built with a temporary targets/ dir and out/ root, and a runner that calls the
real run.run_pipeline with the e2e test's fake scan_fn (real cached scanner outputs), so
intake, adapters, scoring and outputs run for real -- no docker. Checks: pages render,
input validation, one scan at a time with progress, result page content and wording,
HTML escaping of scanner output, history, evidence, and the localhost-only guards.
"""
import json
import re
import shutil
import threading
import time

import pytest
from fastapi.testclient import TestClient

import run as pipeline
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for
from web.app import create_app

BASE = "http://127.0.0.1:8000"
BANNED = ("safe", "secure", "approved")


def _scan_runner(source, commit, out_root, progress, source_name, manifest=None, judge=False):
    return pipeline.run_pipeline(source, commit=commit or None, out_root=out_root,
                                 scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
                                 source_name=source_name, progress=progress, manifest=manifest,
                                 judge=judge)


@pytest.fixture
def env(tmp_path):
    targets = tmp_path / "targets"
    shutil.copytree(REPO / "fixtures" / "benign" / "greeter", targets / "demo" / "greeter")
    out = tmp_path / "out"
    out.mkdir()
    manifests = tmp_path / "manifests"
    (manifests / "benign").mkdir(parents=True)
    shutil.copy(REPO / "manifests" / "benign" / "greeter.json", manifests / "benign" / "greeter.json")
    e = {"targets": targets, "out": out, "manifests": manifests, "_apps": []}
    yield e
    for app in e["_apps"]:                       # a scan job started by the test must not outlive it (it would run unpatched code)
        deadline = time.time() + 30
        while time.time() < deadline and any(j.status not in ("done", "error") for j in app.state.jobs.all()):
            time.sleep(0.05)


def _client(env, runner=_scan_runner):
    app = create_app(repo_root=REPO, targets_root=env["targets"], out_root=env["out"],
                     manifests_root=env["manifests"], runner=runner)
    env.setdefault("_apps", []).append(app)
    return TestClient(app, base_url=BASE), app


def _post_scan(client, data, origin=BASE):
    headers = {"Origin": origin} if origin else {}
    return client.post("/scan", data=data, headers=headers, follow_redirects=False)


def _wait(app, job_id, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        j = app.state.jobs.get(job_id)
        if j.status in ("done", "error"):
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def _no_banned_words(html):
    low = re.sub(r"<[^>]+>", " ", html).lower()
    for w in BANNED:
        assert w not in low, f"page uses banned word {w!r}"


# ---------------------------------------------------------------------------
# home + static + headers
# ---------------------------------------------------------------------------

def test_home_has_form_and_target_folders(env):
    c, _ = _client(env)
    r = c.get("/")
    assert r.status_code == 200
    assert '<form method="post" action="/scan"' in r.text
    assert 'name="url"' in r.text and 'name="commit"' in r.text and 'name="folder"' in r.text
    assert "demo/greeter" in r.text
    _no_banned_words(r.text)


def test_no_external_resources_and_strict_headers(env):
    c, _ = _client(env)
    for path in ("/", "/history", "/evidence"):
        r = c.get(path)
        assert "<script" not in r.text.lower()
        assert not re.search(r'(src|href)="(https?:)?//', r.text)     # nothing from a CDN
        csp = r.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "script-src 'none'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"
    css = c.get("/static/style.css")
    assert css.status_code == 200 and "text/css" in css.headers["content-type"]


def test_untrusted_host_header_rejected(env):
    c, _ = _client(env)
    assert c.get("/", headers={"Host": "evil.example"}).status_code == 400


def test_cross_origin_post_rejected(env):
    c, app = _client(env)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}, origin="https://evil.example")
    assert r.status_code == 403
    assert app.state.jobs.all() == []


def test_server_defaults_to_loopback():
    from web.__main__ import build_parser
    assert build_parser().parse_args([]).host == "127.0.0.1"
    sh = (REPO / "scripts" / "start_ui.sh").read_text(encoding="utf-8")
    assert "-p 127.0.0.1:" in sh                    # published on the host's loopback only


# ---------------------------------------------------------------------------
# scan submission + validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("data", [
    {"kind": "git", "url": "http://github.com/a/b"},
    {"kind": "git", "url": "https://gitlab.com/a/b"},
    {"kind": "git", "url": "https://github.com/a/b", "commit": "main"},
    {"kind": "folder", "folder": "../../etc"},
    {"kind": "folder", "folder": "nope"},
    {"kind": "other"},
])
def test_invalid_input_rejected_no_job(env, data):
    c, app = _client(env)
    r = _post_scan(c, data)
    assert r.status_code == 400
    assert app.state.jobs.all() == []


def test_rejection_message_is_escaped(env):
    c, _ = _client(env)
    r = _post_scan(c, {"kind": "git", "url": "https://github.com/<script>alert(1)</script>"})
    assert r.status_code == 400
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_git_url_is_passed_normalised_with_commit(env):
    seen = {}

    def fake(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        seen.update(source=source, commit=commit, name=source_name, manifest=manifest)
        raise RuntimeError("stop")
    c, app = _client(env, runner=fake)
    r = _post_scan(c, {"kind": "git", "url": "https://github.com/anthropics/skills",
                       "commit": "1780C5E5A552FD4D1C9D6A7B0CAB26B0C2BEF064"})
    assert r.status_code == 303
    _wait(app, r.headers["location"].rsplit("/", 1)[1])
    assert seen == {"source": "https://github.com/anthropics/skills.git",
                    "commit": "1780c5e5a552fd4d1c9d6a7b0cab26b0c2bef064",
                    "name": "anthropics/skills", "manifest": None}


# ---------------------------------------------------------------------------
# seller manifest (P2-1)
# ---------------------------------------------------------------------------

def test_home_offers_manifests_and_none(env):
    c, _ = _client(env)
    t = c.get("/").text
    assert 'name="manifest"' in t
    assert '<option value="">(none)</option>' in t
    assert '<option value="benign/greeter.json">benign/greeter.json</option>' in t


def test_listed_manifest_is_passed_to_the_runner(env):
    seen = {}

    def fake(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        seen["manifest"] = manifest
        raise RuntimeError("stop")
    c, app = _client(env, runner=fake)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", "manifest": "benign/greeter.json"})
    assert r.status_code == 303
    _wait(app, r.headers["location"].rsplit("/", 1)[1])
    assert seen["manifest"] == str((env["manifests"] / "benign" / "greeter.json").resolve())


def test_no_manifest_chosen_passes_none(env):
    seen = {}

    def fake(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        seen["manifest"] = manifest
        raise RuntimeError("stop")
    c, app = _client(env, runner=fake)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", "manifest": ""})
    _wait(app, r.headers["location"].rsplit("/", 1)[1])
    assert seen["manifest"] is None


@pytest.mark.parametrize("bad", ["nope.json", "../manifests/benign/greeter.json",
                                 "benign/../benign/greeter.json", "/etc/passwd", "benign"])
def test_unlisted_manifest_rejected_no_job(env, bad):
    c, app = _client(env)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", "manifest": bad})
    assert r.status_code == 400
    assert app.state.jobs.all() == []


def test_result_page_shows_manifest_and_disclosure_reason(env):
    c, app = _client(env)
    j = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", "manifest": "benign/greeter.json"})
    job = _wait(app, j.headers["location"].rsplit("/", 1)[1])
    assert job.status == "done", job.error
    t = c.get(f"/result/{job.result_key}").text
    assert "Seller manifest" in t and "greeter 1.0.0 (skill)" in t
    assert "disclosure" in t and "behaviour" in t
    _no_banned_words(t)


def test_result_page_without_manifest_says_no_manifest(env):
    out_dir, _ = _scan_greeter(env)
    t = _client(env)[0].get(f"/result/{_key(out_dir)}").text
    assert "no manifest" in t


def test_folder_scan_runs_and_links_to_result(env):
    c, app = _client(env)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"})
    assert r.status_code == 303
    job_id = r.headers["location"].rsplit("/", 1)[1]
    j = _wait(app, job_id)
    assert j.status == "done" and re.fullmatch(r"[0-9a-f]{64}/no-manifest", j.result_key)
    page = c.get(f"/scans/{job_id}").text
    assert f'href="/result/{j.result_key}"' in page
    assert "Ready to list" in page


def test_runner_error_is_shown_escaped(env):
    def boom(*a, **kw):
        raise RuntimeError("<b>docker</b> not reachable")
    c, app = _client(env, runner=boom)
    job_id = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}).headers["location"].rsplit("/", 1)[1]
    assert _wait(app, job_id).status == "error"
    page = c.get(f"/scans/{job_id}").text
    assert "&lt;b&gt;docker&lt;/b&gt; not reachable" in page


# ---------------------------------------------------------------------------
# progress + one scan at a time
# ---------------------------------------------------------------------------

def test_progress_shows_running_engine_and_one_at_a_time(env):
    release = threading.Event()
    entered = threading.Event()

    def slow(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        progress("stage", "scanning")
        progress("engine_start", "aguara")
        entered.set()
        release.wait(10)
        progress("engine_done", "aguara")
        return _scan_runner(source, commit, out_root, progress, source_name)

    c, app = _client(env, runner=slow)
    j1 = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}).headers["location"].rsplit("/", 1)[1]
    j2 = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}).headers["location"].rsplit("/", 1)[1]
    assert entered.wait(10)
    page = c.get(f"/scans/{j1}").text
    assert '<meta http-equiv="refresh"' in page            # auto-refresh while running
    assert "Aguara" in page and "Running" in page and "steps done" in page
    assert app.state.jobs.get(j1).status == "running"
    assert app.state.jobs.get(j2).status == "queued"       # one scan at a time
    assert "queued" in c.get(f"/scans/{j2}").text.lower()
    release.set()
    _wait(app, j1)
    _wait(app, j2)
    assert '<meta http-equiv="refresh"' not in c.get(f"/scans/{j1}").text


def test_unknown_job_is_404(env):
    c, _ = _client(env)
    assert c.get("/scans/nope").status_code == 404


# ---------------------------------------------------------------------------
# result page
# ---------------------------------------------------------------------------

def _key(out_dir):
    """Result URL key: <files-hash>/<manifest-hash | no-manifest>."""
    return f"{out_dir.parent.name}/{out_dir.name}"


def _scan_greeter(env):
    out_dir, score, _ = _scan_runner(str(env["targets"] / "demo" / "greeter"), None,
                                     str(env["out"]), None, "greeter")
    return out_dir, score


def test_result_page_content(env):
    out_dir, score = _scan_greeter(env)
    h = out_dir.parent.name
    assert out_dir.name == "no-manifest"
    c, _ = _client(env)
    r = c.get(f"/result/{_key(out_dir)}")
    assert r.status_code == 200
    t = r.text
    assert '<p class="gate gate-passed">Passed</p>' in t
    assert "rated on artifact_security (30% of the rubric)" in t       # grade WITH coverage
    for section in ("Sub-scores", "Findings", "Scanners disagreed", "Not evaluated",
                    "Not applicable", "Tools"):
        assert f"<h2>{section}</h2>" in t
    assert "0.28.0" in t                                   # aguara version
    assert "2026-11-13T15:40:34Z" in t                     # Grype DB date
    assert h in t                                          # hash
    meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["scanned_at"] in t                         # scan date
    assert (f"No blocking issues found by tools gitleaks, semgrep, bandit, skillspector, "
            f"aguara, cisco-skill-scanner, clamav, yara on hash {h} "
            f"at date {meta['scanned_at']}.") in t
    _no_banned_words(t)


def _write_fake_scan(env, gate, findings, triggers=(), rules=()):
    h = ("b" if gate == "Blocked" else "c") * 64
    d = env["out"] / h / "no-manifest"
    d.mkdir(parents=True)
    intake = {"overall_sha256": h, "source": {"kind": "local", "location": "x", "commit": None},
              "files": [{"path": "main.py", "sha256": "d" * 64, "size_bytes": 1}], "rejected_files": []}
    score = {"gate": gate, "composite_grade": None, "rubric_version": "v1.6",
             "subscores": {k: "NotRated" for k in ("artifact_security", "provenance",
                                                   "maintenance", "behaviour", "disclosure")},
             "not_evaluated": [{"engine": "skillspector", "check": "dependency_check", "reason": "offline"}],
             "not_applicable": ["cisco-skill-scanner"],
             "gate_reason": {"rules": list(rules), "triggers": list(triggers)}}
    (d / "intake.json").write_text(json.dumps(intake), encoding="utf-8")
    (d / "score.json").write_text(json.dumps(score), encoding="utf-8")
    (d / "findings.json").write_text(json.dumps(findings), encoding="utf-8")
    return f"{h}/no-manifest"


def test_result_page_escapes_scanner_output(env):
    evil = {"engine": "aguara", "engine_version": "0.28.0", "rule_id": "<i>R</i>",
            "file": "<img src=x onerror=alert(1)>.py", "line": 1, "severity": "critical",
            "message": "<script>alert(1)</script>", "taxonomy": []}
    h = _write_fake_scan(env, "Blocked", [evil], rules=["critical_finding"],
                         triggers=["critical: aguara <i>R</i> @ <img src=x onerror=alert(1)>.py"])
    c, _ = _client(env)
    t = c.get(f"/result/{h}").text
    assert "<img src=x" not in t and "<script>alert" not in t and "<i>R</i>" not in t
    assert "&lt;img src=x onerror=alert(1)&gt;.py" in t
    assert '<p class="gate gate-blocked">Blocked</p>' in t
    assert "No blocking issues found" not in t


def test_result_page_notrated_shows_reason(env):
    h = _write_fake_scan(env, "NotRated", [], rules=["incomplete_scan"],
                         triggers=["incomplete scan: staging integrity"])
    c, _ = _client(env)
    t = c.get(f"/result/{h}").text
    assert '<p class="gate gate-notrated">NotRated</p>' in t
    assert "incomplete scan: staging integrity" in t
    assert "No grade" in t
    assert "unknown" in t                       # no meta.json: versions shown as unknown
    _no_banned_words(t)


@pytest.mark.parametrize("bad", ["nope", "../../etc/passwd", "A" * 64, "a" * 63, "a" * 64,
                                 "a" * 64 + "/no-manifest", "c" * 64 + "/..", "c" * 64 + "/nope",
                                 "c" * 64 + "/" + "A" * 64, "nope/no-manifest"])
def test_result_bad_or_unknown_hash_is_404(env, bad):
    _write_fake_scan(env, "NotRated", [], rules=["incomplete_scan"], triggers=["x"])
    c, _ = _client(env)
    assert c.get(f"/result/{bad}").status_code == 404


# ---------------------------------------------------------------------------
# history + evidence
# ---------------------------------------------------------------------------

def test_history_lists_scans(env):
    out_dir, score = _scan_greeter(env)
    h2 = _write_fake_scan(env, "Blocked", [], rules=["critical_finding"], triggers=["x"])
    (env["out"] / ".work").mkdir()                        # not a scan
    c, _ = _client(env)
    t = c.get("/history").text
    assert f'href="/result/{_key(out_dir)}"' in t and f'href="/result/{h2}"' in t
    assert "<th>files hash</th>" in t and "<th>manifest hash</th>" in t
    assert out_dir.parent.name[:12] in t and "no-manifest" in t
    assert "greeter" in t and "Passed" in t and "Blocked" in t
    assert ">A<" in t or ">B<" in t or ">C<" in t or ">D<" in t or ">F<" in t   # grade column
    _no_banned_words(t)


def test_history_shows_both_hashes_for_two_manifests(env):
    c, app = _client(env)
    keys = []
    for m in ("", "benign/greeter.json"):
        j = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", "manifest": m})
        job = _wait(app, j.headers["location"].rsplit("/", 1)[1])
        assert job.status == "done", job.error
        keys.append(job.result_key)
    files0, man0 = keys[0].split("/")
    files1, man1 = keys[1].split("/")
    assert files0 == files1 and man0 == "no-manifest" and re.fullmatch(r"[0-9a-f]{64}", man1)
    t = c.get("/history").text
    assert f'href="/result/{keys[0]}"' in t and f'href="/result/{keys[1]}"' in t
    assert man1[:12] in t
    assert c.get(f"/result/{keys[0]}").status_code == 200
    assert c.get(f"/result/{keys[1]}").status_code == 200
    _no_banned_words(t)


def test_history_empty(env):
    c, _ = _client(env)
    assert "No scans yet" in c.get("/history").text


def test_evidence_renders_detection_matrix(env):
    c, _ = _client(env)
    t = c.get("/evidence").text
    assert "<table>" in t and "<th>fixture</th>" in t
    assert "<td>curl-pipe-sh</td>" in t
    assert "<strong>Blocked</strong>" in t
    assert "each scanner" in t.lower()                    # caption: labels are the scanners' own


def test_markdown_lite_escapes_html():
    from web.markdown_lite import render
    html = render("# T <b>\n\n| a | b |\n|---|---|\n| <script>x</script> | **y** |\n\n- `<i>`\n")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "<h1>T &lt;b&gt;</h1>" in html
    assert "<strong>y</strong>" in html and "<code>&lt;i&gt;</code>" in html


# ---------------------------------------------------------------------------
# AI judge (P2-3): advisory section + opt-in checkbox
# ---------------------------------------------------------------------------

JUDGE_LABEL = "AI judge — advisory (does not affect the score)"


def test_home_has_no_judge_switch_the_judge_always_runs(env):
    t = _client(env)[0].get("/").text
    assert 'name="judge"' not in t and "AI judge: runs on every scan" in t


@pytest.mark.parametrize("form,expected", [({}, True), ({"judge": "1"}, True)])   # the judge always runs
def test_judge_choice_is_passed_to_the_runner(env, form, expected):
    seen = {}

    def fake(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        seen["judge"] = judge
        raise RuntimeError("stop")
    c, app = _client(env, runner=fake)
    r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter", **form})
    _wait(app, r.headers["location"].rsplit("/", 1)[1])
    assert seen["judge"] is expected


def test_result_page_shows_judge_section_escaped(env):
    out_dir, _ = _scan_greeter(env)
    doc = {"advisory": True, "label": JUDGE_LABEL, "prompt_version": "p2-3-v1",
           "prompt_sha256": "e" * 64, "files_hash": out_dir.parent.name, "manifest_key": "no-manifest",
           "findings_shown": [{"id": "F1", "engine": "semgrep", "rule_id": "r", "file": "a.py",
                               "line": 1, "severity": "medium"}],
           "findings_not_shown": 0, "excerpts": [],
           "judges": [{"provider": "nvidia", "model": "nvidia/nemotron-x", "status": "evaluated",
                       "timestamp": "2026-11-17T12:00:00Z", "prompt_sha256": "e" * 64,
                       "attempts": 1, "invalid_attempts": 0, "cached": False,
                       "verdict": {"finding_assessments": [{"finding_id": "F1",
                                                            "assessment": "likely_false_positive",
                                                            "reason": "<script>x</script> it is safe"}],
                                   "manifest_mismatches": [], "missed_issues": [],
                                   "summary": "<b>approved</b>"}}],
           "agreement": None,
           "hypotheses": [{"claim": "contacts_host", "value": "evil.example", "file": "a.py",
                           "line": 1, "sources": ["nvidia"], "status": "unverified",
                           "verify_in": "sandbox (P2-5)"}]}
    (out_dir / "judge.json").write_text(json.dumps(doc), encoding="utf-8")
    t = _client(env)[0].get(f"/result/{_key(out_dir)}").text
    assert f"<h2>{JUDGE_LABEL}</h2>" in t
    assert "nvidia/nemotron-x" in t and "likely_false_positive" in t
    assert "evil.example" in t and "unverified" in t
    assert "<script>x</script>" not in t and "<b>approved</b>" not in t
    _no_banned_words(t)


def test_result_page_without_judge_says_not_run(env):
    out_dir, _ = _scan_greeter(env)
    t = _client(env)[0].get(f"/result/{_key(out_dir)}").text
    assert f"<h2>{JUDGE_LABEL}</h2>" in t
    assert "not run" in t.split(JUDGE_LABEL, 1)[1][:400]


# --- Origin check: same-machine browsers must work, other sites must not --------------------------------------

def test_same_machine_origins_accepted(env):
    for origin in ("http://127.0.0.1:8000", "http://localhost:8000"):
        c, app = _client(env)
        r = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}, origin=origin)
        assert r.status_code != 403, origin


def test_pages_say_which_origin_they_are_so_chrome_sends_it(env):
    """Referrer-Policy no-referrer makes Chrome send 'Origin: null' on a same-origin form POST, which the
    check must (and does) refuse. same-origin keeps the real Origin for our own forms and sends nothing elsewhere."""
    c, _ = _client(env)
    assert c.get("/").headers["referrer-policy"] == "same-origin"


def test_null_origin_refused_unless_browser_says_same_origin(env):
    c, app = _client(env)
    # a sandboxed iframe or data: page on another site also sends Origin: null; Sec-Fetch-Site says cross-site
    for site in ("cross-site", "same-site", "none", None):
        headers = {"Origin": "null"}
        if site:
            headers["Sec-Fetch-Site"] = site
        r = c.post("/scan", data={"kind": "folder", "folder": "demo/greeter"}, headers=headers, follow_redirects=False)
        assert r.status_code == 403, site
    assert app.state.jobs.all() == []
    r = c.post("/scan", data={"kind": "folder", "folder": "demo/greeter"},
               headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"}, follow_redirects=False)
    assert r.status_code != 403


def test_cross_site_fetch_metadata_refused_even_with_a_local_looking_origin(env):
    c, app = _client(env)
    r = c.post("/scan", data={"kind": "folder", "folder": "demo/greeter"},
               headers={"Origin": "http://127.0.0.1:8000", "Sec-Fetch-Site": "cross-site"}, follow_redirects=False)
    assert r.status_code == 403
    assert app.state.jobs.all() == []


def test_lookalike_hosts_refused(env):
    c, _ = _client(env)
    for origin in ("http://127.0.0.1.evil.example", "http://localhost.evil.example:8000", "https://127.0.0.1:8000"):
        assert _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}, origin=origin).status_code == 403, origin


def test_scan_page_intro_describes_the_full_flow(env):
    import re
    c, _ = _client(env)
    text = re.sub(r"<[^>]+>", " ", c.get("/").text)
    text = " ".join(text.split()).lower()
    for phrase in ("static scanners", "gvisor sandbox", "no direct internet", "fake secrets",
                   "all traffic logged", "ai judge is advisory"):
        assert phrase in text, phrase
    for banned in ("safe", "secure", "approved"):
        assert not re.search(rf"\b{banned}\b", text), banned


# ---------------------------------------------------------------------------
# failure reporting: the step that failed, a plain reason, History and the log file
# ---------------------------------------------------------------------------

def _failing(exc, stage=None):
    def run(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        if stage:
            progress("stage", stage)
        raise exc
    return run


def _text(page_html):
    import html as _h
    return _h.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page_html)))


def test_missing_or_private_repo_fails_step_1_with_a_plain_reason_and_a_history_entry(env):
    from intake.fetch import GitFetchError
    err = GitFetchError("git failed: fatal: could not read Username for 'https://github.com': terminal prompts disabled")
    c, app = _client(env, runner=_failing(err, stage="fetching"))
    job_id = _post_scan(c, {"kind": "git", "url": "https://github.com/someone/missing-repo"}).headers["location"].rsplit("/", 1)[1]
    assert _wait(app, job_id).status == "error"
    t = _text(c.get(f"/scans/{job_id}").text)
    assert "Failed: couldn't download repo" in t
    assert "Repository not found or private: check the link." in t
    assert "Not run" in t and "Hidden-text check Failed" not in t
    assert "Ready to list" not in t and "Grade" not in t
    h = _text(c.get("/history").text)
    assert "someone/missing-repo" in h and "Step 1" in h and "Repository not found or private" in h
    log = (env["out"] / "scan-failures.log").read_text(encoding="utf-8")
    assert "someone/missing-repo" in log and '"step": 1' in log


def test_an_intake_error_fails_step_2_and_is_recorded(env):
    c, app = _client(env, runner=_failing(RuntimeError("intake exploded"), stage="intake"))
    job_id = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}).headers["location"].rsplit("/", 1)[1]
    assert _wait(app, job_id).status == "error"
    t = _text(c.get(f"/scans/{job_id}").text)
    assert "Intake checks Failed" in t and "Upload received Done" in t and "Static scans Not run" in t
    h = _text(c.get("/history").text)
    assert "demo/greeter" in h and "Step 2" in h and "Intake checks" in h
    assert '"step": 2' in (env["out"] / "scan-failures.log").read_text(encoding="utf-8")


def test_a_token_in_an_error_is_never_shown_or_logged(env):
    secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0"
    err = RuntimeError(f"git failed: https://user:{secret}@github.com/x/y token={secret} Bearer {secret}")
    c, app = _client(env, runner=_failing(err, stage="fetching"))
    job_id = _post_scan(c, {"kind": "folder", "folder": "demo/greeter"}).headers["location"].rsplit("/", 1)[1]
    _wait(app, job_id)
    for body in (c.get(f"/scans/{job_id}").text, c.get("/history").text,
                 (env["out"] / "scan-failures.log").read_text(encoding="utf-8")):
        assert secret not in body and "user:" not in body
