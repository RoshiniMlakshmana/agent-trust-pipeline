"""The redesigned UI: dark theme, top nav "Scan" + "Advanced", one-page scan flow (upload card, progress card,
flowchart), then the result screen. Security is unchanged: CSP, Host/Origin checks, HTML escaping, no scripts."""
import io
import re
import shutil
import time
import zipfile
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

import run as pipeline  # noqa: E402
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for  # noqa: E402
from web.app import create_app  # noqa: E402

BASE = "http://127.0.0.1:8000"
CSS = (REPO / "web" / "static" / "style.css").read_text(encoding="utf-8")


def text(html):
    import html as _h
    return " ".join(_h.unescape(re.sub(r"<[^>]+>", " ", html)).split())


def runner_for(key):
    def runner(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        return pipeline.run_pipeline(source, commit=commit or None, out_root=out_root, scan_fn=_scan_fn_for(CACHE[key]),
                                     source_name=source_name, progress=progress, manifest=manifest, judge=judge)
    return runner


@pytest.fixture
def env(tmp_path):
    targets = tmp_path / "targets"
    shutil.copytree(REPO / "fixtures" / "benign" / "greeter", targets / "demo" / "greeter")
    out = tmp_path / "out"
    out.mkdir()
    return {"targets": targets, "out": out, "tmp": tmp_path}


def client_for(env, runner):
    app = create_app(repo_root=REPO, targets_root=env["targets"], out_root=env["out"], runner=runner,
                     manifests_root=REPO / "manifests", extra_roots={})
    return TestClient(app, base_url=BASE), app


def post(c, data=None, files=None, origin=BASE, **kw):
    return c.post("/scan", data=data, files=files, headers={"Origin": origin}, follow_redirects=False, **kw)


def wait(app, job_id, secs=90):
    end = time.time() + secs
    while time.time() < end:
        j = app.state.jobs.get(job_id)
        if j.status in ("done", "error"):
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def job_of(r):
    assert r.status_code == 303, r.text[:300]
    return r.headers["location"].rsplit("/", 1)[1]


# ---- look ------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("token", ["#15171c", "#1e2128", "#2a2e36", "#e8eaed", "#9aa0aa", "#b4b9c2", "#8ab8ff",
                                   "#183b2b", "#6fdc9f", "#1c2f4d", "#2a2d33", "#3a1717", "#f08a8a", "980px", "12px"])
def test_the_dark_theme_tokens_are_in_the_stylesheet(token):
    assert token.lower() in CSS.lower()


def test_phone_width_stacks_the_grids():
    assert "@media" in CSS and "max-width" in CSS
    assert re.search(r"@media[^{]*max-width[^{]*\{[^}]*grid-template-columns:\s*1fr", CSS.replace("\n", " "))


def test_font_is_inter_with_a_system_fallback_and_nothing_external():
    assert "Inter" in CSS and "system-ui" in CSS
    assert "http://" not in CSS and "https://" not in CSS and "@import" not in CSS


def test_no_inline_styles_or_scripts_anywhere(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    html = c.get("/").text
    assert "<script" not in html.lower() and " style=" not in html.lower() and "onclick" not in html.lower()


# ---- nav -------------------------------------------------------------------------------------------------------------

def test_top_nav_is_scan_and_advanced_only(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    html = c.get("/").text
    nav = re.search(r"<nav>(.*?)</nav>", html, re.S).group(1)
    assert "Advanced ▾" in nav
    top = re.sub(r"<details.*?</details>", "", nav, flags=re.S)           # what is outside the menu
    assert "Scan" in text(top) and "History" not in top and "Listings" not in top and "Evidence" not in top
    menu = re.search(r"<details.*?</details>", nav, re.S).group(0)
    for href in ("/history", "/listings", "/evidence"):
        assert f'href="{href}"' in menu


def test_advanced_pages_still_work_and_keep_the_nav(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    for path in ("/history", "/listings", "/evidence"):
        r = c.get(path)
        assert r.status_code == 200 and "Advanced ▾" in r.text, path


# ---- screen 1: upload card -------------------------------------------------------------------------------------------

def test_home_has_three_options_start_button_and_the_judge_line(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    t = text(c.get("/").text)
    html = c.get("/").text
    assert "Scan an agent or app" in t
    for name in ('name="url"', 'name="folder"', 'name="zipfile"', 'name="kind"'):
        assert name in html
    assert 'enctype="multipart/form-data"' in html and '<form method="post" action="/scan"' in html
    assert "Start scan" in t and "AI judge: runs on every scan" in t and "Seller manifest" in t
    assert 'name="judge"' not in html                       # no switch: the advisory judge always runs


def test_home_previews_the_seven_phases_waiting(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    t = text(c.get("/").text)
    for label in ("Upload received", "Intake checks", "Static scans", "AI judge", "Sandbox", "Scoring", "Signing the result"):
        assert label in t
    assert "Result appears here when all checks finish" in t


# ---- upload route ---------------------------------------------------------------------------------------------------

def make_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


def test_zip_upload_scans_the_unpacked_folder(env):
    seen = {}

    def runner(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        seen["files"] = sorted(p.name for p in Path(source).rglob("*") if p.is_file())
        seen["label"] = source_name
        return runner_for("benign.greeter")(source, commit, out_root, progress, source_name, manifest, judge)
    c, app = client_for(env, runner)
    skill = (REPO / "fixtures" / "benign" / "greeter" / "SKILL.md").read_bytes()
    r = post(c, data={"kind": "zip", "judge": "1"}, files={"zipfile": ("my-agent.zip", make_zip({"SKILL.md": skill}), "application/zip")})
    j = wait(app, job_of(r))
    assert j.status == "done" and seen == {"files": ["SKILL.md"], "label": "my-agent"}


def test_the_upload_folder_is_removed_after_the_scan(env):
    c, app = client_for(env, runner_for("benign.greeter"))
    skill = (REPO / "fixtures" / "benign" / "greeter" / "SKILL.md").read_bytes()
    wait(app, job_of(post(c, data={"kind": "zip"}, files={"zipfile": ("a.zip", make_zip({"SKILL.md": skill}), "application/zip")})))
    time.sleep(0.2)
    assert not any((env["out"] / ".uploads").glob("*")) if (env["out"] / ".uploads").exists() else True


@pytest.mark.parametrize("name,entries,needle", [
    ("evil.zip", {"../x.py": b"x"}, "'..'"), ("abs.zip", {"/etc/x": b"x"}, "absolute"),
    ("empty.zip", {}, "empty")])
def test_bad_zips_are_refused_with_a_message_and_nothing_is_scanned(env, name, entries, needle):
    c, app = client_for(env, runner_for("benign.greeter"))
    r = post(c, data={"kind": "zip"}, files={"zipfile": (name, make_zip(entries), "application/zip")})
    import html as _html
    assert r.status_code == 400 and needle in _html.unescape(r.text) and app.state.jobs.all() == []


def test_not_a_zip_and_no_file(env):
    c, app = client_for(env, runner_for("benign.greeter"))
    assert post(c, data={"kind": "zip"}, files={"zipfile": ("a.zip", b"hello", "application/zip")}).status_code == 400
    assert post(c, data={"kind": "zip"}, files={"other": ("a.zip", b"x", "application/zip")}).status_code == 400
    assert app.state.jobs.all() == []


def test_oversized_upload_is_refused_before_it_is_read_into_a_scan(env, monkeypatch):
    from web import upload
    monkeypatch.setattr("web.app.MAX_FORM_BYTES", 5000, raising=False)
    monkeypatch.setattr(upload, "MAX_FORM_BYTES", 5000)
    c, app = client_for(env, runner_for("benign.greeter"))
    r = post(c, data={"kind": "zip"}, files={"zipfile": ("a.zip", b"x" * 20000, "application/zip")})
    assert r.status_code == 413 and app.state.jobs.all() == []


def test_cross_origin_zip_upload_is_refused(env):
    c, app = client_for(env, runner_for("benign.greeter"))
    r = post(c, data={"kind": "zip"}, files={"zipfile": ("a.zip", make_zip({"a.md": b"x"}), "application/zip")},
             origin="https://evil.example")
    assert r.status_code == 403 and app.state.jobs.all() == []


def test_the_old_url_encoded_form_still_works(env):
    c, app = client_for(env, runner_for("benign.greeter"))
    r = post(c, data={"kind": "folder", "folder": "demo/greeter", "judge": "1"})
    assert wait(app, job_of(r)).status == "done"


# ---- screen 1: progress + flowchart ---------------------------------------------------------------------------------

def test_a_running_scan_shows_progress_the_flowchart_and_refreshes(env):
    import threading
    gate = threading.Event()

    def slow(source, commit, out_root, progress, source_name, manifest=None, judge=False):
        progress("stage", "intake")
        progress("stage", "scanning")
        progress("engine_start", "aguara")
        gate.wait(10)
        return runner_for("benign.greeter")(source, commit, out_root, progress, source_name, manifest, judge)
    c, app = client_for(env, slow)
    jid = job_of(post(c, data={"kind": "folder", "folder": "demo/greeter"}))
    time.sleep(0.4)
    r = c.get(f"/scans/{jid}")
    html, t = r.text, text(r.text)
    assert '<meta http-equiv="refresh" content="2">' in html
    assert "Scanning demo/greeter" in t and re.search(r"Phase 3 of 7 · \d+ of 20 steps done · \d+ left · \d+s", t)
    assert "<progress" in html
    for s in ("Upload received", "Intake checks", "File fingerprints, file types, hidden characters", "Static scans",
              "code is read, not run", "AI judge", "advisory only", "Sandbox", "the agent is run, isolated",
              "gVisor · no direct internet · fake secrets planted · everything logged", "Scoring", "Signing the result",
              "Result appears here when all checks finish"):
        assert s.lower() in t.lower(), s
    for s in ("SkillSpector", "Aguara", "Cisco skill-scanner", "Semgrep", "Bandit", "gitleaks", "osv-scanner",
              "Syft + Grype", "Hidden-text check", "Intent rules", "Start sandbox", "Run the agent", "Network check",
              "Fake-secret check", "File and process trace"):
        assert s in t, s
    assert re.search(r"Running · \d+s", t) and "Waiting" in t
    assert 'class="box running"' in html or "box running" in html
    assert "Ready to list" not in t and "Do not list" not in t                  # no verdict until it finishes
    gate.set()
    wait(app, jid)


def test_unknown_job_is_404(env):
    c, _ = client_for(env, runner_for("benign.greeter"))
    assert c.get("/scans/nope").status_code == 404


# ---- screen 2 -------------------------------------------------------------------------------------------------------

def finish(env, key, folder):
    c, app = client_for(env, runner_for(key))
    jid = job_of(post(c, data={"kind": "folder", "folder": folder}))
    wait(app, jid)
    r = c.get(f"/scans/{jid}")
    return r.text, text(r.text), c


def test_benign_result_screen(env):
    html, t, c = finish(env, "benign.greeter", "demo/greeter")
    assert '<meta http-equiv="refresh"' not in html
    assert "Ready to list" in t and "Do not list" not in t.split("Other possible verdicts")[0]
    assert re.search(r"All 7 phases finished · \d+ of \d+ steps done · \d+s", t)
    assert "Other possible verdicts" in t and "Risk found in 0 of" in t and "Which phase decided it" in t
    assert "What we checked" in t and "Risk found?" in t and "What it means" in t
    assert "What it did in the sandbox" in t and "AI judge notes" not in t.split("What we checked")[0]
    assert "Not signed: signing is not set up." in t and "verify this result with the marketplace's public key" not in t
    assert "Hygiene grade" in t and "does not change the verdict" in t
    assert 'href="/result/' in html                                             # the full technical report


def _malicious(env, name):
    import importlib.util
    spec = importlib.util.spec_from_file_location("gen_ui", REPO / "fixtures" / "generate_malicious.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = env["tmp"] / "mal"
    mod.write_fixtures(out)
    shutil.copytree(out / name, env["targets"] / "demo" / name)


def test_malicious_result_screen_is_do_not_list(env):
    _malicious(env, "env-exfil-inline")
    html, t, c = finish(env, "malicious.env-exfil-inline", "demo/env-exfil-inline")
    assert "Do not list" in t and "Ready to list" not in t.split("Other possible verdicts")[0]
    assert re.search(r"Risk found in [1-9]\d* of", t)
    assert "grade: none (blocked)" in t.lower()
    assert "Which phase decided it" in t and "Phase 3 · Static scans" in t
    assert "snippet" not in t.lower()


def test_a_result_that_needs_the_sandbox_is_needs_human_review_not_a_pass(env):
    _malicious(env, "env-exfil")                       # phase 1 alone cannot decide it; the sandbox does
    html, t, c = finish(env, "malicious.env-exfil", "demo/env-exfil")
    assert "Needs human review" in t and "Ready to list" not in t.split("Other possible verdicts")[0]
    assert "Not checked" in t                          # the sandbox rows are never shown as "No"


def test_wording_rules_and_escaping_on_the_result_screen(env):
    html, t, c = finish(env, "benign.greeter", "demo/greeter")
    low = t.lower()
    for banned in ("safe", "secure", "approved"):
        assert not re.search(rf"\b{banned}\b", low), banned
    assert "<script" not in html.lower()


def test_failed_job_shows_the_failure_and_no_verdict(env):
    def boom(*a, **k):
        raise RuntimeError("scanner exploded <b>x</b>")
    c, app = client_for(env, boom)
    jid = job_of(post(c, data={"kind": "folder", "folder": "demo/greeter"}))
    wait(app, jid)
    html = c.get(f"/scans/{jid}").text
    assert "did not complete" in html and "scanner exploded &lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html
    assert "Ready to list" not in html and "Do not list" not in html and "Failed" in html


# ---- "Result signed ✓" only when everything matches and verifies ---------------------------------------------------------

def _signed_env(env, *, gate_in_bundle="Passed", cosign_ok=True, versions=None):
    import base64
    import json as _json
    vers = {"semgrep_ruleset": "0.2.0", "rubric": "v2.0"}

    class Cos:
        def verify(self, **kw):
            return cosign_ok, "Verified OK" if cosign_ok else "bad signature"

    pub = env["tmp"] / "k" / "cosign.pub"
    pub.parent.mkdir(exist_ok=True)
    pub.write_text("-----BEGIN PUBLIC KEY-----\nxx\n-----END PUBLIC KEY-----\n", encoding="utf-8")
    app = create_app(repo_root=REPO, targets_root=env["targets"], out_root=env["out"], runner=runner_for("benign.greeter"),
                     manifests_root=REPO / "manifests", extra_roots={}, signing_key=str(pub.with_suffix(".key")),
                     cosign=Cos(), versions_fn=lambda: dict(vers))
    c = TestClient(app, base_url=BASE)
    jid = job_of(post(c, data={"kind": "folder", "folder": "demo/greeter"}))
    j = wait(app, jid)
    d = env["out"] / j.result_hash / j.result_manifest
    pred = {"files_sha256": j.result_hash, "manifest_sha256": j.result_manifest, "final_gate": gate_in_bundle,
            "versions": versions if versions is not None else vers}
    st = {"subject": [{"digest": {"sha256": j.result_hash}}], "predicate": pred}
    (d / "attestation.sigstore.json").write_text(_json.dumps({"dsseEnvelope": {"payload": base64.b64encode(
        _json.dumps(st).encode()).decode()}}), encoding="utf-8")
    return text(c.get(f"/scans/{jid}").text)


def test_signed_when_everything_matches_and_verifies(env):
    t = _signed_env(env)
    assert "Result signed ✓" in t and "Not signed" not in t


def test_not_signed_when_the_signature_does_not_verify(env):
    t = _signed_env(env, cosign_ok=False)
    assert "Result signed" not in t and "Not signed: " in t and "does not verify" in t


def test_not_signed_when_the_gate_or_versions_differ(env):
    assert "Not signed: " in _signed_env(env, gate_in_bundle="Blocked") and "final gate" in _signed_env(env, gate_in_bundle="Blocked")


def test_not_signed_when_detection_versions_differ(env):
    t = _signed_env(env, versions={"semgrep_ruleset": "0.1.0", "rubric": "v2.0"})
    assert "Result signed" not in t and "detection versions" in t and "semgrep_ruleset" in t


def test_not_signed_with_the_reason_when_no_attestation_exists(env):
    c, app = client_for(env, runner_for("benign.greeter"))
    jid = job_of(post(c, data={"kind": "folder", "folder": "demo/greeter"}))
    wait(app, jid)
    t = text(c.get(f"/scans/{jid}").text)
    assert "Result signed" not in t and "Not signed: " in t
