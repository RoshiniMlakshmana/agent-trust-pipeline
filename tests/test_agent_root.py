"""Auto-detecting the agent inside a downloaded repository, the folder choice, files used from outside the chosen
folder, and rejected paths. Fakes stand in for docker and the clone (tests/test_listing_flow.Fakes)."""
import html as _html
import json
import re
import time
from pathlib import Path

import pytest

from intake import agent_root
from intake.agent_root import AgentPathError, NeedsChoice, find_candidates, outside_references, resolve_subpath

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from tests.test_listing_flow import SCORE_PASSED, Fakes  # noqa: E402
from web import listing_runner, validate  # noqa: E402
from web.app import create_app  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
SKILL_MD = "---\nname: demo\n---\n# demo\n"
NPM_MCP = json.dumps({"name": "x", "dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"}})
PY_MCP = '[project]\nname = "x"\ndependencies = ["mcp>=1.0", "httpx"]\n'


def write(root: Path, files):
    for rel, text in files.items():
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
    return root


# ---- detection -----------------------------------------------------------------------------------------------------

def test_a_skill_md_an_mcp_package_json_and_an_mcp_pyproject_are_markers(tmp_path):
    write(tmp_path / "a", {"SKILL.md": SKILL_MD})
    write(tmp_path / "b", {"package.json": NPM_MCP})
    write(tmp_path / "c", {"pyproject.toml": PY_MCP})
    write(tmp_path / "plain", {"package.json": '{"name": "x", "dependencies": {"left-pad": "1"}}', "README.md": "x"})
    write(tmp_path / "plain2", {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["requests"]\n'})
    assert find_candidates(tmp_path) == ["a", "b", "c"]


def test_a_seller_manifest_file_is_a_marker(tmp_path):
    m = (REPO / "manifests" / "benign" / "greeter.json").read_text(encoding="utf-8")
    write(tmp_path / "m", {"atp-manifest.json": m})
    write(tmp_path / "junk", {"manifest.json": '{"name": "not a seller manifest"}'})
    assert find_candidates(tmp_path) == ["m"]


def test_when_the_root_is_an_agent_it_is_the_only_candidate(tmp_path):
    write(tmp_path, {"SKILL.md": SKILL_MD, "examples/other/SKILL.md": SKILL_MD})
    assert find_candidates(tmp_path) == [""]


def test_only_the_outermost_agent_folders_are_listed(tmp_path):
    write(tmp_path, {"one/SKILL.md": SKILL_MD, "one/inner/SKILL.md": SKILL_MD, "two/package.json": NPM_MCP})
    assert find_candidates(tmp_path) == ["one", "two"]


def test_no_markers_means_no_candidates(tmp_path):
    write(tmp_path, {"README.md": "x", "src/app.py": "print(1)\n", "node_modules/p/SKILL.md": SKILL_MD})
    assert find_candidates(tmp_path) == []


# ---- paths ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["..", "a/../b", "/etc", "\\x", "C:\\x", "a//b", "a/\x00b"])
def test_resolve_subpath_refuses_dotdot_absolute_and_odd_paths(tmp_path, bad):
    (tmp_path / "a").mkdir()
    with pytest.raises(AgentPathError):
        resolve_subpath(tmp_path, bad)


def test_resolve_subpath_refuses_a_missing_folder_and_accepts_an_existing_one(tmp_path):
    (tmp_path / "a" / "b").mkdir(parents=True)
    assert resolve_subpath(tmp_path, "a/b") == (tmp_path / "a" / "b").resolve()
    with pytest.raises(AgentPathError, match="not found"):
        resolve_subpath(tmp_path, "a/nope")


@pytest.mark.parametrize("url,expected", [
    ("https://github.com/o/r", ("https://github.com/o/r.git", "", "")),
    ("https://github.com/o/r/tree/main", ("https://github.com/o/r.git", "main", "")),
    ("https://github.com/o/r/tree/main/src/agent", ("https://github.com/o/r.git", "main", "src/agent")),
    ("https://github.com/o/r/tree/v1.2/src/agent/", ("https://github.com/o/r.git", "v1.2", "src/agent")),
])
def test_github_links_with_a_folder_are_parsed(url, expected):
    assert validate.parse_github_link(url) == expected


@pytest.mark.parametrize("url", [
    "https://github.com/o/r/tree/main/../x", "https://github.com/o/r/tree/main/a/..", "https://github.com/o/r/tree/main/%2e%2e/x",
    "https://github.com/o/r/tree/main//x", "https://github.com/o/r/tree/main/C:/x", "https://github.com/o/r/tree/-x/y",
    "https://github.com/o/r/blob/main/x.py", "http://github.com/o/r/tree/main/x", "https://evil.example/o/r/tree/main/x",
    "https://github.com/o/r/tree/main/a\\b"])
def test_bad_links_and_paths_are_refused(url):
    with pytest.raises(validate.ValidationError):
        validate.parse_github_link(url)


# ---- code outside the chosen folder ---------------------------------------------------------------------------------

def test_imports_that_leave_the_chosen_folder_are_reported(tmp_path):
    write(tmp_path, {"shared/util.py": "x = 1\n", "shared/__init__.py": "", "web/lib.js": "module.exports = 1\n",
                     "agent/SKILL.md": SKILL_MD,
                     "agent/a.py": "from ..shared import util\n",
                     "agent/b.js": "const l = require('../web/lib')\n",
                     "agent/package.json": '{"dependencies": {"x": "file:../web"}}'})
    got = outside_references(tmp_path, "agent")
    assert "shared" in got and "web/lib.js" in got and "web" in got


def test_inside_references_and_unresolvable_ones_are_not_reported(tmp_path):
    write(tmp_path, {"agent/SKILL.md": SKILL_MD, "agent/lib/u.py": "x=1\n", "agent/a.py": "from .lib import u\nfrom . import lib\n",
                     "agent/b.js": "const l = require('./lib/u')\nconst z = require('../nothing-here')\n"})
    assert outside_references(tmp_path, "agent") == []
    assert outside_references(tmp_path, "") == []


# ---- the runner: one, several, none, outside code ----------------------------------------------------------------

def make_env(tmp_path, repo_files, score=None):
    fk = Fakes(tmp_path, **({"score": score} if score else {}))
    seen = {}

    def fetch(source, commit, work_root, ref=None):
        seen["ref"] = ref
        return write(tmp_path / "cloned", repo_files)

    runner = listing_runner.make_runner(run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox, fetch_fn=fetch)
    app = create_app(repo_root=REPO, targets_root=tmp_path / "targets", out_root=tmp_path / "out", runner=runner,
                     extra_roots={})
    (tmp_path / "targets").mkdir(exist_ok=True)
    return TestClient(app, base_url=BASE), app, fk, tmp_path / "out", seen


def post(client, path="/scan", **form):
    return client.post(path, data=form, headers={"Origin": BASE}, follow_redirects=False)


def job_id(r):
    return r.headers["location"].rsplit("/", 1)[1]


def wait(app, jid, states=("done", "error", "choose")):
    end = time.time() + 30
    while time.time() < end:
        j = app.state.jobs.get(jid)
        if j.status in states:
            return j
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def text(h):
    return _html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", h)))


def test_exactly_one_agent_folder_is_scanned_without_asking_and_only_that_folder(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"README.md": "x", "tools/helper/SKILL.md": SKILL_MD, "tools/helper/run.py": "print(1)\n"})
    seen = []
    orig = fk.run_pipeline

    def spy(source, **kw):
        seen.append(sorted(p.relative_to(source).as_posix() for p in Path(source).rglob("*") if p.is_file()))
        return orig(source, **kw)
    fk.run_pipeline = spy
    app.state.jobs._runner = listing_runner.make_runner(run_pipeline=spy, sandbox_fn=fk.sandbox,
                                                       fetch_fn=lambda s, c_, w, ref=None: write(tmp_path / "cloned2", {
                                                           "README.md": "x", "tools/helper/SKILL.md": SKILL_MD,
                                                           "tools/helper/run.py": "print(1)\n"}))
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r")))
    assert j.status == "done", j.error
    assert seen and "SKILL.md" in seen[0] and "run.py" in seen[0] and "README.md" not in seen[0]


def test_several_agent_folders_ask_which_one_and_only_then(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"one/SKILL.md": SKILL_MD, "two/package.json": NPM_MCP})
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r")))
    assert j.status == "choose" and j.candidates == ["one", "two"]
    page = text(c.get(f"/scans/{j.id}").text)
    assert "Choose what to scan" in page and "one" in page and "two" in page
    assert "Ready to list" not in page and "Do not list" not in page
    # a folder that was not listed is refused
    assert post(c, f"/scans/{j.id}/choose", folder="three").status_code == 400
    assert post(c, f"/scans/{j.id}/choose", folder="../x").status_code == 400
    r = post(c, f"/scans/{j.id}/choose", folder="two")
    assert r.status_code == 303
    j2 = wait(app, job_id(r))
    assert j2.status == "done", j2.error and j2.subpath == "two"
    assert j2.subpath == "two"


def test_no_agent_markers_scans_the_whole_repository(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"README.md": "x", "src/app.py": "print(1)\n"})
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r")))
    assert j.status == "done", j.error


def test_a_link_to_a_subfolder_scans_that_folder_even_when_others_exist(tmp_path):
    c, app, fk, out, seen = make_env(tmp_path, {"one/SKILL.md": SKILL_MD, "two/SKILL.md": SKILL_MD})
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r/tree/dev/two")))
    assert j.status == "done", j.error
    assert j.subpath == "two" and j.ref == "dev" and seen["ref"] == "dev" and j.label == "o/r/two"


def test_code_used_from_outside_the_chosen_folder_needs_human_review(tmp_path):
    files = {"shared/util.py": "x = 1\n", "shared/__init__.py": "", "agent/SKILL.md": SKILL_MD,
             "agent/a.py": "from ..shared import util\n"}
    c, app, fk, out, _ = make_env(tmp_path, files)
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r/tree/main/agent")))
    assert j.status == "done", j.error
    assert j.gate == "NotRated"
    page = text(c.get(f"/scans/{j.id}").text)
    head = page.split("Other possible verdicts")[0]
    assert "Needs human review" in head and "Ready to list" not in head
    assert "uses code from elsewhere in the repository" in page


def test_a_folder_that_uses_nothing_outside_still_passes(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"agent/SKILL.md": SKILL_MD, "agent/a.py": "x = 1\n", "other/b.py": "y = 2\n"})
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r/tree/main/agent")))
    assert j.status == "done" and j.gate == "Passed", j.error


def test_a_blocked_result_is_not_softened_by_the_outside_check(tmp_path):
    from tests.test_listing_flow import SCORE_BLOCKED
    files = {"shared/util.py": "x = 1\n", "agent/SKILL.md": SKILL_MD, "agent/a.py": "from ..shared import util\n"}
    c, app, fk, out, _ = make_env(tmp_path, files, score=SCORE_BLOCKED)
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r/tree/main/agent")))
    assert j.gate == "Blocked"


# ---- rejected paths: plain error, nothing rated, History entry --------------------------------------------------------------

def test_dotdot_in_a_link_is_rejected_with_a_plain_error_and_a_history_entry(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"SKILL.md": SKILL_MD})
    r = post(c, kind="git", url="https://github.com/o/r/tree/main/../secret")
    assert r.status_code == 400 and "'..' is not allowed" in _html.unescape(r.text)
    assert not app.state.jobs.all()                                   # nothing was queued, so nothing was rated
    h = text(c.get("/history").text)
    assert "o/r/tree/main/../secret" in h and "Step 1" in h and "not allowed" in h
    assert "o/r/tree/main/../secret" in (out / "scan-failures.log").read_text(encoding="utf-8")


# Was intermittent (2026-12-03): the job showed "error" before its History record was written. Fixed in the app
# (web/jobs.py writes the record first; tests/test_failure_record_order.py); 0 failures in 20 runs alone after the fix.
def test_a_missing_folder_fails_step_1_nothing_rated_and_is_in_history(tmp_path):
    c, app, fk, out, _ = make_env(tmp_path, {"agent/SKILL.md": SKILL_MD})
    j = wait(app, job_id(post(c, kind="git", url="https://github.com/o/r/tree/main/nope")))
    assert j.status == "error" and "AgentPathError" in j.error
    page = text(c.get(f"/scans/{j.id}").text)
    assert "That folder was not found in the repository" in page and "Failed: couldn't download repo" in page
    assert "Ready to list" not in page
    assert "o/r/nope" in text(c.get("/history").text)


# ---- the main page ---------------------------------------------------------------------------------------------------

def test_main_page_offers_link_and_zip_and_keeps_the_folder_pick_under_advanced(tmp_path):
    c, *_ = make_env(tmp_path, {"SKILL.md": SKILL_MD})
    h = c.get("/").text
    main, adv = h.split('<details class="advanced"', 1)
    assert "Paste a GitHub link" in main and "Upload a .zip" in main
    assert "Pick a folder" not in h and "Developer: scan a saved test sample" in adv and 'name="folder"' in adv
    assert 'name="folder"' not in main
