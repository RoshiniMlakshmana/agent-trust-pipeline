"""P3-4d: validation caches each target/corpus scan by (content identity of the tree -- its
repo commit for a clean checkout --, rule hash, semgrep version), so re-validation only scans what
changed. Only evaluated results are cached; "not evaluated" is never stored, so it can never turn
into a pass on the next run. Fixture and variant runs are cheap and always run (they also give
the semgrep version that is part of the key).
"""
import json
from pathlib import Path

import pytest

from intel import rule_validation as rv
from tests.test_rule_validation import (_check, _status, fake_semgrep, make_semgrep_draft, validate,
                                        world)  # noqa: F401

ITEM_NAMES = {"greeter", "bad1", "t1", "repoA"}


def item_calls(calls):
    return sorted(Path(c["target"]).name for c in calls if Path(c["target"]).name in ITEM_NAMES
                  or Path(c["target"]).parent.name in ("benign", "malicious", "target", "corpus"))


def scanned_names(calls):
    return sorted(Path(c["target"]).name for c in calls
                  if not Path(c["target"]).name.startswith("atp-draft-fixture-"))


def run(tmp, draft, items, gates, cache, calls, **kw):
    return validate(tmp, draft, items, gates, scan=fake_semgrep(calls, **kw.pop("scan_kw", {})),
                    cache_dir=cache, **kw)


def test_second_run_scans_nothing_but_the_fixtures_and_gives_the_same_result(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    c1, c2 = [], []
    r1 = run(tmp, d, items, gates, cache, c1)
    r2 = run(tmp, d, items, gates, cache, c2)
    assert scanned_names(c1) == sorted(ITEM_NAMES)
    assert scanned_names(c2) == []                              # every item came from the cache
    assert len(c2) == 2                                         # own fixture + variant still run
    assert [(c["id"], c["status"], c["detail"]) for c in r1["checks"]] == \
           [(c["id"], c["status"], c["detail"]) for c in r2["checks"]]
    assert r1["cache"] == {"hits": 0, "scanned": 4} and r2["cache"] == {"hits": 4, "scanned": 0}


def test_only_the_item_whose_files_changed_is_rescanned(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    run(tmp, d, items, gates, cache, [])
    repo = next(p for g, n, p in items if n == "repoA")
    (repo / "ok.sh").write_text("echo changed\n", encoding="utf-8")
    calls = []
    r = run(tmp, d, items, gates, cache, calls)
    assert scanned_names(calls) == ["repoA"] and r["cache"] == {"hits": 3, "scanned": 1}


def test_a_changed_rule_rescans_everything(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    run(tmp, make_semgrep_draft(tmp / "d"), items, gates, cache, [])
    calls = []
    run(tmp, make_semgrep_draft(tmp / "d2", regex=r"pbpaste[^\n]*\|\s*curl\b|gzip"), items, gates, cache, calls)
    assert scanned_names(calls) == sorted(ITEM_NAMES)


def test_a_different_semgrep_version_rescans_everything(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    run(tmp, d, items, gates, cache, [])
    calls = []
    r = run(tmp, d, items, gates, cache, calls, scan_kw={"version": "2.0.0"})
    assert scanned_names(calls) == sorted(ITEM_NAMES) and r["engine"]["semgrep"] == "2.0.0"
    calls = []
    run(tmp, d, items, gates, cache, calls)                    # the old version's entries are still there
    assert scanned_names(calls) == []


def test_not_evaluated_results_are_never_cached(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    r = run(tmp, d, items, gates, cache, [], scan_kw={"fail_on": ("greeter",)})
    assert _status(r, "no_benign_flags") == "not_evaluated" and r["passed"] is False
    calls = []
    r = run(tmp, d, items, gates, cache, calls)
    assert scanned_names(calls) == ["greeter"] and r["passed"] is True      # only the failed one is retried
    assert r["cache"] == {"hits": 3, "scanned": 1}


def test_findings_are_cached_too_so_a_failing_draft_fails_the_same_way(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d", regex=r"^ls")
    r1 = run(tmp, d, items, gates, cache, [])
    r2 = run(tmp, d, items, gates, cache, [])
    assert _status(r1, "no_corpus_flags") == "fail" == _status(r2, "no_corpus_flags")
    assert _check(r1, "no_corpus_flags")["matches"] == _check(r2, "no_corpus_flags")["matches"]


def test_no_cache_dir_means_no_cache(world, tmp_path):
    tmp, items, gates = world
    d = make_semgrep_draft(tmp / "d")
    c1, c2 = [], []
    run(tmp, d, items, gates, None, c1)
    r = run(tmp, d, items, gates, None, c2)
    assert scanned_names(c2) == sorted(ITEM_NAMES) and r["cache"] == {"hits": 0, "scanned": 4}
    assert not (tmp_path / "cache").exists()


def test_a_cache_hit_skips_staging(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    staged = []

    class Stage:
        def __init__(self, path):
            staged.append(Path(path).name)

        def __enter__(self):
            return "vol"

        def __exit__(self, *a):
            return False

    run(tmp, d, items, gates, cache, [], stage=Stage)
    assert sorted(staged) == sorted(ITEM_NAMES)
    staged.clear()
    run(tmp, d, items, gates, cache, [], stage=Stage)
    assert staged == []


def test_cache_entries_hold_findings_only_never_file_contents(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    run(tmp, make_semgrep_draft(tmp / "d", regex=r"^ls"), items, gates, cache, [])
    files = list(cache.glob("*.json"))
    assert len(files) == 4
    text = "\n".join(f.read_text(encoding="utf-8") for f in files)
    assert "echo hi" not in text and "echo ok" not in text
    entry = json.loads(files[0].read_text(encoding="utf-8"))
    assert set(entry) >= {"identity", "rule_sha256", "semgrep", "findings"}


def test_a_corrupt_or_foreign_cache_entry_is_a_miss(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    run(tmp, d, items, gates, cache, [])
    entries = sorted(cache.glob("*.json"))
    entries[0].write_text("{not json", encoding="utf-8")
    other = json.loads(entries[1].read_text(encoding="utf-8"))
    other["rule_sha256"] = "0" * 64                              # right file name, wrong content
    entries[1].write_text(json.dumps(other), encoding="utf-8")
    calls = []
    r = run(tmp, d, items, gates, cache, calls)
    assert len(scanned_names(calls)) == 2 and r["passed"] is True


def test_the_repo_commit_is_recorded_when_known(world, tmp_path):
    tmp, items, gates = world
    repo = next(p for g, n, p in items if n == "repoA")
    (repo / ".atp-commit").write_text("a" * 40 + "\n")
    cache = tmp_path / "cache"
    run(tmp, make_semgrep_draft(tmp / "d"), items, gates, cache, [])
    commits = {json.loads(f.read_text())["commit"] for f in cache.glob("*.json")}
    assert "a" * 40 in commits


def test_behaviour_drafts_do_not_use_the_cache(world, tmp_path):
    from tests.test_rule_validation import make_behaviour_draft
    tmp, items, gates = world
    cache = tmp_path / "cache"
    r = validate(tmp, make_behaviour_draft(tmp / "d"), items, gates, cache_dir=cache,
                 behaviour_fn=lambda g, n, p: {"files": {"read": []}})
    assert r["passed"] is True
    assert not list(cache.glob("*.json"))


def test_report_says_how_many_scans_were_reused(world, tmp_path):
    tmp, items, gates = world
    cache = tmp_path / "cache"
    d = make_semgrep_draft(tmp / "d")
    run(tmp, d, items, gates, cache, [])
    md = rv.render_markdown(run(tmp, d, items, gates, cache, []))
    assert "4 of 4" in md and "cache" in md.lower()


def test_cli_uses_the_cache_under_out_unless_told_not_to(world, monkeypatch, capsys, tmp_path):
    from intel import validate as cli
    tmp, items, gates = world
    drafts = tmp / "drafts"
    make_semgrep_draft(drafts)
    seen = []

    def fake(d, **kw):
        seen.append(kw.get("cache_dir"))
        return validate(tmp, d, items, gates)

    monkeypatch.setattr(rv, "validate_draft", fake)
    cli.main(["draft-clip-exfil", "--drafts", str(drafts), "--out", str(tmp_path / "o")])
    cli.main(["draft-clip-exfil", "--drafts", str(drafts), "--out", str(tmp_path / "o"), "--no-cache"])
    assert Path(seen[0]) == tmp_path / "o" / ".validation_cache" and seen[1] is None
