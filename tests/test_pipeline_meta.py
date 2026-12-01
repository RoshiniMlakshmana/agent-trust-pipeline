"""run.py additions for the web UI: meta.json and progress events (no scanner/scoring change).

meta.json records what the result page needs that the other outputs do not hold: tool
versions, the Grype DB build date, scan date, source name, semgrep ruleset and file roles.
progress(event, value) reports stages and each engine starting/finishing.
"""
import json

import run as pipeline
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for

GREETER = REPO / "fixtures" / "benign" / "greeter"
GROUPS = ["gitleaks", "semgrep_bandit", "skillspector", "aguara", "cisco", "deps", "avscan"]


def _run(tmp_path, **kw):
    return pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"),
                                 scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
                                 scanned_at="2026-11-16 12:00 UTC", source_name="greeter", **kw)


def test_meta_json_written(tmp_path):
    out_dir, score, _ = _run(tmp_path)
    meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
    assert meta["source_name"] == "greeter"
    assert meta["scanned_at"] == "2026-11-16 12:00 UTC"
    assert meta["versions"]["aguara"] == "0.28.0"
    assert meta["grype_db"]["built"] == "2026-11-13T15:40:34Z"
    assert meta["semgrep_ruleset"].startswith("atp-semgrep-rules")
    assert meta["rubric_version"] == score["rubric_version"]
    assert isinstance(meta["roles"], dict) and "SKILL.md" in meta["roles"]


def test_progress_reports_stages_and_every_engine(tmp_path):
    events = []
    _run(tmp_path, progress=lambda ev, val: events.append((ev, val)))
    stages = [v for e, v in events if e == "stage"]
    assert stages == ["intake", "scanning", "scoring", "report", "done"]
    started = [v for e, v in events if e == "engine_start"]
    done = [v for e, v in events if e == "engine_done"]
    assert sorted(started) == sorted(GROUPS) and sorted(done) == sorted(GROUPS)
    for g in GROUPS:                                # each engine starts before it finishes
        assert events.index(("engine_start", g)) < events.index(("engine_done", g))


def test_progress_callback_errors_do_not_break_the_scan(tmp_path):
    def broken(ev, val):
        raise RuntimeError("ui went away")
    out_dir, score, _ = _run(tmp_path, progress=broken)
    assert score["gate"] == "Passed"
