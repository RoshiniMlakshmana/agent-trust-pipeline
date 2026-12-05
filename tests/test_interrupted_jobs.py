"""A scan interrupted by a UI restart is never lost silently.

Seen 2026-12-05: a scan was running when the UI service was restarted; jobs live in memory, so it left no result, no
History entry and no line in scan-failures.log. Now each running job keeps a small marker file
(<out>/.jobs-running/<id>.json: target and step only, no secrets); a finished job removes it, and on startup every
marker left behind is recorded as failed: "Interrupted by a service restart - please re-scan."
"""
import json
import threading
import time

from web import failures, jobs


def _wait(q, jid, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        if q.get(jid).status in ("done", "error", "choose"):
            return q.get(jid)
        time.sleep(0.01)
    raise AssertionError("job did not finish")


def _markers(out):
    d = out / jobs.RUNNING_DIR
    return sorted(p.name for p in d.glob("*.json")) if d.is_dir() else []


def test_a_running_job_has_a_marker_and_a_finished_job_does_not(tmp_path):
    go = threading.Event()
    seen = {}

    def runner(source, commit, out_root, progress, label, **kw):
        progress("stage", "scanning")
        seen["markers"] = _markers(tmp_path)
        go.wait(5)
        return None, {"gate": "Passed"}

    q = jobs.ScanJobs(runner, tmp_path)
    jid = q.submit(source="x", commit="", label="o/r")
    end = time.time() + 5
    while "markers" not in seen and time.time() < end:
        time.sleep(0.01)
    assert seen["markers"] == [f"{jid}.json"]
    m = json.loads((tmp_path / jobs.RUNNING_DIR / f"{jid}.json").read_text(encoding="utf-8"))
    assert m["label"] == "o/r" and m["id"] == jid
    go.set()
    assert _wait(q, jid).status == "done"
    assert _markers(tmp_path) == []


def test_a_failed_job_removes_its_marker_and_is_recorded_once(tmp_path):
    q = jobs.ScanJobs(lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")), tmp_path)
    jid = q.submit(source="x", commit="", label="o/r/fail")
    assert _wait(q, jid).status == "error"
    assert _markers(tmp_path) == []
    assert [r["target"] for r in failures.read(tmp_path)] == ["o/r/fail"]


def test_a_job_left_running_by_a_restart_is_recorded_as_failed_on_startup(tmp_path):
    d = tmp_path / jobs.RUNNING_DIR
    d.mkdir()
    (d / "abc123.json").write_text(json.dumps({
        "id": "abc123", "label": "modelcontextprotocol/servers/src/everything", "started": time.time() - 600,
        "events": [[time.time() - 590, "stage", "intake"], [time.time() - 500, "stage", "scanning"]]}), encoding="utf-8")
    jobs.ScanJobs(lambda *a, **k: (None, {}), tmp_path)
    rows = failures.read(tmp_path)
    assert len(rows) == 1
    r = rows[0]
    assert r["target"] == "modelcontextprotocol/servers/src/everything" and r["job"] == "abc123"
    assert r["reason"] == "Interrupted by a service restart - please re-scan."
    assert r["step_text"].startswith("Step ") and "interrupted" in r["step_text"].lower()
    assert _markers(tmp_path) == []
    jobs.ScanJobs(lambda *a, **k: (None, {}), tmp_path)            # a second start records nothing new
    assert len(failures.read(tmp_path)) == 1


def test_an_unreadable_marker_is_still_recorded_and_removed(tmp_path):
    d = tmp_path / jobs.RUNNING_DIR
    d.mkdir()
    (d / "zzz.json").write_text("{not json", encoding="utf-8")
    jobs.ScanJobs(lambda *a, **k: (None, {}), tmp_path)
    rows = failures.read(tmp_path)
    assert len(rows) == 1 and rows[0]["reason"] == "Interrupted by a service restart - please re-scan."
    assert _markers(tmp_path) == []


def test_redaction_keeps_a_long_repository_path_but_still_hides_long_tokens():
    assert failures.redact("modelcontextprotocol/servers/src/everything") == "modelcontextprotocol/servers/src/everything"
    assert "[redacted]" in failures.redact("token " + "A" * 48)
    assert "[redacted]" in failures.redact("x/" + "b" * 44 + "/y")
