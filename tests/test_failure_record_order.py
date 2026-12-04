"""A failed scan is never shown as failed without its audit record.

The worker must write the History / out/scan-failures.log entry BEFORE it sets the job's status to "error":
anyone polling the job (the UI, a test) who sees "error" can then always find the failure in History.
(Before this fix, test_agent_root.py::test_a_missing_folder_fails_step_1... failed intermittently: the job was
already "error" while /history did not yet list it.)
"""
import time

from web import failures, jobs


def _wait(q, jid, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        j = q.get(jid)
        if j.status in ("done", "error", "choose"):
            return j
        time.sleep(0.01)
    raise AssertionError("job did not finish")


def test_the_failure_is_recorded_before_the_job_shows_error(tmp_path, monkeypatch):
    seen = {}
    real = failures.record

    def spy(out_root, job, phase, label, number):
        seen["status_at_record"] = job.status
        seen["error_at_record"] = job.error
        time.sleep(0.2)                         # widen the window: a poller must not see "error" before this returns
        return real(out_root, job, phase, label, number)

    monkeypatch.setattr(jobs.failures, "record", spy)

    def runner(*a, **k):
        raise RuntimeError("boom")

    q = jobs.ScanJobs(runner, tmp_path)
    jid = q.submit(source="x", commit="", label="o/r/nope")
    j = _wait(q, jid)
    assert j.status == "error" and "boom" in j.error
    assert seen["status_at_record"] != "error"          # recorded while still running
    assert "boom" in seen["error_at_record"]             # the record carries the error text
    assert any(r.get("target") == "o/r/nope" for r in failures.read(tmp_path))


def test_whenever_a_poller_sees_error_the_history_entry_already_exists(tmp_path, monkeypatch):
    real = failures.record

    def slow(*a, **k):
        time.sleep(0.2)
        return real(*a, **k)

    monkeypatch.setattr(jobs.failures, "record", slow)
    q = jobs.ScanJobs(lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")), tmp_path)
    jid = q.submit(source="x", commit="", label="o/r/gone")
    while q.get(jid).status != "error":
        time.sleep(0.005)
    assert any(r.get("target") == "o/r/gone" for r in failures.read(tmp_path))
