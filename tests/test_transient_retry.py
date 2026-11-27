"""A TRANSIENT failure of a scan step (a file copy refused with "Operation not permitted", a scanner that timed out or
printed nothing) is retried ONCE before the scan is marked incomplete. Real findings and parse errors are never retried.
Every retry is logged in the scan result (meta.json "retries"). Two failures in a row stay incomplete (NotRated, rule 4)."""
import errno
import json
from pathlib import Path

import pytest

import run as pipeline
from intake import fetch
from scanners import runner
from scanners.runner import ScanResult, ToolRun, ToolTimeout, not_evaluated
from tests.test_pipeline_cache import CACHE, REPO, _counting_scan_fn, _is_scan


def _eperm():
    return PermissionError(errno.EPERM, "Operation not permitted")


# ---- 1) file copy ---------------------------------------------------------------------------------------------------------

def make_tree(tmp_path):
    src = tmp_path / "src"
    (src / "scripts").mkdir(parents=True)
    (src / "SKILL.md").write_text("# s\n", encoding="utf-8")
    return src


def flaky_copy(monkeypatch, failures, exc=_eperm):
    calls = {"n": 0}
    real = fetch._copy_file

    def copy(s, d):
        if s.name == "SKILL.md":
            calls["n"] += 1
            if calls["n"] <= failures:
                raise exc()
        real(s, d)
    monkeypatch.setattr(fetch, "_copy_file", copy)
    monkeypatch.setattr(fetch, "_RETRY_PAUSE", 0)
    return calls


def test_a_transient_copy_failure_then_success_copies_the_file_and_logs_one_retry(tmp_path, monkeypatch):
    src = make_tree(tmp_path)
    calls = flaky_copy(monkeypatch, 1)
    retries = []
    failures = fetch.copy_local(src, tmp_path / "dst", retries=retries)
    assert failures == [] and (tmp_path / "dst" / "SKILL.md").is_file() and calls["n"] == 2
    assert len(retries) == 1 and retries[0]["step"] == "copy" and retries[0]["path"] == "SKILL.md"
    assert retries[0]["outcome"] == "recovered" and "Operation not permitted" in retries[0]["error"]


def test_two_transient_copy_failures_are_still_reported_unreadable(tmp_path, monkeypatch):
    src = make_tree(tmp_path)
    calls = flaky_copy(monkeypatch, 2)
    retries = []
    failures = fetch.copy_local(src, tmp_path / "dst", retries=retries)
    assert [f["path"] for f in failures] == ["SKILL.md"] and failures[0]["kind"] == "unreadable"
    assert calls["n"] == 2                                   # exactly one retry, never more
    assert retries[0]["outcome"] == "failed"


@pytest.mark.parametrize("exc", [lambda: OSError(errno.ENAMETOOLONG, "File name too long"),
                                 lambda: FileNotFoundError(errno.ENOENT, "No such file"),
                                 lambda: OSError(errno.EIO, "Input/output error")])
def test_a_non_transient_copy_error_is_not_retried(tmp_path, monkeypatch, exc):
    src = make_tree(tmp_path)
    calls = flaky_copy(monkeypatch, 5, exc)
    retries = []
    failures = fetch.copy_local(src, tmp_path / "dst", retries=retries)
    assert failures and calls["n"] == 1 and retries == []


def test_a_file_blocked_by_an_antivirus_is_not_retried(tmp_path, monkeypatch):
    def virus():
        e = OSError(errno.EINVAL, "Operation did not complete successfully because the file contains a virus")
        e.winerror = fetch.WINERROR_VIRUS
        return e
    src = make_tree(tmp_path)
    calls = flaky_copy(monkeypatch, 5, virus)
    retries = []
    failures = fetch.copy_local(src, tmp_path / "dst", retries=retries)
    assert failures[0]["kind"] == "blocked" and calls["n"] == 1 and retries == []


# ---- 2) the retry helper for a scanner step ------------------------------------------------------------------------------

def failed(reason):
    return ScanResult([], [not_evaluated("gitleaks", reason)])


def test_what_is_transient():
    assert runner.is_transient(failed("no output from gitleaks (expected a JSON report, at least \"[]\")"))
    assert runner.is_transient(failed("scan not completed: gitleaks timed out after 120s"))
    assert not runner.is_transient(failed("unparsable JSON output: Expecting value"))
    assert not runner.is_transient(failed("unexpected JSON output (not a list)"))
    assert not runner.is_transient(ScanResult([{"rule_id": "x"}], [not_evaluated("gitleaks", "no output from x")]))
    assert not runner.is_transient(ScanResult([], []))


def test_retry_once_then_success_returns_the_good_result_and_logs():
    seq = [failed("no output from gitleaks"), ScanResult([{"rule_id": "ok"}], [])]
    log = []
    r = runner.run_with_retry(lambda: seq.pop(0), "gitleaks", log, pause=0)
    assert r.findings and not r.not_evaluated and seq == []
    assert log == [{"step": "scan", "engine": "gitleaks", "reason": log[0]["reason"], "outcome": "recovered"}]
    assert "no output" in log[0]["reason"]


def test_two_failures_return_the_second_failure_and_log_it():
    seq = [failed("no output from gitleaks"), failed("scan not completed: timed out"), failed("never reached")]
    log = []
    r = runner.run_with_retry(lambda: seq.pop(0), "gitleaks", log, pause=0)
    assert r.not_evaluated and len(seq) == 1 and log[0]["outcome"] == "failed"


def test_a_parse_error_or_real_findings_are_not_retried():
    for res in (failed("unparsable JSON output: x"), ScanResult([{"rule_id": "a"}], [])):
        calls, log = [], []
        runner.run_with_retry(lambda: (calls.append(1), res)[1], "gitleaks", log, pause=0)
        assert calls == [1] and log == []


# ---- 3) the whole pipeline ---------------------------------------------------------------------------------------------------

def flaky_scan_fn(entry, failing_calls):
    """gitleaks prints nothing on its first `failing_calls` scan calls, then behaves."""
    base = _counting_scan_fn(entry, [])
    n = {"gitleaks": 0}

    def scan_fn(argv, target_dir, timeout, **kw):
        if _is_scan(argv) and argv[0] == "gitleaks":
            n["gitleaks"] += 1
            if n["gitleaks"] <= failing_calls:
                return ToolRun(0, "", "")
        return base(argv, target_dir, timeout, **kw)
    scan_fn.count = n
    return scan_fn


def run_greeter(tmp_path, failing_calls):
    entry = CACHE["benign.greeter"]
    fn = flaky_scan_fn(entry, failing_calls)
    out_dir, score, _ = pipeline.run_pipeline(str(REPO / "fixtures" / "benign" / "greeter"), out_root=str(tmp_path / "o"),
                                              scan_fn=fn, cache_dir=str(tmp_path / "c"), source_name="greeter")
    return Path(out_dir), score, fn


def test_pipeline_one_transient_scanner_failure_is_retried_and_the_scan_completes(tmp_path):
    out_dir, score, fn = run_greeter(tmp_path, 1)
    assert fn.count["gitleaks"] == 2
    assert score["gate"] == "Passed" and "incomplete_scan" not in score["gate_reason"]["rules"]
    meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
    assert [(r["engine"], r["outcome"]) for r in meta["retries"]] == [("gitleaks", "recovered")]


def test_pipeline_two_transient_failures_stay_incomplete_and_not_rated(tmp_path):
    out_dir, score, fn = run_greeter(tmp_path, 2)
    assert fn.count["gitleaks"] == 2                           # one retry only
    assert score["gate"] == "NotRated" and "incomplete_scan" in score["gate_reason"]["rules"]
    meta = json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))
    assert [(r["engine"], r["outcome"]) for r in meta["retries"]] == [("gitleaks", "failed")]


def test_pipeline_without_a_failure_logs_no_retry(tmp_path):
    out_dir, score, fn = run_greeter(tmp_path, 0)
    assert fn.count["gitleaks"] == 1 and json.loads((out_dir / "meta.json").read_text(encoding="utf-8"))["retries"] == []
