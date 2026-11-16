"""Tests for scanners.scan_cache and the parallel runner."""
import threading
import time

from scanners import scan_cache
from run import _run_parallel


# ---------------------------------------------------------------------------
# cache key + store/load
# ---------------------------------------------------------------------------

def test_cache_key_deterministic():
    a = scan_cache.cache_key("h", "gitleaks", {"gitleaks": "8.30.1"})
    b = scan_cache.cache_key("h", "gitleaks", {"gitleaks": "8.30.1"})
    assert a == b


def test_cache_key_changes_when_version_changes():
    a = scan_cache.cache_key("h", "gitleaks", {"gitleaks": "8.30.1"})
    b = scan_cache.cache_key("h", "gitleaks", {"gitleaks": "8.31.0"})
    assert a != b


def test_cache_key_changes_when_ruleset_changes():
    a = scan_cache.cache_key("h", "semgrep_bandit", {"semgrep": "1.185.0", "ruleset": "0.2.0"})
    b = scan_cache.cache_key("h", "semgrep_bandit", {"semgrep": "1.185.0", "ruleset": "0.3.0"})
    assert a != b


def test_cache_key_changes_when_hash_changes():
    a = scan_cache.cache_key("h1", "aguara", {"aguara": "0.28.0"})
    b = scan_cache.cache_key("h2", "aguara", {"aguara": "0.28.0"})
    assert a != b


def test_store_load_roundtrip(tmp_path):
    key = scan_cache.cache_key("h", "e", {"v": "1"})
    result = {"findings": [{"engine": "e"}], "not_evaluated": [], "summary": {"x": 1}}
    scan_cache.store(tmp_path, key, result)
    assert scan_cache.load(tmp_path, key) == result


def test_load_miss_returns_none(tmp_path):
    assert scan_cache.load(tmp_path, "nope") is None


# ---------------------------------------------------------------------------
# parallel runner: order preserved, concurrency capped
# ---------------------------------------------------------------------------

def test_run_parallel_preserves_order():
    assert _run_parallel([lambda i=i: i * 10 for i in range(6)], max_workers=4) == [0, 10, 20, 30, 40, 50]


def test_run_parallel_caps_concurrency():
    lock = threading.Lock()
    state = {"cur": 0, "max": 0}

    def work():
        with lock:
            state["cur"] += 1
            state["max"] = max(state["max"], state["cur"])
        time.sleep(0.05)
        with lock:
            state["cur"] -= 1
        return 1

    _run_parallel([work for _ in range(12)], max_workers=4)
    assert state["max"] <= 4
    assert state["max"] >= 2    # genuinely ran in parallel


# ---------------------------------------------------------------------------
# failed scans are never cached
# ---------------------------------------------------------------------------

OK = {"findings": [], "not_evaluated": [], "summary": {}}
PARTIAL = {"findings": [], "summary": {},
           "not_evaluated": [{"engine": "skillspector", "check": "dependency_check", "reason": "offline"}]}
PER_FILE = {"findings": [], "summary": {},
            "not_evaluated": [{"engine": "semgrep", "file": "a.py", "reason": "unparsable"}]}
TIMEOUT = {"findings": [], "summary": {},
           "not_evaluated": [{"engine": "semgrep", "reason": "scan not completed: timeout after 300.0s"}]}
PROBE = {"findings": [], "summary": {},
         "not_evaluated": [{"engine": "grype", "reason": "version probe timeout: timeout after 300.0s"}]}


def test_successful_results_are_cacheable():
    assert scan_cache.is_cacheable(OK)
    assert scan_cache.is_cacheable(PARTIAL)      # partial check inside a scan that ran
    assert scan_cache.is_cacheable(PER_FILE)     # one file, engine still ran


def test_failed_results_are_not_cacheable():
    assert not scan_cache.is_cacheable(TIMEOUT)
    assert not scan_cache.is_cacheable(PROBE)


def test_store_refuses_a_failed_result(tmp_path):
    for i, bad in enumerate((TIMEOUT, PROBE)):
        key = f"k{i}"
        assert scan_cache.store(tmp_path, key, bad) is False
        assert not (tmp_path / f"{key}.json").exists()
    assert scan_cache.store(tmp_path, "ok", OK) is True


def test_load_ignores_a_failed_entry_written_before_the_fix(tmp_path):
    import json
    (tmp_path / "old.json").write_text(json.dumps(TIMEOUT), encoding="utf-8")
    assert scan_cache.load(tmp_path, "old") is None


def test_purge_failed_removes_only_failures(tmp_path):
    import json
    for name, res in {"ok": OK, "partial": PARTIAL, "t": TIMEOUT, "p": PROBE}.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(res), encoding="utf-8")
    (tmp_path / "junk.json").write_text("{not json", encoding="utf-8")
    removed = scan_cache.purge_failed(tmp_path)
    assert sorted(removed) == ["junk", "p", "t"]
    assert sorted(p.stem for p in tmp_path.glob("*.json")) == ["ok", "partial"]
