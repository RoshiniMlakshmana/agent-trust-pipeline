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
