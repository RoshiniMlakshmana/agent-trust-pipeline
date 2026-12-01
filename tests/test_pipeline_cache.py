"""End-to-end-ish test of scanner-output caching in run_pipeline (injected scan_fn)."""
import json
from pathlib import Path

import pytest
from scanners.runner import ToolRun
import run as pipeline

REPO = Path(__file__).resolve().parent.parent
CACHE = json.loads((REPO / "tests" / "golden" / "pipeline" / "scan_cache.json").read_text(encoding="utf-8"))

_SCAN_ARGV0 = {"gitleaks", "semgrep", "bandit", "skillspector", "aguara",
               "skill-scanner", "osv-scanner", "syft", "grype", "atp-avscan"}


def _is_scan(argv):
    # a real scan call (not a version/db-status probe)
    if argv[0] == "grype" and argv[1:3] == ["db", "status"]:
        return False
    if len(argv) >= 2 and argv[1] in ("version", "--version"):
        return False
    return argv[0] in _SCAN_ARGV0


def _counting_scan_fn(cache_entry, calls, versions=None):
    versions = versions or {"gitleaks": "8.30.1", "semgrep": "1.185.0", "bandit": "bandit 1.9.4",
                            "skillspector": "SkillSpector v2.13.4", "aguara": "aguara 0.28.0",
                            "cisco": "skill-scanner 2.3.2", "osv": "osv-scanner 2.7.1",
                            "syft": "Version: 1.57.1", "grype": "Version: 0.121.3"}
    db = json.dumps({"built": "2026-11-13T15:40:34Z", "schemaVersion": "v6.1.10", "valid": True})

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None, volume=None):
        if _is_scan(argv):
            calls.append(argv[0])
        a = argv
        if a[0] == "gitleaks":
            return ToolRun(0, versions["gitleaks"] if a[1] == "version" else cache_entry["gitleaks"], "")
        if a[0] == "semgrep":
            return ToolRun(0, versions["semgrep"] if a[1] == "--version" else cache_entry["semgrep"], "")
        if a[0] == "bandit":
            return ToolRun(0, versions["bandit"] if a[1] == "--version" else cache_entry["bandit"], "")
        if a[0] == "skillspector":
            return ToolRun(0, versions["skillspector"] if a[1] == "--version" else cache_entry["skillspector"], "")
        if a[0] == "aguara":
            return ToolRun(0, versions["aguara"] if a[1] == "version" else cache_entry["aguara"], "")
        if a[0] == "skill-scanner":
            return ToolRun(0, versions["cisco"] if a[1] == "--version" else cache_entry["cisco"], "")
        if a[0] == "osv-scanner":
            return ToolRun(0, versions["osv"] if a[1] == "--version" else cache_entry["osv"], "")
        if a[0] == "syft":
            return ToolRun(0, versions["syft"] if a[1] == "version" else cache_entry["syft"], "")
        if a[0] == "grype":
            if a[1:3] == ["db", "status"]:
                return ToolRun(0, db, "")
            return ToolRun(0, versions["grype"] if a[1] == "version" else cache_entry["grype"], "")
        if a[0] == "atp-avscan":      # real clean output of the rebuilt image (tests/golden/avscan/clean_scan.json)
            return ToolRun(0, (Path(__file__).parent / "golden" / "avscan" / "clean_scan.json").read_text(encoding="utf-8"), "")
        raise AssertionError(argv)
    return scan_fn


def test_cache_reuse_second_run_skips_scans(tmp_path):
    src = REPO / "fixtures" / "benign" / "greeter"
    entry = CACHE["benign.greeter"]
    cache_dir = tmp_path / "cache"

    calls1 = []
    _, s1, _ = pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o1"),
                                     scan_fn=_counting_scan_fn(entry, calls1),
                                     cache_dir=str(cache_dir), source_name="greeter")
    assert len(calls1) > 0                       # first run scanned

    calls2 = []
    _, s2, _ = pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o2"),
                                     scan_fn=_counting_scan_fn(entry, calls2),
                                     cache_dir=str(cache_dir), source_name="greeter")
    assert calls2 == []                          # second run: all cache hits, no scans
    assert s1["gate"] == s2["gate"]
    assert s1["composite_grade"] == s2["composite_grade"]


def test_cache_invalidated_when_a_version_changes(tmp_path, image_meta):
    src = REPO / "fixtures" / "benign" / "greeter"
    entry = CACHE["benign.greeter"]
    cache_dir = tmp_path / "cache"

    calls1 = []
    pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o1"),
                          scan_fn=_counting_scan_fn(entry, calls1),
                          cache_dir=str(cache_dir), source_name="greeter")

    # bump gitleaks' version in the image metadata -> its cache key changes -> only
    # gitleaks re-scans
    from scanners import runner
    image_meta["tools"]["gitleaks"] = "9.9.9"
    runner._IMAGE_META.clear()
    calls2 = []
    pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o2"),
                          scan_fn=_counting_scan_fn(entry, calls2),
                          cache_dir=str(cache_dir), source_name="greeter")
    assert "gitleaks" in calls2                  # gitleaks re-ran (version changed)
    assert "skillspector" not in calls2          # others still cached
    assert "aguara" not in calls2


def test_failed_scan_is_not_cached_and_reruns(tmp_path):
    """A timed-out engine must not be replayed from the cache on the next run."""
    from scanners.runner import ToolTimeout
    src = REPO / "fixtures" / "benign" / "greeter"
    entry = CACHE["benign.greeter"]
    cache_dir = tmp_path / "cache"

    good = _counting_scan_fn(entry, [])

    def aguara_times_out(argv, *a, **kw):
        if argv[0] == "aguara" and argv[1] == "scan":
            raise ToolTimeout("timeout after 300.0s")
        return good(argv, *a, **kw)

    _, s1, _ = pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o1"),
                                     scan_fn=aguara_times_out, cache_dir=str(cache_dir),
                                     source_name="greeter")
    assert s1["gate"] == "NotRated"              # v1.6: incomplete scan
    assert all("timeout" not in p.read_text(encoding="utf-8") for p in cache_dir.glob("*.json"))

    calls2 = []
    _, s2, _ = pipeline.run_pipeline(str(src), out_root=str(tmp_path / "o2"),
                                     scan_fn=_counting_scan_fn(entry, calls2),
                                     cache_dir=str(cache_dir), source_name="greeter")
    assert calls2 == ["aguara"]                  # only the failed engine re-ran
    assert s2["gate"] == "Passed"
