"""Lock-file coverage: prove osv-scanner and Grype read the lock files, and that a lock
file a tool did not read is "not evaluated" for that tool, never "no findings".

Goldens in tests/golden/deps/vulndep/ are the real outputs of the three tools on
fixtures/benign-vulndep (uv.lock pins PyYAML 5.3.1 -> CVE-2020-14343; package-lock.json
pins lodash 4.17.15 -> CVE-2020-8203).
"""
import json
import shutil
from pathlib import Path

from scanners.deps import run as deps_run
from scanners.runner import ToolRun

REPO = Path(__file__).resolve().parent.parent
GOLD = REPO / "tests" / "golden" / "deps" / "vulndep"
FIXTURE = REPO / "fixtures" / "benign-vulndep"
DB = json.dumps({"built": "2026-11-13T15:40:34Z", "schemaVersion": "v6.1.10", "valid": True})
EMPTY_OSV = json.dumps({"results": []})
EMPTY_GRYPE = json.dumps({"matches": []})
EMPTY_SYFT = json.dumps({"artifacts": []})


def _scan_fn(osv, grype, syft):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        a = argv
        if a[:2] == ["osv-scanner", "--version"]:
            return ToolRun(0, "2.7.1", "")
        if a[0] == "osv-scanner":
            return ToolRun(1, osv, "")
        if a[:2] == ["grype", "version"]:
            return ToolRun(0, "0.121.3", "")
        if a[:3] == ["grype", "db", "status"]:
            return ToolRun(0, DB, "")
        if a[0] == "grype":
            return ToolRun(1, grype, "")
        if a[:2] == ["syft", "version"]:
            return ToolRun(0, "1.57.1", "")
        if a[0] == "syft":
            return ToolRun(0, syft, "")
        raise AssertionError(a)
    return scan_fn


def _gold():
    return tuple((GOLD / n).read_text(encoding="utf-8") for n in ("osv.json", "grype.json", "syft.json"))


def _cves(result, engine, file):
    return {t for f in result.findings if f["engine"] == engine and f["file"] == file
            for t in f["taxonomy"] if t.startswith("CVE-")}


def _lock_gaps(result):
    return [(e["engine"], e.get("file")) for e in result.not_evaluated if e.get("check") == "lockfile_coverage"]


def test_osv_and_grype_each_report_the_cve_in_both_lock_files():
    result = deps_run(FIXTURE, scan_fn=_scan_fn(*_gold()))
    for engine in ("osv-scanner", "grype"):
        assert "CVE-2020-14343" in _cves(result, engine, "uv.lock"), engine
        assert "CVE-2020-8203" in _cves(result, engine, "package-lock.json"), engine
    assert _lock_gaps(result) == []


def test_a_lock_file_no_tool_read_is_not_evaluated_never_no_findings(tmp_path):
    shutil.copy(FIXTURE / "uv.lock", tmp_path / "uv.lock")
    shutil.copy(FIXTURE / "package-lock.json", tmp_path / "package-lock.json")
    result = deps_run(tmp_path, scan_fn=_scan_fn(EMPTY_OSV, EMPTY_GRYPE, EMPTY_SYFT))
    assert result.findings == []
    assert sorted(_lock_gaps(result)) == sorted(
        [(e, f) for e in ("osv-scanner", "grype") for f in ("uv.lock", "package-lock.json")])


def test_only_the_unread_lock_file_is_reported(tmp_path):
    shutil.copy(FIXTURE / "uv.lock", tmp_path / "uv.lock")
    shutil.copy(FIXTURE / "package-lock.json", tmp_path / "package-lock.json")
    osv, grype, syft = _gold()
    syft_d = json.loads(syft)
    syft_d["artifacts"] = [a for a in syft_d["artifacts"]
                           if not any(l.get("path") == "/package-lock.json" for l in a.get("locations", []))]
    osv_d = json.loads(osv)
    osv_d["results"] = [r for r in osv_d["results"] if not r["source"]["path"].endswith("package-lock.json")]
    grype_d = json.loads(grype)
    grype_d["matches"] = [m for m in grype_d["matches"]
                          if not any(l.get("path") == "/target/package-lock.json" or l.get("path") == "/package-lock.json"
                                     for l in m["artifact"].get("locations", []))]
    result = deps_run(tmp_path, scan_fn=_scan_fn(json.dumps(osv_d), json.dumps(grype_d), json.dumps(syft_d)))
    assert sorted(_lock_gaps(result)) == [("grype", "package-lock.json"), ("osv-scanner", "package-lock.json")]


def test_a_tool_that_failed_outright_is_not_double_reported(tmp_path):
    shutil.copy(FIXTURE / "uv.lock", tmp_path / "uv.lock")
    result = deps_run(tmp_path, scan_fn=_scan_fn("not json", EMPTY_GRYPE, _gold()[2]))
    assert any(e["engine"] == "osv-scanner" and e.get("check") != "lockfile_coverage" for e in result.not_evaluated)
    assert ("osv-scanner", "uv.lock") not in _lock_gaps(result)


def test_no_lock_files_means_no_lock_entries(tmp_path):
    (tmp_path / "a.py").write_text("print(1)\n", encoding="utf-8")
    result = deps_run(tmp_path, scan_fn=_scan_fn(EMPTY_OSV, EMPTY_GRYPE, EMPTY_SYFT))
    assert _lock_gaps(result) == []
