"""Results are stored as out/<files-hash>/<manifest-hash | "no-manifest">/.

A different manifest for the same files is a different result and never overwrites an
earlier one. The scanner cache stays keyed by the files only (the manifest does not
change what the scanners see), so a rescan with another manifest reuses every scanner.
"""
import json

import run as pipeline
from tests.test_pipeline_cache import CACHE, REPO, _counting_scan_fn

GREETER = REPO / "fixtures" / "benign" / "greeter"
MANIFEST = REPO / "manifests" / "benign" / "greeter.json"


def _run(tmp_path, calls, manifest=None):
    return pipeline.run_pipeline(str(GREETER), out_root=str(tmp_path / "out"),
                                 scan_fn=_counting_scan_fn(CACHE["benign.greeter"], calls),
                                 scanned_at="2026-11-17 12:00 UTC", source_name="greeter",
                                 cache_dir=str(tmp_path / "cache"), manifest=manifest)


def _intake(out_dir):
    return json.loads((out_dir / "intake.json").read_text(encoding="utf-8"))


def test_no_manifest_result_dir(tmp_path):
    out_dir, _, _ = _run(tmp_path, [])
    files_hash = _intake(out_dir)["overall_sha256"]
    assert out_dir == tmp_path / "out" / files_hash / "no-manifest"
    for name in ("intake.json", "findings.json", "score.json", "report.md", "meta.json"):
        assert (out_dir / name).is_file()


def test_manifest_result_dir_is_keyed_by_manifest_hash(tmp_path):
    out_dir, _, _ = _run(tmp_path, [], manifest=str(MANIFEST))
    intake = _intake(out_dir)
    assert out_dir == (tmp_path / "out" / intake["overall_sha256"]
                       / intake["seller_manifest"]["sha256"])


def test_different_manifest_never_overwrites(tmp_path):
    other = tmp_path / "other.json"
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    doc["version"] = "9.9.9"
    other.write_text(json.dumps(doc), encoding="utf-8")

    a, _, _ = _run(tmp_path, [])
    b, _, _ = _run(tmp_path, [], manifest=str(MANIFEST))
    c, _, _ = _run(tmp_path, [], manifest=str(other))
    assert len({a, b, c}) == 3
    assert a.parent == b.parent == c.parent                     # same files hash
    assert _intake(a)["seller_manifest"] == {"provided": False}  # earlier results intact
    assert _intake(b)["seller_manifest"]["declared"]["version"] == "1.0.0"
    assert _intake(c)["seller_manifest"]["declared"]["version"] == "9.9.9"


def test_scanner_cache_ignores_the_manifest(tmp_path):
    first, second = [], []
    _run(tmp_path, first)
    assert first, "first run should scan"
    _run(tmp_path, second, manifest=str(MANIFEST))
    assert second == [], f"rescan with a manifest re-ran scanners: {second}"


def test_rerun_same_manifest_replaces_only_its_own_result(tmp_path):
    a, _, _ = _run(tmp_path, [])
    b, _, _ = _run(tmp_path, [], manifest=str(MANIFEST))
    (a / "marker").write_text("x", encoding="utf-8")
    b2, _, _ = _run(tmp_path, [], manifest=str(MANIFEST))
    assert b2 == b and (a / "marker").exists()
