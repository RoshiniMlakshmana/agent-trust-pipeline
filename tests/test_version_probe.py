"""Tool versions come from image metadata, never from a container (CLAUDE.md rule 4).

Version and Grype-DB "probes" used to launch a container each, and Docker Desktop could
leave those containers hanging after they exited. Now every tool's version and the Grype
DB build date are recorded once at image build time (docker/collect_versions.py ->
/versions.json -> image label org.agent-trust.versions), and read with
`docker image inspect` -- no container. If the metadata is missing, the engine is
not_evaluated ("version metadata missing: ...") and the pipeline carries on.

Scan outputs are the real per-fixture outputs in tests/golden/pipeline/scan_cache.json;
the image label comes from tests/conftest.py (golden version outputs).
"""
import json
import subprocess

import pytest

import run as pipeline
from scanners import runner
from scanners.aguara import adapter as aguara
from scanners.cisco_skill import adapter as cisco
from scanners.deps import grype_adapter, osv_adapter, syft_adapter
from scanners.gitleaks import adapter as gitleaks
from scanners.semgrep_bandit import bandit_adapter
from tests.conftest import GOLDEN_VERSIONS, _collect_versions_module
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for

GREETER = REPO / "fixtures" / "benign" / "greeter"
PINNED = {"gitleaks": "8.30.1", "semgrep": "1.185.0", "bandit": "1.9.4",
          "skillspector": "2.13.4", "aguara": "0.28.0", "cisco-skill-scanner": "2.3.2",
          "osv-scanner": "2.7.1", "syft": "1.57.1", "grype": "0.121.3", "clamav": "1.4.6", "yara": "4.2.3"}

# (adapter module, engine name) for every adapter that takes its version from metadata
META_ADAPTERS = [(gitleaks, "gitleaks"), (bandit_adapter, "bandit"), (aguara, "aguara"),
                 (cisco, "cisco-skill-scanner"), (osv_adapter, "osv-scanner"),
                 (syft_adapter, "syft"), (grype_adapter, "grype")]
IDS = [e for _, e in META_ADAPTERS]


def _is_probe(argv):
    return (len(argv) == 2 and argv[1] in ("version", "--version")) or argv[1:3] == ["db", "status"]


def _no_probe_scan_fn(calls):
    """Serves real cached scan outputs; records any version/db-status call."""
    real = _scan_fn_for(CACHE["benign.greeter"])

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target",
                extra_mounts=None, volume=None):
        if _is_probe(list(argv)):
            calls.append(list(argv))
        return real(argv, target_dir, timeout, image=image, network=network, mount=mount,
                    extra_mounts=extra_mounts)
    return scan_fn


# ---------------------------------------------------------------------------
# build time: collect_versions.py parses the real version outputs
# ---------------------------------------------------------------------------

def test_collect_versions_parses_real_outputs():
    cv = _collect_versions_module()
    meta = cv.build_metadata(lambda k: (GOLDEN_VERSIONS / f"{k}.txt").read_text(encoding="utf-8"))
    assert meta["schema"] == 1
    assert meta["tools"] == PINNED
    assert meta["grype_db"] == {"built": "2026-11-13T15:40:34Z", "schema_version": "v6.1.10",
                                "valid": True}


def test_collect_versions_missing_tool_is_reported():
    cv = _collect_versions_module()

    def read(k):
        if k == "aguara_version":
            return "aguara: command not found"
        return (GOLDEN_VERSIONS / f"{k}.txt").read_text(encoding="utf-8")
    meta = cv.build_metadata(read)
    assert meta["tools"]["aguara"] is None
    assert cv.missing(meta) == ["aguara"]
    assert cv.missing(cv.build_metadata(
        lambda k: (GOLDEN_VERSIONS / f"{k}.txt").read_text(encoding="utf-8"))) == []


def test_dockerfile_collects_versions_and_build_script_labels_image():
    df = (REPO / "docker" / "Dockerfile.scanners").read_text(encoding="utf-8")
    assert "collect_versions.py" in df and "/versions.json" in df
    sh = (REPO / "scripts" / "build_scanner_image.sh").read_text(encoding="utf-8")
    assert runner.VERSIONS_LABEL in sh
    assert "docker create" in sh and "docker cp" in sh      # read the file without running it
    assert "docker run" not in sh


# ---------------------------------------------------------------------------
# runtime: docker image inspect only
# ---------------------------------------------------------------------------

def test_image_metadata_uses_docker_image_inspect_only(monkeypatch):
    monkeypatch.undo()                      # drop the conftest fake: exercise the real reader
    runner._IMAGE_META.clear()
    calls = []
    label = json.dumps({"schema": 1, "tools": PINNED, "grype_db": {"built": "b"}})

    def fake_run(cmd, *a, **kw):
        calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, json.dumps({runner.VERSIONS_LABEL: label}), "")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)

    assert runner.image_metadata("img")["tools"] == PINNED
    assert runner.image_metadata("img")["tools"] == PINNED      # memoised
    assert len(calls) == 1
    assert calls[0][:3] == ["docker", "image", "inspect"]
    runner._IMAGE_META.clear()


@pytest.mark.parametrize("stdout,rc", [("null", 0), ("{}", 0), ('{"other": "x"}', 0),
                                        ("", 1), ('{"org.agent-trust.versions": "not json"}', 0)])
def test_image_metadata_missing_or_bad_is_none_and_not_memoised(monkeypatch, stdout, rc):
    monkeypatch.undo()
    runner._IMAGE_META.clear()
    calls = []

    def fake_run(cmd, *a, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, rc, stdout, "")
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    assert runner.image_metadata("img") is None
    assert runner.image_metadata("img") is None
    assert len(calls) == 2
    runner._IMAGE_META.clear()


def test_image_inspect_timeout_is_none(monkeypatch):
    monkeypatch.undo()
    runner._IMAGE_META.clear()

    def hang(cmd, *a, timeout=None, **kw):
        raise subprocess.TimeoutExpired(cmd, timeout)
    monkeypatch.setattr(runner.subprocess, "run", hang)
    assert runner.image_metadata("img") is None
    runner._IMAGE_META.clear()


def test_tool_version_raises_when_missing(image_meta):
    assert runner.tool_version("img", "aguara") == "0.28.0"
    image_meta["tools"]["aguara"] = None
    runner._IMAGE_META.clear()
    with pytest.raises(runner.VersionMetadataMissing):
        runner.tool_version("img", "aguara")


# ---------------------------------------------------------------------------
# adapters: version from metadata, no probe container; missing -> not_evaluated
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("mod,engine", META_ADAPTERS, ids=IDS)
def test_adapter_reads_version_from_metadata_without_a_container(mod, engine):
    calls = []
    r = mod.run(GREETER, scan_fn=_no_probe_scan_fn(calls))
    assert calls == []
    assert r.not_evaluated == []
    assert all(f["engine_version"] == PINNED[engine] for f in r.findings)


@pytest.mark.parametrize("mod,engine", META_ADAPTERS, ids=IDS)
def test_adapter_missing_version_metadata_is_not_evaluated(mod, engine, image_meta):
    image_meta["tools"][engine] = None
    r = mod.run(GREETER, scan_fn=_no_probe_scan_fn([]))
    assert r.findings == []
    assert [e["engine"] for e in r.not_evaluated] == [engine]
    assert r.not_evaluated[0]["reason"].startswith("version metadata missing:")


def test_grype_db_date_comes_from_metadata():
    r = grype_adapter.run(GREETER, scan_fn=_no_probe_scan_fn([]))
    assert r.summary["grype_db"]["built"] == "2026-11-13T15:40:34Z"
    assert grype_adapter.db_status("img", None)["built"] == "2026-11-13T15:40:34Z"


def test_grype_missing_db_metadata_is_not_evaluated(image_meta):
    image_meta.pop("grype_db")
    r = grype_adapter.run(GREETER, scan_fn=_no_probe_scan_fn([]))
    assert [e["engine"] for e in r.not_evaluated] == ["grype"]
    assert r.not_evaluated[0]["reason"].startswith("version metadata missing:")
    assert grype_adapter.db_status("img", None)["built"] is None    # lenient form


# ---------------------------------------------------------------------------
# pipeline
# ---------------------------------------------------------------------------

def test_pipeline_launches_no_probe_container(tmp_path):
    calls = []
    out_dir, score, report_md = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "out"), scan_fn=_no_probe_scan_fn(calls),
        scanned_at="2026-11-16 00:00 UTC", source_name="greeter")
    assert calls == []
    assert score["gate"] == "Passed"
    assert "| aguara | 0.28.0 |" in report_md
    assert "| grype vuln DB (built) | 2026-11-13T15:40:34Z |" in report_md


def test_pipeline_completes_when_image_metadata_is_missing(tmp_path, image_meta):
    image_meta.clear()
    out_dir, score, report_md = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "out"), scan_fn=_no_probe_scan_fn([]),
        scanned_at="2026-11-16 00:00 UTC", source_name="greeter")
    assert (out_dir / "score.json").exists()
    ne = {e["engine"] for e in score["not_evaluated"]
          if e["reason"].startswith("version metadata missing:")}
    assert {"gitleaks", "bandit", "aguara", "cisco-skill-scanner", "syft", "grype"} <= ne
    assert score["gate"] == "NotRated"                  # v1.6: incomplete scan
    assert "| aguara | unknown |" in report_md


def test_default_parallelism_is_three():
    import inspect
    assert inspect.signature(pipeline.run_pipeline).parameters["max_workers"].default == 3
    assert inspect.signature(pipeline._run_parallel).parameters["max_workers"].default == 3
