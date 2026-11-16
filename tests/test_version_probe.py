"""A failing version / db-status probe must not crash the pipeline (CLAUDE.md rule 4).

Each adapter calls its tool's version command (and Grype its `db status`) after the
scan. If that probe times out or errors, the engine becomes not_evaluated with reason
"version probe timeout/error: ..." and the pipeline carries on.

Scan outputs are the real per-fixture outputs in tests/golden/pipeline/scan_cache.json
(served by the e2e test's fake scan_fn); only the probe is made to fail.
"""
import inspect

import pytest

import run as pipeline
from scanners.aguara import adapter as aguara
from scanners.cisco_skill import adapter as cisco
from scanners.deps import grype_adapter, osv_adapter, syft_adapter
from scanners.gitleaks import adapter as gitleaks
from scanners.runner import ToolError, ToolTimeout
from scanners.semgrep_bandit import bandit_adapter
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for

GREETER = REPO / "fixtures" / "benign" / "greeter"

# (adapter module, engine name, version-probe argv)
PROBES = [
    (gitleaks, "gitleaks", ["gitleaks", "version"]),
    (bandit_adapter, "bandit", ["bandit", "--version"]),
    (aguara, "aguara", ["aguara", "version"]),
    (cisco, "cisco-skill-scanner", ["skill-scanner", "--version"]),
    (osv_adapter, "osv-scanner", ["osv-scanner", "--version"]),
    (syft_adapter, "syft", ["syft", "version"]),
    (grype_adapter, "grype", ["grype", "version"]),
    (grype_adapter, "grype", ["grype", "db", "status", "-o", "json"]),
]


def _failing_probe_fn(probe_argv, exc):
    """Serve real cached outputs, except `probe_argv` raises `exc`."""
    real = _scan_fn_for(CACHE["benign.greeter"])

    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target",
                extra_mounts=None, volume=None):
        if list(argv[:len(probe_argv)]) == probe_argv:
            raise exc
        return real(argv, target_dir, timeout, image=image, network=network, mount=mount,
                    extra_mounts=extra_mounts)
    return scan_fn


@pytest.mark.parametrize("mod,engine,probe", PROBES, ids=[" ".join(p[2][:2]) for p in PROBES])
def test_version_probe_timeout_is_not_evaluated(mod, engine, probe):
    r = mod.run(GREETER, scan_fn=_failing_probe_fn(probe, ToolTimeout("timeout after 300.0s")))
    assert r.findings == []
    assert [e["engine"] for e in r.not_evaluated] == [engine]
    assert r.not_evaluated[0]["reason"].startswith("version probe timeout:")


@pytest.mark.parametrize("mod,engine,probe", PROBES, ids=[" ".join(p[2][:2]) for p in PROBES])
def test_version_probe_error_is_not_evaluated(mod, engine, probe):
    r = mod.run(GREETER, scan_fn=_failing_probe_fn(probe, ToolError("docker: cannot connect")))
    assert r.findings == []
    assert [e["engine"] for e in r.not_evaluated] == [engine]
    assert r.not_evaluated[0]["reason"].startswith("version probe error:")


def test_pipeline_completes_when_a_version_probe_times_out(tmp_path):
    """The live failure: aguara's version probe timed out and aborted the whole run."""
    scan_fn = _failing_probe_fn(["aguara", "version"], ToolTimeout("timeout after 300.0s"))
    out_dir, score, report_md = pipeline.run_pipeline(
        str(GREETER), out_root=str(tmp_path / "out"), scan_fn=scan_fn,
        scanned_at="2026-11-16 00:00 UTC", source_name="greeter")

    assert (out_dir / "score.json").exists() and (out_dir / "report.md").exists()
    ne = [e for e in score["not_evaluated"] if e["engine"] == "aguara"]
    assert ne and ne[0]["reason"].startswith("version probe timeout:")
    # the other engines still ran
    assert not [e for e in score["not_evaluated"] if e["engine"] == "gitleaks"]


def test_default_parallelism_is_three():
    assert inspect.signature(pipeline.run_pipeline).parameters["max_workers"].default == 3
    assert inspect.signature(pipeline._run_parallel).parameters["max_workers"].default == 3
    assert inspect.signature(pipeline._probe_versions).parameters["max_workers"].default == 3
