"""Syft sub-adapter: produce the SBOM (offline).

Runs:

    syft scan dir:/target -o json

with --network none. Syft produces no vulnerability findings of its own; it emits an
SBOM (Syft's native JSON) that is kept as an output artifact and also feeds Grype's
view of the dependencies. Flags/JSON shape from `syft --help` / `syft version`.
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, version_probe_failed)

ENGINE = "syft"
DEFAULT_TIMEOUT = 300.0
SBOM_FORMAT = "syft-json"


def _default_version_fn(image: str, scan_fn) -> str:
    run = scan_fn(["syft", "version"], ".", 300.0, image=image)
    import re
    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", (run.stdout or "") + (run.stderr or ""))
    return m.group(1) if m else "unknown"


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run Syft offline to produce an SBOM. The SBOM dict is returned in summary['sbom'];
    a crash/timeout -> not_evaluated."""
    argv = ["syft", "scan", f"dir:{mount}", "-o", "json"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"SBOM not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    try:
        sbom = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(ENGINE, f"no SBOM JSON (exit {result.returncode}): {tail[0]}")])
    if not isinstance(sbom, dict) or "artifacts" not in sbom:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected SBOM output (no artifacts)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    packages = sbom.get("artifacts", []) or []
    return ScanResult(findings=[], not_evaluated=[], summary={
        "engine": ENGINE,
        "engine_version": version,
        "sbom_format": SBOM_FORMAT,
        "package_count": len(packages),
        "sbom": sbom,
    })
