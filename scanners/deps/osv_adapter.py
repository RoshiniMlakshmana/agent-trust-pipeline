"""osv-scanner sub-adapter (the one networked step).

Runs:

    osv-scanner scan source -r /target --format json --allow-no-lockfiles

This is the only scanner allowed network access (CLAUDE.md Known Constraint 2): it sends
package names and versions to the OSV database (deps.dev), never code. If the network is
unavailable the tool produces no usable JSON, and the adapter returns a not_evaluated
entry -- never an empty pass.

Severity: OSV puts the aggregate CVSS base score in each group's `max_severity`
(e.g. "8.6"); the adapter bands it. CVE ids come from the group's `aliases`.
Flags/JSON shape from `osv-scanner scan source --help` and real runs.
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, tool_version,
                      version_probe_failed)

ENGINE = "osv-scanner"
DEFAULT_TIMEOUT = 300.0


def cvss_band(score) -> str:
    try:
        value = float(score)
    except (TypeError, ValueError):
        return "info"
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0.0:
        return "low"
    return "info"


def _relpath(path, mount: str) -> str:
    if not isinstance(path, str) or not path:
        return ""
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    findings = []
    for result in raw.get("results", []) or []:
        source = _relpath((result.get("source") or {}).get("path", ""), mount)
        for pkg in result.get("packages", []) or []:
            info = pkg.get("package", {}) or {}
            name, version = info.get("name", "?"), info.get("version", "?")
            for group in pkg.get("groups", []) or []:
                ids = group.get("ids", []) or []
                aliases = group.get("aliases", []) or []
                rule_id = ids[0] if ids else (aliases[0] if aliases else "osv")
                cves = [a for a in aliases if isinstance(a, str) and a.startswith("CVE-")]
                findings.append({
                    "engine": ENGINE,
                    "engine_version": engine_version,
                    "rule_id": str(rule_id),
                    "file": source,
                    "line": None,
                    "severity": cvss_band(group.get("max_severity")),
                    "message": f"Vulnerable dependency {name} {version}: {rule_id}",
                    "taxonomy": cves or [str(rule_id)],
                })
    return findings


def _default_version_fn(image: str, scan_fn) -> str:
    """Version recorded in the image metadata at build time (no container)."""
    return tool_version(image, ENGINE)


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None,
        network: str = "bridge") -> ScanResult:
    """Run osv-scanner WITH network. No usable JSON (e.g. network down) -> not_evaluated."""
    argv = ["osv-scanner", "scan", "source", "-r", mount, "--format", "json",
            "--allow-no-lockfiles"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network=network, mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    # osv exits non-zero when vulns are found; JSON is authoritative.
    try:
        raw = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(
            ENGINE, f"no JSON output (exit {result.returncode}); network may be "
                    f"unavailable: {tail[0]}")])
    if not isinstance(raw, dict) or "results" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no results)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(findings=normalize_findings(raw, version, mount=mount),
                      not_evaluated=[],
                      summary={"engine": ENGINE, "data_source": "deps.dev (OSV)",
                               "sources": sorted({_relpath((r.get("source") or {}).get("path", ""), mount)
                                                  for r in raw.get("results", []) or []} - {""})})
