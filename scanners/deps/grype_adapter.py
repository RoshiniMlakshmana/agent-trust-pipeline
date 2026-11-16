"""Grype sub-adapter (offline, baked-in DB).

Runs:

    grype dir:/target -o json

with --network none, using the vulnerability DB baked into the image at build time
(CLAUDE.md Known Constraint 2). The DB build date (from `grype db status`) is recorded
in the summary so reports can state how fresh it is.

Severity: Grype's own string severity (Negligible/Low/Medium/High/Critical). CVE ids
come from the match id and relatedVulnerabilities; CWE ids from `cwes`.
Flags/JSON shape from `grype --help` and real runs.
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, version_probe_failed)

ENGINE = "grype"
DEFAULT_TIMEOUT = 300.0

_SEVERITY = {"NEGLIGIBLE": "info", "UNKNOWN": "info", "LOW": "low",
             "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical"}


def _severity_for(value) -> str:
    return _SEVERITY.get(str(value).upper(), "info")


def _relpath(path, mount: str) -> str:
    if not isinstance(path, str) or not path:
        return ""
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _taxonomy(match: dict) -> list:
    vuln = match.get("vulnerability", {}) or {}
    out = []
    vid = vuln.get("id", "")
    if isinstance(vid, str) and vid.startswith("CVE-"):
        out.append(vid)
    for rel in match.get("relatedVulnerabilities", []) or []:
        rid = rel.get("id", "")
        if isinstance(rid, str) and rid.startswith("CVE-") and rid not in out:
            out.append(rid)
    for cwe in vuln.get("cwes", []) or []:
        cid = cwe.get("cwe") if isinstance(cwe, dict) else None
        if isinstance(cid, str) and cid and cid not in out:
            out.append(cid)
    if not out and isinstance(vid, str) and vid:
        out.append(vid)
    return out


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    findings = []
    for match in raw.get("matches", []) or []:
        vuln = match.get("vulnerability", {}) or {}
        art = match.get("artifact", {}) or {}
        locs = art.get("locations", []) or []
        fpath = _relpath(locs[0].get("path", "") if locs else "", mount)
        vid = vuln.get("id", "grype")
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": str(vid),
            "file": fpath,
            "line": None,
            "severity": _severity_for(vuln.get("severity")),
            "message": f"Vulnerable dependency {art.get('name','?')} "
                       f"{art.get('version','?')}: {vid}",
            "taxonomy": _taxonomy(match),
        })
    return findings


def _db_status_strict(image: str, scan_fn) -> dict:
    """`grype db status`. Raises ToolTimeout/ToolError if the probe itself fails;
    unparsable output gives None fields."""
    run = scan_fn(["grype", "db", "status", "-o", "json"], ".", 300.0,
                  image=image, network="none")
    try:
        data = json.loads(run.stdout or "{}")
    except json.JSONDecodeError:
        data = {}
    return {"built": data.get("built"), "schema_version": data.get("schemaVersion"),
            "valid": data.get("valid")}


def db_status(image: str, scan_fn) -> dict:
    """Lenient form (never raises), e.g. for cache keys."""
    try:
        return _db_status_strict(image, scan_fn)
    except (ToolTimeout, ToolError):
        return {"built": None, "schema_version": None, "valid": None}


def _default_version_fn(image: str, scan_fn) -> str:
    run = scan_fn(["grype", "version"], ".", 300.0, image=image)
    import re
    m = re.search(r"([0-9]+\.[0-9]+\.[0-9]+)", (run.stdout or "") + (run.stderr or ""))
    return m.group(1) if m else "unknown"


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run Grype offline against target_dir. Crash/timeout -> not_evaluated."""
    argv = ["grype", f"dir:{mount}", "-o", "json"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    try:
        raw = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(ENGINE, f"no JSON output (exit {result.returncode}): {tail[0]}")])
    if not isinstance(raw, dict) or "matches" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no matches)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    try:
        grype_db = _db_status_strict(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(findings=normalize_findings(raw, version, mount=mount),
                      not_evaluated=[],
                      summary={"engine": ENGINE, "grype_db": grype_db})
