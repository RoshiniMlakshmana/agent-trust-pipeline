"""Aguara adapter.

Runs:

    aguara scan /target --format json --no-update-check

Aguara's `scan` is fully offline (only `check`/`update` touch the network); the image
also sets AGUARA_NO_UPDATE_CHECK=1 and we pass --no-update-check. Flags and the JSON
shape were taken from `aguara --help`, `aguara scan --help` and real runs
(tests/golden/aguara/).

Severity in the scan JSON is an integer; Aguara's own `list-rules` names the scale
INFO/LOW/MEDIUM/HIGH/CRITICAL = 0/1/2/3/4 (e.g. SUPPLY_003 is CRITICAL = 4).

Messages are built from the rule's generic description/name only — never from
matched_text or the context lines, which contain the matched (possibly injected)
content. The tool version comes from `aguara version`.
"""
from __future__ import annotations

import json
import re

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, version_probe_failed)

ENGINE = "aguara"
DEFAULT_TIMEOUT = 300.0

_SEVERITY_INT = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}
_SEVERITY_NAME = {"INFO": "info", "LOW": "low", "MEDIUM": "medium",
                  "HIGH": "high", "CRITICAL": "critical"}


def _severity_for(value) -> str:
    if isinstance(value, bool):
        return "info"
    if isinstance(value, int):
        if value >= 4:
            return "critical"
        return _SEVERITY_INT.get(value, "info")
    return _SEVERITY_NAME.get(str(value).upper(), "info")


def _relpath(path, mount: str) -> str:
    if not isinstance(path, str) or not path:
        return ""
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _taxonomy(finding: dict) -> list:
    out = []
    category = finding.get("category")
    if isinstance(category, str) and category:
        out.append(category)
    return out


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    """Turn Aguara's scan JSON into normalised finding rows."""
    findings = []
    for item in raw.get("findings", []) or []:
        line = item.get("line")
        line = line if isinstance(line, int) and line >= 1 else None
        rule_id = item.get("rule_id") or "aguara"
        # Generic rule description/name only; never matched_text or context lines.
        description = item.get("description") or item.get("rule_name") or rule_id
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": str(rule_id),
            "file": _relpath(item.get("file_path"), mount),
            "line": line,
            "severity": _severity_for(item.get("severity")),
            "message": str(description).strip(),
            "taxonomy": _taxonomy(item),
        })
    return findings


def _summary(raw: dict) -> dict:
    out = {"engine": ENGINE, "verdict": raw.get("verdict"),
           "risk_score": raw.get("risk_score")}
    if isinstance(raw.get("files_scanned"), int):
        out["files_scanned"] = {ENGINE: raw["files_scanned"]}
    return out


def _default_version_fn(image: str, scan_fn) -> str:
    run = scan_fn(["aguara", "version"], ".", 300.0, image=image)
    text = (run.stdout or "") + (run.stderr or "")
    m = re.search(r"aguara\s+([0-9]+\.[0-9]+\.[0-9]+)", text)
    return m.group(1) if m else "unknown"


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run Aguara on target_dir (offline). Crash/timeout -> not_evaluated. A non-zero
    exit with valid JSON is NOT a crash."""
    argv = ["aguara", "scan", mount, "--format", "json", "--no-update-check"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    # JSON is authoritative; aguara may exit non-zero with --fail-on, still valid output.
    try:
        raw = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(
            ENGINE, f"no JSON output (exit {result.returncode}): {tail[0]}")])
    if not isinstance(raw, dict) or "findings" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no findings)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(findings=normalize_findings(raw, version, mount=mount),
                      not_evaluated=[], summary=_summary(raw))
