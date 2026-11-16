"""Cisco skill-scanner adapter (keyless static analyzers only).

Runs:

    skill-scanner scan-all /target --recursive --use-behavioral --format json

`scan-all --recursive` finds every skill package (a directory with a SKILL.md) under
the target and scans each; `scan` alone requires a single SKILL.md at the root. Only the
keyless, offline analyzers are enabled: static, bytecode, pipeline and correlation run
by default, and --use-behavioral adds AST/taint dataflow (also keyless). We never pass
--use-llm, --use-virustotal, --use-aidefense or --use-osv (keys and/or network). Flags
and the JSON shape were taken from `skill-scanner --help`, `scan-all --help`,
`list-analyzers` and real runs (tests/golden/cisco_skill/).

Severity is a string (INFO/LOW/MEDIUM/HIGH/CRITICAL). Messages are built from the
finding's title/description (static rule text) only, never the matched `snippet`. The
per-skill `is_safe` flags are aggregated into ScanResult.summary. The tool version
comes from `skill-scanner --version`.
"""
from __future__ import annotations

import json
import re

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, version_probe_failed)

ENGINE = "cisco-skill-scanner"
# Bump when normalised rows change shape (they are what the scan cache stores).
# 2: file paths relative to the scanned root via skill_path (was prefixed with skill_name).
NORMALISER_VERSION = "2"
DEFAULT_TIMEOUT = 300.0

_SEVERITY = {"INFO": "info", "LOW": "low", "MEDIUM": "medium",
             "HIGH": "high", "CRITICAL": "critical"}


def _severity_for(value) -> str:
    return _SEVERITY.get(str(value).upper(), "info")


def _relpath(path, mount: str) -> str:
    if not isinstance(path, str) or not path:
        return ""
    if path.rstrip("/") == mount.rstrip("/"):
        return ""
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _iter_findings(raw: dict):
    for result in raw.get("results", []) or []:
        skill_path = result.get("skill_path") or ""
        for finding in result.get("findings", []) or []:
            yield skill_path, finding


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    """Turn skill-scanner's scan-all JSON into normalised finding rows."""
    findings = []
    for skill_path, item in _iter_findings(raw):
        line = item.get("line_number")
        line = line if isinstance(line, int) and line >= 1 else None
        rule_id = item.get("rule_id") or item.get("id") or "skill-scanner"
        # Title/description are static rule text; never the matched snippet.
        message = item.get("title") or item.get("description") or str(rule_id)
        category = item.get("category")
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": str(rule_id),
            "file": _skill_file(skill_path, item.get("file_path"), mount),
            "line": line,
            "severity": _severity_for(item.get("severity")),
            "message": str(message).strip(),
            "taxonomy": [category] if isinstance(category, str) and category else [],
        })
    return findings


def _skill_file(skill_path, file_path, mount: str) -> str:
    """Path relative to the scanned root, like every other engine. file_path is relative
    to its skill's DIRECTORY (skill_path) -- not to skill_name, which is the SKILL.md
    frontmatter name and need not match the directory. A skill-level finding with no
    file_path is attributed to that skill's SKILL.md."""
    skill_dir = _relpath(skill_path, mount)
    if isinstance(file_path, str) and file_path.startswith("/"):
        return _relpath(file_path, mount)          # already absolute under the mount
    rel = file_path if isinstance(file_path, str) and file_path else "SKILL.md"
    return f"{skill_dir}/{rel}" if skill_dir else rel


def _summary(raw: dict) -> dict:
    results = raw.get("results", []) or []
    summary = raw.get("summary", {}) or {}
    is_safe = all(r.get("is_safe", True) for r in results) if results else None
    return {
        "engine": ENGINE,
        "is_safe": is_safe,
        "safe_skills": summary.get("safe_skills"),
        "total_skills_scanned": summary.get("total_skills_scanned"),
        "total_findings": summary.get("total_findings"),
    }


def _default_version_fn(image: str, scan_fn) -> str:
    run = scan_fn(["skill-scanner", "--version"], ".", 300.0, image=image)
    text = (run.stdout or "") + (run.stderr or "")
    m = re.search(r"skill-scanner\s+([0-9]+\.[0-9]+\.[0-9]+)", text)
    return m.group(1) if m else "unknown"


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run Cisco skill-scanner (keyless, offline) on target_dir. Crash/timeout ->
    not_evaluated. A non-zero exit with valid JSON is NOT a crash."""
    argv = ["skill-scanner", "scan-all", mount, "--recursive", "--use-behavioral",
            "--format", "json"]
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
        return ScanResult([], [not_evaluated(
            ENGINE, f"no JSON output (exit {result.returncode}): {tail[0]}")])
    if not isinstance(raw, dict) or "results" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no results)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(findings=normalize_findings(raw, version, mount=mount),
                      not_evaluated=[], summary=_summary(raw))
