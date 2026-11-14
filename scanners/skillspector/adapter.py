"""SkillSpector adapter (NVIDIA SkillSpector, static mode).

Runs:

    skillspector scan /target --no-llm --format json

`--no-llm` keeps it fully static (no model calls, file contents stay local). Flags and
the JSON shape were taken from `skillspector --help`, `skillspector scan --help`,
NVIDIA's README and real runs (tests/golden/skillspector/).

Notes:
  * SkillSpector exits non-zero when it finds issues (not a crash), so JSON parsing is
    authoritative here, not the exit code.
  * Per CLAUDE.md Known Constraint 1, SkillSpector's dependency/OSV check needs
    network. We always run with --network none, so the adapter records that check as a
    not_evaluated entry (engine skillspector, check dependency_check) while still
    reporting SkillSpector's other findings.
  * Messages are built from the issue's category and id only — never from the matched
    snippet/finding text, which can contain the injected payload.
  * The scan-level 0-100 risk score and SAFE/CAUTION/DO_NOT_INSTALL recommendation are
    returned in ScanResult.summary for the scoring stage.
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated)

ENGINE = "skillspector"
DEFAULT_TIMEOUT = 600.0

_SEVERITY = {
    "CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
    "LOW": "low", "INFO": "info", "NONE": "info",
}

DEPENDENCY_CHECK_REASON = (
    "offline (--network none): SkillSpector's OSV.dev dependency lookup was not "
    "performed; it fell back to its built-in list"
)


def _severity_for(value) -> str:
    return _SEVERITY.get(str(value).upper(), "info")


def _relpath(path, mount: str) -> str:
    if not isinstance(path, str) or not path:
        return ""
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _taxonomy(issue: dict) -> list:
    tags = issue.get("tags")
    out = []
    if isinstance(tags, list):
        for t in tags:
            if isinstance(t, str) and t and t not in out:
                out.append(t)
    if not out:
        category = issue.get("category")
        if isinstance(category, str) and category:
            out.append(category)
    return out


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    """Turn SkillSpector's issues into normalised finding rows."""
    findings = []
    for issue in raw.get("issues", []) or []:
        loc = issue.get("location") or {}
        line = loc.get("start_line")
        line = line if isinstance(line, int) and line >= 1 else None
        rule_id = issue.get("id") or issue.get("finding_id") or "skillspector"
        category = issue.get("category") or "issue"
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": str(rule_id),
            "file": _relpath(loc.get("file"), mount),
            "line": line,
            "severity": _severity_for(issue.get("severity")),
            # category + id only; never the matched snippet (may hold injected text).
            "message": f"SkillSpector {category} [{rule_id}]",
            "taxonomy": _taxonomy(issue),
        })
    return findings


def _summary(raw: dict) -> dict:
    ra = raw.get("risk_assessment") or {}
    return {
        "engine": ENGINE,
        "risk_score": ra.get("score"),
        "recommendation": ra.get("recommendation"),
        "max_issue_severity": ra.get("max_issue_severity"),
        "risk_severity": ra.get("severity"),
    }


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan) -> ScanResult:
    """Run SkillSpector on target_dir (static). Crash/timeout -> not_evaluated; the
    dependency check is always recorded as not_evaluated (offline)."""
    argv = ["skillspector", "scan", mount, "--no-llm", "--format", "json"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    # JSON is authoritative (SkillSpector exits non-zero when it reports issues).
    try:
        raw = json.loads(result.stdout or "")
    except json.JSONDecodeError:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(
            ENGINE, f"no JSON output (exit {result.returncode}): {tail[0]}")])

    if not isinstance(raw, dict) or "risk_assessment" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no risk_assessment)")])
    if raw.get("execution_successful") is False:
        return ScanResult([], [not_evaluated(ENGINE, "SkillSpector reported execution_successful=false")])

    version = str((raw.get("metadata") or {}).get("skillspector_version") or "unknown")
    findings = normalize_findings(raw, version, mount=mount)
    dep = not_evaluated(ENGINE, DEPENDENCY_CHECK_REASON, check="dependency_check")
    return ScanResult(findings=findings, not_evaluated=[dep], summary=_summary(raw))
