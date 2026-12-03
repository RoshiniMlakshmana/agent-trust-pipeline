"""Bandit sub-adapter.

Runs Bandit over the target's Python files:

    bandit -f json -r /target --exit-zero

`--exit-zero` so "issues found" (exit 1) is not treated as a crash — findings are the
normal, successful case. Flags and the JSON shape were taken from `bandit --help` and
real runs (tests/golden/bandit/).

Severity: Bandit reports issue_severity x issue_confidence (each LOW/MEDIUM/HIGH); the
pair is mapped to one normalised severity. Bandit's JSON carries no version, so the
tool version comes from the image metadata (`bandit --version` at build time).
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, tool_version,
                      version_probe_failed)

ENGINE = "bandit"
DEFAULT_TIMEOUT = 300.0

# (severity, confidence) -> normalised severity. Bandit has no "critical".
_SEVERITY = {
    ("HIGH", "HIGH"): "high", ("HIGH", "MEDIUM"): "high", ("HIGH", "LOW"): "medium",
    ("MEDIUM", "HIGH"): "medium", ("MEDIUM", "MEDIUM"): "medium", ("MEDIUM", "LOW"): "low",
    ("LOW", "HIGH"): "low", ("LOW", "MEDIUM"): "low", ("LOW", "LOW"): "info",
}


def map_severity(issue_severity: str, issue_confidence: str) -> str:
    return _SEVERITY.get(
        (str(issue_severity).upper(), str(issue_confidence).upper()), "low")


def _relpath(path: str, mount: str) -> str:
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _taxonomy(issue_cwe) -> list:
    if isinstance(issue_cwe, dict):
        cid = issue_cwe.get("id")
        if isinstance(cid, int):
            return [f"CWE-{cid}"]
        if isinstance(cid, str) and cid.isdigit():
            return [f"CWE-{cid}"]
    return []


def files_scanned(raw: dict) -> int:
    """Number of files Bandit analysed: per-file `metrics` entries, minus the files it lists in `errors` (Bandit
    also adds a metrics entry for a file it could not parse)."""
    errored = {str(e.get("filename") or "") for e in raw.get("errors") or []}
    return len([k for k in (raw.get("metrics") or {}) if k != "_totals" and k not in errored])


def normalize_findings(raw: dict, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    """Turn Bandit's JSON (the whole document) into normalised finding rows."""
    findings = []
    for res in raw.get("results", []):
        line = res.get("line_number")
        line = line if isinstance(line, int) and line >= 1 else None
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": res.get("test_id") or res.get("test_name") or "bandit",
            "file": _relpath(res.get("filename", ""), mount),
            "line": line,
            "severity": map_severity(res.get("issue_severity", ""),
                                     res.get("issue_confidence", "")),
            "message": (res.get("issue_text") or res.get("test_name") or "").strip(),
            "taxonomy": _taxonomy(res.get("issue_cwe")),
        })
    return findings


def _default_version_fn(image: str, scan_fn) -> str:
    """Version recorded in the image metadata at build time (no container)."""
    return tool_version(image, ENGINE)


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run Bandit on target_dir. Crash/timeout -> not_evaluated, never an empty pass."""
    # -q: Bandit 1.9 otherwise prints a progress bar ("Working... ━━━ 100%") on stdout before the JSON on large
    # targets (tests/golden/bandit/progress-bar-prefix.txt), which made the whole engine "unparsable" on LaZagne.
    argv = ["bandit", "-q", "-f", "json", "-r", mount, "--exit-zero"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    # With --exit-zero bandit returns 0 for a successful scan (with or without issues).
    if result.returncode != 0:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(ENGINE, f"exit code {result.returncode}: {tail[0]}")])

    try:
        raw = json.loads(_json_part(result.stdout or "{}"))
    except json.JSONDecodeError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"unparsable JSON output: {exc}")])
    if not isinstance(raw, dict) or "results" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no results)")])

    # Files Bandit could not parse (e.g. Python 2) are skipped by Bandit itself and listed in `errors`. They are
    # partial coverage (a `check` entry, rule 4: shown as not evaluated); the engine failed only if it analysed nothing.
    bad = unparsed_files(raw, mount)
    analysed = files_scanned(raw)
    if bad and analysed == 0:
        return ScanResult([], [not_evaluated(ENGINE, "no file could be analysed: " + _parse_note(bad))])
    partial = [not_evaluated(ENGINE, _parse_note(bad, partial=True), check="parse")] if bad else []

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(normalize_findings(raw, version, mount=mount), partial,
                      summary={"files_scanned": {ENGINE: analysed}})


def _json_part(stdout: str) -> str:
    """The JSON document in Bandit's stdout, skipping any non-JSON lines printed before it (a progress bar)."""
    if stdout.lstrip().startswith("{"):
        return stdout
    for i, line in enumerate(stdout.splitlines(keepends=True)):
        if line.startswith("{"):
            return "".join(stdout.splitlines(keepends=True)[i:])
    return stdout


def unparsed_files(raw: dict, mount: str = TARGET_MOUNT) -> list:
    """Repo-relative paths Bandit reported as errors (could not parse), in order, without duplicates."""
    prefix = mount.rstrip("/") + "/"
    out = []
    for e in raw.get("errors") or []:
        name = str(e.get("filename") or "")
        name = name[len(prefix):] if name.startswith(prefix) else name
        if name and name not in out:
            out.append(name)
    return out


def _parse_note(bad: list, partial: bool = False, limit: int = 5) -> str:
    n = len(bad)
    shown = ", ".join(bad[:limit]) + (f" (+{n - limit} more)" if n > limit else "")
    return f"{n} file{'s' if n != 1 else ''} could not be parsed" + (" (partial coverage)" if partial else "") \
        + f": {shown}"
