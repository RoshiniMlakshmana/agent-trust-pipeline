"""gitleaks adapter.

gitleaks scans for hardcoded secrets. We run:

    gitleaks dir /target --report-format json --report-path - --no-banner --exit-code 0

(`dir` scans files, not a git history; `--exit-code 0` so "leaks found" is not treated
as a failure — findings are the normal, successful case here.) Flags and the JSON shape
were taken from `gitleaks dir --help` and a real run (tests/golden/gitleaks/).

gitleaks' JSON carries no severity field, so the adapter assigns one: private keys are
critical, every other secret is high. The actual secret value is never copied into a
finding (reports are buyer-facing) — only the rule and its description.
"""
from __future__ import annotations

import json

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated, tool_version,
                      version_probe_failed)

ENGINE = "gitleaks"
TAXONOMY = ["CWE-798"]          # Use of Hard-coded Credentials
DEFAULT_TIMEOUT = 300.0

# gitleaks reports no severity. Map rule -> severity; private keys are the worst case.
_CRITICAL_RULE_SUBSTRINGS = ("private-key",)


def _severity_for(rule_id: str) -> str:
    rid = (rule_id or "").lower()
    if any(sub in rid for sub in _CRITICAL_RULE_SUBSTRINGS):
        return "critical"
    return "high"


def _relpath(file_path: str, mount: str) -> str:
    prefix = mount.rstrip("/") + "/"
    if file_path.startswith(prefix):
        return file_path[len(prefix):]
    if file_path == mount:
        return file_path
    return file_path.lstrip("/")


def normalize_findings(raw: list, engine_version: str, *, mount: str = TARGET_MOUNT) -> list:
    """Turn gitleaks' JSON array into normalised finding rows."""
    findings = []
    for item in raw:
        rule_id = item.get("RuleID") or "gitleaks"
        start_line = item.get("StartLine")
        line = start_line if isinstance(start_line, int) and start_line >= 1 else None
        description = item.get("Description") or rule_id
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "rule_id": rule_id,
            "file": _relpath(item.get("File", ""), mount),
            "line": line,
            "severity": _severity_for(rule_id),
            # Describe the leak without echoing the secret value.
            "message": f"Hardcoded secret: {description}",
            "taxonomy": list(TAXONOMY),
        })
    return findings


def _default_version_fn(image: str, scan_fn) -> str:
    """Version recorded in the image metadata at build time (no container)."""
    return tool_version(image, ENGINE)


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, scan_fn=docker_scan, version_fn=None) -> ScanResult:
    """Run gitleaks on target_dir in the scanner container. Never raises for a scan
    failure: a crash or timeout becomes a not_evaluated entry, not an empty pass."""
    argv = ["gitleaks", "dir", mount, "--report-format", "json",
            "--report-path", "-", "--no-banner", "--exit-code", "0"]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    if result.returncode != 0:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(ENGINE, f"exit code {result.returncode}: {tail[0]}")])

    # gitleaks prints "[]" when it finds nothing, so no output at all means the stream was
    # lost or the tool misbehaved: not evaluated, never "no leaks" (CLAUDE.md rule 4).
    if not (result.stdout or "").strip():
        return ScanResult([], [not_evaluated(ENGINE, "no output from gitleaks (expected a JSON "
                                                     "report, at least \"[]\")")])
    try:
        raw = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"unparsable JSON output: {exc}")])
    if not isinstance(raw, list):
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (not a list)")])

    try:
        version = version_fn() if version_fn else _default_version_fn(image, scan_fn)
    except (ToolTimeout, ToolError) as exc:
        return version_probe_failed(ENGINE, exc)
    return ScanResult(normalize_findings(raw, version, mount=mount), [])
