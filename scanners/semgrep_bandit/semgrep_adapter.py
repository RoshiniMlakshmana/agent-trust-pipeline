"""Semgrep sub-adapter.

Runs Semgrep with ONLY the vendored local rules (CLAUDE.md constraint 5):

    semgrep scan --config /rules --metrics off --json /target

The rules directory (scanners/semgrep/rules/) is mounted read-only at /rules; there is
no network, so no registry or `--config auto`. Flags and the JSON shape were taken from
`semgrep scan --help` and real runs (tests/golden/semgrep/).

Severity: Semgrep reports ERROR/WARNING/INFO -> high/medium/low. The Semgrep tool
version comes from the JSON itself; the vendored ruleset version is read from
scanners/semgrep/rules/VERSION and recorded in every finding.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError,
                      ToolTimeout, docker_scan, not_evaluated)

ENGINE = "semgrep"
DEFAULT_TIMEOUT = 300.0

RULES_DIR = Path(__file__).resolve().parent.parent / "semgrep" / "rules"
RULES_MOUNT = "/rules"

_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
_NORMALISED = {"info", "low", "medium", "high", "critical"}


def read_ruleset_version(rules_dir: Path = RULES_DIR) -> str:
    """Read the vendored ruleset version, e.g. 'atp-semgrep-rules 0.1.0'."""
    try:
        return (rules_dir / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"


def _rule_id(check_id: str) -> str:
    # Semgrep prefixes the rule id with the config directory name ("rules.").
    return check_id[len("rules."):] if check_id.startswith("rules.") else check_id


def _relpath(path: str, mount: str) -> str:
    prefix = mount.rstrip("/") + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    return path.lstrip("/")


def _taxonomy(metadata: dict) -> list:
    cwe = metadata.get("cwe")
    if isinstance(cwe, str) and cwe:
        return [cwe]
    if isinstance(cwe, list):
        return [c for c in cwe if isinstance(c, str) and c]
    return []


def files_scanned(raw: dict) -> int:
    """Number of files Semgrep reports having scanned (`paths.scanned`)."""
    return len((raw.get("paths") or {}).get("scanned") or [])


def normalize_findings(raw: dict, engine_version: str, ruleset_version: str,
                       *, mount: str = TARGET_MOUNT) -> list:
    """Turn Semgrep's JSON (the whole document) into normalised finding rows."""
    findings = []
    for res in raw.get("results", []):
        extra = res.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}
        # A rule may override the normalised severity via metadata.atp_severity
        # (e.g. the taint rule is ERROR in Semgrep but marked critical here). Only an
        # explicit, valid value wins; anything else falls back to the ERROR/WARNING/INFO map.
        override = str(metadata.get("atp_severity", "")).lower()
        if override in _NORMALISED:
            severity = override
        else:
            severity = _SEVERITY.get(str(extra.get("severity", "")).upper(), "low")
        start = res.get("start", {}) or {}
        line = start.get("line")
        line = line if isinstance(line, int) and line >= 1 else None
        findings.append({
            "engine": ENGINE,
            "engine_version": engine_version,
            "ruleset_version": ruleset_version,
            "rule_id": _rule_id(res.get("check_id", "semgrep")),
            "file": _relpath(res.get("path", ""), mount),
            "line": line,
            "severity": severity,
            "message": extra.get("message", res.get("check_id", "")).strip(),
            "taxonomy": _taxonomy(metadata),
        })
    return findings


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT,
        mount: str = TARGET_MOUNT, rules_dir: Path = RULES_DIR,
        scan_fn=docker_scan) -> ScanResult:
    """Run Semgrep on target_dir. Crash/timeout -> not_evaluated, never an empty pass."""
    ruleset_version = read_ruleset_version(rules_dir)
    argv = ["semgrep", "scan", "--config", RULES_MOUNT, "--metrics", "off",
            "--json", mount]
    try:
        result = scan_fn(argv, target_dir, timeout, image=image, network="none",
                         mount=mount, extra_mounts=[(str(rules_dir), RULES_MOUNT)])
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"scan not completed: {exc}")])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"could not run scanner: {exc}")])

    if result.returncode != 0:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(ENGINE, f"exit code {result.returncode}: {tail[0]}")])

    try:
        raw = json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        return ScanResult([], [not_evaluated(ENGINE, f"unparsable JSON output: {exc}")])
    if not isinstance(raw, dict) or "results" not in raw:
        return ScanResult([], [not_evaluated(ENGINE, "unexpected JSON output (no results)")])

    version = str(raw.get("version") or "unknown")
    return ScanResult(normalize_findings(raw, version, ruleset_version, mount=mount), [],
                      summary={"files_scanned": {ENGINE: files_scanned(raw)}})
