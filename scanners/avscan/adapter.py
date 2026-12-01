"""ClamAV + YARA (signature-base) adapter: known malware and hacking tools, read as raw bytes.

Runs `atp-avscan /target` (docker/atp_avscan.py) in the hardened scanner container: --network none, read-only mount,
non-root, nothing executed. It reads EVERY file in the staged copy, including the binaries intake refuses (.exe, .dll,
.sys ...), which no other engine reads. The container prints one JSON document; policy.py turns it into findings.

Never a pass by omission (CLAUDE.md rule 4): a database or ruleset that is missing or broken, a timeout, or output
that cannot be read makes that engine `not_evaluated` (the scan becomes an incomplete scan), never "no hits".
"""
from __future__ import annotations

import contextlib
import json
import os
import tempfile
import threading

from scoring import load_rubric

from ..runner import (DEFAULT_IMAGE, TARGET_MOUNT, ScanResult, ToolError, ToolTimeout, docker_scan,
                      not_evaluated)
from . import policy

ENGINE = "avscan"
DEFAULT_TIMEOUT = 900.0


_THREAD_LOCK = threading.Lock()


@contextlib.contextmanager
def av_lock():
    """Global lock: ONE ClamAV/YARA step at a time on this machine (threads and processes), so the ~1 GB ClamAV
    database is never loaded twice. Path: $ATP_AV_LOCK, default <tmp>/atp-avscan.lock."""
    path = os.environ.get("ATP_AV_LOCK") or os.path.join(tempfile.gettempdir(), "atp-avscan.lock")
    with _THREAD_LOCK:
        try:
            import fcntl
            fh = open(path, "a+")
        except (ImportError, OSError):
            yield
            return
        try:
            fcntl.flock(fh, fcntl.LOCK_EX)
            yield
        finally:
            fh.close()                      # closing releases the flock


def _engine_result(name, doc, cfg, version, make):
    if not isinstance(doc, dict) or not doc.get("ok"):
        why = (doc or {}).get("error") if isinstance(doc, dict) else None
        return [], [not_evaluated(name, f"scan error: {why or 'no result from the scanner'}")]
    return make(doc, cfg, version), []


def run(target_dir, *, image: str = DEFAULT_IMAGE, timeout: float = DEFAULT_TIMEOUT, mount: str = TARGET_MOUNT,
        scan_fn=docker_scan, rubric: dict | None = None) -> ScanResult:
    cfg = (rubric or load_rubric()).get("malware_signatures") or {}
    both = (policy.CLAMAV, policy.YARA)
    try:
        with av_lock():
            result = scan_fn(["atp-avscan", mount], target_dir, timeout, image=image, network="none", mount=mount)
    except ToolTimeout as exc:
        return ScanResult([], [not_evaluated(e, f"scan not completed: {exc}") for e in both])
    except ToolError as exc:
        return ScanResult([], [not_evaluated(e, f"could not run scanner: {exc}") for e in both])
    if result.returncode != 0:
        tail = (result.stderr or "").strip().splitlines()[-1:] or [""]
        return ScanResult([], [not_evaluated(e, f"exit code {result.returncode}: {tail[0]}") for e in both])
    if not (result.stdout or "").strip():
        return ScanResult([], [not_evaluated(e, "no output from atp-avscan (expected a JSON report)") for e in both])
    try:
        doc = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return ScanResult([], [not_evaluated(e, f"unparsable JSON output: {exc}") for e in both])
    if not isinstance(doc, dict):
        return ScanResult([], [not_evaluated(e, "unexpected JSON output (not an object)") for e in both])

    clam, yara = doc.get("clamav"), doc.get("yara")
    findings, missing = [], []
    for name, sub, make in ((policy.CLAMAV, clam, policy.clamav_findings), (policy.YARA, yara, policy.yara_findings)):
        version = str((sub or {}).get("version") or "").strip() or "unknown"
        if version == "unknown" and isinstance(sub, dict) and sub.get("ok"):
            missing.append(not_evaluated(name, "version metadata missing: the scanner reported no version"))
            continue
        f, ne = _engine_result(name, sub, cfg, version, make)
        findings += f
        missing += ne
    summary = {"clamav": _pick(clam, "ok", "version", "db_version", "db_date"),
               "yara": _pick(yara, "ok", "version", "rules")}
    summary["clamav"]["files_with_hits"] = len({h["file"] for h in (clam or {}).get("hits", [])}) if isinstance(clam, dict) else 0
    summary["yara"]["files_with_hits"] = len({h["file"] for h in (yara or {}).get("hits", [])}) if isinstance(yara, dict) else 0
    return ScanResult(findings, missing, summary)


def _pick(doc, *keys):
    return {k: doc.get(k) for k in keys} if isinstance(doc, dict) else {"ok": False}
