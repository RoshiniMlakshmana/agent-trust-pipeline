"""Failed scans: a plain reason for the page, and a durable record (out/scan-failures.log, one JSON line each) that the
History page reads. Display and bookkeeping only: nothing here changes a rule, a gate or a verdict.

The message that is stored and shown is redacted first: no token, password or credential in a URL ever reaches the
log or the page.
"""
from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path

LOG_NAME = "scan-failures.log"
_LOCK = threading.Lock()

_REDACT = [
    (re.compile(r"(https?://)[^/\s@]+@"), r"\1[redacted]@"),                                  # user:token@host
    (re.compile(r"\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|sk-|nvapi-)[A-Za-z0-9_\-]{8,}"), "[redacted]"),
    (re.compile(r"(?i)\b(bearer|token|password|passwd|secret|api[_-]?key|authorization)(\s*[=:]\s*|\s+)\S+"), r"\1=[redacted]"),
    # long opaque strings, checked per '/'-separated part so a long repository path (owner/repo/src/folder) stays readable
    (re.compile(r"(?<![A-Za-z0-9+_\-])[A-Za-z0-9+_\-]{40,}={0,2}"), "[redacted]"),
]


def redact(text) -> str:
    out = str(text or "")
    for rx, rep in _REDACT:
        out = rx.sub(rep, out)
    return out[:300]


def plain_reason(error) -> str:
    """One plain sentence for a failure, by what kind of failure it was. Never the raw message."""
    e = str(error or "")
    low = e.lower()
    if e.startswith("GitFetchError") or "git failed" in low:
        if any(k in low for k in ("could not read username", "repository not found", "not found", "authentication",
                                  "403", "404", "could not read password")):
            return "Repository not found or private: check the link."
        if "timed out" in low:
            return "The repository took too long to download, so nothing was scanned."
        if "too large" in low:
            return "The repository is too large to scan here."
        if "only https" in low:
            return "Only https links are accepted."
        return "The repository could not be downloaded, so nothing was scanned."
    if "AgentPathError" in e:
        return "That folder was not found in the repository, so nothing was scanned."
    if "SubmissionError" in e or "QuarantineError" in e:
        return "The files were refused when they were received, so nothing was scanned."
    if "IntakeError" in e or "intake" in low:
        return "The files could not be read in the intake step, so nothing was scanned."
    return "The scan stopped with an error before a result was produced."


FAIL_LABEL = {"upload": "Couldn't download repo"}


def step_text(phase: str, label: str, number: int) -> str:
    if phase == "upload":
        return f"Step {number}, {label}: {FAIL_LABEL['upload']}"
    return f"Step {number}, {label}"


def record(out_root, job, phase: str, step_label: str, number: int) -> dict:
    """Append one line for a failed job; returns the entry. Never raises: logging must not hide the failure."""
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(job.finished or time.time())),
             "job": job.id, "target": redact(job.label), "step": number, "step_name": step_label,
             "step_text": step_text(phase, step_label, number), "reason": plain_reason(job.error),
             "error": redact(job.error)}
    try:
        path = Path(out_root) / LOG_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


INTERRUPTED = "Interrupted by a service restart - please re-scan."


def record_interrupted(out_root, job_id: str, target: str, phase: str) -> dict:
    """A scan the service stopped in the middle of (a restart): it goes to History and the log like any failure."""
    from . import steps
    keys = [k for k, _, _ in steps.PHASES]
    phase = phase if phase in keys else keys[0]
    number = keys.index(phase) + 1
    label = next(l for k, l, _ in steps.PHASES if k == phase)
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "job": job_id, "target": redact(target),
             "step": number, "step_name": label, "step_text": f"Step {number}, {label}: interrupted",
             "reason": INTERRUPTED, "error": "the UI service restarted while this scan was running"}
    try:
        path = Path(out_root) / LOG_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


def record_rejected(out_root, target, reason: str) -> dict:
    """A link or path that was refused before any scan started: it goes to History and the log like any failure."""
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "job": "", "target": redact(target),
             "step": 1, "step_name": "Upload received", "step_text": "Step 1, Upload received: link not accepted",
             "reason": str(reason)[:200], "error": str(reason)[:200]}
    try:
        path = Path(out_root) / LOG_NAME
        path.parent.mkdir(parents=True, exist_ok=True)
        with _LOCK, open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


def read(out_root, limit: int = 200) -> list:
    """Newest first."""
    path = Path(out_root) / LOG_NAME
    rows = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                d = json.loads(line)
            except ValueError:
                continue
            if isinstance(d, dict):
                rows.append(d)
    except OSError:
        return []
    return rows[::-1][:limit]
