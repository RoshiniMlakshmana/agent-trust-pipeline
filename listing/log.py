"""The listing state log: append-only JSON lines, hash-chained.

Every entry records when, what kind of event, from -> to, WHY (reason) and WHAT (evidence). Each entry
carries the hash of the previous one, so editing, removing or reordering an entry is detected by verify().
Evidence is small structured data (gate, file hash, rules that fired); it never holds file contents.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

KINDS = ("state_change", "recheck", "changed_after_listing", "detection_update")
MAX_REASON = 500
MAX_EVIDENCE = 8000
GENESIS = "0" * 64


class LogError(ValueError):
    pass


def _digest(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def check_entry(kind, reason, evidence) -> None:
    if kind not in KINDS:
        raise LogError(f"kind must be one of {KINDS}")
    if not isinstance(reason, str) or not reason.strip():
        raise LogError("a reason is required")
    if len(reason) > MAX_REASON:
        raise LogError(f"reason is over {MAX_REASON} characters")
    if not isinstance(evidence, dict) or not evidence:
        raise LogError("evidence is required (a non-empty mapping)")
    try:
        blob = json.dumps(evidence, sort_keys=True)
    except (TypeError, ValueError):
        raise LogError("evidence must be JSON data") from None
    if len(blob) > MAX_EVIDENCE:
        raise LogError(f"evidence is over {MAX_EVIDENCE} characters")


class StateLog:
    def __init__(self, path):
        self.path = Path(path)

    def read(self) -> list:
        if not self.path.is_file():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"seq": None, "corrupt": True})
        return out

    def head(self):
        """(seq, hash) of the last entry, or (0, GENESIS)."""
        e = self.read()
        return (e[-1].get("seq", 0), e[-1].get("hash", GENESIS)) if e and not e[-1].get("corrupt") else (0, GENESIS)

    def append(self, *, kind, frm, to, reason, evidence, ts=None) -> dict:
        check_entry(kind, reason, evidence)
        seq, prev = self.head()
        entry = {"seq": seq + 1, "ts": ts or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                 "kind": kind, "from": frm, "to": to, "reason": reason.strip(), "evidence": evidence, "prev": prev}
        entry["hash"] = _digest(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify(self) -> bool:
        prev = GENESIS
        for i, e in enumerate(self.read(), start=1):
            if e.get("corrupt") or e.get("seq") != i or e.get("prev") != prev or e.get("hash") != _digest(e):
                return False
            prev = e["hash"]
        return True
