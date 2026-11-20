"""The listing store: records, state log, quarantine and listed blob stores under one root.

    <root>/records/<id>/record.json   state, name, files hash, log head
    <root>/records/<id>/log.jsonl     hash-chained state log (reason + evidence for every change)
    <root>/quarantine/<id>/...        files of every non-passed listing (listing/quarantine.py)
    <root>/listed/<id>/...            files of passed listings only

transition() is the only way to change a state. It checks the transition is allowed, moves the files
between the stores when the state requires it (quarantine -> listed only after every blob is re-hashed;
listed -> quarantine on delisting), writes the record and appends the log entry. If anything fails, the
files are moved back and the state is unchanged.
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from . import states
from .log import StateLog
from .quarantine import BlobStore, QuarantineError
from .view import ListingView


class TransitionError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ListingStore(ListingView):
    def __init__(self, root):
        super().__init__(root)
        self.quarantine = BlobStore(self.root / "quarantine")
        self.listed = BlobStore(self.root / "listed")
        self._lock = threading.RLock()

    # -- create ------------------------------------------------------------------
    def create(self, *, name: str, source_dir, files_sha256: str, reason: str, evidence: dict) -> str:
        with self._lock:
            lid = uuid.uuid4().hex[:16]
            manifest = self.quarantine.add(lid, source_dir)            # may raise SubmissionError
            try:
                rec = {"id": lid, "name": name, "state": states.SUBMITTED, "files_sha256": files_sha256,
                       "file_count": len(manifest), "created_at": _now(), "updated_at": _now(), "log_head": [0, "0" * 64]}
                entry = self._log(lid).append(kind="state_change", frm=None, to=states.SUBMITTED,
                                              reason=reason, evidence=evidence)
                rec["log_head"] = [entry["seq"], entry["hash"]]
                self._write(rec)
            except BaseException:
                self.quarantine.remove(lid)
                raise
            return lid

    # -- change state ----------------------------------------------------------------
    def transition(self, lid: str, to: str, *, reason: str, evidence: dict) -> dict:
        with self._lock:
            rec = self._need(lid)
            frm = rec["state"]
            if not states.allowed(frm, to):
                raise TransitionError(f"{frm} -> {to} is not an allowed state change")
            moved = self._move_files(lid, frm, to)           # verifies before listing; raises on failure
            try:
                entry = self._log(lid).append(kind="state_change", frm=frm, to=to, reason=reason, evidence=evidence)
                rec.update(state=to, updated_at=_now(), log_head=[entry["seq"], entry["hash"]])
                self._write(rec)
            except BaseException:
                if moved:
                    moved()                                   # put the files back; the state did not change
                raise
            return rec

    def record_event(self, lid: str, *, reason: str, evidence: dict, kind: str = "recheck") -> dict:
        """Log an event that did not change the state (kind "recheck" or "changed_after_listing")."""
        with self._lock:
            rec = self._need(lid)
            entry = self._log(lid).append(kind=kind, frm=rec["state"], to=rec["state"],
                                          reason=reason, evidence=evidence)
            rec.update(updated_at=_now(), log_head=[entry["seq"], entry["hash"]])
            self._write(rec)
            return rec

    def save_tools(self, lid: str, snapshot: dict) -> None:
        """Keep the tool definitions of a listed MCP server (the baseline for later re-checks)."""
        self._need(lid)
        self._write_json(lid, "tools.json", {**snapshot, "saved_at": _now()})

    def save_tool_change(self, lid: str, change: dict) -> None:
        self._need(lid)
        self._write_json(lid, "tool_change.json", change)

    def accept_tool_change(self, lid: str, reviewer: str) -> None:
        """A reviewer accepted the changed tools: they become the baseline."""
        with self._lock:
            ch = self.tool_change(lid)
            if ch and not ch.get("accepted_by") and isinstance(ch.get("after"), dict):
                self._write_json(lid, "tools.json", {**ch["after"], "saved_at": _now()})
                self._write_json(lid, "tool_change.json", {**ch, "accepted_by": str(reviewer)[:80], "accepted_at": _now()})

    def set_checked_with(self, lid: str, versions: dict) -> None:
        """The detection versions this listing was last (re-)checked with (listing/detection.py)."""
        with self._lock:
            rec = self._need(lid)
            rec["checked_with"] = {str(k): str(v)[:120] for k, v in (versions or {}).items()}
            self._write(rec)

    def listed_path(self, lid: str) -> Path:
        """Where a PASSED listing's files are. Any other state: the files are quarantined and not available."""
        rec = self.get(lid)
        if rec is None or not states.is_listed(rec["state"]) or not self.listed.exists(lid):
            raise QuarantineError("the files of this listing are quarantined and not available")
        return self.root / "listed" / lid

    # -- internals ----------------------------------------------------------------------
    def _need(self, lid) -> dict:
        rec = self.get(lid)
        if rec is None:
            raise TransitionError("no such listing")
        return rec

    def _write_json(self, lid, name, doc) -> None:
        d = self._rec_dir(lid)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / (name + ".tmp")
        tmp.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(d / name)

    def _log(self, lid) -> StateLog:
        return StateLog(self._rec_dir(lid) / "log.jsonl")

    def _write(self, rec: dict) -> None:
        d = self._rec_dir(rec["id"])
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / "record.json.tmp"
        tmp.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
        tmp.replace(d / "record.json")

    def _move_files(self, lid, frm, to):
        """Move files for this transition. -> an undo function, or None when nothing moved."""
        if to == states.PASSED:
            self.quarantine.verify(lid)                       # every blob must still match its hash
            self.quarantine.move_to(lid, self.listed)
            return lambda: self.listed.move_to(lid, self.quarantine)
        if frm == states.PASSED:                              # delisting: back into quarantine
            self.listed.move_to(lid, self.quarantine)
            return lambda: self.quarantine.move_to(lid, self.listed)
        return None

    def log_entries(self, lid):                              # alias used by callers that prefer the long name
        return self.log(lid)
