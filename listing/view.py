"""Read-only view of listing records and their state logs, for the web UI.

This module reads records/<id>/record.json and log.jsonl ONLY. It has no access to the quarantine or
listed stores, so a page built on it cannot show or serve a submitted file, or even a file name.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .log import StateLog

ID_RE = re.compile(r"[0-9a-f]{16}")


class ListingView:
    def __init__(self, root):
        self.root = Path(root)

    def _rec_dir(self, lid) -> Path:
        return self.root / "records" / lid

    def get(self, lid):
        """The listing record, or None for an unknown or malformed id."""
        if not isinstance(lid, str) or not ID_RE.fullmatch(lid):
            return None
        try:
            doc = json.loads((self._rec_dir(lid) / "record.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) else None

    def list(self) -> list:
        base = self.root / "records"
        if not base.is_dir():
            return []
        rows = [r for d in base.iterdir() if (r := self.get(d.name)) is not None]
        rows.sort(key=lambda r: (r.get("created_at", ""), r.get("id", "")), reverse=True)
        return rows

    def _json(self, lid, name):
        if self.get(lid) is None:
            return None
        try:
            doc = json.loads((self._rec_dir(lid) / name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return doc if isinstance(doc, dict) else None

    def tools(self, lid):
        """The tool-definition snapshot stored when this MCP server was listed, or None."""
        return self._json(lid, "tools.json")

    def tool_change(self, lid):
        """The last detected change of the tool definitions after listing (with its diff), or None."""
        return self._json(lid, "tool_change.json")

    def log(self, lid) -> list:
        return StateLog(self._rec_dir(lid) / "log.jsonl").read() if self.get(lid) else []

    def log_ok(self, lid) -> bool:
        """The hash chain is intact and ends where the record says it should."""
        rec = self.get(lid)
        if rec is None:
            return False
        lg = StateLog(self._rec_dir(lid) / "log.jsonl")
        return lg.verify() and list(lg.head()) == list(rec.get("log_head") or [])
