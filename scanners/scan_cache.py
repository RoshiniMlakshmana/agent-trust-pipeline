"""File-based cache of normalised scanner results.

A scanner's result for a target depends only on the exact files (the intake overall
hash) and the tool/ruleset versions. So we key cached results by
(overall_hash, engine, versions) -- where `versions` holds the engine version plus any
ruleset/DB version -- and reuse them when re-scanning an unchanged target with the same
tools. A changed tool version (or ruleset) yields a different key, so the cache is
invalidated automatically.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def cache_key(overall_hash: str, engine: str, versions: dict) -> str:
    payload = json.dumps({"hash": overall_hash, "engine": engine, "versions": versions},
                         sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load(cache_dir, key: str):
    """Return the cached result dict, or None on a miss / unreadable entry."""
    try:
        return json.loads((Path(cache_dir) / f"{key}.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def store(cache_dir, key: str, result: dict) -> None:
    d = Path(cache_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{key}.json").write_text(json.dumps(result), encoding="utf-8")
