"""File-based cache of normalised scanner results.

A scanner's result for a target depends only on the exact files (the intake overall
hash) and the tool/ruleset versions. So we key cached results by
(overall_hash, engine, versions) -- where `versions` holds the engine version plus any
ruleset/DB version -- and reuse them when re-scanning an unchanged target with the same
tools. A changed tool version (or ruleset) yields a different key, so the cache is
invalidated automatically.

Only successful engine results are cached. A result with a whole-engine failure (scan
error or timeout, version-probe failure: a not_evaluated entry with neither `check` nor
`file`) is never stored, and such an entry left over from before this rule is ignored
on load, so a transient failure is never replayed. purge_failed() removes them.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


def cache_key(overall_hash: str, engine: str, versions: dict) -> str:
    payload = json.dumps({"hash": overall_hash, "engine": engine, "versions": versions},
                         sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def is_cacheable(result) -> bool:
    """True if no engine in `result` failed as a whole. Partial checks (`check`) and
    per-file entries (`file`) are part of a scan that ran, so they are cacheable."""
    if not isinstance(result, dict):
        return False
    return not any("check" not in e and "file" not in e
                   for e in result.get("not_evaluated") or [])


def load(cache_dir, key: str):
    """Return the cached result dict, or None on a miss / unreadable / failed entry."""
    try:
        result = json.loads((Path(cache_dir) / f"{key}.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return result if is_cacheable(result) else None


def store(cache_dir, key: str, result: dict) -> bool:
    """Store a successful result; refuse (return False) a failed one."""
    if not is_cacheable(result):
        return False
    d = Path(cache_dir)
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{key}.json").write_text(json.dumps(result), encoding="utf-8")
    return True


def purge_failed(cache_dir) -> list:
    """Delete cached entries that are failed or unreadable; return their keys."""
    removed = []
    for p in sorted(Path(cache_dir).glob("*.json")):
        try:
            ok = is_cacheable(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            ok = False
        if not ok:
            p.unlink()
            removed.append(p.stem)
    return removed
