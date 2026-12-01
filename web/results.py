"""Read finished scans from out/<overall-sha256>/<manifest-key>/ for the result and history pages.

Results live in out/<files-hash>/<manifest-key>/, where manifest-key is the seller
manifest's sha256 or "no-manifest". Only a 64-hex files hash and a 64-hex or
"no-manifest" manifest key are considered, so a URL can never name a path outside out/. meta.json (written by run.py) supplies tool versions, scan date, source name
and file roles; scans written before it existed are shown with "unknown" for those.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from report.phase2_view import load_phase2

from .validate import HASH_RE, MANIFEST_KEY_RE


def _read_json(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default


def load_scan(out_root, sha: str, mkey: str):
    """The scan's documents, or None if (sha, mkey) is not a finished scan in out_root."""
    if not isinstance(sha, str) or not HASH_RE.fullmatch(sha):
        return None
    if not isinstance(mkey, str) or not MANIFEST_KEY_RE.fullmatch(mkey):
        return None
    d = Path(out_root) / sha / mkey
    score = _read_json(d / "score.json")
    intake = _read_json(d / "intake.json")
    if not isinstance(score, dict) or not isinstance(intake, dict):
        return None
    findings = _read_json(d / "findings.json", [])
    meta = _read_json(d / "meta.json", {}) or {}
    roles = meta.get("roles")
    if not isinstance(roles, dict):
        roles = {r["path"]: {"role": r["role"]} for r in score.get("file_roles", [])
                 if isinstance(r, dict) and "path" in r}
    phase2 = load_phase2(d)
    return {
        "sha": sha,
        "manifest_key": mkey,
        "key": f"{sha}/{mkey}",
        "score": score,
        "intake": intake,
        "findings": findings if isinstance(findings, list) else [],
        "meta": meta,
        "judge": _read_json(d / "judge.json"),     # advisory; None when not run
        "phase2": phase2,                          # behaviour.json + score_v2.json, or None
        "roles": roles,
        "source_name": meta.get("source_name") or _source_label(intake),
        "scanned_at": meta.get("scanned_at") or _mtime(d / "score.json"),
        "versions": meta.get("versions") or {},
        "grype_db": meta.get("grype_db") or {},
        "semgrep_ruleset": meta.get("semgrep_ruleset") or "unknown",
        "malware_sigs": meta.get("malware_sigs"),      # ClamAV database + YARA rules dates (None for older scans)
    }


def _source_label(intake) -> str:
    loc = str((intake.get("source") or {}).get("location") or "")
    return loc.rstrip("/").rsplit("/", 1)[-1] or loc or "unknown"


def _mtime(path: Path) -> str:
    try:
        ts = path.stat().st_mtime
    except OSError:
        return "unknown"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def list_scans(out_root) -> list:
    """Past scans, newest first: [{sha, manifest_key, key, target, date, gate, grade}]."""
    root = Path(out_root)
    if not root.is_dir():
        return []
    rows = []
    for fd in root.iterdir():
        if not fd.is_dir() or not HASH_RE.fullmatch(fd.name):
            continue
        for d in fd.iterdir():
            if not d.is_dir() or not MANIFEST_KEY_RE.fullmatch(d.name):
                continue
            scan = load_scan(root, fd.name, d.name)
            if scan is None:
                continue
            try:
                when = (d / "score.json").stat().st_mtime
            except OSError:
                when = 0
            p2 = scan.get("phase2")
            eff = p2["final"] if p2 else scan["score"]       # the FINAL result once Phase 2 exists
            rows.append({"sha": fd.name, "manifest_key": d.name, "key": scan["key"],
                         "target": scan["source_name"], "date": scan["scanned_at"],
                         "gate": eff.get("gate"), "grade": eff.get("composite_grade"),
                         "phase1_gate": scan["score"].get("gate"),
                         "phase2_gate": p2["final"]["phase2_gate"] if p2 else None,
                         "_when": when})
    rows.sort(key=lambda r: r["_when"], reverse=True)
    for r in rows:
        r.pop("_when")
    return rows
