"""The web UI's scan path: the full flow behind a listing (P3-10).

    fetch -> quarantine -> Phase 1 -> advisory AI judge -> Phase 2 sandbox -> final gate -> listing state

make_runner(...) returns a job runner with the signature web/jobs.py calls:
    runner(source, commit, out_root, progress, source_name, manifest=None, judge=False)
        -> (out_dir | None, score-like {"gate", "composite_grade"}, "", {"listing_id", "state", "reason"})

The submitted files are copied into the quarantine store first and scanned from a verified copy of THAT
(listing/lifecycle.py); nothing runs on the original folder or clone. The sandbox needs the native gVisor engine,
so the UI has to be started where that engine is (scripts/start_ui_full.sh does it). Where it is not, a scan ends
in Needs review with the reason, never Passed.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path

from listing import flow, lifecycle
from listing.store import ListingStore

_HEX64 = re.compile(r"[0-9a-f]{64}")
_KEY = re.compile(r"[0-9a-f]{64}|no-manifest")


def default_fetch(source, commit, work_root, ref=None) -> Path:
    """Clone a git URL through intake (hooks off, nothing run) into a scratch directory; -> the directory."""
    from intake import run_intake
    Path(work_root).mkdir(parents=True, exist_ok=True)
    wd = Path(tempfile.mkdtemp(prefix="atp-fetch-", dir=str(work_root)))
    try:
        return Path(run_intake(source, commit=commit or None, work_dir=wd, validate=False, ref=ref or None).work_dir)
    except BaseException:
        shutil.rmtree(wd, ignore_errors=True)
        raise


def _read(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _result_of(out: Path, last: dict):
    """(out_dir or None, {"gate", "composite_grade"}) from the log entry that decided the listing."""
    ev = last.get("evidence") or {}
    gate = ev.get("gate") if isinstance(ev.get("gate"), str) else None
    res = ev.get("result")
    out_dir = None
    if isinstance(res, str) and "/" in res:
        sha, key = res.split("/", 1)
        if _HEX64.fullmatch(sha) and _KEY.fullmatch(key) and (out / sha / key).is_dir():
            out_dir = out / sha / key
    grade = None
    if out_dir is not None:
        v2 = _read(out_dir / "score_v2.json")
        if isinstance(v2, dict) and v2.get("gate") == gate:
            grade = v2.get("composite_grade")
    return out_dir, {"gate": gate, "composite_grade": grade}


def make_runner(*, run_pipeline=None, sandbox_fn=None, fetch_fn=None, sandbox_image=None, store_root=None):
    def runner(source, commit, out_root, progress, source_name, manifest=None, judge=False, ref=None, subpath=None):
        from intake import agent_root
        out = Path(out_root)
        store = ListingStore(store_root or out / "listings")
        work = out / ".work"
        progress("stage", "fetching")
        src = Path(str(source))
        fetch = fetch_fn or default_fetch
        fetched = None if src.is_dir() else (fetch(source, commit, work, ref=ref) if ref else fetch(source, commit, work))
        review_reason = None
        try:
            directory = src if fetched is None else Path(fetched)
            if fetched is not None:
                # Find the agent inside the repository: the folder from the link, the only agent folder found, or the
                # whole repository when none is found. Several folders: the user chooses (NeedsChoice).
                if subpath:
                    chosen = subpath
                    agent_root.resolve_subpath(directory, chosen)       # AgentPathError if missing or not allowed
                else:
                    cands = agent_root.find_candidates(directory)
                    if len(cands) > 1:
                        raise agent_root.NeedsChoice(cands)
                    chosen = cands[0] if cands else ""
                if chosen:
                    outside = agent_root.outside_references(directory, chosen)
                    if outside:
                        review_reason = "uses code outside the scanned folder: " + ", ".join(outside[:5])
                    directory = agent_root.resolve_subpath(directory, chosen)
            progress("stage", "quarantine")
            lid = lifecycle.submit(store, directory, name=source_name)
        finally:
            if fetched is not None:
                shutil.rmtree(Path(fetched), ignore_errors=True)
        from signing.attest import signer_for_scans      # signs each final result when ATP_SIGNING_KEY and COSIGN_PASSWORD are set
        scan_runner = flow.full_runner(out, run_pipeline=run_pipeline, sandbox_fn=sandbox_fn, judge=bool(judge),
                                       sandbox_image=sandbox_image, manifest=manifest, progress=progress,
                                       source_name=source_name, signer=signer_for_scans(), review_reason=review_reason)
        rec = lifecycle.scan(store, lid, scan_runner, work_root=work)
        progress("stage", "listing")
        last = store.log(lid)[-1]
        out_dir, score = _result_of(out, last)
        return out_dir, score, "", {"listing_id": lid, "state": rec["state"], "reason": last["reason"],
                                    "run_id": (last.get("evidence") or {}).get("run_id")}
    return runner
