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

from listing import flow, lifecycle, states
from listing.store import ListingStore

from . import reuse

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


def _reused_result(out: Path, store: ListingStore, doc: dict, sha: str):
    """The (out_dir, score, "", info) tuple for a saved result, or None if its listing no longer agrees with it."""
    from listing import states
    lid = doc.get("listing_id")
    rec = store.get(lid) if lid else None
    if not rec or rec.get("files_sha256") != sha or rec.get("state") in (states.SUBMITTED, states.SCANNING):
        return None
    log = store.log(lid)
    if not log:
        return None
    out_dir = out / doc["fingerprint"]["files_sha256"] / doc["fingerprint"]["manifest_key"]
    meta = _read(out_dir / "meta.json") or {}
    when = str(doc.get("scanned_at") or meta.get("scanned_at") or "an earlier date")
    reused = {"scanned_at": when, "judge_date": reuse.judge_date(out_dir), "fingerprint_files": sha}
    return (out_dir, {"gate": doc["gate"], "composite_grade": doc.get("grade")}, "",
            {"listing_id": lid, "state": rec["state"], "reason": log[-1]["reason"], "run_id": doc["run_id"],
             "reused": reused})


def make_runner(*, run_pipeline=None, sandbox_fn=None, fetch_fn=None, sandbox_image=None, store_root=None,
                fingerprint_fn=None):
    """fingerprint_fn(files_sha256, manifest) -> dict | None: what a scan started now would run under (web/reuse.py).
    None means 'cannot be determined': never reused."""
    def runner(source, commit, out_root, progress, source_name, manifest=None, judge=False, ref=None, subpath=None,
               force=False):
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
            fp = None
            try:
                sha_now = lifecycle.files_hash(directory)
                fp = (fingerprint_fn or reuse.current_fingerprint)(sha_now, manifest)
            except Exception:                                  # cannot fingerprint: a normal scan, never a reuse
                fp = None
            if fp and not force and not review_reason:
                doc = reuse.find(out, fp)
                hit = _reused_result(out, store, doc, sha_now) if doc else None
                if hit is not None:
                    return hit                                 # same files, manifest, rubrics, scanners and IOC list
            reuse.clear(out, fp)                               # a new scan of these files starts: the old record is stale
            progress("stage", "quarantine")
            lid = lifecycle.submit(store, directory, name=source_name)
        finally:
            if fetched is not None:
                shutil.rmtree(Path(fetched), ignore_errors=True)
        from signing.attest import signer_for_scans      # signs each final result when ATP_SIGNING_KEY and COSIGN_PASSWORD are set
        scan_runner = flow.full_runner(out, run_pipeline=run_pipeline, sandbox_fn=sandbox_fn, judge=bool(judge),
                                       sandbox_image=sandbox_image, manifest=manifest, progress=progress,
                                       source_name=source_name, signer=signer_for_scans(), review_reason=review_reason)
        box = {}

        def tracked(scan_dir):
            box["result"] = scan_runner(scan_dir)              # a crash leaves box empty: nothing is recorded
            return box["result"]

        rec = lifecycle.scan(store, lid, tracked, work_root=work)
        progress("stage", "listing")
        last = store.log(lid)[-1]
        out_dir, score = _result_of(out, last)
        run_id = (last.get("evidence") or {}).get("run_id")
        if fp and out_dir is not None and rec["state"] in (states.PASSED, states.BLOCKED, states.NEEDS_REVIEW):
            from . import summary
            judge_ok = (not judge) or summary.judge_evaluated(_read(out_dir / "judge.json"))
            reuse.record(out, fp, run_id=run_id, gate=score.get("gate"), grade=score.get("composite_grade"),
                         listing_id=lid, scanned_at=(_read(out_dir / "meta.json") or {}).get("scanned_at"),
                         source_name=source_name, result=box.get("result"), judge_ok=judge_ok,
                         review_reason=review_reason)
        return out_dir, score, "", {"listing_id": lid, "state": rec["state"], "reason": last["reason"],
                                    "run_id": run_id}
    return runner
