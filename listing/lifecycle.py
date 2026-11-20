"""Listing lifecycle (P3-7): submit, scan, re-check, review.

    submit  -> quarantine the upload, record its files hash                    (submitted)
    scan    -> scanning; the gate decides: Blocked / NotRated / Passed          (blocked | needs_review | passed)
    recheck -> a passed listing is scanned again; a Blocked result delists it   (delisted)
    review  -> a reviewer decides a needs_review listing                        (passed | blocked)

A runner is `runner(scan_dir) -> {"gate", "files_sha256", "manifest_key", "evidence"}`. The scan always
runs on a verified copy made from the quarantine store, never on the upload itself. Anything that goes
wrong (a crash, an unknown gate, a result for different files, a blob that changed) ends in needs_review,
never in passed; and a gate is only honoured for the exact files hash that was submitted (rule 3).
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from . import detection, states, tooldiff
from .quarantine import QuarantineError, SubmissionError  # noqa: F401  (re-exported)
from .store import ListingStore, TransitionError  # noqa: F401  (re-exported)


class ReviewError(ValueError):
    pass


def files_hash(directory) -> str:
    """The pipeline's own hash of the exact files (intake overall_sha256)."""
    from intake import run_intake
    return run_intake(str(directory), validate=False).data["overall_sha256"]


def _clip(value, limit=500):
    """Keep evidence small: long strings cut, long lists shortened. Evidence is data, never file content."""
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "..."
    if isinstance(value, dict):
        return {str(k): _clip(v, limit) for k, v in list(value.items())[:40]}
    if isinstance(value, (list, tuple)):
        return [_clip(v, limit) for v in list(value)[:20]]
    return value if isinstance(value, (int, float, bool)) or value is None else str(value)[:limit]


def submit(store: ListingStore, source_dir, *, name: str, seller: str | None = None) -> str:
    name = " ".join(str(name or "").split())[:120]
    if not name:
        raise SubmissionError("a listing name is required")
    src = Path(source_dir)
    if not src.is_dir():
        raise SubmissionError("the upload is not a directory")
    sha = files_hash(src)
    ev = {"files_sha256": sha}
    if seller:
        ev["seller"] = str(seller)[:120]
    return store.create(name=name, source_dir=src, files_sha256=sha,
                        reason="submission received; files quarantined", evidence=ev)


def _evidence(rec, result, **extra) -> dict:
    ev = _clip(result.get("evidence") if isinstance(result, dict) and isinstance(result.get("evidence"), dict) else {})
    ev.update({"files_sha256": rec["files_sha256"]})
    if isinstance(result, dict):
        if result.get("gate") is not None:
            ev["gate"] = str(result["gate"])[:40]
        if result.get("manifest_key"):
            ev["manifest_key"] = str(result["manifest_key"])[:80]
    tools = result.get("tools") if isinstance(result, dict) else None
    if isinstance(tools, dict) and tools.get("tools_hash"):
        ev["tools_hash"] = str(tools["tools_hash"])[:64]
        ev["tool_count"] = len(tools.get("tools") or [])
    ev.update(_clip(extra))
    return ev


def _workdir(prefix, work_root) -> Path:
    """A fresh scratch directory for one scan copy. The scanners' docker engine must be able to see it, so
    the caller can name a root (out/.work); the default is the system temp directory."""
    if work_root is not None:
        Path(work_root).mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(work_root) if work_root is not None else None))


def _run(runner, scan_dir):
    """-> (result, None) or (None, error evidence). A crash is a value, not an exception."""
    try:
        return runner(scan_dir), None
    except Exception as exc:                                  # any scanner failure is "not completed"
        return None, f"{type(exc).__name__}: {exc}"[:300]


def transition_reason(gate, result) -> str:
    """The log reason for a scan outcome. A result may carry its own 'reason' (e.g. why the sandbox
    could not run); it is appended so the log says exactly why a listing needs review."""
    extra = result.get("reason") if isinstance(result, dict) and isinstance(result.get("reason"), str) else ""
    if gate == "Blocked":
        rules = ", ".join(str(r) for r in (((result.get("evidence") or {}).get("gate_reason") or {}).get("rules") or [])[:6])
        return "gate Blocked" + (f": {rules}" if rules else "")
    if gate == "Passed":
        return "gate Passed on the submitted files; listed"
    if gate == "NotRated":
        return "gate NotRated; needs review" + (f": {extra[:300]}" if extra else "")
    return f"gate not recognised ({str(gate)[:40]!r}); treated as not rated" + (f": {extra[:300]}" if extra else "")


def scan(store: ListingStore, lid: str, runner, *, work_root=None) -> dict:
    rec = store.get(lid)
    if rec is None:
        raise TransitionError("no such listing")
    store.transition(lid, states.SCANNING, reason="scan started",
                     evidence={"files_sha256": rec["files_sha256"]})
    work = _workdir("atp-listing-scan-", work_root)
    try:
        try:
            store.quarantine.scan_copy(lid, work / "files")
        except QuarantineError as exc:
            return store.transition(lid, states.NEEDS_REVIEW, reason="integrity check failed; scan not completed",
                                    evidence={"files_sha256": rec["files_sha256"], "error": str(exc)[:300]})
        result, error = _run(runner, work / "files")
        if error is not None:
            return store.transition(lid, states.NEEDS_REVIEW, reason="scan not completed",
                                    evidence={"files_sha256": rec["files_sha256"], "error": error})
        if not isinstance(result, dict):
            return store.transition(lid, states.NEEDS_REVIEW, reason="scan not completed: no usable result",
                                    evidence={"files_sha256": rec["files_sha256"], "error": "runner returned no result"})
        if result.get("files_sha256") != rec["files_sha256"]:
            return store.transition(lid, states.NEEDS_REVIEW,
                                    reason="the scan result is for different files (hash mismatch); not accepted",
                                    evidence=_evidence(rec, result, result_files_sha256=str(result.get("files_sha256"))[:64]))
        to = states.state_for_gate(result.get("gate"))
        reason = transition_reason(result.get("gate"), result)
        try:
            done = store.transition(lid, to, reason=reason, evidence=_evidence(rec, result))
        except QuarantineError as exc:                         # a blob changed before it could be listed
            return store.transition(lid, states.NEEDS_REVIEW, reason="integrity check failed; not listed",
                                    evidence=_evidence(rec, result, error=str(exc)[:300]))
        if to == states.PASSED and isinstance(result.get("tools"), dict):
            store.save_tools(lid, result["tools"])             # baseline for MCP tool-definition re-checks
        if to == states.PASSED and isinstance(result.get("versions"), dict):
            store.set_checked_with(lid, result["versions"])    # the detection versions it passed with
        return done
    finally:
        shutil.rmtree(work, ignore_errors=True)


def recheck(store: ListingStore, lid: str, runner, *, reason: str, work_root=None, detection_update=None) -> dict:
    """Scan a PASSED listing again. Blocked (or files that no longer match their hashes) -> delisted.
    Anything else leaves it listed and is logged as a re-check event."""
    rec = store.get(lid)
    if rec is None or rec["state"] != states.PASSED:
        raise TransitionError("only passed listings can be re-checked")
    du = detection_update
    if du:
        names = ", ".join(du.get("changed") or []) or "forced re-check"
        reason = f"detection update ({names}): {reason}" if reason else f"detection update ({names})"
    why = " ".join(str(reason or "re-check").split())[:200]
    work = _workdir("atp-listing-recheck-", work_root)
    try:
        try:
            store.listed.scan_copy(lid, work / "files")
        except QuarantineError as exc:
            return store.transition(lid, states.DELISTED,
                                    reason=f"{why}; the listed files no longer match their recorded hashes",
                                    evidence={"files_sha256": rec["files_sha256"], "error": str(exc)[:300]})
        result, error = _run(runner, work / "files")
        if error is not None or not isinstance(result, dict) or result.get("incomplete"):
            more = f": {str(result.get('reason'))[:200]}" if isinstance(result, dict) and result.get("reason") else ""
            return store.record_event(lid, reason=f"{why}; re-check not completed (listing unchanged){more}",
                                      evidence={"files_sha256": rec["files_sha256"], "gate": "not evaluated",
                                                "error": error or (str(result.get("reason"))[:300] if isinstance(result, dict) else "no usable result")})
        if result.get("files_sha256") != rec["files_sha256"]:
            return store.record_event(lid, reason=f"{why}; re-check result is for different files (not used)",
                                      evidence=_evidence(rec, result, result_files_sha256=str(result.get("files_sha256"))[:64]))
        worse = result.get("gate") == "Blocked" or (du is not None and result.get("gate") == "NotRated")
        if worse:
            gate = str(result.get("gate"))
            rules = ", ".join(str(r) for r in ((result.get("evidence") or {}).get("gate_reason") or {}).get("rules", [])[:6])
            ev = _evidence(rec, result)
            if du is not None:                                 # a detection update: log it before the state change
                store.record_event(
                    lid, kind="detection_update",
                    reason=f"detection update: {', '.join(du.get('changed') or []) or 'forced re-check'} changed; "
                           f"final gate Passed -> {gate}" + (f" ({rules})" if rules else ""),
                    evidence={**ev, "versions_before": _clip(du.get("before") or {}), "versions_after": _clip(du.get("after") or {}),
                              "changed": list(du.get("changed") or []), "gate_before": "Passed", "gate_after": gate})
            return store.transition(lid, states.DELISTED,
                                    reason=f"{why}; re-check gate {gate}" + (f": {rules}" if rules else ""), evidence=ev)
        base = store.tools(lid)
        if base is not None:                                   # an MCP server: compare its tool definitions
            new = result.get("tools")
            if not isinstance(new, dict) or not new.get("tools_hash"):
                return store.record_event(
                    lid, reason=f"{why}; could not compare tool definitions (the re-check returned none); listing unchanged",
                    evidence=_evidence(rec, result, tools_hash_before=str(base.get("tools_hash"))[:64]))
            if tooldiff.changed(base, new):
                return _tools_changed(store, lid, rec, base, new, result)
        extra = {}
        if du is not None:
            extra = {"versions_before": _clip(du.get("before") or {}), "versions_after": _clip(du.get("after") or {}),
                     "changed": list(du.get("changed") or [])}
        done = store.record_event(lid, reason=f"{why}; re-check gate {str(result.get('gate'))[:20]}",
                                  evidence=_evidence(rec, result, **extra))
        if du is not None:
            store.set_checked_with(lid, du.get("after") or {})
        return done
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _tools_changed(store, lid, rec, base, new, result) -> dict:
    """The server's tool definitions differ from those recorded at listing, with no new submission (same files):
    log a "changed after listing" event, keep the diff for the listing page, and move to needs_review."""
    from datetime import datetime, timezone
    diff = tooldiff.diff_tools(base["tools"], new["tools"])
    before, after = str(base["tools_hash"])[:64], str(new["tools_hash"])[:64]
    store.save_tool_change(lid, {"detected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                 "tools_hash_before": before, "tools_hash_after": after, "diff": diff, "after": new})
    store.record_event(lid, kind="changed_after_listing", reason=f"changed after listing: {diff['summary']}",
                       evidence={"files_sha256": rec["files_sha256"], "tools_hash_before": before,
                                 "tools_hash_after": after, "changed": [c["name"] for c in diff["changed"]][:20],
                                 "added": diff["added"][:20], "removed": diff["removed"][:20]})
    return store.transition(
        lid, states.NEEDS_REVIEW,
        reason="tool definitions changed after listing without a new submission; files quarantined until reviewed",
        evidence=_evidence(rec, result, tools_hash_before=before, tools_hash_after=after, summary=diff["summary"]))


def recheck_all(store: ListingStore, runner, versions: dict, *, force: bool = False, dry_run: bool = False,
                work_root=None) -> list:
    """Re-check every PASSED listing whose recorded detection versions differ from `versions` (or all, with force).
    A worse final gate delists it with a "detection update" event and evidence; a re-check that could not be
    completed leaves it listed and is retried next time. -> one row per passed listing."""
    rows = []
    for rec in sorted((r for r in store.list() if r.get("state") == states.PASSED), key=lambda r: r.get("created_at", "")):
        lid = rec["id"]
        diff = detection.changed(rec.get("checked_with"), versions)
        row = {"id": lid, "name": rec.get("name"), "changed": diff}
        if not force and not diff:
            rows.append({**row, "action": "up to date", "state": rec["state"]})
            continue
        if dry_run:
            rows.append({**row, "action": "would re-check", "state": rec["state"]})
            continue
        try:
            done = recheck(store, lid, runner, reason="", work_root=work_root,
                           detection_update={"before": rec.get("checked_with"), "after": versions, "changed": diff})
        except TransitionError:
            continue
        last = store.log(lid)[-1]
        if done["state"] == states.DELISTED:
            action = "delisted"
        elif "re-check not completed" in last.get("reason", ""):
            action = "re-check not completed"
        else:
            action = "re-checked, still listed"
        rows.append({**row, "action": action, "state": done["state"]})
    return rows


def review(store: ListingStore, lid: str, *, decision: str, reviewer: str, reason: str) -> dict:
    """A human decides a needs_review listing. Needs a reviewer name and a reason; recorded in the log."""
    if decision not in (states.PASSED, states.BLOCKED):
        raise ReviewError("decision must be 'passed' or 'blocked'")
    if not str(reviewer or "").strip() or not str(reason or "").strip():
        raise ReviewError("a reviewer and a reason are required")
    rec = store.get(lid)
    if rec is None:
        raise TransitionError("no such listing")
    done = store.transition(lid, decision, reason=" ".join(str(reason).split())[:400],
                            evidence={"files_sha256": rec["files_sha256"], "reviewer": str(reviewer)[:80],
                                      "decision": decision})
    if decision == states.PASSED:
        store.accept_tool_change(lid, reviewer)               # changed tools the reviewer passed become the baseline
    return done


def pipeline_runner(out_root, *, run_pipeline=None, final_fn=None):
    """A runner that calls the real pipeline (run.run_pipeline) on the scan copy.

    The pipeline's gate is Phase 1. A Phase 1 pass is not enough to list: without final_fn (which supplies
    the Phase 2 sandbox/behaviour result: final_fn(files_sha256, manifest_key, scan_dir) -> {"gate", "evidence"})
    a Phase 1 Passed is reported as NotRated, so it goes to review. Blocked and NotRated pass through."""
    def run(scan_dir):
        runp = run_pipeline
        if runp is None:
            import run as pipeline
            runp = pipeline.run_pipeline
        out_dir, score = runp(str(scan_dir), out_root=str(out_root), source_name="listing")[:2]
        sha, key, gate = out_dir.parent.name, out_dir.name, score.get("gate")
        ev = {"gate_reason": score.get("gate_reason"), "phase1_gate": gate, "result": f"{sha}/{key}"}
        if gate == "Passed":
            if final_fn is None:
                gate = "NotRated"
                ev["phase2"] = "Phase 2 sandbox check was not run for this listing, so a Phase 1 pass is not enough"
            else:
                final = final_fn(sha, key, scan_dir)
                gate = final.get("gate")
                ev.update(final.get("evidence") or {})
        return {"gate": gate, "files_sha256": sha, "manifest_key": key, "evidence": ev}
    return run
