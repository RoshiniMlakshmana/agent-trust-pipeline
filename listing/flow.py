"""The full flow behind a listing (P3-8): Phase 1 -> AI judge (advisory) -> Phase 2 sandbox -> final gate.

    full_runner(out_root, ...) -> runner(scan_dir) -> {"gate", "files_sha256", "manifest_key", "evidence", "reason"?}

  1. Phase 1: run.run_pipeline on the verified scan copy (static scanners + scoring). With judge=True the
     advisory AI judge runs inside it, AFTER the rated outputs are frozen, so it can only add notes to
     judge.json; it never changes a gate (CLAUDE.md Phase 2 rule 5).
  2. Phase 2: the sandbox exercises the files (gVisor, canary secrets only, default-deny network) and writes
     behaviour.json. If Phase 1 is already Blocked the sandbox is NOT run: known-bad code is not executed
     when there is nothing left to decide.
  3. Final gate: scoring.phase2.final_score combines both (and the approved known-bad host list). The listing
     state follows this gate, via listing.lifecycle.

Rule 4 throughout: if the sandbox cannot run (engine down, runtime missing, crash) or its result is for other
files, the gate is NotRated, the listing goes to needs_review with that reason, and it is never passed.
"""
from __future__ import annotations

import functools
import json
from pathlib import Path

from . import detection, runmark, tooldiff


def _read(path: Path, default=None):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _judge_stage(out_dir: Path, requested: bool) -> dict:
    """What the advisory judge did, for the log. Never affects the gate."""
    if not requested:
        return {"stage": "judge", "advisory": True, "status": "not requested"}
    doc = _read(out_dir / "judge.json")
    if not isinstance(doc, dict):
        return {"stage": "judge", "advisory": True, "status": "not run or no result"}
    providers = [f"{j.get('provider')}: {j.get('status')}" for j in doc.get("judges", []) if isinstance(j, dict)]
    return {"stage": "judge", "advisory": True, "status": "recorded", "providers": providers[:4],
            "ai_flagged": len(doc.get("ai_flagged") or [])}


def default_sandbox(scan_dir, files_sha256, image=None):
    """Exercise the files in the gVisor sandbox (needs the native engine; see docs/sandbox-setup.md).
    image: a hash-locked dependency image for a Python MCP server (see sandbox/run_all.image_for)."""
    from sandbox import exercise
    kw = {"image": image} if image else {}
    return exercise.exercise_target(Path(scan_dir), files_sha256, "auto", **kw)


def _not_rated(sha, key, stages, ev, reason):
    """NotRated because the flow could not be completed (engine down, crash, wrong files): marked incomplete, so a
    re-check never treats it as a worse gate."""
    stages.append({"stage": "final", "gate": "NotRated"})
    return {"gate": "NotRated", "files_sha256": sha, "manifest_key": key, "reason": reason[:300], "incomplete": True,
            "evidence": {**ev, "stages": stages}}


def full_runner(out_root, *, run_pipeline=None, sandbox_fn=None, judge: bool = True, iocs="approved",
                sandbox_image=None, manifest=None, progress=None, source_name="listing", versions_fn=None,
                signer=None, review_reason=None):
    """manifest: path of a validated seller manifest (what the seller declares); progress(event, value): the web
    UI's progress callback; source_name: the label shown on result pages; signer(out_dir, info) -> dict: signs
    each FINAL result with a cosign attestation (signing/attest.py); a failure to sign never changes a gate, and
    an incomplete result (sandbox could not run) is not a final result and is not signed."""
    emit = progress or (lambda *a: None)

    def phase1_progress(event, value):
        if event == "stage" and value == "done":
            return                                     # Phase 1's own "done"; the flow is not finished yet
        emit(event, value)

    def run(scan_dir):
        try:
            vers = (versions_fn or detection.current_versions)()                # what this result is produced with
        except Exception:                                                         # versions are provenance, not a gate
            vers = {}
        run_id = runmark.new_run_id()                    # ties the result files to THIS scan (listing/runmark.py)
        res = _run(scan_dir, vers, run_id)
        res["versions"] = vers
        res["run_id"] = run_id
        ev = res.setdefault("evidence", {})
        ev["run_id"] = run_id
        shown = str(ev.get("result") or "")
        if "/" in shown:                                 # written LAST: run id, Phase 1 gate, final gate, sandbox result?
            sha, key = shown.split("/", 1)
            rules = ((ev.get("gate_reason") or {}).get("rules")) or (["behaviour_not_evaluated"] if res.get("incomplete") else [])
            runmark.write(Path(out_root) / sha / key, run_id, files_sha256=sha, phase1_gate=ev.get("phase1_gate"),
                          final_gate=res.get("gate"), final_rules=rules)
        return res

    def attest_result(out_dir, vers, **info):
        """Sign a final result; the outcome goes into the evidence. Never raises, never changes a gate."""
        emit("stage", "signing")                           # the web UI's flowchart: phase 7
        if signer is None:
            return {"signed": False, "reason": "no signing key configured"}
        try:
            return signer(out_dir, {"versions": vers, **info})
        except Exception as exc:
            return {"signed": False, "error": f"{type(exc).__name__}: {exc}"[:300]}

    def _run(scan_dir, vers, run_id):
        from scoring import phase2
        from sandbox import exercise, ioc

        runp = run_pipeline
        if runp is None:
            import run as pipeline
            runp = pipeline.run_pipeline
        declared = None
        if manifest:
            try:
                from intake.seller_manifest import load_manifest
                declared = load_manifest(manifest)["declared"]
            except Exception as exc:                      # a manifest that cannot be read is not silently ignored
                from .lifecycle import files_hash
                return {"gate": "NotRated", "files_sha256": files_hash(scan_dir), "manifest_key": "no-manifest",
                        "reason": f"the seller manifest could not be read ({type(exc).__name__}); not rated",
                        "evidence": {"stages": [{"stage": "phase1", "gate": None, "status": "not run: manifest unreadable"}]}}
        out_dir, score = runp(str(scan_dir), out_root=str(out_root), source_name=source_name, judge=judge,
                              manifest=manifest, progress=phase1_progress,
                              cache_dir=str(Path(out_root) / ".scan_cache"))[:2]
        out_dir = Path(out_dir)
        runmark.clear(out_dir)          # an earlier scan of the same files left its score_v2.json here: it is not this scan's
        sha, key, p1_gate = out_dir.parent.name, out_dir.name, score.get("gate")
        stages = [{"stage": "phase1", "gate": p1_gate}, _judge_stage(out_dir, judge)]
        ev = {"phase1_gate": p1_gate, "gate_reason": score.get("gate_reason"), "result": f"{sha}/{key}"}

        if p1_gate == "Blocked":
            stages += [{"stage": "phase2", "gate": None,
                        "status": "not run: Phase 1 already Blocked, and known-bad code is not run"},
                       {"stage": "final", "gate": "Blocked"}]
            att = attest_result(out_dir, vers, files_sha256=sha, manifest_key=key, final_gate="Blocked",
                                phase1_gate=p1_gate, phase2_gate="not run", grade=None,
                                rubric_version=score.get("rubric_version"), gate_reason=score.get("gate_reason"),
                                result=f"{sha}/{key}")
            return {"gate": "Blocked", "files_sha256": sha, "manifest_key": key,
                    "evidence": {**ev, "stages": stages, "attestation": att}}

        emit("stage", "sandbox")
        try:
            behaviour = (sandbox_fn or functools.partial(default_sandbox, image=sandbox_image))(scan_dir, sha)
        except Exception as exc:                              # engine down, runtime missing, crash
            stages.append({"stage": "phase2", "gate": None, "status": "sandbox could not run"})
            return _not_rated(sha, key, stages, {**ev, "error": f"{type(exc).__name__}: {exc}"[:300]},
                              f"sandbox could not run: {type(exc).__name__}: {exc}")
        if not isinstance(behaviour, dict) or behaviour.get("files_sha256") != sha:
            stages.append({"stage": "phase2", "gate": None, "status": "result for different files"})
            return _not_rated(sha, key, stages, ev, "the sandbox result is for different files (hash mismatch); not used")

        exercise.write_behaviour(behaviour, out_root)
        emit("stage", "final gate")
        inputs = {"findings": _read(out_dir / "findings.json", []), "intake": _read(out_dir / "intake.json", {}),
                  "roles": (_read(out_dir / "meta.json", {}) or {}).get("roles") or {}}
        final = phase2.final_score(score, inputs, behaviour, declared, phase2.load_rubric_v2(),
                                   ioc.load_approved() if iocs == "approved" else iocs)
        final["files_sha256"] = sha
        final["run_id"] = run_id
        if review_reason and final.get("gate") == "Passed":
            # The chosen folder uses code from elsewhere in the repository that was not scanned: a person must look.
            # Only ever Passed -> NotRated; a Blocked or NotRated result is left exactly as it is.
            final["gate"], final["composite_grade"] = "NotRated", None
            why = final.setdefault("gate_reason", {})
            why["rules"] = list(why.get("rules") or []) + ["uses_code_outside_folder"]
            why["triggers"] = list(why.get("triggers") or []) + [review_reason]
        (out_dir / "score_v2.json").write_text(json.dumps(final, indent=2) + "\n", encoding="utf-8", newline="\n")
        gate = final["gate"]
        stages += [{"stage": "phase2", "gate": final.get("phase2_gate")}, {"stage": "final", "gate": gate}]
        evidence = {**ev, "phase2_gate": final.get("phase2_gate"), "gate_reason": final.get("gate_reason"),
                    "phase1_gate_reason": score.get("gate_reason"), "stages": stages,
                    "behaviour": {"runs": len(behaviour.get("runs", [])), "hosts": len(behaviour.get("hosts", [])),
                                  "not_evaluated": [n.get("item") for n in behaviour.get("not_evaluated", [])][:8]}}
        out = {"gate": gate, "files_sha256": sha, "manifest_key": key, "evidence": evidence}
        tools = tooldiff.snapshot_from_behaviour(behaviour)      # MCP servers: the tool definitions of this run
        if tools is not None:
            out["tools"] = tools
        down = ([n for n in behaviour.get("not_evaluated", []) if n.get("item") in ("sandbox", "exerciser")]
                if gate == "NotRated" else [])
        if down:
            evidence["attestation"] = {"signed": False, "reason": "not a final result: the sandbox could not run"}
        else:
            evidence["attestation"] = attest_result(
                out_dir, vers, files_sha256=sha, manifest_key=key, final_gate=gate, phase1_gate=p1_gate,
                phase2_gate=final.get("phase2_gate"), grade=final.get("composite_grade"),
                rubric_version=final.get("rubric_version"), gate_reason=final.get("gate_reason"),
                tools_hash=(tools or {}).get("tools_hash"), result=f"{sha}/{key}")
        if gate == "NotRated":
            if down:
                out["reason"] = f"sandbox could not run: {down[0].get('reason', 'not evaluated')}"[:300]
                out["incomplete"] = True
            else:
                trig = (final.get("gate_reason") or {}).get("triggers") or []
                out["reason"] = str(trig[0])[:300] if trig else "final gate NotRated"
        return out
    return run
