"""Tie a scan's result files to the scan that produced them.

The output folder out/<files-sha256>/<manifest-key>/ is shared by every scan of the same files, so an older scan's
score_v2.json can still be sitting there. Each scan therefore gets a run id:
  * the flow clears the previous run's score_v2.json and run.json when it starts (clear),
  * stamps the new score_v2.json with the run id,
  * and writes run.json LAST (write): run id, Phase 1 gate, final gate, and whether a sandbox result exists.
The page trusts a result only if verify() says so: run.json and the sandbox file carry the scan's run id and every gate
agrees with the scan's own final gate (from the listing log). Anything missing or disagreeing is not trusted, and the
page shows "Needs human review": it fails closed and never falls back to a file it cannot tie to this scan.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path

MARK = "run.json"
V2 = "score_v2.json"


def new_run_id() -> str:
    return uuid.uuid4().hex


def _read(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def clear(out_dir) -> None:
    """Remove the previous run's score files from the folder (the Phase 1 files are rewritten by the scan itself)."""
    for name in (V2, MARK):
        try:
            (Path(out_dir) / name).unlink()
        except FileNotFoundError:
            pass


def write(out_dir, run_id: str, *, files_sha256, phase1_gate, final_gate, final_rules=()) -> dict:
    """run.json, written after everything else. has_phase2 is true only if score_v2.json carries THIS run id."""
    v2 = _read(Path(out_dir) / V2)
    mark = {"run_id": run_id, "files_sha256": files_sha256, "phase1_gate": phase1_gate, "final_gate": final_gate,
            "final_rules": [str(r) for r in final_rules][:10],
            "has_phase2": bool(isinstance(v2, dict) and v2.get("run_id") == run_id)}
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    (Path(out_dir) / MARK).write_text(json.dumps(mark, indent=2) + "\n", encoding="utf-8", newline="\n")
    return mark


@dataclass
class Check:
    ok: bool
    reason: str = ""
    use_phase2: bool = False
    mark: dict | None = None


def verify(out_dir, run_id, job_gate) -> Check:
    """Can the files in out_dir be used to show THIS scan's result? job_gate is the scan's own final gate."""
    d = Path(out_dir)
    score = _read(d / "score.json")
    if not isinstance(score, dict):
        return Check(False, "the static result for this scan is missing")
    if not run_id:
        # a runner that records no run id (static only): nothing in the sandbox files can be tied to this scan
        if score.get("gate") != job_gate:
            return Check(False, "the result files disagree with the scan's final gate")
        return Check(True)
    mark = _read(d / MARK)
    if not isinstance(mark, dict) or mark.get("run_id") != run_id:
        return Check(False, "the result files do not belong to this scan")
    if mark.get("final_gate") != job_gate or mark.get("phase1_gate") != score.get("gate"):
        return Check(False, "the result files disagree with the scan's final gate")
    if mark.get("has_phase2"):
        v2 = _read(d / V2)
        if not isinstance(v2, dict) or v2.get("run_id") != run_id or v2.get("gate") != job_gate:
            return Check(False, "the sandbox result does not belong to this scan", mark=mark)
        return Check(True, use_phase2=True, mark=mark)
    # No sandbox result for this run: the final gate is the Phase 1 block, or the sandbox could not run (NotRated).
    if job_gate not in (score.get("gate"), "NotRated") or job_gate == "Passed":
        return Check(False, "there is no sandbox result for this scan", mark=mark)
    return Check(True, mark=mark)
