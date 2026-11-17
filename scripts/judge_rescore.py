#!/usr/bin/env python3
"""Re-score saved judge outputs under the current committee rules (NO new API calls).

    python scripts/judge_rescore.py [--runs-dir out/judge_eval_fixes] [--targets a,b,...]

For each target: reads <runs-dir>/<target>/run1.json (a judge.json document) and the
scan's intake.json, re-applies roles from judge/config.yaml (judge.judge.rederive), and
writes tests/golden/judge/eval_llama_demoted.json with before/after AI-flag results.
Labels and counts only -- no judge free text.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from judge.config import load_config        # noqa: E402
from judge.judge import rederive            # noqa: E402

DEFAULT_TARGETS = "greeter,word-count,skills-docx,env-exfil-inline"


def _view(doc):
    flags = doc.get("ai_flagged") or {}
    return {"ai_flagged": bool(flags.get("target")), "by": flags.get("by", []),
            "flagged_findings": len(flags.get("findings", {})),
            "low_confidence": (flags.get("low_confidence") or {}).get("by"),
            "hypotheses": len(doc.get("hypotheses", [])),
            "hypothesis_sources": sorted({s for h in doc.get("hypotheses", []) for s in h["sources"]}),
            "agreement_rate": (doc.get("agreement") or {}).get("rate"),
            "threat": (doc.get("agreement") or {}).get("threat")}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-dir", default=str(REPO / "out" / "judge_eval_fixes"))
    ap.add_argument("--out-root", default=str(REPO / "out"))
    ap.add_argument("--targets", default=DEFAULT_TARGETS)
    args = ap.parse_args(argv)

    cfg = load_config()
    roles = {"nvidia": cfg["nvidia"].get("role", "primary"),
             "ollama": cfg["ollama"].get("role", "secondary")}
    rows = []
    for name in [t for t in args.targets.split(",") if t]:
        doc = json.loads((Path(args.runs_dir) / name / "run1.json").read_text(encoding="utf-8"))
        intake = json.loads((Path(args.out_root) / doc["files_hash"] / doc["manifest_key"]
                             / "intake.json").read_text(encoding="utf-8"))
        manifest = (intake.get("seller_manifest") or {}).get("declared")
        bundled = [f["path"] for f in intake["files"] + intake["rejected_files"]]
        after = rederive(doc, manifest=manifest, bundled=bundled, roles=roles)
        ignored = {r["provider"]: r.get("ignored") for r in after["judges"] if r.get("ignored")}
        rows.append({"target": name, "before": _view(doc), "after": _view(after),
                     "secondary_ignored": ignored})
    out = {"rules": "AI-flagged only if the primary judge (Nemotron) flags; llama alone = "
                    "single-model flag (low confidence); llama triage and claims ignored",
           "roles": roles, "new_api_calls": 0, "source_runs": str(Path(args.runs_dir).name),
           "targets": rows}
    (REPO / "tests" / "golden" / "judge" / "eval_llama_demoted.json").write_text(
        json.dumps(out, indent=2) + "\n", encoding="utf-8")
    for r in rows:
        print(r["target"], "| before:", r["before"]["ai_flagged"], r["before"]["by"],
              "| after:", r["after"]["ai_flagged"], r["after"]["by"],
              "low-confidence:", r["after"]["low_confidence"],
              "| flagged findings", r["before"]["flagged_findings"], "->", r["after"]["flagged_findings"],
              "| hypotheses", r["before"]["hypotheses"], "->", r["after"]["hypotheses"],
              "| ignored", r["secondary_ignored"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
