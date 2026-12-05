"""Re-score saved results under rubric v2.0 (P2-6).

    python -m scoring.rescore [--out out] [--summary docs/history/p2-6-rescore.md]

For every fixture and target (the same list the sandbox run used) it reads, WITHOUT running
anything: the saved sandbox result out/<files-sha256>/behaviour.json, the seller manifest
manifests/<group>/<name>.json, and the saved Phase 1 result out/<files-sha256>/<manifest
sha256>/{score,findings,intake,meta}.json. It writes score_v2.json next to the Phase 1
files and prints the table. A target with no saved Phase 1 result for its exact files is
reported as such and is never scored as a pass.

If any malicious fixture comes out Passed the scoring is wrong: the run stops with exit
code 3 before writing the summary.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from intake.seller_manifest import load_manifest
from sandbox import exercise, ioc, run_all
from . import phase2

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_DIR = {"benign": "benign", "malicious": "malicious", "target": "targets"}


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None


def rescore_one(group: str, name: str, path: Path, out_dir: Path, rubric: dict,
                *, hash_fn=exercise._files_sha256, manifests_dir: Path = ROOT / "manifests", iocs=None):
    """-> row {"group", "name", "final", ...}, or None if there is no behaviour.json."""
    sha = hash_fn(path)
    behaviour = _read(out_dir / sha / "behaviour.json")
    if behaviour is None:
        return None
    mfile = manifests_dir / MANIFEST_DIR[group] / f"{name}.json"
    record = load_manifest(mfile) if mfile.is_file() else None
    declared = record["declared"] if record else None
    key = record["sha256"] if record else "no-manifest"
    run_dir = out_dir / sha / key
    p1 = _read(run_dir / "score.json")
    inputs = None
    if p1 is not None:
        meta = _read(run_dir / "meta.json") or {}
        inputs = {"findings": _read(run_dir / "findings.json") or [],
                  "intake": _read(run_dir / "intake.json") or {},
                  "roles": meta.get("roles") or {}}
    final = phase2.final_score(p1, inputs, behaviour, declared, rubric, iocs)
    final["files_sha256"] = sha
    if record:
        final["manifest_sha256"] = record["sha256"]
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "score_v2.json").write_text(json.dumps(final, indent=2) + "\n", encoding="utf-8",
                                           newline="\n")
    write_report(run_dir, p1, inputs, final, behaviour, rubric)
    return {"group": group, "name": name, "final": final, "sha256": sha}


def write_report(run_dir: Path, p1, inputs, final, behaviour, rubric) -> bool:
    """Rebuild <run>/report.md as the evidence card WITH Phase 2, from the saved Phase 1 files
    (findings, intake, meta, judge) and this result. Needs a saved Phase 1 result and its
    intake and meta; otherwise the existing report.md is left alone. -> True if written."""
    meta = _read(run_dir / "meta.json")
    if p1 is None or not inputs or not inputs.get("intake") or not isinstance(meta, dict):
        return False
    from report import build_report
    md = build_report(
        intake=inputs["intake"], findings=inputs["findings"], score=p1, summaries={},
        versions=meta.get("versions") or {}, roles=inputs["roles"], rubric=rubric,
        scanned_at=meta.get("scanned_at") or "unknown",
        source_name=meta.get("source_name") or "unknown",
        semgrep_ruleset=meta.get("semgrep_ruleset") or "unknown",
        grype_db=meta.get("grype_db") or {}, judge=_read(run_dir / "judge.json"),
        phase2={"final": final, "behaviour": behaviour})
    (run_dir / "report.md").write_text(md, encoding="utf-8", newline="\n")
    return True


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Re-score saved results under rubric v2.0.")
    ap.add_argument("--out", default=None, help="default: $ATP_OUT, else /var/lib/atp-ui/out; never under /mnt/")
    ap.add_argument("--summary", help="write the table to this markdown file")
    ap.add_argument("--intel-dir", default=str(ioc.INTEL_DIR),
                    help="folder with the approved known-bad host list (intel/approved.json)")
    return ap


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    from outroot import OutRootError, resolve_out_root
    try:
        a.out = str(resolve_out_root(a.out))
    except OutRootError as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2
    for stream in (sys.stdout, sys.stderr):              # the table uses an em dash
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    rubric = phase2.load_rubric_v2()
    iocs = ioc.load_approved(a.intel_dir)                 # None unless a list was approved
    print("known-bad host list: " + (f"{iocs.version} ({len(iocs)} indicators)" if iocs else "none approved"),
          file=sys.stderr)
    rows, missing = [], []
    for group, name, path in run_all.collect():
        row = rescore_one(group, name, path, Path(a.out), rubric, iocs=iocs)
        if row is None:
            missing.append(name)
        else:
            rows.append(row)
    table = phase2.render_table(rows)
    print(table)
    if missing:
        print("\nno behaviour.json (run sandbox.run_all first): " + ", ".join(missing),
              file=sys.stderr)
    try:
        phase2.assert_no_malicious_pass(rows)
    except phase2.MaliciousPassed as exc:
        print(f"\nFAILURE: {exc}", file=sys.stderr)
        return 3
    if a.summary:
        Path(a.summary).write_text("# P2-6 re-score (rubric v2.0)\n\n" + table + "\n",
                                   encoding="utf-8", newline="\n")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
