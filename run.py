#!/usr/bin/env python3
"""Phase 1 CLI: scan a submission and write its evidence card.

    python run.py <folder-or-git-url> [--commit SHA] [--out DIR] [--image IMG]

Runs intake, every scanner adapter and scoring, then writes
out/<overall-sha256>/: intake.json, findings.json, score.json, sbom.syft.json, report.md.
"""
from __future__ import annotations

import argparse
import functools
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from intake import run_intake
from report import build_report
from scanners import aguara, cisco_skill, deps, gitleaks, semgrep_bandit, skillspector
from scanners.runner import (DEFAULT_IMAGE, ToolError, ToolTimeout, docker_scan,
                             remove_volume, stage_target_volume)
from scoring import classify_roles, load_rubric, score_submission

_REPO = Path(__file__).resolve().parent

# engine name -> version command (run in the scanner image)
_VERSION_CMDS = {
    "gitleaks": ["gitleaks", "version"],
    "semgrep": ["semgrep", "--version"],
    "bandit": ["bandit", "--version"],
    "skillspector": ["skillspector", "--version"],
    "aguara": ["aguara", "version"],
    "cisco-skill-scanner": ["skill-scanner", "--version"],
    "osv-scanner": ["osv-scanner", "--version"],
    "syft": ["syft", "version"],
    "grype": ["grype", "version"],
}
_INSTRUCTION_OR_MANIFEST = ("skill.md", "readme", "pyproject.toml", "package.json", "dockerfile")


def _probe_versions(scan_fn, image):
    versions = {}
    for name, cmd in _VERSION_CMDS.items():
        try:
            run = scan_fn(cmd, ".", 300.0, image=image)
            m = re.search(r"[0-9]+\.[0-9]+\.[0-9]+", (run.stdout or "") + (run.stderr or ""))
            versions[name] = m.group(0) if m else "unknown"
        except (ToolTimeout, ToolError):
            versions[name] = "unknown"
    return versions


def _collect_file_texts(workdir: Path) -> dict:
    texts = {}
    for p in Path(workdir).rglob("*"):
        if not p.is_file():
            continue
        low = p.name.lower()
        if low in _INSTRUCTION_OR_MANIFEST or low.startswith("readme") or p.suffix == ".md":
            try:
                texts[p.relative_to(workdir).as_posix()] = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pass
    return texts


def run_pipeline(source, *, commit=None, out_root="out", image=DEFAULT_IMAGE,
                 scan_fn=docker_scan, scanned_at=None, source_name=None):
    """Run the whole pipeline; write outputs; return (out_dir, score, report_md)."""
    result = run_intake(source, commit=commit)
    workdir, intake = result.work_dir, result.data
    file_texts = _collect_file_texts(workdir)

    # Stage the target into a fast container-local docker volume so the scanners don't
    # read through a slow host bind mount. Only when using the real docker runner.
    staged = None
    active_scan_fn = scan_fn
    if scan_fn is docker_scan:
        staged = stage_target_volume(workdir, image=image)
        active_scan_fn = functools.partial(docker_scan, volume=staged)

    try:
        findings, not_evaluated, summaries = [], [], {}
        for name, adapter in (("gitleaks", gitleaks), ("semgrep_bandit", semgrep_bandit),
                              ("skillspector", skillspector), ("aguara", aguara),
                              ("cisco", cisco_skill), ("deps", deps)):
            r = adapter.run(workdir, scan_fn=active_scan_fn, image=image)
            findings += r.findings
            not_evaluated += r.not_evaluated
            if r.summary:
                summaries[name] = r.summary
        versions = _probe_versions(active_scan_fn, image)
    finally:
        if staged:
            remove_volume(staged)

    rubric = load_rubric()
    score = score_submission(findings, intake, summaries={"skillspector": summaries.get("skillspector", {}),
                                                          "cisco": summaries.get("cisco", {})},
                             not_evaluated=not_evaluated, file_texts=file_texts, rubric=rubric)

    paths = {f.get("file", "") for f in findings}
    paths |= {e["path"] for e in intake["files"]} | {e["path"] for e in intake["rejected_files"]}
    roles = classify_roles(sorted(p for p in paths if p), file_texts, rubric)

    semgrep_ruleset = (_REPO / "scanners" / "semgrep" / "rules" / "VERSION").read_text(encoding="utf-8").strip()
    grype_db = (summaries.get("deps") or {}).get("grype_db") or {}
    scanned_at = scanned_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    source_name = source_name or Path(str(source).rstrip("/")).name or str(source)

    report_md = build_report(
        intake=intake, findings=findings, score=score, summaries=summaries,
        versions=versions, roles=roles, rubric=rubric, scanned_at=scanned_at,
        source_name=source_name, semgrep_ruleset=semgrep_ruleset, grype_db=grype_db)

    out_dir = Path(out_root) / intake["overall_sha256"]
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "intake.json").write_text(json.dumps(intake, indent=2) + "\n", encoding="utf-8")
    (out_dir / "findings.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
    (out_dir / "score.json").write_text(json.dumps(score, indent=2) + "\n", encoding="utf-8")
    sbom = (summaries.get("deps") or {}).get("sbom")
    if sbom is not None:
        (out_dir / "sbom.syft.json").write_text(json.dumps(sbom) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(report_md, encoding="utf-8")
    return out_dir, score, report_md


def main(argv=None):
    parser = argparse.ArgumentParser(description="Phase 1 trust scan.")
    parser.add_argument("source", help="local folder or git URL")
    parser.add_argument("--commit", help="git commit SHA (git sources only)")
    parser.add_argument("--out", default="out", help="output root (default: out)")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="scanner image")
    args = parser.parse_args(argv)

    out_dir, score, _ = run_pipeline(args.source, commit=args.commit, out_root=args.out,
                                     image=args.image)
    print(f"{score['gate']}  (grade {score['composite_grade']})")
    print(f"wrote {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
