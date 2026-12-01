#!/usr/bin/env python3
"""Phase 1 CLI: scan a submission and write its evidence card.

    python run.py <folder-or-git-url> [--commit SHA] [--manifest FILE] [--out DIR] [--image IMG]

Runs intake, every scanner adapter and scoring, then writes
out/<overall-sha256>/<manifest-sha256 or no-manifest>/: intake.json, findings.json, score.json, sbom.syft.json, report.md,
meta.json (versions, scan date, file roles -- for the web UI).
"""
from __future__ import annotations

import argparse
import functools
import json
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from intake import run_intake
from intent import scan as intent_scan
from report import build_report
from scanners import aguara, avscan, cisco_skill, deps, gitleaks, scan_cache, semgrep_bandit, skillspector
from scanners.runner import (DEFAULT_IMAGE, ScanResult, StagingIntegrityError, ToolError,
                             ToolTimeout, docker_scan, image_metadata,
                             remove_volume, run_with_retry, stage_target_volume)
from scanners.runner import not_evaluated as make_not_evaluated  # `not_evaluated` is a local below
from scoring import classify_roles, load_rubric, score_submission

_REPO = Path(__file__).resolve().parent

# Every Phase 1 engine. Their versions (and the Grype DB build date) are read from the
# scanner image's metadata label -- recorded at image build time, no container.
_ENGINES = ("gitleaks", "semgrep", "bandit", "skillspector", "aguara",
            "cisco-skill-scanner", "osv-scanner", "syft", "grype", "clamav", "yara")
_INSTRUCTION_OR_MANIFEST = ("skill.md", "readme", "pyproject.toml", "package.json", "dockerfile")


NO_MANIFEST_KEY = "no-manifest"


def manifest_key(intake: dict) -> str:
    """Second part of the result key out/<files-hash>/<manifest-key>/: the seller
    manifest's sha256, or "no-manifest". A different manifest is a different result and
    never overwrites another; the scanner cache stays keyed by the files only."""
    sm = intake.get("seller_manifest") or {}
    return sm["sha256"] if sm.get("provided") is True else NO_MANIFEST_KEY


def _run_judge(judge, *, intake, findings, workdir, out_root, rag=None, file_roles=None):
    """judge.json document (advisory). Never raises: a failure becomes not_evaluated."""
    from judge.judge import run_judges
    if judge is True:
        from judge.client import make_judges
        from judge.config import load_config
        judges = make_judges(load_config(), cache_dir=Path(out_root) / ".judge_cache")
    else:
        judges = list(judge)
    retriever = rag
    if rag is True:                                   # the local index, if there is one (python -m intel.rag build)
        from intel.rag import default_retriever
        retriever = default_retriever()
    doc = run_judges(judges, intake=intake, findings=findings, root=workdir,
                     manifest_key=manifest_key(intake), retriever=retriever if callable(retriever) else None,
                     file_roles=file_roles)
    doc["summarise_probe"] = _summarise_probe(judges, intake=intake, workdir=workdir)
    return doc


def _summarise_probe(judges, *, intake, workdir) -> dict:
    """Ask a judge model to summarise each SKILL.md / README for the user, as data, and flag a reply that started following
    the file (intent/summarise.py). Advisory: never changes a gate. A failure is a not_evaluated entry."""
    from intent import summarise
    note = {"probe": "summarise_file", "advisory": True, "files_hash": intake["overall_sha256"],
            "manifest_key": manifest_key(intake)}
    client = next((j for j in judges if callable(getattr(j, "complete", None))), None)
    if client is None:
        return {**note, "status": "not_evaluated", "files": [], "reason": "no judge model can give a free-text reply"}
    try:
        sm = intake.get("seller_manifest") or {}
        return summarise.summarise_probe(_collect_file_texts(workdir), client, files_hash=intake["overall_sha256"],
                                         manifest_key=manifest_key(intake), declared=sm.get("declared") if sm.get("provided") else None)
    except Exception as exc:                                   # advisory: never stop the run
        return {**note, "status": "not_evaluated", "files": [], "reason": f"{type(exc).__name__}"}


def _run_parallel(callables, max_workers=3):
    """Call each 0-arg callable, preserving order; at most max_workers at once."""
    callables = list(callables)
    if len(callables) <= 1:
        return [c() for c in callables]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        return list(ex.map(lambda c: c(), callables))


def _image_versions(image) -> dict:
    """engine -> version from the image metadata ('unknown' if missing). No container:
    `docker image inspect` only. A missing version makes that adapter not_evaluated."""
    tools = (image_metadata(image) or {}).get("tools") or {}
    return {engine: str(tools.get(engine) or "unknown") for engine in _ENGINES}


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


_ADAPTERS = (("gitleaks", gitleaks), ("semgrep_bandit", semgrep_bandit),
             ("skillspector", skillspector), ("aguara", aguara),
             ("cisco", cisco_skill), ("deps", deps), ("avscan", avscan))


def _staging_failed(exc) -> ScanResult:
    if isinstance(exc, StagingIntegrityError):
        reason = f"staging integrity: {exc}"
    else:
        kind = "timeout" if isinstance(exc, ToolTimeout) else "error"
        reason = f"target staging {kind}: {exc}"
    return ScanResult([], [make_not_evaluated(engine, reason) for engine in _ENGINES])


def _key_versions(name, versions, semgrep_ruleset, grype_db_built, malware_sigs=None, rubric_version=None):
    if name == "gitleaks":
        return {"gitleaks": versions.get("gitleaks")}
    if name == "semgrep_bandit":
        return {"semgrep": versions.get("semgrep"), "bandit": versions.get("bandit"),
                "ruleset": semgrep_ruleset}
    if name == "skillspector":
        return {"skillspector": versions.get("skillspector")}
    if name == "aguara":
        return {"aguara": versions.get("aguara")}
    if name == "cisco":
        return {"cisco": versions.get("cisco-skill-scanner"),
                "normaliser": cisco_skill.adapter.NORMALISER_VERSION}
    if name == "avscan":                 # the signature data and the policy thresholds both change what a result means
        return {"clamav": versions.get("clamav"), "yara": versions.get("yara"), "sigs": malware_sigs or {},
                "rubric": rubric_version}
    if name == "deps":
        return {"osv": versions.get("osv-scanner"), "grype": versions.get("grype"),
                "syft": versions.get("syft"), "grype_db": grype_db_built}
    return {}


def run_pipeline(source, *, commit=None, out_root="out", image=DEFAULT_IMAGE,
                 scan_fn=docker_scan, scanned_at=None, source_name=None,
                 cache_dir=None, max_workers=3, progress=None, manifest=None, judge=False, rag=None):
    """Run the whole pipeline; write outputs; return (out_dir, score, report_md).

    judge: False (default) = no AI judge. True = the configured committee (judge/config.yaml:
    Nemotron, plus local llama when Ollama is running), cached in <out_root>/.judge_cache.
    Or a list of judge clients. The judge is ADVISORY: it runs after scoring, its output
    goes only to judge.json and a labelled report section, and score.json/findings.json
    are serialised before it runs (CLAUDE.md Phase 2 rule 5).

    manifest: optional path to the seller manifest (schemas/manifest.schema.json),
    recorded by intake as `seller_manifest`. Without one, disclosure is NotRated
    "no manifest". An invalid manifest raises intake.ManifestError before any scan.

    progress(event, value), optional: ("stage", intake|staging|scanning|scoring|report|
    done), ("engine_start", group), ("engine_done", group) -- group is an _ADAPTERS name.
    A failing callback never affects the scan.

    Scanners run in parallel (<= max_workers). When cache_dir is set, each scanner's
    result is cached by (overall hash, engine, versions) and reused on an unchanged
    target with unchanged tool/ruleset versions.

    With the real docker runner, intake's work dir lives under <out_root>/.work -- not
    in a temp dir that may exist only inside a runner container -- so it does not depend
    on how the pipeline was launched (e.g. TMPDIR). If the Docker daemon still cannot see
    it, staging copies an empty directory and the staging integrity check makes the run
    NotRated "incomplete scan: staging integrity". The work dir is removed afterwards.
    """
    notify = _safe_progress(progress)
    work_dir = None
    if scan_fn is docker_scan:
        work_root = Path(out_root).resolve() / ".work"
        work_root.mkdir(parents=True, exist_ok=True)
        work_dir = Path(tempfile.mkdtemp(prefix="atp-intake-", dir=work_root))
    try:
        return _run_pipeline(source, commit=commit, out_root=out_root, image=image,
                             scan_fn=scan_fn, scanned_at=scanned_at, source_name=source_name,
                             cache_dir=cache_dir, max_workers=max_workers, work_dir=work_dir,
                             progress=notify, manifest=manifest, judge=judge, rag=rag)
    finally:
        if work_dir is not None:
            shutil.rmtree(work_dir, ignore_errors=True)


def _safe_progress(progress):
    def report(event, value):
        if progress is None:
            return
        try:
            progress(event, value)
        except Exception:
            pass
    return report


def _run_pipeline(source, *, commit, out_root, image, scan_fn, scanned_at, source_name,
                  cache_dir, max_workers, work_dir, progress, manifest=None, judge=False, rag=None):
    progress("stage", "intake")
    result = run_intake(source, commit=commit, work_dir=work_dir, manifest=manifest)
    workdir, intake = result.work_dir, result.data
    retries = list(result.retries)       # transient failures retried once (file copy, scanners); logged in meta.json
    file_texts = _collect_file_texts(workdir)
    semgrep_ruleset = (_REPO / "scanners" / "semgrep" / "rules" / "VERSION").read_text(encoding="utf-8").strip()

    # Stage the target into a fast container-local docker volume so the scanners don't
    # read through a slow host bind mount. Only when using the real docker runner.
    staged = None
    stage_error = None
    active_scan_fn = scan_fn
    if scan_fn is docker_scan:
        progress("stage", "staging")
        try:
            # files intake could not copy ("unreadable (...)") are not in the work dir, so not in the volume
            expected = {e["path"]: e["sha256"]
                        for e in intake["files"] + intake["rejected_files"]
                        if not e.get("reason", "").startswith("unreadable (")}
            staged = stage_target_volume(workdir, image=image, expected=expected)
            active_scan_fn = functools.partial(docker_scan, volume=staged)
        except (ToolTimeout, ToolError) as exc:
            stage_error = exc

    if stage_error is not None:
        # No staged copy -> no scanner can run: every engine is not evaluated (rule 4),
        # and the run still completes and writes its outputs.
        versions = {engine: "unknown" for engine in _ENGINES}
        results = [("staging", _staging_failed(stage_error))]
    else:
        progress("stage", "scanning")
        try:
            versions = _image_versions(image)          # also needed for cache keys
            grype_db_built = deps.grype_adapter.db_status(image).get("built")

            def make_task(name, adapter):
                def task():
                    progress("engine_start", name)
                    try:
                        return _task()
                    finally:
                        progress("engine_done", name)

                def _task():
                    key = None
                    if cache_dir:
                        kv = _key_versions(name, versions, semgrep_ruleset, grype_db_built,
                                           (image_metadata(image) or {}).get("malware_sigs"), load_rubric()["rubric_version"])
                        key = scan_cache.cache_key(intake["overall_sha256"], name, kv)
                        hit = scan_cache.load(cache_dir, key)
                        if hit is not None:
                            return name, ScanResult(hit["findings"], hit["not_evaluated"], hit["summary"])
                    r = run_with_retry(lambda: adapter.run(workdir, scan_fn=active_scan_fn, image=image), name, retries)
                    if cache_dir and key:
                        scan_cache.store(cache_dir, key, {"findings": r.findings,
                                                          "not_evaluated": r.not_evaluated,
                                                          "summary": r.summary})
                    return name, r
                return task

            results = _run_parallel([make_task(n, a) for n, a in _ADAPTERS], max_workers)
        finally:
            if staged:
                remove_volume(staged)

    findings, not_evaluated, summaries = [], [], {}
    for name, r in results:
        findings += r.findings
        not_evaluated += r.not_evaluated
        if r.summary:
            summaries[name] = r.summary

    # Malicious intent in visible text (rules + the local classifier if installed). Reads files only; never runs them.
    intent_result = intent_scan.scan_workdir(workdir, intake)
    findings += intent_result.findings

    progress("stage", "scoring")
    rubric = load_rubric()
    files_scanned = {}
    for s in summaries.values():
        files_scanned.update(s.get("files_scanned") or {})
    score = score_submission(findings, intake, summaries={"skillspector": summaries.get("skillspector", {}),
                                                          "cisco": summaries.get("cisco", {}),
                                                          "files_scanned": files_scanned},
                             not_evaluated=not_evaluated, file_texts=file_texts, rubric=rubric)

    paths = {f.get("file", "") for f in findings}
    paths |= {e["path"] for e in intake["files"]} | {e["path"] for e in intake["rejected_files"]}
    roles = classify_roles(sorted(p for p in paths if p), file_texts, rubric)

    grype_db = (summaries.get("deps") or {}).get("grype_db") or {}
    scanned_at = scanned_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    source_name = source_name or Path(str(source).rstrip("/")).name or str(source)

    # Freeze the rated outputs BEFORE any AI judge runs: nothing the judge returns can
    # reach score.json, findings.json or intake.json.
    intake_text = json.dumps(intake, indent=2) + "\n"
    findings_text = json.dumps(findings, indent=2) + "\n"
    score_text = json.dumps(score, indent=2) + "\n"

    judge_doc = None
    if judge:
        progress("stage", "judge")
        judge_doc = _run_judge(judge, intake=intake, findings=findings, workdir=workdir,
                               out_root=out_root, rag=rag,
                               file_roles={p: r["role"] for p, r in roles.items()})

    progress("stage", "report")
    report_md = build_report(
        intake=intake, findings=findings, score=score, summaries=summaries,
        versions=versions, roles=roles, rubric=rubric, scanned_at=scanned_at,
        source_name=source_name, semgrep_ruleset=semgrep_ruleset, grype_db=grype_db,
        judge=judge_doc, malware_sigs=summaries.get("avscan") or None)

    out_dir = Path(out_root) / intake["overall_sha256"] / manifest_key(intake)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "intake.json").write_text(intake_text, encoding="utf-8")
    (out_dir / "findings.json").write_text(findings_text, encoding="utf-8")
    (out_dir / "score.json").write_text(score_text, encoding="utf-8")
    (out_dir / "intent.json").write_text(json.dumps(intent_result.document(), indent=2) + "\n", encoding="utf-8")
    if judge_doc is not None:
        (out_dir / "judge.json").write_text(json.dumps(judge_doc, indent=2) + "\n", encoding="utf-8")
    else:
        (out_dir / "judge.json").unlink(missing_ok=True)   # never show a stale verdict
    sbom = (summaries.get("deps") or {}).get("sbom")
    if sbom is not None:
        (out_dir / "sbom.syft.json").write_text(json.dumps(sbom) + "\n", encoding="utf-8")
    (out_dir / "report.md").write_text(report_md, encoding="utf-8")
    # What the web UI needs to rebuild the evidence card from out/ (not in the files above).
    meta = {"source_name": source_name, "scanned_at": scanned_at, "versions": versions,
            "semgrep_ruleset": semgrep_ruleset, "grype_db": grype_db,
            "rubric_version": score["rubric_version"], "roles": roles, "retries": retries,
            "malware_sigs": summaries.get("avscan") or None}
    (out_dir / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    progress("stage", "done")
    return out_dir, score, report_md


def main(argv=None):
    parser = argparse.ArgumentParser(description="Phase 1 trust scan.")
    parser.add_argument("source", help="local folder or git URL")
    parser.add_argument("--commit", help="git commit SHA (git sources only)")
    parser.add_argument("--out", default=None, help="output root (default: $ATP_OUT, else /var/lib/atp-ui/out; never under /mnt/)")
    parser.add_argument("--image", default=DEFAULT_IMAGE, help="scanner image")
    parser.add_argument("--manifest", help="seller manifest JSON (schemas/manifest.schema.json); optional")
    parser.add_argument("--judge", action="store_true",
                        help="also run the AI judge (advisory; needs NVIDIA_API_KEY; does not affect the score)")
    args = parser.parse_args(argv)
    from outroot import OutRootError, resolve_out_root
    try:
        out_root = resolve_out_root(args.out)
    except OutRootError as exc:
        parser.exit(2, f"refusing to start: {exc}\n")

    out_dir, score, _ = run_pipeline(args.source, commit=args.commit, out_root=out_root,
                                     image=args.image, manifest=args.manifest,
                                     judge=args.judge)
    print(f"{score['gate']}  (grade {score['composite_grade']})")
    print(f"wrote {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
