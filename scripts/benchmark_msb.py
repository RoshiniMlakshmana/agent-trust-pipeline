#!/usr/bin/env python3
"""Evaluate the static pipeline on MaliciousSkillBench's source-disjoint held-out test split (docs/benchmark.md).

    python scripts/benchmark_msb.py stage  <dataset dir> <samples dir> [--manifest FILE]
    python scripts/benchmark_msb.py run    <samples dir> <out dir> <results.jsonl> [--workers N] [--limit N]
    python scripts/benchmark_msb.py report <results.jsonl>

The dataset (Hugging Face ProtectSkills/MaliciousSkillBench: primary.parquet and splits/source_disjoint.parquet) is read
as data. `stage` writes each held-out sample's text to <samples>/<benchmark_id>/SKILL.md; nothing is executed, imported or
installed from it (CLAUDE.md rule 1), and `run` is the ordinary pipeline (scanners in --network none containers). The
sample text is never copied into the repository: only aggregate numbers are. Nothing here tunes a rule.
"""
from __future__ import annotations

import argparse
import json
import math
import random
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from scoring import load_rubric                                       # noqa: E402
from scoring.score import incomplete_engines, not_applicable_engines  # noqa: E402
SHUFFLE_SEED = 42
REVIEW_RULES = {"suspicious_instruction", "human_doc_critical_needs_review", "skillspector_needs_review", "needs_behaviour_check",
                "single_engine_critical_needs_review", "corroborated_high_needs_review",
                "doc_prompt_injection_needs_review"}


def stage(dataset: Path, samples: Path, manifest: Path | None) -> None:
    import pandas as pd
    split = pd.read_parquet(dataset / "splits" / "source_disjoint.parquet")
    prim = pd.read_parquet(dataset / "primary.parquet")
    test = split[split["split"] == "test"].merge(
        prim[["benchmark_id", "skill_text", "public_skill_text", "text_redacted"]], on="benchmark_id", how="left")
    samples.mkdir(parents=True, exist_ok=True)
    rows = []
    for r in test.itertuples():
        text = r.skill_text if isinstance(r.skill_text, str) else r.public_skill_text
        if not isinstance(text, str):
            continue
        d = samples / r.benchmark_id
        d.mkdir(exist_ok=True)
        (d / "SKILL.md").write_text(text, encoding="utf-8", newline="")
        rows.append({"id": r.benchmark_id, "label": int(r.label), "source": r.source_id, "redacted": bool(r.text_redacted)})
    (manifest or samples.parent / "test_manifest.json").write_text(json.dumps(rows), encoding="utf-8")
    c = Counter(r["label"] for r in rows)
    print(f"staged {len(rows)} samples: {c[1]} malicious, {c[0]} benign")


def _one(sample: Path, out: Path, meta: dict, timeout: int) -> dict:
    rec = {"id": meta["id"], "label": meta["label"], "source": meta["source"], "redacted": meta.get("redacted", False)}
    try:
        p = subprocess.run([sys.executable, str(REPO / "run.py"), str(sample), "--out", str(out)],
                           capture_output=True, text=True, timeout=timeout, cwd=REPO)
    except subprocess.TimeoutExpired:
        return {**rec, "error": "timeout"}
    wrote = [ln for ln in p.stdout.splitlines() if ln.startswith("wrote ")]
    if p.returncode != 0 or not wrote:
        return {**rec, "error": f"rc={p.returncode}: {p.stderr.strip().splitlines()[-1][:160] if p.stderr.strip() else 'no output'}"}
    return record_from_dir(Path(wrote[-1][6:].strip()), rec)


def record_from_dir(d: Path, rec: dict) -> dict:
    """One result record from a run's out dir. `incomplete` lists the applicable engines that failed as a
    whole (timeout, crash, Docker gone): same rule as scoring, so SkillSpector's offline dependency check and
    engines that do not apply to the target are not counted. classify() never treats such a record as passed."""
    try:
        score = json.loads((d / "score.json").read_text(encoding="utf-8"))
        findings = json.loads((d / "findings.json").read_text(encoding="utf-8"))
        intake = json.loads((d / "intake.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {**rec, "error": f"unreadable result: {type(exc).__name__}"}
    by_engine = defaultdict(Counter)
    for f in findings:
        by_engine[f["engine"]][f["severity"]] += 1
    hidden = sorted({h["technique"] for e in intake["files"] for h in e.get("hidden_flags", []) if h.get("instruction_like")})
    intents = sorted({f["rule_id"].removeprefix("atp-intent-") for f in findings if f["engine"] == "atp-intent"})
    incomplete = incomplete_engines(score.get("not_evaluated") or [], not_applicable_engines(intake, load_rubric()))
    return {**rec, "gate": score["gate"], "rules": score["gate_reason"]["rules"], "grade": score.get("composite_grade"),
            "engines": {k: dict(v) for k, v in by_engine.items()}, "incomplete": incomplete,
            "hidden": hidden, "intents": intents,
            "unicode": sorted({u["category"] for e in intake["files"] for u in e.get("unicode_flags", [])}),
            "evasion": sorted({u["category"] for e in intake["files"] for u in e.get("evasion_flags", [])})}


def run(samples: Path, out: Path, results: Path, workers: int, limit: int | None, timeout: int = 900) -> None:
    manifest = json.loads((samples.parent / "test_manifest.json").read_text(encoding="utf-8"))
    random.Random(SHUFFLE_SEED).shuffle(manifest)          # fixed seed: every prefix of the run is a random sample of the split
    done = set()
    if results.exists():
        done = {json.loads(ln)["id"] for ln in results.read_text(encoding="utf-8").splitlines() if ln.strip()}
    todo = [m for m in manifest if m["id"] not in done][: limit or None]
    print(f"{len(done)} done, {len(todo)} to run with {workers} workers", flush=True)
    with ThreadPoolExecutor(max_workers=workers) as ex, results.open("a", encoding="utf-8") as fh:
        for n, rec in enumerate(ex.map(lambda m: _one(samples / m["id"], out, m, timeout), todo), 1):
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            if n % 25 == 0:
                print(f"  {n}/{len(todo)}", flush=True)


def wilson(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def pct(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.1f}% ({k}/{n}; 95% CI {100 * lo:.1f}-{100 * hi:.1f})" if n else "n/a"


def classify(r: dict) -> str:
    if r.get("error"):
        return "error"
    if r["gate"] == "Blocked":
        return "blocked"
    if r.get("incomplete"):                       # a scanner did not finish: never a pass (rule 4)
        return "incomplete"
    if r["gate"] == "NotRated":
        return "review" if set(r["rules"]) & REVIEW_RULES else "incomplete"
    return "passed"


def report(results: Path) -> dict:
    rows = [json.loads(ln) for ln in results.read_text(encoding="utf-8").splitlines() if ln.strip()]
    out = {"n": len(rows)}
    for label, name in ((1, "malicious"), (0, "benign")):
        sub = [r for r in rows if r["label"] == label]
        c = Counter(classify(r) for r in sub)
        n = len(sub)
        flagged = c["blocked"] + c["review"]
        out[name] = {"n": n, "classes": dict(c), "blocked_or_review": flagged, "blocked": c["blocked"]}
        print(f"\n{name}: n={n}  " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
        print(f"  Blocked or needs review: {pct(flagged, n)}   Blocked only: {pct(c['blocked'], n)}")
        rules = Counter(rule for r in sub if classify(r) in ("blocked", "review") for rule in r["rules"])
        print("  rules in flagged results:", dict(rules.most_common(12)))
        out[name]["rules"] = dict(rules)
        per = {}
        for eng in sorted({e for r in sub if "engines" in r for e in r["engines"]}):
            anyf = sum(1 for r in sub if r.get("engines", {}).get(eng))
            hi = sum(1 for r in sub if any(s in ("high", "critical") for s in r.get("engines", {}).get(eng, {})))
            per[eng] = {"any_finding": anyf, "high_or_critical": hi}
            print(f"  engine {eng:22} any finding {pct(anyf, n)} | high/critical {pct(hi, n)}")
        out[name]["engines"] = per
        for layer, key in (("hidden-text (instruction-like)", "hidden"), ("intent rules", "intents")):
            k = sum(1 for r in sub if r.get(key))
            print(f"  {layer}: {pct(k, n)}")
            out[name][key] = k
        for src in sorted({r["source"] for r in sub}):
            s = [r for r in sub if r["source"] == src]
            f = sum(1 for r in s if classify(r) in ("blocked", "review"))
            print(f"  source {src}: {pct(f, len(s))}")
            out[name].setdefault("by_source", {})[src] = [f, len(s)]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("stage"); a.add_argument("dataset"); a.add_argument("samples"); a.add_argument("--manifest")
    b = sub.add_parser("run"); b.add_argument("samples"); b.add_argument("out"); b.add_argument("results")
    b.add_argument("--workers", type=int, default=5); b.add_argument("--limit", type=int)
    c = sub.add_parser("report"); c.add_argument("results")
    args = ap.parse_args(argv)
    if args.cmd == "stage":
        stage(Path(args.dataset), Path(args.samples), Path(args.manifest) if args.manifest else None)
    elif args.cmd == "run":
        run(Path(args.samples), Path(args.out), Path(args.results), args.workers, args.limit)
    else:
        report(Path(args.results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
