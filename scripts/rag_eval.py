#!/usr/bin/env python3
"""P3-5 evaluation: the advisory judge on every benign and malicious fixture, with and without RAG reference data.

    python scripts/rag_eval.py [--out out/rag_eval] [--only name ...] [--no-repeat]

For each fixture the real Phase 1 pipeline runs (scanners in their no-network containers, scan cache reused), then the
primary judge (Nemotron) twice on the same findings: once without reference data, once with the top 5 retrieved intel
items; and once more without (cache bypassed) to measure the noise floor between identical runs. Needs the index
(python -m intel.rag build), a local Ollama with nomic-embed-text, NVIDIA_API_KEY and Docker.

Writes docs/rag-eval.md and tests/golden/judge/rag_eval_p3-5.json: COUNTS AND LABELS ONLY. The judge's free text
about a malicious fixture is never read back or stored (CLAUDE.md).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

import run as pipeline                                  # noqa: E402
from intel import rag                                   # noqa: E402
from judge import rag_eval as ev                        # noqa: E402
from judge.client import NvidiaJudge                    # noqa: E402
from judge.config import load_config                    # noqa: E402
from sandbox import run_all                             # noqa: E402


def _judged(path, name, out_root, cache_dir, judge, retriever):
    out_dir, _score, _md = pipeline.run_pipeline(str(path), out_root=str(out_root), source_name=name,
                                                  cache_dir=str(cache_dir), judge=[judge], rag=retriever)
    return json.loads((Path(out_dir) / "judge.json").read_text(encoding="utf-8"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(REPO / "out" / "rag_eval"))
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--no-repeat", action="store_true", help="skip the noise-floor repeat run")
    ap.add_argument("--k", type=int, default=rag.TOP_K)
    a = ap.parse_args(argv)
    retriever = rag.default_retriever(k=a.k)
    if retriever is None:
        print("error: no usable RAG index (python -m intel.rag build)", file=sys.stderr)
        return 2
    cfg = load_config()["nvidia"]
    out = Path(a.out)
    cache = REPO / "out" / ".scan_cache"
    judge = NvidiaJudge(cfg, cache_dir=out / ".judge_cache")
    fresh = NvidiaJudge(cfg)                                  # no cache: a genuinely new call for the noise baseline
    rows = []
    for group, name, path in run_all.collect():
        if group not in ("benign", "malicious") or (a.only and name not in a.only):
            continue
        row = {"name": name, "group": group}
        d0 = _judged(path, name, out, cache, judge, None)
        row["without"] = ev.summarise(d0)
        if not a.no_repeat:
            row["repeat"] = ev.summarise(_judged(path, name, out, cache, fresh, None))
        d1 = _judged(path, name, out, cache, judge, retriever)
        row["with"] = ev.summarise(d1)
        info = d1.get("rag") or {}
        row["retrieved"] = [x["id"] for x in info.get("retrieved", [])]
        row["rag_enabled"] = bool(info.get("enabled"))
        rows.append(row)
        c = ev.compare(row["without"], row["with"])
        print(f"{group:9} {name:28} flagged {row['without'].get('flagged')} -> {row['with'].get('flagged')}"
              f"  changed={c['changed']} {c['fields']} rag={'on' if row['rag_enabled'] else 'OFF'}", flush=True)
    model = cfg["model"]
    md = ev.render_markdown(rows, model=model, embed=rag.EMBED_MODEL, k=a.k)
    (REPO / "docs" / "rag-eval.md").write_text(md, encoding="utf-8", newline="\n")
    golden = REPO / "tests" / "golden" / "judge" / "rag_eval_p3-5.json"
    golden.write_text(json.dumps({"model": model, "embedding_model": rag.EMBED_MODEL, "k": a.k,
                                  "aggregate": ev.aggregate(rows), "noise": ev.noise(rows), "rows": rows}, indent=1) + "\n",
                      encoding="utf-8", newline="\n")
    print(json.dumps(ev.aggregate(rows)), json.dumps(ev.noise(rows)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
