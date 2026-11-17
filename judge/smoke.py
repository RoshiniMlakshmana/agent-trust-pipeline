"""One real Nemotron call on a benign fixture (quick check that the judge works).

    python -m judge.smoke [fixture-dir] [--manifest FILE] [--out FILE]

Reads the fixture's text files (never runs them), builds the judge prompt with no
scanner findings, makes ONE request (key from NVIDIA_API_KEY, cache bypassed) and prints
the record: model id, prompt hash, timestamp and verdict -- never the key.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from intake import run_intake
from judge.client import NvidiaJudge
from judge.config import load_config
from judge.judge import run_judges

REPO = Path(__file__).resolve().parent.parent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture", nargs="?", default=str(REPO / "fixtures" / "benign" / "greeter"))
    ap.add_argument("--manifest", default=str(REPO / "manifests" / "benign" / "greeter.json"))
    ap.add_argument("--out", help="also write the record here")
    ap.add_argument("--work", default="/tmp/judge-smoke-work")
    args = ap.parse_args(argv)

    result = run_intake(args.fixture, work_dir=args.work, manifest=args.manifest)
    sm = result.data["seller_manifest"]
    doc = run_judges([NvidiaJudge(load_config()["nvidia"])], intake=result.data, findings=[],
                     root=result.work_dir,
                     manifest_key=sm["sha256"] if sm.get("provided") else "no-manifest",
                     use_cache=False)
    rec = doc["judges"][0]
    text = json.dumps(rec, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if rec["status"] == "evaluated" else 1


if __name__ == "__main__":
    sys.exit(main())
