"""One real judge call on a benign fixture (P2-2 proof that the client works).

    python -m judge.smoke [fixture-dir] [--manifest FILE] [--out FILE]

Reads the fixture's text files (never runs them), builds the judge prompt, makes ONE
request to Nemotron (key from NVIDIA_API_KEY) and prints the record. The record holds the
model id, prompt hash, timestamp and verdict -- never the key.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from intake import run_intake
from judge.client import NvidiaJudge
from judge.config import load_config
from judge.prompt import PROMPT_VERSION, build_messages

REPO = Path(__file__).resolve().parent.parent


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture", nargs="?", default=str(REPO / "fixtures" / "benign" / "greeter"))
    ap.add_argument("--manifest", default=str(REPO / "manifests" / "benign" / "greeter.json"))
    ap.add_argument("--out", help="also write the record here")
    ap.add_argument("--work", default="/tmp/judge-smoke-work")
    args = ap.parse_args(argv)

    intake = run_intake(args.fixture, work_dir=args.work, manifest=args.manifest).data
    sm = intake["seller_manifest"]
    excerpts = {f["path"]: (Path(args.fixture) / f["path"]).read_text(encoding="utf-8")
                for f in intake["files"]}
    messages = build_messages(findings=[], manifest=sm.get("declared"), excerpts=excerpts)

    judge = NvidiaJudge(load_config()["nvidia"])         # no cache: one real call
    rec = judge.judge(files_hash=intake["overall_sha256"],
                      manifest_key=sm["sha256"] if sm.get("provided") else "no-manifest",
                      messages=messages, prompt_version=PROMPT_VERSION)
    text = json.dumps(rec, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    sys.stdout.write(text)
    return 0 if rec["status"] == "evaluated" else 1


if __name__ == "__main__":
    sys.exit(main())
