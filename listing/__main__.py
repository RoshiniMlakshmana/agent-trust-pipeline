"""python -m listing scan <dir> --name NAME [--no-judge] [--expect passed|blocked|needs_review]

Submits a directory as a new listing (files go to the quarantine store), runs the full flow
(Phase 1 -> advisory AI judge -> Phase 2 sandbox -> final gate) and prints the resulting state and its log.
The Phase 2 sandbox needs the native gVisor engine (docs/sandbox-setup.md): run this from the Ubuntu WSL
distro with ATP_DOCKER_HOST unset. Without it the listing ends in needs_review, never passed.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import flow, lifecycle, states
from .store import ListingStore


def make_runner(out_root, judge: bool, sandbox_image=None):
    return flow.full_runner(out_root, judge=judge, sandbox_image=sandbox_image)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m listing")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="submit a directory and run the full flow")
    sc.add_argument("directory")
    sc.add_argument("--name", required=True)
    sc.add_argument("--out", default="out")
    sc.add_argument("--store", default=None, help="listing store (default: <out>/listings)")
    sc.add_argument("--no-judge", action="store_true")
    sc.add_argument("--sandbox-image", default=None, help="dependency image for a Python MCP server (e.g. atp-sandbox-mcp-time:latest)")
    sc.add_argument("--expect", choices=states.ALL, help="exit 1 unless the listing ends in this state")
    a = ap.parse_args(argv)
    out = Path(a.out)
    store = ListingStore(Path(a.store) if a.store else out / "listings")
    try:
        lid = lifecycle.submit(store, a.directory, name=a.name)
    except lifecycle.SubmissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rec = lifecycle.scan(store, lid, make_runner(out, not a.no_judge, a.sandbox_image), work_root=out / ".work")
    print(f"{states.LABELS[rec['state']]} | listing {lid} | files {rec['files_sha256'][:16]}")
    for e in store.log(lid):
        print(f"  {e['seq']} {e.get('from') or '-'} -> {e['to']}: {e['reason'][:200]}")
    print("files: " + ("listed" if rec["state"] == states.PASSED else "quarantined (isolated, not downloadable)"))
    return 0 if a.expect in (None, rec["state"]) else 1


if __name__ == "__main__":
    sys.exit(main())
