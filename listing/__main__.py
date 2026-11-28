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
from .detection import current_versions
from .store import ListingStore


def make_runner(out_root, judge: bool, sandbox_image=None):
    from signing.attest import signer_for_scans        # signs each final result when ATP_SIGNING_KEY and COSIGN_PASSWORD are set
    return flow.full_runner(out_root, judge=judge, sandbox_image=sandbox_image, signer=signer_for_scans())


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m listing")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="submit a directory and run the full flow")
    sc.add_argument("directory")
    sc.add_argument("--name", required=True)
    sc.add_argument("--out", default=None, help="default: $ATP_OUT, else /var/lib/atp-ui/out; never under /mnt/")
    sc.add_argument("--store", default=None, help="listing store (default: <out>/listings)")
    sc.add_argument("--no-judge", action="store_true")
    sc.add_argument("--sandbox-image", default=None, help="dependency image for a Python MCP server (e.g. atp-sandbox-mcp-time:latest)")
    sc.add_argument("--expect", choices=states.ALL, help="exit 1 unless the listing ends in this state")
    ra = sub.add_parser("recheck-all", help="re-check every listed agent whose detection versions changed")
    ra.add_argument("--out", default=None, help="default: $ATP_OUT, else /var/lib/atp-ui/out; never under /mnt/")
    ra.add_argument("--store", default=None)
    ra.add_argument("--judge", action="store_true", help="also run the advisory AI judge")
    ra.add_argument("--sandbox-image", default=None)
    ra.add_argument("--force", action="store_true", help="re-check all, even if nothing changed")
    ra.add_argument("--dry-run", action="store_true", help="only show what would be re-checked")
    a = ap.parse_args(argv)
    from outroot import OutRootError, resolve_out_root
    try:
        a.out = str(resolve_out_root(a.out))
    except OutRootError as exc:
        ap.exit(2, f"refusing to start: {exc}\n")
    out = Path(a.out)
    if a.cmd == "recheck-all":
        return _recheck_all(a, out)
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


def _recheck_all(a, out: Path) -> int:
    store = ListingStore(Path(a.store) if a.store else out / "listings")
    versions = current_versions()
    print("detection versions: " + ", ".join(f"{k}={v}" for k, v in sorted(versions.items())))
    rows = lifecycle.recheck_all(store, make_runner(out, a.judge, a.sandbox_image), versions, force=a.force,
                                 dry_run=a.dry_run, work_root=out / ".work")
    for r in rows:
        print(f"  {r['id']} | {r['name']} | {r['action']}" + (f" | changed: {', '.join(r['changed'])}" if r["changed"] else ""))
    count = lambda what: sum(1 for r in rows if r["action"] == what)             # noqa: E731
    print(f"{len(rows)} listed: {count('re-checked, still listed')} re-checked, {count('delisted')} delisted, "
          f"{count('re-check not completed')} not completed, {count('up to date')} up to date"
          + (f", {count('would re-check')} would be re-checked" if a.dry_run else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
