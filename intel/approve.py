"""python -m intel.approve iocs_v1  --  activate a reviewed draft known-bad host list.

Only an approved list is used by the sandbox proxy, the DNS logger and the scoring gate. Approving
sets status "approved" and the approval time in the list file, then writes intel/approved.json
(file name, version, SHA-256, time). The list is used only while the file still hashes to that value,
so editing it afterwards switches it off until it is approved again. Prints counts only.

Run this yourself after reviewing the draft; nothing else calls it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from sandbox import ioc as ioc_list
from .iocs import write_doc

NAME_RE = re.compile(r"iocs_[A-Za-z0-9][A-Za-z0-9._-]{0,31}")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m intel.approve",
                                 description="Approve a reviewed draft IOC list so the sandbox uses it.")
    ap.add_argument("name", help="the list to approve, e.g. iocs_v1")
    ap.add_argument("--dir", default=str(ioc_list.INTEL_DIR))
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    return ap


def main(argv=None, now=None) -> int:
    args = build_parser().parse_args(argv)
    name = args.name[:-5] if args.name.endswith(".json") else args.name
    if not NAME_RE.fullmatch(name):
        print("error: name must look like iocs_v1", file=sys.stderr)
        return 2
    base = Path(args.dir)
    path = base / f"{name}.json"
    try:
        lst = ioc_list.load_list_file(path)
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        print(f"error: {path.name} is missing or is not a valid IOC list", file=sys.stderr)
        return 2
    if lst.status != "draft":
        print(f"error: {path.name} is not a draft (status {lst.status})", file=sys.stderr)
        return 2
    entries = lst.entries()
    ips = sum(1 for e in entries if e["kind"] == "ip")
    posts = {s["item_id"] for e in entries for s in e.get("sources", [])}
    print(f"{path.name}: {len(lst)} indicators ({len(entries) - ips} domains, {ips} IPs) from "
          f"{len(posts)} posts; {len(doc.get('dropped', []))} candidates were dropped by validation.")
    c = lst.counts()
    print("classes: " + ", ".join(f"{k}: {n}" for k, n in c["by_class"].items())
          + f"; {c['expired']} expired (kept, not enforced)")
    if not args.yes:
        if input(f"Approve {name} for use by the sandbox proxy, DNS logger and scoring? Type 'yes': ").strip() != "yes":
            print("not approved")
            return 1
    stamp = (now or (lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))()
    doc["status"], doc["approved_at"] = "approved", stamp
    data = write_doc(path, doc)
    pointer = {"file": path.name, "version": doc["version"], "sha256": hashlib.sha256(data).hexdigest(),
               "approved_at": stamp}
    (base / ioc_list.POINTER_NAME).write_text(json.dumps(pointer, indent=2) + "\n", encoding="utf-8")
    print(f"approved {name} at {stamp}: the sandbox proxy, DNS logger and scoring will use it from the next run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
