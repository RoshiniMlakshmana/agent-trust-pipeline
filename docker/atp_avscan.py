#!/usr/bin/env python3
"""atp-avscan -- runs INSIDE the scanner container (no network, read-only root, non-root user).

    atp-avscan /target

Reads every file under the target as raw bytes (including the ones intake refuses, such as .exe/.dll/.sys) with
ClamAV and with the pinned signature-base YARA rules, and prints ONE JSON document on stdout. Nothing is ever
executed or imported. All policy (what blocks, what needs review) lives in the host-side adapter
(scanners/avscan/), not here.

Output:  {"schema": 1, "clamav": {...}, "yara": {...}}   each with "ok" (bool), "error" (str or null), "hits" [...]
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

CLAMDB = "/var/lib/clamav"      # the ClamAV default, so `clamscan --version` also reports the database
YARA_RULES = "/opt/yara/sb.yarc"
YARA_STATUS = "/opt/yara/STATUS.json"
EXTERNALS = ("filename", "filepath", "extension", "filetype", "owner")
TIMEOUT = 900

_CLAM_VERSION = re.compile(r"^ClamAV\s+(\d+\.\d+\.\d+[^/\s]*)/(\d+)/(.+)$")
_CLAM_HIT = re.compile(r"^(.*): (\S+) FOUND$")
_YARA_HIT = re.compile(r"^(\S+) \[(.*)\] (/.*)$")
_SCORE = re.compile(r"(?:^|,)\s*score\s*=\s*(\d+)")


def _run(argv):
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TIMEOUT)


def rel(path: str, root: str) -> str:
    root = root.rstrip("/") + "/"
    return path[len(root):] if path.startswith(root) else path.lstrip("/")


def scan_clamav(root: str) -> dict:
    out = {"ok": False, "error": None, "hits": [], "version": None, "db_version": None, "db_date": None}
    try:
        v = _run(["clamscan", "--version"]).stdout.strip().splitlines()
        m = _CLAM_VERSION.match(v[0]) if v else None
        if not m:
            out["error"] = "could not read the ClamAV version"
            return out
        out.update(version=m.group(1), db_version=int(m.group(2)), db_date=m.group(3).strip())
        p = _run(["clamscan", "-r", "--no-summary", "--detect-pua=yes", f"--database={CLAMDB}", root])
    except (OSError, subprocess.TimeoutExpired) as exc:
        out["error"] = f"{type(exc).__name__}"
        return out
    for line in p.stdout.splitlines():
        m = _CLAM_HIT.match(line)
        if m:
            out["hits"].append({"file": rel(m.group(1), root), "signature": m.group(2)})
    if p.returncode not in (0, 1):                  # 2 = error (missing database, unreadable directory ...)
        tail = (p.stderr or p.stdout).strip().splitlines()[-1:] or [""]
        out["error"] = f"clamscan exit {p.returncode}: {tail[0][:200]}"
        return out
    out["ok"] = True
    return out


def scan_yara(root: str) -> dict:
    out = {"ok": False, "error": None, "hits": [], "version": None, "rules": None}
    try:
        out["version"] = _run(["yara", "--version"]).stdout.strip() or None
        out["rules"] = json.loads(Path(YARA_STATUS).read_text(encoding="utf-8"))
        argv = ["yara", "-C", "-r", "-w", "-m"]
        for name in EXTERNALS:
            argv += ["-d", f"{name}="]
        p = _run(argv + [YARA_RULES, root])
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        out["error"] = f"{type(exc).__name__}"
        return out
    if p.returncode != 0:
        tail = (p.stderr or "").strip().splitlines()[-1:] or [""]
        out["error"] = f"yara exit {p.returncode}: {tail[0][:200]}"
        return out
    for line in p.stdout.splitlines():
        m = _YARA_HIT.match(line)
        if not m:
            continue
        s = _SCORE.search(m.group(2))
        out["hits"].append({"file": rel(m.group(3), root), "rule": m.group(1),
                            "score": int(s.group(1)) if s else None})
    out["ok"] = True
    return out


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: atp-avscan <target-dir>", file=sys.stderr)
        return 2
    root = args[0]
    doc = {"schema": 1, "clamav": scan_clamav(root), "yara": scan_yara(root)}
    json.dump(doc, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
