#!/usr/bin/env python3
"""build_yara.py -- runs at IMAGE BUILD TIME inside the scanner image.

Compiles the pinned signature-base YARA rules (Neo23x0/signature-base, Detection Rule License 1.1) once, so the
scan container only loads one compiled file. Each rule file is test-compiled on its own; files that need a module
or feature this YARA build lacks are left out and counted. Writes:

    /opt/yara/sb.yarc      compiled rules (read at scan time, read-only)
    /opt/yara/STATUS.json  commit, commit date, files compiled / total, build date

The build fails if too few rule files compile (a broken checkout must not become an image that detects nothing).
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path("/opt/yara")
RULES = ROOT / "signature-base" / "yara"
EXTERNALS = ("filename", "filepath", "extension", "filetype", "owner")     # signature-base uses these; empty at scan time
MIN_COMPILED = 500
MIN_FRACTION = 0.9


def _d_args():
    out = []
    for name in EXTERNALS:
        out += ["-d", f"{name}="]
    return out


def main() -> int:
    files = sorted(RULES.glob("*.yar"))
    ok, bad = [], []
    for f in files:
        p = subprocess.run(["yarac", *_d_args(), str(f), "/tmp/_probe.yarc"], capture_output=True, text=True)
        (ok if p.returncode == 0 else bad).append(f)
    if len(ok) < MIN_COMPILED or len(ok) < MIN_FRACTION * len(files):
        print(f"build_yara: only {len(ok)} of {len(files)} rule files compile", file=sys.stderr)
        return 1
    index = ROOT / "index.yar"
    index.write_text("".join(f'include "{f}"\n' for f in ok), encoding="utf-8")
    p = subprocess.run(["yarac", *_d_args(), str(index), str(ROOT / "sb.yarc")], capture_output=True, text=True)
    if p.returncode != 0:
        print("build_yara: index did not compile: " + p.stderr[-400:], file=sys.stderr)
        return 1
    meta = {"source": "Neo23x0/signature-base", "licence": "Detection Rule License 1.1",
            "commit": (ROOT / "signature-base" / "COMMIT").read_text().strip(),
            "commit_date": (ROOT / "signature-base" / "COMMIT_DATE").read_text().strip(),
            "files_total": len(files), "files_compiled": len(ok), "files_skipped": [f.name for f in bad],
            "built": datetime.now(timezone.utc).strftime("%Y-%m-%d")}
    (ROOT / "STATUS.json").write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: meta[k] for k in ("commit", "files_total", "files_compiled")}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
