"""Copy existing scan results from the old output folder (normally <repo>/out on a Windows drive) to the WSL-native one.

    python scripts/migrate_out.py [--src DIR] [--dst DIR] [--owner atp-ui]

Copies, then verifies every copied file by SHA-256. The old folder is NEVER changed or deleted: delete it yourself once
you are satisfied. Scratch folders (.work, .uploads) are not copied. Re-running is safe: identical files are skipped;
a file that exists in the destination with different content is reported and left alone (exit 1).
The destination must not be under /mnt/ (outroot.py).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from outroot import OutRootError, resolve_out_root  # noqa: E402

SKIP_TOP = {".work", ".uploads"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _chown(path: Path, owner) -> None:
    if owner is None:
        return
    try:
        os.chown(path, owner[0], owner[1])
    except OSError:
        pass


def migrate(src, dst, owner=None) -> dict:
    src, dst = Path(src), Path(dst)
    resolve_out_root(str(dst))                       # refuses a destination under /mnt/
    if not src.is_dir():
        raise FileNotFoundError(f"{src} is not a folder")
    if src.resolve() == dst.resolve():
        raise ValueError("source and destination are the same folder")
    dst.mkdir(parents=True, exist_ok=True)
    _chown(dst, owner)
    copied = skipped = 0
    conflicts, mismatches = [], []
    for dirpath, dirs, files in os.walk(src):
        rel_dir = Path(dirpath).relative_to(src)
        if rel_dir == Path("."):
            dirs[:] = [d for d in dirs if d not in SKIP_TOP]
        for d in dirs:
            target = dst / rel_dir / d
            target.mkdir(parents=True, exist_ok=True)
            _chown(target, owner)
        for name in files:
            s, t = Path(dirpath) / name, dst / rel_dir / name
            if s.is_symlink():
                continue
            if t.exists():
                if sha256(t) == sha256(s):
                    skipped += 1
                else:
                    conflicts.append(str(rel_dir / name))
                continue
            t.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(s, t)
            _chown(t, owner)
            if sha256(t) != sha256(s):
                mismatches.append(str(rel_dir / name))
            copied += 1
    return {"copied": copied, "skipped_identical": skipped, "conflicts": conflicts, "mismatches": mismatches}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Copy old scan results to the WSL-native output folder (verify, never delete).")
    ap.add_argument("--src", default=str(REPO / "out"))
    ap.add_argument("--dst", default=None, help="default: $ATP_OUT, else /var/lib/atp-ui/out")
    ap.add_argument("--owner", default=None, help="user that owns the copied files (default: atp-ui when run as root)")
    a = ap.parse_args(argv)
    try:
        dst = resolve_out_root(a.dst)
    except OutRootError as exc:
        print(f"refusing to migrate: {exc}", file=sys.stderr)
        return 2
    owner = None
    name = a.owner or ("atp-ui" if hasattr(os, "geteuid") and os.geteuid() == 0 else None)
    if name:
        try:
            import pwd
            pw = pwd.getpwnam(name)
            owner = (pw.pw_uid, pw.pw_gid)
        except (KeyError, ImportError):
            owner = None
    res = migrate(a.src, dst, owner)
    print(f"copied {res['copied']} files, {res['skipped_identical']} already identical, to {dst}")
    for c in res["conflicts"]:
        print(f"CONFLICT (destination differs, left alone): {c}", file=sys.stderr)
    for m in res["mismatches"]:
        print(f"HASH MISMATCH after copy: {m}", file=sys.stderr)
    ok = not res["conflicts"] and not res["mismatches"]
    print("verified: every copied file matches its source by SHA-256" if ok else "NOT verified: see above")
    print(f"the old folder {a.src} was not changed; delete it yourself when you are satisfied")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
