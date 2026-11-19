"""Isolated blob store for submitted files (P3-7).

Used twice: one instance is the QUARANTINE (files of submitted, scanning, blocked, needs_review and
delisted listings) and one is the LISTED store (passed listings only).

  <base>/<id>/manifest.json    {relative path: sha256}  -- the names live here as data only
  <base>/<id>/blobs/<sha256>   file contents, named by hash; the original name is never a file name on disk

Rules:
  * Nothing here runs, imports or installs submitted files (CLAUDE.md rule 1): they are only copied as bytes.
  * There is no method that hands file contents or paths to a caller. The one way to get files out is
    scan_copy(), which rebuilds the tree in a directory the scanner will read; it verifies every blob
    against its hash first, and refuses manifest paths that could escape the destination.
  * Symlinks are refused at submission. The base directory and blobs are owner-only (POSIX).
  * The web UI never imports this module (listing/view.py reads records only).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_SHA = re.compile(r"[0-9a-f]{64}")


class QuarantineError(RuntimeError):
    pass


class SubmissionError(ValueError):
    pass


def _chmod(path, mode):
    try:
        os.chmod(path, mode)
    except OSError:
        pass                                  # not every filesystem supports POSIX modes


class BlobStore:
    def __init__(self, base):
        self._base = Path(base)

    # -- public ------------------------------------------------------------------
    def add(self, lid: str, src_dir) -> dict:
        """Copy every file under src_dir (skipping .git) into <base>/<lid>/. -> the manifest."""
        self._check_id(lid)
        src = Path(src_dir)
        if not src.is_dir():
            raise SubmissionError("the upload is not a directory")
        files = self._walk(src)
        if not files:
            raise SubmissionError("the upload contains no files")
        target = self._dir(lid)
        if target.exists():
            raise QuarantineError(f"{lid} already exists")
        self._ensure_base()
        tmp = Path(tempfile.mkdtemp(prefix=".incoming-", dir=self._base))
        try:
            (tmp / "blobs").mkdir()
            manifest = {}
            for rel, path in files:
                data = path.read_bytes()
                sha = hashlib.sha256(data).hexdigest()
                blob = tmp / "blobs" / sha
                if not blob.exists():
                    blob.write_bytes(data)
                    _chmod(blob, 0o600)
                manifest[rel] = sha
            (tmp / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n",
                                               encoding="utf-8", newline="\n")
            _chmod(tmp, 0o700)
            tmp.replace(target)
        except BaseException:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return manifest

    def exists(self, lid: str) -> bool:
        return _ID.fullmatch(str(lid)) is not None and (self._dir(lid) / "manifest.json").is_file()

    def verify(self, lid: str) -> None:
        """Re-hash every blob; QuarantineError if any is missing or changed."""
        for rel, sha in self._manifest(lid).items():
            blob = self._dir(lid) / "blobs" / sha
            try:
                ok = hashlib.sha256(blob.read_bytes()).hexdigest() == sha
            except OSError:
                ok = False
            if not ok:
                raise QuarantineError(f"integrity check failed for {lid}: a stored file no longer matches its hash")

    def scan_copy(self, lid: str, dest) -> None:
        """Rebuild the submitted tree under dest, for the scanner only. Verified first."""
        manifest = self._manifest(lid)
        self.verify(lid)
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        root = dest.resolve()
        for rel, sha in manifest.items():
            p = PurePosixPath(rel)
            if p.is_absolute() or ".." in p.parts or not p.parts or "\\" in rel or ":" in p.parts[0]:
                raise QuarantineError("a manifest path would escape the scan directory")
            out = (root / Path(*p.parts)).resolve()
            if root not in out.parents:
                raise QuarantineError("a manifest path would escape the scan directory")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes((self._dir(lid) / "blobs" / sha).read_bytes())

    def move_to(self, lid: str, other: "BlobStore") -> None:
        """Move a listing's files to another store (quarantine <-> listed)."""
        if not self.exists(lid):
            raise QuarantineError(f"{lid} is not in this store")
        if other.exists(lid):
            raise QuarantineError(f"{lid} already exists in the target store")
        other._ensure_base()
        shutil.move(str(self._dir(lid)), str(other._dir(lid)))

    def remove(self, lid: str) -> None:
        self._check_id(lid)
        shutil.rmtree(self._dir(lid), ignore_errors=True)

    # -- internals ------------------------------------------------------------------
    def _check_id(self, lid):
        if not isinstance(lid, str) or not _ID.fullmatch(lid):
            raise QuarantineError("invalid listing id")

    def _dir(self, lid) -> Path:
        self._check_id(lid)
        return self._base / lid

    def _ensure_base(self):
        self._base.mkdir(parents=True, exist_ok=True)
        _chmod(self._base, 0o700)

    def _manifest(self, lid) -> dict:
        try:
            doc = json.loads((self._dir(lid) / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise QuarantineError(f"{lid} is not in this store") from None
        if not isinstance(doc, dict) or not all(isinstance(k, str) and isinstance(v, str) and _SHA.fullmatch(v)
                                                for k, v in doc.items()):
            raise QuarantineError("the manifest is not valid")
        return doc

    @staticmethod
    def _walk(src: Path) -> list:
        out = []
        for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if d != ".git")
            for name in list(dirnames) + list(filenames):
                if os.path.islink(os.path.join(dirpath, name)):
                    raise SubmissionError(f"the upload contains a symlink ({name}); symlinks are not accepted")
            for name in sorted(filenames):
                p = Path(dirpath) / name
                out.append((p.relative_to(src).as_posix(), p))
        return out
