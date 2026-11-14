"""SHA-256 helpers: per-file hashes and the one overall hash."""
from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def overall_hash(entries: list[tuple[str, str]]) -> str:
    """One hash over all (path, file-sha256) pairs.

    entries is every received file (accepted and rejected). Sorted by path, so the
    same input always gives the same overall hash regardless of walk order.
    """
    h = hashlib.sha256()
    for path, file_hash in sorted(entries):
        h.update(path.encode("utf-8"))
        h.update(b"\x00")
        h.update(file_hash.encode("ascii"))
        h.update(b"\n")
    return h.hexdigest()
