"""Intake: turn a local folder or git URL into a working copy and an intake.json.

Steps:
  1. Copy the submission into a working directory (git: clone at a commit, no
     submodules, no hooks).
  2. Hash every file (SHA-256) and compute one overall hash.
  3. Accept files on the extension allowlist whose bytes are text; record everything
     else (.pyc, binaries, archives, symlinks) in rejected_files, never unpacked.
  4. Flag zero-width, bidirectional and tag-character Unicode, and hidden or encoded instruction-like text
     (intake/hidden.py), in accepted files.
  5. Produce a dict valid against schemas/intake.schema.json.
"""
from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .allowlist import looks_binary, reject_reason_for_extension
from .evasion import is_instruction_file, scan_evasion
from .hidden import scan_hidden
from .fetch import Source, clone_git, copy_local, is_git_url
from .hashing import overall_hash, sha256_bytes
from .seller_manifest import NOT_PROVIDED, load_manifest
from .unicodeflags import scan_unicode

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "intake.schema.json"

# Read cap: never load an absurdly large file fully into memory for text analysis.
# Files above this are accepted-or-rejected by extension and hashed by streaming, but
# not Unicode-scanned (recorded as too large to analyse would be a scanner concern).
_MAX_TEXT_BYTES = 8 * 1024 * 1024


# rejected_files reasons for a file that could not be copied; scoring turns each into NotRated (rule 4).
UNREADABLE_PREFIX = {"filename": "unreadable (unsupported filename on this OS)",
                     "blocked": "unreadable (blocked by the OS or antivirus)",
                     "unreadable": "unreadable (could not be copied)"}


@dataclass
class IntakeResult:
    data: dict
    work_dir: Path
    retries: list = field(default_factory=list)      # transient copy failures that were retried once (logged in meta.json)


def _iter_files(root: Path):
    """Yield (relative_posix_path, absolute_path, is_symlink) under root, skipping .git.

    Directory symlinks are never descended into (followlinks is off by default).
    """
    import os

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for name in sorted(filenames):
            abs_path = Path(dirpath) / name
            rel = abs_path.relative_to(root).as_posix()
            yield rel, abs_path, abs_path.is_symlink()


def _classify_file(rel: str, abs_path: Path, is_symlink: bool):
    """Return (accepted_entry | None, rejected_entry | None, hash) for one file."""
    if is_symlink:
        # Record the link by the hash of its target string; never follow it.
        target = str(Path(abs_path).readlink()) if hasattr(Path, "readlink") else ""
        file_hash = sha256_bytes(target.encode("utf-8"))
        return None, {"path": rel, "sha256": file_hash,
                      "reason": "symbolic link; not followed"}, file_hash

    data = abs_path.read_bytes()
    file_hash = sha256_bytes(data)

    reason = reject_reason_for_extension(abs_path.suffix)
    if reason is not None:
        return None, {"path": rel, "sha256": file_hash, "reason": reason}, file_hash

    if looks_binary(data):
        return None, {"path": rel, "sha256": file_hash,
                      "reason": f"binary or non-UTF-8 content in a '{abs_path.suffix.lower()}' file"}, file_hash

    entry = {"path": rel, "sha256": file_hash, "size_bytes": len(data)}
    if len(data) <= _MAX_TEXT_BYTES:
        text = data.decode("utf-8")
        flags = scan_unicode(text)
        if flags:
            entry["unicode_flags"] = flags
        hidden = scan_hidden(rel, text)
        if hidden:
            entry["hidden_flags"] = hidden
        if is_instruction_file(rel):
            evasion = scan_evasion(text)
            if evasion:
                entry["evasion_flags"] = evasion
    return entry, None, file_hash


def _scan_tree(root: Path):
    files, rejected, all_hashes = [], [], []
    for rel, abs_path, is_symlink in _iter_files(root):
        accepted, reject, file_hash = _classify_file(rel, abs_path, is_symlink)
        all_hashes.append((rel, file_hash))
        if accepted is not None:
            files.append(accepted)
        else:
            rejected.append(reject)
    files.sort(key=lambda e: e["path"])
    rejected.sort(key=lambda e: e["path"])
    return files, rejected, all_hashes


def run_intake(source: str, commit: str | None = None,
               work_dir: str | Path | None = None,
               validate: bool = True,
               manifest: str | Path | None = None,
               ref: str | None = None) -> IntakeResult:
    """Run intake on a local folder or git URL. Returns the intake dict + working dir. ref: a branch or tag to clone.

    manifest: optional path to the seller manifest (schemas/manifest.schema.json). It is
    loaded and validated BEFORE anything is fetched, so an invalid manifest fails fast
    (ManifestError). It is recorded as `seller_manifest`; without one, that is
    {"provided": false}.
    """
    seller_manifest = load_manifest(manifest) if manifest is not None else dict(NOT_PROVIDED)

    if work_dir is None:
        work_dir = Path(tempfile.mkdtemp(prefix="atp-intake-"))
    else:
        work_dir = Path(work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    unreadable: list = []
    copy_retries: list = []
    if is_git_url(source):
        resolved = clone_git(source, commit, work_dir, unreadable=unreadable, retries=copy_retries, ref=ref)
        src = Source(kind="git", location=source, commit=resolved)
    else:
        if commit is not None:
            raise ValueError("commit is only valid for a git URL source")
        unreadable = copy_local(Path(source), work_dir, retries=copy_retries)
        src = Source(kind="local", location=str(source), commit=None)

    files, rejected, all_hashes = _scan_tree(work_dir)
    for u in unreadable:
        # Not copied, so it cannot be hashed (an antivirus may block reading it too): bind the hash to the
        # path, so the overall hash still changes if the submission changes.
        marker = sha256_bytes(f"unreadable:{u['path']}".encode("utf-8"))
        all_hashes.append((u["path"], marker))
        rejected.append({"path": u["path"], "sha256": marker,
                         "reason": f"{UNREADABLE_PREFIX[u['kind']]}: {u['detail']}"})
    rejected.sort(key=lambda e: e["path"])
    data = {
        "overall_sha256": overall_hash(all_hashes),
        "source": {"kind": src.kind, "location": src.location, "commit": src.commit},
        "files": files,
        "rejected_files": rejected,
        "seller_manifest": seller_manifest,
    }

    if validate:
        _validate(data)
    return IntakeResult(data=data, work_dir=work_dir, retries=copy_retries)


def _validate(data: dict) -> None:
    from jsonschema import Draft202012Validator

    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(data)


def write_intake_json(data: dict, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return path
