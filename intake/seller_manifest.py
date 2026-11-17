"""Seller manifest: load and validate what a seller declares their submission does.

The manifest is supplied alongside the submission (it is the seller's declaration ABOUT
the files, not one of them), so it is never copied into the working copy and does not
change overall_sha256 (CLAUDE.md rule 3: the scan hash is the hash of the files scanned).
It is recorded in intake.json as `seller_manifest`, with its own SHA-256.

Named "seller manifest" throughout the code to keep it apart from package manifests
(pyproject.toml, package.json), which the scanners and file roles already handle.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "manifest.schema.json"

# A manifest is a short declaration; anything bigger is not one.
MAX_MANIFEST_BYTES = 64 * 1024

NOT_PROVIDED = {"provided": False}


class ManifestError(ValueError):
    """The supplied manifest could not be read or is not a valid seller manifest.

    Messages name the failing field, never the offending value (a secret value pasted
    into a manifest by mistake must not be echoed into logs or the UI)."""


def _schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def _where(error) -> str:
    path = "/".join(str(p) for p in error.absolute_path)
    return path or "(top level)"


def validate_manifest(doc) -> None:
    """Raise ManifestError naming the first failing field (no values)."""
    from jsonschema import Draft202012Validator

    errors = sorted(Draft202012Validator(_schema()).iter_errors(doc),
                    key=lambda e: list(e.absolute_path))
    if errors:
        e = errors[0]
        raise ManifestError(f"manifest is not valid at {_where(e)}: fails '{e.validator}' "
                            f"({len(errors)} problem(s) in total)")


def load_manifest(path) -> dict:
    """Read, size-check, parse and validate a manifest file. Returns the intake record:
    {"provided": True, "file": <basename>, "sha256": <of the bytes>, "declared": <doc>}."""
    path = Path(path)
    try:
        if not path.is_file():
            raise ManifestError(f"manifest file not found: {path.name}")
        size = path.stat().st_size
        if size > MAX_MANIFEST_BYTES:
            raise ManifestError(f"manifest is too large ({size} bytes; limit {MAX_MANIFEST_BYTES})")
        data = path.read_bytes()
    except OSError as exc:
        raise ManifestError(f"manifest could not be read: {type(exc).__name__}") from None
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError(f"manifest is too large (limit {MAX_MANIFEST_BYTES} bytes)")
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        # Position only; the JSON parser's message can quote the offending text.
        pos = getattr(exc, "pos", None)
        raise ManifestError("manifest is not valid UTF-8 JSON"
                            + (f" (at byte {pos})" if pos is not None else "")) from None
    validate_manifest(doc)
    return {"provided": True, "file": path.name,
            "sha256": hashlib.sha256(data).hexdigest(), "declared": doc}
