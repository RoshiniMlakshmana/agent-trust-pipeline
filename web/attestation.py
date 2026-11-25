"""Is this scan's result really signed? Used for the "Result signed ✓" line on the scan page.

A scan counts as signed only when its attestation bundle
  1. names this scan's files hash, manifest hash and final gate,
  2. was made with the detection versions this scan was checked with, and
  3. verifies (cosign) against the CURRENT public key.
Otherwise the page says "Not signed: <reason>". The reasons are fixed texts: nothing from cosign's output, a key or a
password is ever included. Only the statement and the public key are read here; the private key is never touched.
"""
from __future__ import annotations

from pathlib import Path

from listing import detection

BUNDLE_NAME = "attestation.sigstore.json"


def _public_key_ok(pub) -> bool:
    if not pub:
        return False
    try:
        data = Path(pub).read_bytes()
    except OSError:
        return False
    return len(data) <= 4096 and data.lstrip().startswith(b"-----BEGIN PUBLIC KEY-----") and b"PRIVATE" not in data


def status(d, *, sha: str, manifest_key: str, gate, versions: dict, pub, cosign) -> tuple:
    """-> (True, "") or (False, reason). `versions`: the detection versions this scan was checked with."""
    from signing.attest import PREDICATE_TYPE, SigningError, read_statement
    bundle = Path(d) / BUNDLE_NAME
    if not bundle.is_file():
        return False, "no attestation was made for this scan"
    try:
        st = read_statement(bundle)
    except SigningError:
        return False, "the attestation file cannot be read"
    pred = st["predicate"]
    subject = ((st["subject"][0] or {}).get("digest") or {}).get("sha256") if st["subject"] else None
    if pred.get("files_sha256") != sha or subject != sha:
        return False, "the attestation is for different files"
    if (pred.get("manifest_sha256") or "no-manifest") != manifest_key:
        return False, "the attestation is for a different seller manifest"
    if pred.get("final_gate") != gate:
        return False, "the attestation is for a different final gate"
    changed = detection.changed(pred.get("versions"), versions or {})
    if changed:
        return False, "the detection versions changed since it was signed (" + ", ".join(changed) + ")"
    if not _public_key_ok(pub):
        return False, "no public signing key is configured on this server"
    if not cosign:
        return False, "cosign is not installed on this server, so the signature could not be checked"
    try:
        ok, _why = cosign.verify(pub=pub, bundle=bundle, files_sha256=sha, type_uri=PREDICATE_TYPE)
    except Exception:
        ok = False
    if not ok:
        return False, "the signature does not verify with the current public key"
    return True, ""
