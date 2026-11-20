"""Attestations of final results, and verification of downloaded files (P3-8).

An attestation is an in-toto statement signed offline with a local cosign key. Its subject is the SHA-256 of the exact
files (the pipeline's own files hash, rule 3); its predicate binds the seller manifest hash, the rubric / ruleset /
IOC list / scanner image versions and the final gate. A new version of a submission has a different files hash, so
it has no valid attestation: it is a new submission, scanned and attested on its own.

Wording follows the reporting rule: a Passed result says "No blocking issues found by <tools> on hash H at <time>",
never that anything is safe, secure or approved.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .cosign import REPO, Cosign, SigningError, find_cosign

PREDICATE_TYPE = "https://agent-trust-pipeline.invalid/attestation/final-result/v1"
BUNDLE_NAME = "attestation.sigstore.json"
TOOLS = ("SkillSpector, Aguara, cisco-skill-scanner, gitleaks, Semgrep ({ruleset}), Bandit, osv-scanner, "
         "Syft and Grype, and the gVisor sandbox (rubric {rubric})")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_predicate(info: dict, now=None) -> dict:
    """The facts an attestation binds. `info` comes from the flow (listing/flow.py)."""
    signed_at = now if isinstance(now, str) else (now() if callable(now) else _now())
    versions = dict(info.get("versions") or {})
    gate = info["final_gate"]
    sha = info["files_sha256"]
    tools = TOOLS.format(ruleset=versions.get("semgrep_ruleset", "unknown"), rubric=info.get("rubric_version", "unknown"))
    if gate == "Passed":
        statement = f"No blocking issues found by {tools} on hash {sha} at {signed_at}."
    else:
        statement = f"Final gate {gate} on hash {sha} at {signed_at}; this result is not a pass."
    p = {"schema": "1", "files_sha256": sha, "manifest_sha256": info.get("manifest_key") or "no-manifest",
         "rubric_version": info.get("rubric_version"), "versions": versions, "final_gate": gate,
         "phase1_gate": info.get("phase1_gate"), "phase2_gate": info.get("phase2_gate"), "grade": info.get("grade"),
         "gate_rules": list(((info.get("gate_reason") or {}).get("rules")) or [])[:10], "result": info.get("result"),
         "signed_at": signed_at, "statement": statement}
    if info.get("tools_hash"):
        p["mcp_tools_hash"] = info["tools_hash"]
    return p


def read_statement(bundle) -> dict:
    """The in-toto statement inside a Sigstore bundle (read only; the signature is checked by cosign)."""
    try:
        doc = json.loads(Path(bundle).read_text(encoding="utf-8"))
        st = json.loads(base64.b64decode(doc["dsseEnvelope"]["payload"]))
    except (OSError, ValueError, KeyError, TypeError):
        raise SigningError("the attestation file is not a readable signed statement") from None
    if not isinstance(st, dict) or not isinstance(st.get("predicate"), dict) or not isinstance(st.get("subject"), list):
        raise SigningError("the attestation file is not a readable signed statement")
    return st


class Signer:
    """signer(out_dir, info) -> {"signed", "file", "key_sha256", ...}; raises SigningError on failure."""
    def __init__(self, key, password, cosign):
        self.key, self.password, self.cosign = Path(key), password, cosign

    def __call__(self, out_dir, info) -> dict:
        out_dir = Path(out_dir)
        pred = build_predicate(info)
        tmp = Path(tempfile.mkdtemp(prefix="atp-pred-"))
        try:
            pf = tmp / "predicate.json"
            pf.write_text(json.dumps(pred, indent=1, sort_keys=True), encoding="utf-8")
            self.cosign.attest(key=self.key, predicate=pf, files_sha256=pred["files_sha256"],
                               name=f"files:{pred['files_sha256']}", bundle=out_dir / BUNDLE_NAME,
                               type_uri=PREDICATE_TYPE, password=self.password, work=tmp)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        fp = public_key_fingerprint(public_key_path(self.key))
        return {"signed": True, "file": BUNDLE_NAME, "key_sha256": fp, "predicate_type": PREDICATE_TYPE}


KEY_ENV = "ATP_SIGNING_KEY"


def signing_key_path(environ=None) -> Path:
    """The private key named by ATP_SIGNING_KEY. The key lives outside the repository; there is no fallback location.
    Raises SigningError, saying what to do, if the variable is unset or does not point to a file."""
    env = os.environ if environ is None else environ
    raw = env.get(KEY_ENV)
    if not raw:
        raise SigningError(f"{KEY_ENV} is not set. Set it to the path of the private signing key, kept outside the "
                           "repository (for example /var/lib/atp-ui/signing/cosign.key, mode 600). Create one with: "
                           f"{KEY_ENV}=<path> COSIGN_PASSWORD=<password> python -m signing keygen")
    key = Path(raw)
    if not key.is_file():
        raise SigningError(f"{KEY_ENV} points to {key}, which is not a file; run python -m signing keygen "
                           f"with {KEY_ENV} set, or fix the path")
    return key


def public_key_path(key) -> Path:
    """The public key that cosign writes beside the private one (<prefix>.pub)."""
    return Path(key).with_suffix(".pub")


def public_key_fingerprint(pub) -> str | None:
    """SHA-256 of the public key file's bytes (what `sha256sum cosign.pub` prints), or None if it cannot be read."""
    try:
        return hashlib.sha256(Path(pub).read_bytes()).hexdigest()
    except OSError:
        return None


def default_signer(*, repo=REPO, cosign=None, which=shutil.which, environ=None):
    """A Signer for the key in ATP_SIGNING_KEY, COSIGN_PASSWORD (empty is allowed) and a cosign binary.
    Raises SigningError with a clear message for whichever of the three is missing."""
    env = os.environ if environ is None else environ
    key = signing_key_path(env)
    if "COSIGN_PASSWORD" not in env:
        raise SigningError("COSIGN_PASSWORD is not set; it is the password of the signing key (an empty value is allowed)")
    c = cosign
    if c is None:
        binary = find_cosign(repo=repo, which=which)
        if not binary:
            raise SigningError("the cosign binary was not found; run python -m signing install-cosign")
        c = Cosign(binary=binary)
    return Signer(key=key, password=env["COSIGN_PASSWORD"], cosign=c)


class UnavailableSigner:
    """Stands in when signing is not configured, so a scan still finishes: calling it raises the clear error, which the
    flow records as an unsigned attestation. A signing problem never changes a gate."""
    def __init__(self, reason):
        self.reason = reason

    def __call__(self, out_dir, info):
        raise SigningError(self.reason)


def signer_for_scans(**kw):
    """default_signer(), or an UnavailableSigner carrying the reason. Never raises."""
    try:
        return default_signer(**kw)
    except SigningError as exc:
        return UnavailableSigner(str(exc))


@dataclass
class VerifyResult:
    ok: bool
    exit_code: int
    message: str
    signature_ok: bool = False
    gate: str | None = None
    files_sha256: str | None = None
    predicate: dict = field(default_factory=dict)


def _files_hash(directory) -> str:
    from intake import run_intake                       # the pipeline's own hash of the exact files (rule 3)
    res = run_intake(str(directory), validate=False)
    try:
        return res.data["overall_sha256"]
    finally:
        shutil.rmtree(res.work_dir, ignore_errors=True)


def verify_directory(directory, *, bundle, pubkey, cosign, manifest=None) -> VerifyResult:
    """Check downloaded files against an attestation. Reads the files, never runs them.

    exit_code 0: signature valid for exactly these files and the final gate is Passed.
    1: not verified (different files, bad signature, unreadable or inconsistent attestation, manifest mismatch).
    3: the signature is valid for these files but the final gate is not Passed."""
    def fail(msg, **kw):
        return VerifyResult(False, 1, msg, **kw)

    try:
        st = read_statement(bundle)
    except SigningError as exc:
        return fail(str(exc))
    subject = ((st["subject"][0] or {}).get("digest") or {}).get("sha256") if st["subject"] else None
    pred = st["predicate"]
    sha = _files_hash(directory)
    if sha != subject:
        return fail(f"These files are not the ones that were scanned: their hash is {sha}, the attestation is for "
                    f"{subject}. A changed file is a new version, and a new version needs its own new submission.",
                    files_sha256=sha)
    ok, why = cosign.verify(pub=pubkey, bundle=bundle, files_sha256=sha, type_uri=PREDICATE_TYPE)
    if not ok:
        return fail(f"The signature does not verify for these files with this public key ({why}).", files_sha256=sha)
    if pred.get("files_sha256") != sha:
        return fail("The attestation is inconsistent: its record names a different files hash than the signed subject.",
                    files_sha256=sha)
    if manifest is not None:
        have = hashlib.sha256(Path(manifest).read_bytes()).hexdigest()
        want = pred.get("manifest_sha256")
        if want == "no-manifest":
            return fail("You gave a manifest, but the attestation was made with no manifest.", files_sha256=sha, signature_ok=True)
        if have != want:
            return fail(f"The seller manifest does not match the attested manifest (yours {have}, attested {want}).",
                        files_sha256=sha, signature_ok=True)
    gate = pred.get("final_gate")
    base = dict(signature_ok=True, gate=gate, files_sha256=sha, predicate=pred)
    if gate == "Passed":
        return VerifyResult(True, 0, f"Verified: the signature is valid for these exact files. {pred.get('statement', '')}".strip(), **base)
    return VerifyResult(False, 3, f"The signature is valid for these exact files. Final gate: {gate}. This result is not a pass.", **base)
