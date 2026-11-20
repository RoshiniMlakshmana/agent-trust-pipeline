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
        pub = self.key.with_suffix(".pub")
        fp = hashlib.sha256(pub.read_bytes()).hexdigest() if pub.is_file() else None
        return {"signed": True, "file": BUNDLE_NAME, "key_sha256": fp, "predicate_type": PREDICATE_TYPE}


def default_signer(*, repo=REPO, cosign=None, which=shutil.which, environ=None):
    """A Signer if everything is configured, else None: a key (ATP_COSIGN_KEY or keys/cosign.key), COSIGN_PASSWORD in the
    environment (empty is allowed) and a cosign binary. Never raises."""
    env = os.environ if environ is None else environ
    key = Path(env.get("ATP_COSIGN_KEY") or Path(repo) / "keys" / "cosign.key")
    if not key.is_file() or "COSIGN_PASSWORD" not in env:
        return None
    try:
        c = cosign
        if c is None:
            binary = find_cosign(repo=repo, which=which)
            if not binary:
                return None
            c = Cosign(binary=binary)
        return Signer(key=key, password=env["COSIGN_PASSWORD"], cosign=c)
    except SigningError:
        return None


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
