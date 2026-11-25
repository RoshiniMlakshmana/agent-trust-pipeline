"""'Result signed ✓' only when the attestation (1) is for this scan's files hash, manifest hash and final gate,
(2) was made with the detection versions this scan was checked with, and (3) verifies against the CURRENT public key.
Otherwise the page says "Not signed" with the reason (web/attestation.py)."""
import base64
import json
from pathlib import Path

import pytest

from web import attestation

SHA = "a" * 64
MKEY = "no-manifest"
VERS = {"semgrep_ruleset": "0.2.0", "behaviour_rules": "1", "ioc_list": "v3:abc", "scanner_image": "sha256:img",
        "rubric": "v2.0"}


class FakeCosign:
    def __init__(self, ok=True, why="Verified OK"):
        self.ok, self.why, self.calls = ok, why, []

    def verify(self, *, pub, bundle, files_sha256, type_uri):
        self.calls.append((str(pub), str(bundle), files_sha256, type_uri))
        return self.ok, self.why


def make_dir(tmp_path, *, sha=SHA, mkey=MKEY, gate="Passed", versions=VERS, bundle=True, raw=None):
    d = tmp_path / "scan"
    d.mkdir()
    if bundle:
        pred = {"files_sha256": sha, "manifest_sha256": mkey, "final_gate": gate, "versions": versions}
        st = {"subject": [{"name": f"files:{sha}", "digest": {"sha256": sha}}], "predicate": pred}
        payload = raw if raw is not None else json.dumps({"dsseEnvelope": {"payload": base64.b64encode(
            json.dumps(st).encode()).decode()}})
        (d / "attestation.sigstore.json").write_text(payload, encoding="utf-8")
    pub = tmp_path / "cosign.pub"
    pub.write_text("-----BEGIN PUBLIC KEY-----\nxx\n-----END PUBLIC KEY-----\n", encoding="utf-8")
    return d, pub


def check(d, pub, cosign=None, **kw):
    args = dict(sha=SHA, manifest_key=MKEY, gate="Passed", versions=VERS, pub=pub,
                cosign=cosign if cosign is not None else FakeCosign())
    args.update(kw)
    return attestation.status(d, **args)


def test_all_four_match_and_the_signature_verifies(tmp_path):
    d, pub = make_dir(tmp_path)
    cos = FakeCosign()
    ok, why = check(d, pub, cos)
    assert ok is True and why == ""
    assert cos.calls and cos.calls[0][2] == SHA and cos.calls[0][0] == str(pub)       # the CURRENT public key


def test_no_attestation(tmp_path):
    d, pub = make_dir(tmp_path, bundle=False)
    ok, why = check(d, pub)
    assert ok is False and "no attestation" in why.lower()


def test_unreadable_attestation(tmp_path):
    d, pub = make_dir(tmp_path, raw="not json")
    ok, why = check(d, pub)
    assert ok is False and "cannot be read" in why


@pytest.mark.parametrize("field,kw,needle", [
    ("files hash", {"sha": "b" * 64}, "different files"),
    ("manifest hash", {"manifest_key": "c" * 64}, "manifest"),
    ("final gate", {"gate": "Blocked"}, "final gate"),
])
def test_a_mismatch_in_the_scan_is_not_signed(tmp_path, field, kw, needle):
    d, pub = make_dir(tmp_path)
    cos = FakeCosign()
    ok, why = check(d, pub, cos, **kw)
    assert ok is False and needle in why.lower() and cos.calls == []                  # no point verifying


def test_detection_versions_must_match_and_the_reason_names_what_changed(tmp_path):
    d, pub = make_dir(tmp_path)
    now = dict(VERS, semgrep_ruleset="0.3.0", ioc_list="v4:def")
    ok, why = check(d, pub, versions=now)
    assert ok is False and "detection versions" in why and "ioc_list" in why and "semgrep_ruleset" in why


def test_an_attestation_made_without_versions_does_not_count(tmp_path):
    d, pub = make_dir(tmp_path, versions={})
    ok, why = check(d, pub)
    assert ok is False and "detection versions" in why


def test_no_public_key_configured(tmp_path):
    d, _ = make_dir(tmp_path)
    ok, why = check(d, None)
    assert ok is False and "public" in why.lower() and "key" in why.lower()
    ok, why = check(d, tmp_path / "missing.pub")
    assert ok is False and "public" in why.lower()


def test_a_private_key_file_is_never_used_as_the_public_key(tmp_path):
    d, _ = make_dir(tmp_path)
    priv = tmp_path / "cosign.pub"
    priv.write_text("-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nx\n", encoding="utf-8")
    cos = FakeCosign()
    ok, why = check(d, priv, cos)
    assert ok is False and cos.calls == []


def test_signature_that_does_not_verify_with_the_current_key(tmp_path):
    d, pub = make_dir(tmp_path)
    ok, why = check(d, pub, FakeCosign(ok=False, why="invalid signature when validating ASN.1 encoded signature"))
    assert ok is False and "does not verify" in why and "current public key" in why


def test_no_cosign_binary_is_not_signed_with_a_reason(tmp_path):
    d, pub = make_dir(tmp_path)
    ok, why = check(d, pub, cosign=False)
    assert ok is False and "cosign" in why.lower()


def test_the_reason_never_contains_secrets_or_key_material(tmp_path):
    d, pub = make_dir(tmp_path)
    ok, why = check(d, pub, FakeCosign(ok=False, why="COSIGN_PASSWORD=hunter2 BEGIN PRIVATE KEY"))
    assert "hunter2" not in why and "PRIVATE" not in why and "COSIGN_PASSWORD" not in why


def test_wording_has_no_banned_words(tmp_path):
    d, pub = make_dir(tmp_path)
    reasons = [check(d, pub, gate="Blocked")[1], check(d, None)[1], check(d, pub, FakeCosign(False, "bad"))[1]]
    for r in reasons:
        for banned in ("safe", "secure", "approved"):
            assert banned not in r.lower().split(), (banned, r)
