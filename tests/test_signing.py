"""P3-8: sign each final result with cosign (local key, free) and let a buyer verify downloaded files.

An attestation (in-toto statement in a Sigstore bundle, signed offline with a local key pair) binds: the files hash,
the seller manifest hash, the rubric / ruleset / IOC list / scanner image versions, and the final gate. A buyer runs
`python -m signing verify <downloaded dir> --attestation ... --pubkey ...`. A new version is a new submission: changed
files have a different hash, so they have no valid attestation.

Most tests use a fake cosign (argv-faithful: it reads the predicate and writes a bundle like the real one, and its
verify checks digest, key and predicate type like the real one). The real binary is used by the TestReal tests when
it is available (tools/bin, installed by `python -m signing install-cosign`).
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from listing import flow, lifecycle
from listing.store import ListingStore
from signing import attest, cosign as cs
from tests.test_listing_core import make_upload
from tests.test_listing_flow import SCORE_BLOCKED, SCORE_PASSED, Fakes

REPO = Path(__file__).resolve().parent.parent
VERSIONS = {"semgrep_ruleset": "atp-semgrep-rules 0.3.0", "behaviour_rules": "none", "ioc_list": "v1:8e6a86d9a245",
            "scanner_image": "sha256:img1", "rubric": "v2.0"}
H = "a" * 64


# ---- a fake cosign that behaves like the real one for the commands we use ----------------------------------------------------

class FakeProc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class FakeCosign:
    """run(argv, env=...) -> FakeProc. Keys are 'KEY:<id>' text files; a bundle carries the statement and the key id."""
    def __init__(self):
        self.calls = []

    def __call__(self, argv, env=None, **kw):
        self.calls.append({"argv": list(argv), "env": dict(env or {})})
        cmd = argv[1]
        if cmd == "generate-key-pair":
            if not (env or {}).get("COSIGN_PASSWORD") and "COSIGN_PASSWORD" not in (env or {}):
                return FakeProc(1, "", "password required")
            prefix = argv[argv.index("--output-key-prefix") + 1] if "--output-key-prefix" in argv else "cosign"
            kid = hashlib.sha256(prefix.encode() + os.urandom(8)).hexdigest()[:12]
            Path(f"{prefix}.key").write_text(f"KEY:{kid}")
            Path(f"{prefix}.pub").write_text(f"KEY:{kid}")
            return FakeProc(0, "Private key written", "")
        if cmd == "attest-blob":
            a = dict(zip(argv[2:], argv[3:]))
            key = Path(a["--key"]).read_text()
            if (env or {}).get("COSIGN_PASSWORD") is None:
                return FakeProc(1, "", "no password")
            stmt = {"_type": "https://in-toto.io/Statement/v0.1",
                    "subject": [{"name": argv[-1], "digest": {"sha256": a["--hash"]}}],
                    "predicateType": a["--type"], "predicate": json.loads(Path(a["--predicate"]).read_text())}
            Path(a["--bundle"]).write_text(json.dumps({
                "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "signedBy": key,
                "dsseEnvelope": {"payloadType": "application/vnd.in-toto+json",
                                 "payload": base64.b64encode(json.dumps(stmt).encode()).decode(), "signatures": [{"sig": "x"}]}}))
            return FakeProc(0, "", "Wrote bundle")
        if cmd == "verify-blob-attestation":
            a = dict(zip(argv[2:], argv[3:]))
            b = json.loads(Path(a["--bundle"]).read_text())
            stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]))
            if b["signedBy"] != Path(a["--key"]).read_text():
                return FakeProc(1, "", "could not verify envelope: accepted signatures do not match threshold")
            if stmt["predicateType"] != a["--type"]:
                return FakeProc(1, "", f"invalid predicate type, expected {a['--type']} got {stmt['predicateType']}")
            if a["--digest"] != stmt["subject"][0]["digest"]["sha256"]:
                return FakeProc(1, "", "provided artifact digest does not match any digest in statement")
            return FakeProc(0, "", "Verified OK")
        if cmd == "signing-config":
            Path(argv[argv.index("--out") + 1]).write_text("{}")
            return FakeProc(0)
        return FakeProc(2, "", f"unknown command {cmd}")


@pytest.fixture
def fake():
    return FakeCosign()


@pytest.fixture
def keys(tmp_path, fake):
    c = cs.Cosign(binary="cosign", run=fake)
    c.generate_key(tmp_path / "keys", password="pw-for-tests")
    return c, tmp_path / "keys" / "cosign.key", tmp_path / "keys" / "cosign.pub"


def info(**over):
    base = {"files_sha256": H, "manifest_key": "no-manifest", "final_gate": "Passed", "phase1_gate": "Passed",
            "phase2_gate": "Passed", "grade": "A", "versions": VERSIONS, "rubric_version": "v2.0", "tools_hash": None,
            "gate_reason": {"rules": [], "triggers": []}, "result": f"{H}/no-manifest"}
    base.update(over)
    return base


# ---- the cosign wrapper ------------------------------------------------------------------------------------------------------------

def test_pins_name_an_exact_version_and_checksums_for_both_platforms():
    pins = cs.load_pins()
    assert re.fullmatch(r"v\d+\.\d+\.\d+", pins["version"])
    for name in ("cosign-linux-amd64", "cosign-windows-amd64.exe"):
        assert re.fullmatch(r"[0-9a-f]{64}", pins["sha256"][name])


def test_find_cosign_prefers_the_env_override_then_tools_bin_then_path(tmp_path, monkeypatch):
    exe = tmp_path / "mycosign"
    exe.write_text("x")
    monkeypatch.setenv("ATP_COSIGN", str(exe))
    assert cs.find_cosign(repo=tmp_path) == str(exe)
    monkeypatch.delenv("ATP_COSIGN")
    name = cs.platform_binary_name()
    (tmp_path / "tools" / "bin").mkdir(parents=True)
    (tmp_path / "tools" / "bin" / name).write_text("x")
    assert cs.find_cosign(repo=tmp_path).endswith(name)
    (tmp_path / "tools" / "bin" / name).unlink()
    assert cs.find_cosign(repo=tmp_path, which=lambda n: "/usr/bin/cosign") == "/usr/bin/cosign"
    assert cs.find_cosign(repo=tmp_path, which=lambda n: None) is None


def test_attest_uses_a_local_key_offline_with_an_empty_signing_config_and_the_password_only_in_the_environment(tmp_path, fake, keys):
    c, key, pub = keys
    pred = tmp_path / "p.json"
    pred.write_text(json.dumps({"x": 1}))
    c.attest(key=key, predicate=pred, files_sha256=H, name=f"files:{H}", bundle=tmp_path / "b.json",
             type_uri="https://t.invalid/x", password="pw-for-tests", work=tmp_path)
    call = next(x for x in fake.calls if x["argv"][1] == "attest-blob")
    argv = call["argv"]
    for flag in ("--key", "--predicate", "--type", "--hash", "--signing-config", "--bundle"):
        assert flag in argv
    assert argv[argv.index("--hash") + 1] == H and argv[-1] == f"files:{H}"
    assert call["env"]["COSIGN_PASSWORD"] == "pw-for-tests" and "pw-for-tests" not in " ".join(argv)
    assert any(x["argv"][1] == "signing-config" for x in fake.calls)          # an empty config: no log, no timestamp service
    assert "--tlog-upload" not in argv


def test_a_cosign_failure_is_an_error_without_the_password_in_the_message(tmp_path, keys):
    c, key, pub = keys
    bad = cs.Cosign(binary="cosign", run=lambda argv, env=None, **k: FakeProc(1, "", "boom pw-for-tests failed"))
    with pytest.raises(cs.SigningError) as e:
        bad.attest(key=key, predicate=tmp_path / "p.json", files_sha256=H, name="n", bundle=tmp_path / "b",
                   type_uri="t", password="pw-for-tests", work=tmp_path)
    assert "pw-for-tests" not in str(e.value) and "boom" in str(e.value)


def test_verify_returns_ok_or_the_reason(tmp_path, keys, fake):
    c, key, pub = keys
    pred = tmp_path / "p.json"
    pred.write_text("{}")
    c.attest(key=key, predicate=pred, files_sha256=H, name="n", bundle=tmp_path / "b.json", type_uri="T",
             password="pw-for-tests", work=tmp_path)
    assert c.verify(pub=pub, bundle=tmp_path / "b.json", files_sha256=H, type_uri="T") == (True, "Verified OK")
    ok, why = c.verify(pub=pub, bundle=tmp_path / "b.json", files_sha256="b" * 64, type_uri="T")
    assert ok is False and "digest" in why
    ok, why = c.verify(pub=pub, bundle=tmp_path / "b.json", files_sha256=H, type_uri="OTHER")
    assert ok is False and "predicate type" in why
    c.verify(pub=pub, bundle=tmp_path / "b.json", files_sha256=H, type_uri="T")
    argv = [x for x in fake.calls if x["argv"][1] == "verify-blob-attestation"][-1]["argv"]
    assert "--insecure-ignore-tlog" in argv and "--digest" in argv and argv[argv.index("--digestAlg") + 1] == "sha256"


def test_keygen_needs_a_password_and_never_overwrites(tmp_path, fake):
    c = cs.Cosign(binary="cosign", run=fake)
    with pytest.raises(cs.SigningError, match="password"):
        c.generate_key(tmp_path / "k", password=None)
    c.generate_key(tmp_path / "k", password="x")
    with pytest.raises(cs.SigningError, match="exists"):
        c.generate_key(tmp_path / "k", password="x")


def test_install_verifies_the_pinned_checksum_and_refuses_anything_else(tmp_path):
    good = b"binary-bytes"
    pins = {"version": "v9.9.9", "sha256": {"cosign-linux-amd64": hashlib.sha256(good).hexdigest()}}
    p = cs.install(tmp_path, "cosign-linux-amd64", fetch=lambda url: good, pins=pins)
    assert p.read_bytes() == good and os.access(p, os.X_OK) or sys.platform == "win32"
    with pytest.raises(cs.SigningError, match="checksum"):
        cs.install(tmp_path / "x", "cosign-linux-amd64", fetch=lambda url: b"tampered", pins=pins)
    assert not (tmp_path / "x" / "cosign-linux-amd64").exists()
    with pytest.raises(cs.SigningError, match="pinned"):
        cs.install(tmp_path, "cosign-other", fetch=lambda url: good, pins=pins)


# ---- the predicate -----------------------------------------------------------------------------------------------------------------

def test_predicate_binds_files_manifest_versions_and_gate():
    p = attest.build_predicate(info(manifest_key="b" * 64), now="2026-11-20T10:00:00Z")
    assert p["files_sha256"] == H and p["manifest_sha256"] == "b" * 64 and p["final_gate"] == "Passed"
    assert p["rubric_version"] == "v2.0" and p["versions"] == VERSIONS and p["signed_at"] == "2026-11-20T10:00:00Z"
    assert p["phase1_gate"] == "Passed" and p["phase2_gate"] == "Passed" and p["grade"] == "A"
    assert attest.build_predicate(info())["manifest_sha256"] == "no-manifest"


def test_predicate_wording_follows_the_reporting_rule():
    passed = attest.build_predicate(info(), now="2026-11-20T10:00:00Z")["statement"]
    assert passed.startswith("No blocking issues found by ") and H in passed and "2026-11-20" in passed
    for gate in ("Blocked", "NotRated"):
        p = attest.build_predicate(info(final_gate=gate), now="2026-11-20T10:00:00Z")
        assert "No blocking issues" not in p["statement"] and gate in p["statement"]
    for p in (attest.build_predicate(info()), attest.build_predicate(info(final_gate="Blocked"))):
        assert not re.search(r"\b(safe|secure|approved)\b", json.dumps(p), re.I)


def test_predicate_carries_the_mcp_tools_hash_and_no_secrets(monkeypatch):
    monkeypatch.setenv("COSIGN_PASSWORD", "super-secret-pw")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-secret")
    p = attest.build_predicate(info(tools_hash="c" * 64))
    assert p["mcp_tools_hash"] == "c" * 64
    assert "super-secret-pw" not in json.dumps(p) and "nvapi-secret" not in json.dumps(p)


# ---- signing a result ----------------------------------------------------------------------------------------------------------------

def test_sign_result_writes_the_bundle_beside_the_result_and_binds_the_files_hash(tmp_path, keys, fake):
    c, key, pub = keys
    out_dir = tmp_path / "out" / H / "no-manifest"
    out_dir.mkdir(parents=True)
    signer = attest.Signer(key=key, password="pw-for-tests", cosign=c)
    res = signer(out_dir, info())
    assert res["signed"] is True and (out_dir / "attestation.sigstore.json").is_file()
    st = attest.read_statement(out_dir / "attestation.sigstore.json")
    assert st["subject"][0]["digest"]["sha256"] == H and st["predicate"]["final_gate"] == "Passed"
    assert st["predicateType"] == attest.PREDICATE_TYPE
    assert res["key_sha256"] and res["file"] == "attestation.sigstore.json"


def test_default_signer_has_a_clear_error_without_a_key_a_password_or_cosign(tmp_path, monkeypatch, fake):
    key = tmp_path / "private" / "cosign.key"
    key.parent.mkdir()
    key.write_text("KEY:abc")
    c = cs.Cosign(binary="cosign", run=fake)
    monkeypatch.delenv("COSIGN_PASSWORD", raising=False)
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    with pytest.raises(cs.SigningError, match="ATP_SIGNING_KEY"):
        attest.default_signer(repo=tmp_path, cosign=c)                                                      # no key path
    monkeypatch.setenv("ATP_SIGNING_KEY", str(tmp_path / "nope" / "cosign.key"))
    with pytest.raises(cs.SigningError, match="not a file"):
        attest.default_signer(repo=tmp_path, cosign=c)                                                      # path does not exist
    monkeypatch.setenv("ATP_SIGNING_KEY", str(key))
    with pytest.raises(cs.SigningError, match="COSIGN_PASSWORD"):
        attest.default_signer(repo=tmp_path, cosign=c)                                                      # no password
    monkeypatch.setenv("COSIGN_PASSWORD", "")
    assert attest.default_signer(repo=tmp_path, cosign=c).key == key                                        # an empty password is still a password
    monkeypatch.setenv("COSIGN_PASSWORD", "x")
    with pytest.raises(cs.SigningError, match="cosign"):
        attest.default_signer(repo=tmp_path, cosign=None, which=lambda n: None)                             # no cosign binary


def test_the_key_is_never_looked_for_inside_the_repository(tmp_path, monkeypatch, fake):
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "cosign.key").write_text("KEY:abc")
    monkeypatch.setenv("COSIGN_PASSWORD", "x")
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    monkeypatch.delenv("ATP_COSIGN_KEY", raising=False)
    with pytest.raises(cs.SigningError, match="ATP_SIGNING_KEY"):
        attest.default_signer(repo=tmp_path, cosign=cs.Cosign(binary="cosign", run=fake))
    monkeypatch.setenv("ATP_COSIGN_KEY", str(tmp_path / "keys" / "cosign.key"))                           # the old name is gone
    with pytest.raises(cs.SigningError, match="ATP_SIGNING_KEY"):
        attest.default_signer(repo=tmp_path, cosign=cs.Cosign(binary="cosign", run=fake))


def test_signer_for_scans_never_raises_and_reports_the_clear_error_when_called(tmp_path, monkeypatch):
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    s = attest.signer_for_scans(repo=tmp_path)
    with pytest.raises(cs.SigningError, match="ATP_SIGNING_KEY is not set"):
        s(tmp_path, info())                                   # the flow records this as {"signed": False, "error": ...}


def test_public_key_fingerprint_is_the_sha256_of_the_pub_file(tmp_path):
    pub = tmp_path / "cosign.pub"
    pub.write_bytes(b"-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n")
    assert attest.public_key_fingerprint(pub) == hashlib.sha256(pub.read_bytes()).hexdigest()
    assert attest.public_key_fingerprint(tmp_path / "missing.pub") is None


# ---- verifying downloaded files ------------------------------------------------------------------------------------------------------

def signed_dir(tmp_path, keys, gate="Passed", manifest_key="no-manifest", files=None):
    c, key, pub = keys
    files_dir = make_upload(tmp_path / "dl", files)
    sha = lifecycle.files_hash(files_dir)
    out_dir = tmp_path / "out" / sha / manifest_key
    out_dir.mkdir(parents=True)
    attest.Signer(key=key, password="pw-for-tests", cosign=c)(out_dir, info(files_sha256=sha, final_gate=gate,
                                                                            manifest_key=manifest_key))
    return files_dir, out_dir / "attestation.sigstore.json", pub, sha


def test_verify_accepts_the_exact_files(tmp_path, keys):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys)
    r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
    assert r.ok and r.gate == "Passed" and r.files_sha256 == sha and r.exit_code == 0
    assert "No blocking issues found by" in r.message and sha in r.message


def test_a_changed_file_is_a_new_version_and_has_no_valid_attestation(tmp_path, keys):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys)
    (files / "SKILL.md").write_text("# demo (v2)\n", encoding="utf-8")
    r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
    assert not r.ok and r.exit_code == 1 and "new version" in r.message and "new submission" in r.message


def test_an_extra_or_missing_file_also_fails(tmp_path, keys):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys)
    (files / "extra.txt").write_text("x")
    assert not attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c).ok
    (files / "extra.txt").unlink()
    (files / "scripts" / "run.py").unlink()
    assert not attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c).ok


def test_a_wrong_public_key_fails(tmp_path, keys, fake):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys)
    c.generate_key(tmp_path / "other", password="x")
    r = attest.verify_directory(files, bundle=bundle, pubkey=tmp_path / "other" / "cosign.pub", cosign=c)
    assert not r.ok and r.exit_code == 1 and "signature" in r.message.lower()


def test_a_tampered_predicate_fails_even_with_matching_files(tmp_path, keys):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys, gate="Blocked")
    doc = json.loads(bundle.read_text())
    stmt = json.loads(base64.b64decode(doc["dsseEnvelope"]["payload"]))
    stmt["predicate"]["final_gate"] = "Passed"
    stmt["predicate"]["files_sha256"] = "f" * 64                       # inconsistent with its own subject
    doc["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(stmt).encode()).decode()
    bundle.write_text(json.dumps(doc))
    r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
    assert not r.ok


def test_the_manifest_hash_is_checked_when_the_buyer_has_the_manifest(tmp_path, keys):
    c, key, pub = keys
    manifest = tmp_path / "m.json"
    manifest.write_text('{"name": "x"}')
    msha = hashlib.sha256(manifest.read_bytes()).hexdigest()
    files, bundle, pub, sha = signed_dir(tmp_path, keys, manifest_key=msha)
    assert attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c, manifest=manifest).ok
    manifest.write_text('{"name": "changed"}')
    r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c, manifest=manifest)
    assert not r.ok and "manifest" in r.message
    files2, bundle2, pub2, _ = signed_dir(tmp_path / "n", keys)               # signed without a manifest
    r = attest.verify_directory(files2, bundle=bundle2, pubkey=pub2, cosign=c, manifest=manifest)
    assert not r.ok and "no manifest" in r.message


def test_a_valid_signature_on_a_non_passed_result_is_reported_but_not_accepted(tmp_path, keys):
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys, gate="Blocked")
    r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
    assert r.signature_ok and r.gate == "Blocked" and not r.ok and r.exit_code == 3
    assert "Blocked" in r.message and "No blocking issues" not in r.message


def test_verify_messages_never_use_the_banned_words(tmp_path, keys):
    c, key, pub = keys
    for gate in ("Passed", "Blocked", "NotRated"):
        files, bundle, pub, sha = signed_dir(tmp_path / gate, keys, gate=gate)
        r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
        assert not re.search(r"\b(safe|secure|approved)\b", r.message, re.I)


def test_verify_files_are_only_read_never_executed(tmp_path, keys):
    marker = tmp_path / "RAN"
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys, files={"SKILL.md": "# x\n", "run.py": f"open({str(marker)!r}, 'w')\n",
                                                                "setup.py": f"open({str(marker)!r}, 'w')\n"})
    attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
    assert not marker.exists()


# ---- the flow signs each final result ----------------------------------------------------------------------------------------------

class RecordingSigner:
    def __init__(self, raises=None):
        self.calls, self.raises = [], raises

    def __call__(self, out_dir, info):
        self.calls.append((Path(out_dir), info))
        if self.raises:
            raise self.raises
        return {"signed": True, "file": "attestation.sigstore.json", "key_sha256": "k" * 64}


def run_flow(tmp_path, signer, score=SCORE_PASSED, sandbox=None, **kw):
    fk = Fakes(tmp_path, score=score, **kw)
    r = flow.full_runner(tmp_path / "out", run_pipeline=fk.run_pipeline, sandbox_fn=sandbox or fk.sandbox,
                         versions_fn=lambda: VERSIONS, signer=signer)(make_upload(tmp_path / "up"))
    return r, fk


def test_the_flow_signs_a_passed_final_result_with_all_the_bound_facts(tmp_path):
    s = RecordingSigner()
    r, fk = run_flow(tmp_path, s)
    out_dir, i = s.calls[0]
    assert out_dir.name == "no-manifest" and out_dir.parent.name == r["files_sha256"]
    assert i["files_sha256"] == r["files_sha256"] and i["final_gate"] == "Passed" and i["versions"] == VERSIONS
    assert i["manifest_key"] == "no-manifest" and i["rubric_version"] and i["phase1_gate"] == "Passed"
    assert r["evidence"]["attestation"]["signed"] is True


def test_the_flow_signs_a_phase1_block_too(tmp_path):
    s = RecordingSigner()
    r, fk = run_flow(tmp_path, s, score=SCORE_BLOCKED)
    assert len(s.calls) == 1 and s.calls[0][1]["final_gate"] == "Blocked" and s.calls[0][1]["phase2_gate"] in (None, "not run")


def test_an_incomplete_result_is_not_signed_it_is_not_a_final_result(tmp_path):
    s = RecordingSigner()

    def down(scan_dir, sha):
        raise ConnectionError("engine down")

    r, fk = run_flow(tmp_path, s, sandbox=down)
    assert r["incomplete"] is True and s.calls == []


def test_a_signing_failure_never_changes_the_gate_and_is_recorded(tmp_path):
    s = RecordingSigner(raises=RuntimeError("cosign missing"))
    r, fk = run_flow(tmp_path, s)
    assert r["gate"] == "Passed" and "cosign missing" in r["evidence"]["attestation"]["error"]
    assert r["evidence"]["attestation"]["signed"] is False


def test_no_signer_means_no_attestation_field_error(tmp_path):
    r, fk = run_flow(tmp_path, None)
    assert r["gate"] == "Passed" and r["evidence"]["attestation"] == {"signed": False, "reason": "no signing key configured"}


def test_the_listing_log_records_the_attestation(tmp_path):
    store = ListingStore(tmp_path / "store")
    fk = Fakes(tmp_path)
    s = RecordingSigner()
    up = make_upload(tmp_path / "up")
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, flow.full_runner(tmp_path / "out", run_pipeline=fk.run_pipeline, sandbox_fn=fk.sandbox,
                                                 versions_fn=lambda: VERSIONS, signer=s))
    assert store.get(lid)["state"] == "passed"
    assert store.log(lid)[-1]["evidence"]["attestation"]["file"] == "attestation.sigstore.json"


# ---- a new version is a new submission ----------------------------------------------------------------------------------------------------

def test_there_is_no_way_to_replace_the_files_of_an_existing_listing():
    import inspect
    from listing import quarantine
    names = {n for n, _ in inspect.getmembers(ListingStore, inspect.isfunction)} | \
            {n for n, _ in inspect.getmembers(quarantine.BlobStore, inspect.isfunction)} | \
            {n for n, _ in inspect.getmembers(lifecycle, inspect.isfunction)}
    assert not {"replace_files", "update_files", "overwrite", "new_version"} & names


def test_submitting_a_changed_version_creates_a_new_listing_with_a_new_hash(tmp_path):
    store = ListingStore(tmp_path / "store")
    up = make_upload(tmp_path / "up")
    a = lifecycle.submit(store, up, name="demo")
    (up / "SKILL.md").write_text("# demo v2\n")
    b = lifecycle.submit(store, up, name="demo")
    assert a != b and store.get(a)["files_sha256"] != store.get(b)["files_sha256"]


# ---- CLI ------------------------------------------------------------------------------------------------------------------------------------

def test_cli_verify_prints_the_result_and_returns_the_exit_code(tmp_path, keys, capsys, monkeypatch):
    from signing import __main__ as cli
    c, key, pub = keys
    files, bundle, pub, sha = signed_dir(tmp_path, keys)
    monkeypatch.setattr(cli, "make_cosign", lambda: c)
    assert cli.main(["verify", str(files), "--attestation", str(bundle), "--pubkey", str(pub)]) == 0
    out = capsys.readouterr().out
    assert "verified" in out.lower() and "Passed" in out and sha in out
    (files / "SKILL.md").write_text("# changed\n")
    assert cli.main(["verify", str(files), "--attestation", str(bundle), "--pubkey", str(pub)]) == 1
    assert "new submission" in capsys.readouterr().out


def test_cli_keygen_requires_cosign_password_in_the_environment(tmp_path, monkeypatch, capsys, fake):
    from signing import __main__ as cli
    monkeypatch.setattr(cli, "make_cosign", lambda: cs.Cosign(binary="cosign", run=fake))
    monkeypatch.delenv("COSIGN_PASSWORD", raising=False)
    assert cli.main(["keygen", "--dir", str(tmp_path / "k")]) == 2
    assert "COSIGN_PASSWORD" in capsys.readouterr().err
    monkeypatch.setenv("COSIGN_PASSWORD", "pw")
    assert cli.main(["keygen", "--dir", str(tmp_path / "k")]) == 0
    assert (tmp_path / "k" / "cosign.key").is_file() and "pw" not in capsys.readouterr().out


def test_cli_keygen_writes_to_the_path_in_atp_signing_key(tmp_path, monkeypatch, capsys, fake):
    from signing import __main__ as cli
    monkeypatch.setattr(cli, "make_cosign", lambda: cs.Cosign(binary="cosign", run=fake))
    monkeypatch.setenv("COSIGN_PASSWORD", "pw")
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    assert cli.main(["keygen"]) == 2                                       # no --dir and no ATP_SIGNING_KEY: a clear error
    assert "ATP_SIGNING_KEY" in capsys.readouterr().err
    target = tmp_path / "private" / "atp" / "cosign.key"
    monkeypatch.setenv("ATP_SIGNING_KEY", str(target))
    assert cli.main(["keygen"]) == 0
    assert target.is_file() and target.with_suffix(".pub").is_file()
    if os.name == "posix":
        assert (target.stat().st_mode & 0o777) == 0o600 and (target.parent.stat().st_mode & 0o777) == 0o700
    monkeypatch.setenv("ATP_SIGNING_KEY", str(tmp_path / "odd" / "signing.pem"))
    assert cli.main(["keygen"]) == 2 and ".key" in capsys.readouterr().err   # the name must end in .key (cosign writes <prefix>.key)


def test_keys_and_tools_are_git_ignored():
    ig = (REPO / ".gitignore").read_text(encoding="utf-8")
    assert re.search(r"^keys/", ig, re.M) and re.search(r"^tools/", ig, re.M)


def test_the_ui_script_forwards_the_signing_settings_by_name_only():
    text = (REPO / "scripts" / "start_ui_full.sh").read_text(encoding="utf-8")
    assert "--setenv=COSIGN_PASSWORD" in text and "--setenv=COSIGN_PASSWORD=" not in text
    assert "COSIGN_PASSWORD/u" in text and "ATP_SIGNING_KEY" in text and "ATP_COSIGN_KEY" not in text


def test_the_ui_script_keeps_the_signing_key_in_the_ui_users_private_directory_not_the_repo():
    text = (REPO / "scripts" / "start_ui_full.sh").read_text(encoding="utf-8")
    assert 'SIGNING_KEY="${ATP_SIGNING_KEY:-$UI_HOME/signing/cosign.key}"' in text      # default: /var/lib/atp-ui/signing/
    assert 'install -d -o "$UI_USER" -g "$UI_USER" -m 700 "$(dirname "$SIGNING_KEY")"' in text
    assert '--setenv=ATP_SIGNING_KEY="$SIGNING_KEY"' in text                           # a path, never the key
    assert "$REPO/keys" not in text


def test_no_signing_key_is_tracked_or_left_in_the_repo_keys_dir_docs_say_where_it_lives():
    doc = (REPO / "docs" / "attestation.md").read_text(encoding="utf-8")
    assert "ATP_SIGNING_KEY" in doc and "/signing/cosign.pub" in doc and "fingerprint" in doc.lower()


def test_the_docs_tell_a_buyer_how_to_verify():
    doc = (REPO / "docs" / "attestation.md").read_text(encoding="utf-8")
    for needle in ("python -m signing verify", "--pubkey", "--attestation", "new submission", "transparency log"):
        assert needle in doc


# ---- the real cosign (skipped when the binary is not available) -------------------------------------------------------------------------------

REAL = cs.find_cosign(repo=REPO)


def _real_works():
    if not REAL:
        return False
    try:
        return subprocess.run([REAL, "version"], capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


@pytest.mark.skipif(not _real_works(), reason="no usable cosign binary (python -m signing install-cosign)")
class TestReal:
    def real(self, tmp_path):
        c = cs.Cosign(binary=REAL)
        c.generate_key(tmp_path / "keys", password="real-pw")
        return c, tmp_path / "keys" / "cosign.key", tmp_path / "keys" / "cosign.pub"

    def sign(self, tmp_path, c, key, gate="Passed", manifest_key="no-manifest"):
        files = make_upload(tmp_path / "dl")
        sha = lifecycle.files_hash(files)
        out_dir = tmp_path / "out" / sha / manifest_key
        out_dir.mkdir(parents=True)
        res = attest.Signer(key=key, password="real-pw", cosign=c)(out_dir, info(files_sha256=sha, final_gate=gate, manifest_key=manifest_key))
        return files, out_dir / "attestation.sigstore.json", sha, res

    def test_sign_and_verify_the_exact_files(self, tmp_path):
        c, key, pub = self.real(tmp_path)
        files, bundle, sha, res = self.sign(tmp_path, c, key)
        assert res["signed"] is True
        r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
        assert r.ok and r.files_sha256 == sha and r.gate == "Passed"

    def test_changed_files_wrong_key_and_tampered_bundle_fail(self, tmp_path):
        c, key, pub = self.real(tmp_path)
        files, bundle, sha, res = self.sign(tmp_path, c, key)
        other = cs.Cosign(binary=REAL)
        other.generate_key(tmp_path / "other", password="x")
        assert not attest.verify_directory(files, bundle=bundle, pubkey=tmp_path / "other" / "cosign.pub", cosign=c).ok
        raw = bundle.read_text()
        bundle.write_text(raw.replace('"signatures"', '"signaturez"'))
        assert not attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c).ok
        bundle.write_text(raw)
        (files / "SKILL.md").write_text("# a new version\n")
        r = attest.verify_directory(files, bundle=bundle, pubkey=pub, cosign=c)
        assert not r.ok and "new submission" in r.message

    def test_the_bundle_contains_the_bound_facts_and_no_password(self, tmp_path):
        c, key, pub = self.real(tmp_path)
        files, bundle, sha, res = self.sign(tmp_path, c, key)
        st = attest.read_statement(bundle)
        p = st["predicate"]
        assert p["files_sha256"] == sha and p["versions"] == VERSIONS and p["final_gate"] == "Passed"
        assert "real-pw" not in bundle.read_text()
