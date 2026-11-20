"""The UI serves this deployment's public signing key, and each listing page shows its fingerprint.

GET /signing/cosign.pub returns the PUBLIC key that sits beside the private key named by ATP_SIGNING_KEY (the key
itself lives outside the repository). It never serves anything else, and never a private key. A listing page shows the
key's SHA-256 fingerprint (of the .pub file, i.e. what `sha256sum cosign.pub` prints) next to the attestation.
"""
import hashlib
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from listing import lifecycle  # noqa: E402
from listing.store import ListingStore  # noqa: E402
from tests.test_listing_core import make_upload  # noqa: E402
from tests.test_listing_lifecycle import runner_returning  # noqa: E402
from web.app import create_app  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
BASE = "http://127.0.0.1:8000"
PUB = b"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEexamplepublickeyonly\n-----END PUBLIC KEY-----\n"
PRIV = b"-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nSECRET-PRIVATE-KEY-BYTES-9c1f\n-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n"
FP = hashlib.sha256(PUB).hexdigest()


def passed(attestation):
    return {"gate": "Passed", "evidence": {"gate_reason": {"rules": [], "triggers": []}, "attestation": attestation}}


@pytest.fixture
def keydir(tmp_path):
    d = tmp_path / "private"
    d.mkdir()
    (d / "cosign.key").write_bytes(PRIV)
    (d / "cosign.pub").write_bytes(PUB)
    return d


def make(tmp_path, keydir, attestation, *, with_key=True):
    store = ListingStore(tmp_path / "store")
    up = make_upload(tmp_path / "up", {"SKILL.md": "# s\n"})
    lid = lifecycle.submit(store, up, name="demo")
    lifecycle.scan(store, lid, runner_returning(passed(attestation)))
    app = create_app(repo_root=REPO, out_root=tmp_path / "out", listings_root=tmp_path / "store",
                     runner=lambda *a, **k: None, signing_key=(keydir / "cosign.key") if with_key else None)
    return TestClient(app, base_url=BASE), lid


def test_serves_the_public_key_as_plain_text(tmp_path, keydir):
    c, _ = make(tmp_path, keydir, {"signed": False})
    r = c.get("/signing/cosign.pub")
    assert r.status_code == 200 and r.content == PUB
    assert r.headers["content-type"].startswith("text/plain")
    assert b"SECRET-PRIVATE-KEY" not in r.content and b"PRIVATE" not in r.content


def test_the_key_path_comes_from_atp_signing_key_when_not_passed_in(tmp_path, keydir, monkeypatch):
    monkeypatch.setenv("ATP_SIGNING_KEY", str(keydir / "cosign.key"))
    app = create_app(repo_root=REPO, out_root=tmp_path / "out", runner=lambda *a, **k: None)
    assert TestClient(app, base_url=BASE).get("/signing/cosign.pub").content == PUB


def test_without_atp_signing_key_the_route_says_so_clearly_and_serves_nothing(tmp_path, keydir, monkeypatch):
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    c, _ = make(tmp_path, keydir, {"signed": False}, with_key=False)
    r = c.get("/signing/cosign.pub")
    assert r.status_code == 404 and "ATP_SIGNING_KEY" in r.text and "BEGIN" not in r.text


def test_a_missing_pub_file_is_a_404_not_a_fallback_to_anything_else(tmp_path, keydir):
    (keydir / "cosign.pub").unlink()
    c, _ = make(tmp_path, keydir, {"signed": False})
    r = c.get("/signing/cosign.pub")
    assert r.status_code == 404 and b"SECRET-PRIVATE-KEY" not in r.content


def test_a_private_key_in_the_pub_slot_is_never_served(tmp_path, keydir):
    (keydir / "cosign.pub").write_bytes(PRIV)                      # a mistake: someone copied the private key over it
    c, _ = make(tmp_path, keydir, {"signed": False})
    r = c.get("/signing/cosign.pub")
    assert r.status_code == 404 and b"SECRET-PRIVATE-KEY" not in r.content and b"PRIVATE" not in r.content


def test_the_route_ignores_any_path_given_by_the_client(tmp_path, keydir):
    c, _ = make(tmp_path, keydir, {"signed": False})
    for p in ("/signing/cosign.key", "/signing/../private/cosign.key", "/signing/cosign.pub/../cosign.key"):
        r = c.get(p)
        assert b"SECRET-PRIVATE-KEY" not in r.content


def test_listing_page_shows_the_fingerprint_beside_a_signed_attestation(tmp_path, keydir):
    c, lid = make(tmp_path, keydir, {"signed": True, "file": "attestation.sigstore.json", "key_sha256": FP})
    t = c.get(f"/listing/{lid}").text
    assert FP in t and 'href="/signing/cosign.pub"' in t and "attestation.sigstore.json" in t
    assert "signed with a different key" not in t.lower()
    assert "SECRET-PRIVATE-KEY" not in t


def test_listing_page_says_when_the_attestation_used_a_different_key(tmp_path, keydir):
    other = "0" * 64
    c, lid = make(tmp_path, keydir, {"signed": True, "file": "attestation.sigstore.json", "key_sha256": other})
    t = c.get(f"/listing/{lid}").text
    assert other in t and FP in t and "different key" in t.lower()


def test_listing_page_for_an_unsigned_result_shows_why_and_still_offers_the_key(tmp_path, keydir):
    c, lid = make(tmp_path, keydir, {"signed": False, "error": "SigningError: ATP_SIGNING_KEY is not set"})
    t = c.get(f"/listing/{lid}").text
    assert "not signed" in t.lower() and "ATP_SIGNING_KEY is not set" in t and FP in t


def test_listing_page_without_a_configured_key_still_renders(tmp_path, keydir, monkeypatch):
    monkeypatch.delenv("ATP_SIGNING_KEY", raising=False)
    c, lid = make(tmp_path, keydir, {"signed": False}, with_key=False)
    r = c.get(f"/listing/{lid}")
    assert r.status_code == 200 and "no public key configured" in r.text.lower()


def test_the_listing_page_never_uses_the_banned_words(tmp_path, keydir):
    c, lid = make(tmp_path, keydir, {"signed": True, "file": "attestation.sigstore.json", "key_sha256": FP})
    t = c.get(f"/listing/{lid}").text.lower()
    block = t[t.find("attestation"):t.find("attestation") + 900]
    for w in ("safe", "secure", "approved"):
        assert w not in block
