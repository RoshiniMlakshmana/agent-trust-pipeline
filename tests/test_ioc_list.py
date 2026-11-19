"""P3-2: the IOC list as the sandbox and scoring consume it (sandbox/ioc.py, stdlib only so the
proxy and DNS-logger containers can import it too).

A list is used ONLY when it is approved: intel/approved.json points at the file and holds its
SHA-256, the file says status "approved", and the hash still matches. A draft, an edited file or
a missing pointer means no list.
"""
import hashlib
import json

import pytest

from sandbox import ioc

POST = {"item_id": "https://cloud.google.com/blog/topics/threat-intelligence/p1", "title": "A post",
        "url": "https://cloud.google.com/blog/topics/threat-intelligence/p1",
        "date": "2099-06-01T00:00:00Z", "section": "Network Indicators"}   # far future: never expires in tests


def doc(status="approved", entries=None, version="v1"):
    entries = entries if entries is not None else [
        {"value": "evil-c2.com", "kind": "domain", "sources": [POST]},
        {"value": "203.0.113.5", "kind": "ip", "sources": [POST]}]
    return {"schema_version": "1", "version": version, "status": status,
            "created_at": "2026-11-18T10:00:00Z",
            "approved_at": "2026-11-19T08:00:00Z" if status == "approved" else None,
            "iocs": entries, "dropped": [], "stats": {}}


# ---- normalising and matching -----------------------------------------------------------------------

@pytest.mark.parametrize("raw,want", [("Evil-C2.COM", "evil-c2.com"), ("evil-c2.com.", "evil-c2.com"),
                                      ("evil-c2.com:8443", "evil-c2.com"), ("[::1]:80", "::1"),
                                      ("  203.0.113.5  ", "203.0.113.5"), (None, "")])
def test_normalize_host(raw, want):
    assert ioc.normalize_host(raw) == want


def test_domain_iocs_match_exact_and_subdomains_but_not_lookalikes():
    lst = ioc.parse_list(doc())
    assert lst.match("evil-c2.com")["value"] == "evil-c2.com"
    assert lst.match("a.b.evil-c2.com")["value"] == "evil-c2.com"
    assert lst.match("EVIL-C2.COM.")["value"] == "evil-c2.com"
    assert lst.match("notevil-c2.com") is None and lst.match("evil-c2.com.attacker.test") is None
    assert lst.match("c2.com") is None and lst.match("com") is None


def test_ip_iocs_match_exactly_only():
    lst = ioc.parse_list(doc())
    assert lst.match("203.0.113.5")["kind"] == "ip" and lst.match("203.0.113.5:443")
    assert lst.match("203.0.113.50") is None and lst.match("203.0.113") is None


def test_match_returns_the_sources_so_the_report_can_name_the_post():
    assert ioc.parse_list(doc()).match("x.evil-c2.com")["sources"][0]["item_id"] == POST["item_id"]


@pytest.mark.parametrize("declared,hit", [
    ("evil-c2.com", True), ("*.evil-c2.com", True), ("api.evil-c2.com:443", True),
    ("*.com", False), ("*", False), ("good.example.org", False), ("203.0.113.5", True),
    ("*.example.org", False)])
def test_declared_hosts_are_checked_against_the_list(declared, hit):
    assert (ioc.parse_list(doc()).match_declared(declared) is not None) is hit


def test_a_wildcard_that_covers_an_ioc_subdomain_counts():
    lst = ioc.parse_list(doc(entries=[{"value": "c2.bad.example.org", "kind": "domain", "sources": []}]))
    assert lst.match_declared("*.bad.example.org") and lst.match_declared("bad.example.org")
    assert lst.match_declared("*.example.org")            # a wildcard that would allow the IOC


# ---- parsing is strict ---------------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    {"value": "../etc/passwd", "kind": "domain", "sources": []},
    {"value": "not a host", "kind": "domain", "sources": []},
    {"value": "com", "kind": "domain", "sources": []},
    {"value": "999.1.1.1", "kind": "ip", "sources": []},
    {"value": "evil.com", "kind": "weird", "sources": []},
    {"kind": "domain", "sources": []},
    "evil.com"])
def test_a_malformed_entry_rejects_the_whole_list(bad):
    with pytest.raises(ValueError):
        ioc.parse_list(doc(entries=[bad]))


@pytest.mark.parametrize("mutate", [lambda d: d.pop("iocs"), lambda d: d.update(iocs="x"),
                                    lambda d: d.update(schema_version="9"), lambda d: d.pop("version")])
def test_a_malformed_document_is_rejected(mutate):
    d = doc()
    mutate(d)
    with pytest.raises(ValueError):
        ioc.parse_list(d)


def test_list_metadata_and_len():
    lst = ioc.parse_list(doc())
    assert (lst.version, lst.status, len(lst)) == ("v1", "approved", 2)
    assert lst.created_at == "2026-11-18T10:00:00Z" and lst.approved_at == "2026-11-19T08:00:00Z"


def test_load_list_file_reads_json_and_records_the_hash(tmp_path):
    p = tmp_path / "l.json"
    p.write_text(json.dumps(doc()))
    lst = ioc.load_list_file(p)
    assert lst.sha256 == hashlib.sha256(p.read_bytes()).hexdigest() and len(lst) == 2
    p.write_text("{not json")
    with pytest.raises(ValueError):
        ioc.load_list_file(p)


# ---- approval pointer -----------------------------------------------------------------------------------

def approve(tmp_path, status="approved", name="iocs_v1.json"):
    f = tmp_path / name
    f.write_text(json.dumps(doc(status)), encoding="utf-8")
    ptr = {"file": name, "version": "v1", "sha256": hashlib.sha256(f.read_bytes()).hexdigest(),
           "approved_at": "2026-11-19T08:00:00Z"}
    (tmp_path / "approved.json").write_text(json.dumps(ptr))
    return f


def test_an_approved_list_with_a_matching_pointer_is_used(tmp_path):
    f = approve(tmp_path)
    lst = ioc.load_approved(tmp_path)
    assert lst is not None and lst.version == "v1" and ioc.approved_path(tmp_path) == f


def test_no_pointer_means_no_list(tmp_path):
    (tmp_path / "iocs_v1.json").write_text(json.dumps(doc("draft")))
    assert ioc.load_approved(tmp_path) is None and ioc.approved_path(tmp_path) is None


def test_a_draft_is_never_used_even_with_a_pointer(tmp_path):
    approve(tmp_path, status="draft")
    assert ioc.load_approved(tmp_path) is None


def test_an_edited_file_no_longer_matches_the_pointer(tmp_path):
    f = approve(tmp_path)
    d = json.loads(f.read_text())
    d["iocs"].append({"value": "added-later.com", "kind": "domain", "sources": []})
    f.write_text(json.dumps(d))
    assert ioc.load_approved(tmp_path) is None


@pytest.mark.parametrize("name", ["../iocs_v1.json", "sub/iocs_v1.json", "/etc/passwd", "iocs v1.json"])
def test_a_pointer_cannot_name_a_path_outside_the_folder(tmp_path, name):
    approve(tmp_path)
    ptr = json.loads((tmp_path / "approved.json").read_text())
    ptr["file"] = name
    (tmp_path / "approved.json").write_text(json.dumps(ptr))
    assert ioc.load_approved(tmp_path) is None


def test_garbage_pointer_or_list_means_no_list(tmp_path):
    (tmp_path / "approved.json").write_text("[]")
    assert ioc.load_approved(tmp_path) is None
    approve(tmp_path)
    (tmp_path / "iocs_v1.json").write_text("{broken")
    assert ioc.load_approved(tmp_path) is None
