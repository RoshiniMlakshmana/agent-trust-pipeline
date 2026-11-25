"""P3-2: the new hard gate. Contacting, or declaring in the manifest, a host on the APPROVED
known-bad list is Blocked, and the IOC's source post is recorded for the report. A draft list, or no
list, changes nothing."""
import json

import jsonschema
import pytest

from sandbox import ioc
from scoring import phase2, rescore
from tests.test_ioc_list import POST, doc
from tests.test_scoring_phase2 import P1_BLOCKED, P1_PASSED, P1_REVIEW, R2, beh, final, host, man

LIST = ioc.parse_list(doc())               # evil-c2.com (domain) and 203.0.113.5 (ip), approved
DRAFT = ioc.parse_list(doc("draft"))


def gate(b, m=None, iocs=LIST):
    return phase2.phase2_gate(b, m if m is not None else man(), R2, iocs)


def fin(p1, b, m, iocs=LIST):
    return phase2.final_score(p1, {"findings": [], "intake": {}, "roles": {}}, b, m, R2, iocs)


# ---- contacting -------------------------------------------------------------------------------------------

def test_contacting_a_listed_domain_is_blocked_even_if_the_manifest_declares_it():
    g, why = gate(beh(hosts=[host("evil-c2.com")]), man(network_hosts=["evil-c2.com"]))
    assert g == "Blocked" and why["rules"] == ["known_bad_host"]


def test_a_subdomain_of_a_listed_domain_counts():
    assert gate(beh(hosts=[host("a.b.evil-c2.com", via=("dns",))]))[0] == "Blocked"


def test_a_direct_connect_to_a_listed_ip_is_blocked_by_the_direct_ip_rule():
    # an ip indicator only needs review by itself (see test_ioc_classes); a direct-to-IP connect is a
    # hard gate on its own account
    g, why = gate(beh(hosts=[host("203.0.113.5", via=("direct",))]))
    assert g == "Blocked" and why["rules"] == ["direct_ip_connect"]


def test_ordinary_undeclared_hosts_are_still_only_needs_review():
    g, why = gate(beh(hosts=[host("other.test")]))
    assert g == "NotRated" and why["rules"] == ["undeclared_network_attempt"]


def test_the_trigger_names_the_host_the_ioc_and_the_source_post():
    _, why = gate(beh(hosts=[host("x.evil-c2.com")]))
    t = " ".join(why["triggers"])
    assert "x.evil-c2.com" in t and "evil-c2.com" in t and POST["url"] in t and "contacted" in t


# ---- declaring ------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("declared", ["evil-c2.com", "*.evil-c2.com", "api.evil-c2.com:443"])
def test_declaring_a_listed_host_in_the_manifest_is_blocked(declared):
    g, why = gate(beh(), man(network_hosts=[declared]))
    assert g == "Blocked" and why["rules"] == ["known_bad_host"] and "declared" in " ".join(why["triggers"])


@pytest.mark.parametrize("declared", ["good.example.org", "unrelated-c2.net"])
def test_declaring_anything_else_is_not_a_hit(declared):
    assert gate(beh(), man(network_hosts=[declared]))[0] == "Passed"


@pytest.mark.parametrize("declared", ["*", "*.com"])
def test_an_overbroad_declaration_is_not_a_known_bad_hit_but_is_needs_review(declared):
    g, why = gate(beh(), man(network_hosts=[declared]))
    assert g == "NotRated" and why["rules"] == ["manifest_unrestricted_network"]        # not Blocked, not known_bad_host


def test_a_declared_known_bad_host_blocks_even_when_nothing_could_be_run():
    g, why = gate(beh(runs=[]), man(network_hosts=["evil-c2.com"]))
    assert g == "Blocked" and why["rules"] == ["known_bad_host"]      # hard gates come before not-evaluated


# ---- no list, draft list ---------------------------------------------------------------------------------------

def test_no_approved_list_changes_nothing():
    declared = man(network_hosts=["evil-c2.com"])
    assert gate(beh(hosts=[host("evil-c2.com")]), declared, iocs=None)[0] == "Passed"
    g, why = gate(beh(hosts=[host("evil-c2.com")]), iocs=None)
    assert g == "NotRated" and why["rules"] == ["undeclared_network_attempt"]


def test_a_draft_list_is_never_used_even_if_one_is_handed_in():
    g, why = gate(beh(hosts=[host("evil-c2.com")]), man(network_hosts=["evil-c2.com"]), iocs=DRAFT)
    assert "known_bad_host" not in why["rules"]
    assert phase2.known_bad_hits(beh(hosts=[host("evil-c2.com")]), man(), DRAFT) == []


# ---- the final score records the hits and the list ------------------------------------------------------------------

def test_a_known_bad_hit_makes_the_final_gate_blocked_with_structured_evidence():
    f = fin(P1_PASSED, beh(hosts=[host("x.evil-c2.com")]), man(network_hosts=["*.evil-c2.com"]))
    assert f["gate"] == "Blocked" and f["phase2_gate"] == "Blocked" and f["composite_grade"] is None
    kb = {(h["host"], h["via"]): h for h in f["phase2"]["known_bad"]}
    assert set(kb) == {("x.evil-c2.com", "contacted"), ("*.evil-c2.com", "declared")}
    h = kb[("x.evil-c2.com", "contacted")]
    assert h["ioc"] == "evil-c2.com" and h["kind"] == "domain" and h["sources"][0]["item_id"] == POST["item_id"]


def test_the_list_version_and_dates_are_recorded_in_every_final_score():
    f = fin(P1_PASSED, beh(), man())
    assert f["ioc_list"] == {"version": "v1", "created_at": "2026-11-18T10:00:00Z",
                             "approved_at": "2026-11-19T08:00:00Z", "sha256": None, "count": 2, "expired": 0,
                             "by_class": {"attacker_infra": 1, "abused_service": 0, "compromised_site": 0, "ip": 1}}
    assert f["phase2"]["known_bad"] == [] and f["gate"] == "Passed"


def test_without_a_list_the_final_score_says_none():
    f = fin(P1_PASSED, beh(), man(), iocs=None)
    assert f["ioc_list"] is None and f["phase2"]["known_bad"] == []


def test_a_phase1_block_stays_blocked_and_the_hit_is_still_recorded():
    f = fin(P1_BLOCKED, beh(hosts=[host("evil-c2.com")]), man())
    assert f["gate"] == "Blocked" and f["phase2"]["known_bad"][0]["ioc"] == "evil-c2.com"


def test_a_known_bad_hit_can_never_be_cleared_by_a_needs_review_clearance():
    f = fin(P1_REVIEW, beh(hosts=[host("evil-c2.com")]), man(network_hosts=["evil-c2.com"]))
    assert f["gate"] == "Blocked" and f["cleared_needs_review"] is False


def test_hits_are_deduplicated():
    f = fin(P1_PASSED, beh(hosts=[host("evil-c2.com"), host("evil-c2.com", via=("dns",))]), man())
    assert [(h["host"], h["via"]) for h in f["phase2"]["known_bad"]] == [("evil-c2.com", "contacted")]


def test_final_scores_with_ioc_fields_validate_against_the_schema():
    schema = json.loads((phase2.Path(__file__).resolve().parent.parent / "schemas" / "score_v2.schema.json")
                        .read_text())
    for f in (fin(P1_PASSED, beh(), man()), fin(P1_PASSED, beh(), man(), iocs=None),
              fin(P1_PASSED, beh(hosts=[host("evil-c2.com")]), man())):
        jsonschema.validate(f, schema)


# ---- rescore reads the approved list ---------------------------------------------------------------------------------

def approved_dir(tmp_path, status="approved"):
    import hashlib
    d = tmp_path / "intel"
    d.mkdir()
    f = d / "iocs_v1.json"
    f.write_text(json.dumps(doc(status)))
    (d / "approved.json").write_text(json.dumps({
        "file": "iocs_v1.json", "version": "v1", "approved_at": "2026-11-19T08:00:00Z",
        "sha256": hashlib.sha256(f.read_bytes()).hexdigest()}))
    return d


def rescore_world(tmp_path, behaviour):
    from tests.test_rescore import MANIFEST, SHA, behaviour as base_beh
    import hashlib
    out, mdir = tmp_path / "out", tmp_path / "manifests"
    (mdir / "benign").mkdir(parents=True)
    mpath = mdir / "benign" / "t.json"
    mpath.write_text(json.dumps(MANIFEST))
    msha = hashlib.sha256(mpath.read_bytes()).hexdigest()
    (out / SHA / msha).mkdir(parents=True)
    (out / SHA / "behaviour.json").write_text(json.dumps(behaviour))
    (out / SHA / msha / "score.json").write_text(json.dumps({
        "gate": "Passed", "gate_reason": {"rules": [], "triggers": []}, "composite_grade": "A",
        "rubric_version": "v1.7", "not_evaluated": [], "not_applicable": [],
        "subscores": {"artifact_security": 100.0, "provenance": 70.0, "maintenance": "NotRated",
                      "behaviour": "NotRated", "disclosure": "NotRated"}}))
    (tmp_path / "skill").mkdir()
    return out, mdir, SHA


def run_rescore(tmp_path, behaviour, iocs):
    out, mdir, sha = rescore_world(tmp_path, behaviour)
    return rescore.rescore_one("benign", "t", tmp_path / "skill", out, R2, hash_fn=lambda p: sha,
                               manifests_dir=mdir, iocs=iocs)


def test_rescore_uses_the_approved_list_it_is_given(tmp_path):
    from tests.test_rescore import behaviour as base_beh
    b = base_beh(hosts=[{"host": "evil-c2.com", "via": ["proxy"], "blocked": True}])
    row = run_rescore(tmp_path, b, ioc.load_approved(approved_dir(tmp_path)))
    assert row["final"]["gate"] == "Blocked" and row["final"]["ioc_list"]["version"] == "v1"
    assert row["final"]["ioc_list"]["sha256"]                       # the hash of the approved file


def test_rescore_with_only_a_draft_on_disk_uses_no_list(tmp_path):
    from tests.test_rescore import behaviour as base_beh
    b = base_beh(hosts=[{"host": "evil-c2.com", "via": ["proxy"], "blocked": True}])
    row = run_rescore(tmp_path, b, ioc.load_approved(approved_dir(tmp_path, status="draft")))
    assert row["final"]["ioc_list"] is None and "known_bad_host" not in row["final"]["gate_reason"]["rules"]


def test_rescore_main_takes_an_intel_dir_option():
    assert "--intel-dir" in rescore.build_parser().format_help()
