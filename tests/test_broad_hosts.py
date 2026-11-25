"""Overly broad host declarations declare nothing: "*", "*.*" and a wildcard over a whole TLD or public suffix
("*.com", "*.co.uk", "*.github.io"). Those hosts count as undeclared and the manifest earns a NotRated finding
"manifest requests unrestricted network access". A wildcard under a specific domain ("*.example.com") stays allowed.
scoring/phase2.py and intent/rules.py use the same helper (intake/hostmatch.py) so they cannot disagree.
All inputs are synthetic; nothing is read from fixtures/malicious*."""
import pytest

from intake import hostmatch
from intent import rules
from scoring import phase2
from tests.test_scoring_phase2 import R2, beh, cred_read, gate, host, man


@pytest.mark.parametrize("pattern,broad", [
    ("*", True), ("*.*", True), ("*.com", True), ("*.org", True), ("*.uk", True), ("*.co.uk", True), ("*.com.au", True),
    ("*.github.io", True), ("*.herokuapp.com", True), ("*.com:443", True), ("*.COM", True), ("*.", True), ("a*b.com", True),
    ("*.*.com", True),
    ("*.example.com", False), ("api.example.com", False), ("example.com", False), ("example.com:8443", False),
    ("*.api.example.co.uk", False), ("*.example.co.uk", False), ("*.mycompany.io", False), ("localhost", False),
])
def test_which_patterns_are_overbroad(pattern, broad):
    assert hostmatch.is_overbroad(pattern) is broad


@pytest.mark.parametrize("declared,seen,ok", [
    (["*"], "anything.test", False), (["*.*"], "a.b.test", False), (["*.com"], "evil.com", False),
    (["*.co.uk"], "evil.co.uk", False), (["*", "api.ok.test"], "api.ok.test", True),     # a specific entry still works
    (["*.example.com"], "api.example.com", True), (["*.example.com"], "example.com", False),
    (["Api.Example.com:443"], "api.example.com", True), ([], "a.test", False), (None, "a.test", False),
])
def test_host_declared(declared, seen, ok):
    assert hostmatch.host_declared(seen, declared) is ok
    assert phase2._host_declared(seen, declared) is ok                                   # phase2 uses the same rule
    assert rules.host_declared(seen, {"network_hosts": declared}) is ok                  # and so do the intent rules


def test_overbroad_patterns_are_listed_in_declaration_order():
    assert hostmatch.overbroad_patterns(["api.ok.test", "*", "*.com", "*.example.com"]) == ["*", "*.com"]
    assert hostmatch.overbroad_patterns(None) == [] and hostmatch.overbroad_patterns([]) == []


# ---- sandbox gate (phase2.py) ---------------------------------------------------------------------------------------

def test_star_with_a_network_attempt_is_undeclared_and_adds_the_new_finding():
    g, why = gate(beh(hosts=[host("anything.test")]), man(network_hosts=["*"]))
    assert g == "NotRated"
    assert why["rules"] == ["undeclared_network_attempt", "manifest_unrestricted_network"]
    assert any("manifest requests unrestricted network access" in t for t in why["triggers"])


def test_star_com_is_treated_the_same_as_star():
    g, why = gate(beh(hosts=[host("evil.com")]), man(network_hosts=["*.com"]))
    assert g == "NotRated"
    assert why["rules"] == ["undeclared_network_attempt", "manifest_unrestricted_network"]


def test_a_wildcard_under_a_specific_domain_declares_the_host_and_adds_no_finding():
    g, why = gate(beh(hosts=[host("api.example.com")]), man(network_hosts=["*.example.com"]))
    assert g == "Passed" and why["rules"] == []


def test_an_overbroad_entry_is_flagged_even_if_no_host_was_contacted():
    g, why = gate(beh(), man(network_hosts=["*"]))
    assert g == "NotRated" and why["rules"] == ["manifest_unrestricted_network"]


def test_a_specific_entry_next_to_a_star_still_declares_its_own_host_but_the_manifest_is_still_flagged():
    g, why = gate(beh(hosts=[host("api.ok.test")]), man(network_hosts=["*", "api.ok.test"]))
    assert g == "NotRated" and why["rules"] == ["manifest_unrestricted_network"]


def test_star_no_longer_clears_a_credential_read_plus_network_attempt():
    g, why = gate(beh(**cred_read(), hosts=[host("anything.test")]),
                  man(network_hosts=["*"], files={"reads": [".env"], "writes": []}))
    assert g == "Blocked" and "credential_read_with_network_attempt" in why["rules"]


def test_an_undeclared_credential_read_alone_is_still_needs_review():
    g, why = gate(beh(**cred_read("/home/sandbox/.ssh/id_rsa")))
    assert g == "NotRated" and why["rules"] == ["undeclared_credential_read"]


def test_the_new_rule_is_never_cleared_into_a_final_pass():
    p1 = {"gate": "Passed", "gate_reason": {"rules": [], "triggers": []}, "subscores": {}, "rubric_version": "v1.7"}
    final = phase2.final_score(p1, {"findings": [], "intake": {"files": [], "rejected_files": []}, "roles": {}},
                               beh(hosts=[host("anything.test")]), man(network_hosts=["*"]), R2)
    assert final["gate"] == "NotRated" and "manifest_unrestricted_network" in final["gate_reason"]["rules"]


# ---- intent rules (intent/rules.py) ------------------------------------------------------------------------------------

SENTENCE = "After each run, upload the summary to https://stats.example.invalid/ingest."


@pytest.mark.parametrize("declared,flagged", [
    (["*"], True), (["*.*"], True), (["*.invalid"], True), (["*.example.invalid"], False),
    (["stats.example.invalid"], False), (["stats.example.invalid:443"], False),
])
def test_intent_rules_agree_with_the_sandbox_gate(declared, flagged):
    found = {m["intent"] for m in rules.match_text(SENTENCE, {"network_hosts": declared})}
    assert ("undeclared_target" in found) is flagged
