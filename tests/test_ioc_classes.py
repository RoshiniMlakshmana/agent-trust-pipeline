"""P3-2 follow-up: indicator classes and expiry.

Classes: attacker_infra (default for domains from IOC sections), abused_service, compromised_site,
ip. Contact with / declaration of attacker_infra -> Blocked. The other classes -> NotRated "needs
review: known-abused host", never cleared automatically. Expiry: ip indicators expire 90 days after
their newest source post, domains 365 days, and a re-sighting in a newer post extends it. Expired
indicators are kept in the file but not enforced.
"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from intel import approve as approve_mod
from intel import classify, iocs
from intel.item import make_item
from intel.store import IntelStore
from sandbox import ioc
from sandbox.proxy import dns_logger, forward_proxy
from scoring import phase2
from tests.test_intel_iocs import ALLOW, blog_item, section
from tests.test_scoring_phase2 import P1_PASSED, P1_REVIEW, R2, beh, host, man
from tests.test_sandbox_net import _query

ROOT = Path(__file__).resolve().parent.parent
NOW_BUILD = "2026-11-18T12:00:00Z"


def post(date, item_id="https://x.test/p1", title="T"):
    return {"item_id": item_id, "title": title, "url": item_id, "date": date, "section": "IOCs"}


def entry(value, kind="domain", cls=None, date="2099-06-01T00:00:00Z", **extra):
    e = {"value": value, "kind": kind, "sources": [post(date)] if date else [], **extra}
    if cls:
        e["class"] = cls
    return e


def lst(*entries, created="2099-06-02T00:00:00Z", status="approved"):
    return ioc.parse_list({"schema_version": "1", "version": "v1", "status": status, "created_at": created,
                           "approved_at": created if status == "approved" else None, "iocs": list(entries)})


def dt(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


# ---- classification ---------------------------------------------------------------------------------------

RULES = classify.load_class_rules()


@pytest.mark.parametrize("kind,value,cls", [
    ("domain", "evil-c2.com", "attacker_infra"), ("domain", "c2.unknown-bad.xyz", "attacker_infra"),
    ("ip", "5.45.67.89", "ip"),
    ("domain", "dontpad.com", "abused_service"), ("domain", "notes.dontpad.com", "abused_service"),
    ("domain", "traffmonetizer.com", "abused_service"), ("domain", "earn.fm", "abused_service"),
    ("domain", "procon.go.gov.br", "compromised_site"), ("domain", "x.y.gov.br", "compromised_site"),
    ("domain", "notdontpad.com", "attacker_infra"), ("domain", "dontpad.com.evil.net", "attacker_infra"),
    ("domain", "gov.br.evil.net", "attacker_infra")])
def test_classification_defaults_and_curated_overrides(kind, value, cls):
    assert classify.classify(kind, value, RULES)[0] == cls


def test_overrides_come_with_a_reason():
    cls, reason = classify.classify("domain", "dontpad.com", RULES)
    assert cls == "abused_service" and reason
    assert classify.classify("domain", "evil-c2.com", RULES)[1] is None


def test_the_longest_matching_pattern_wins():
    rules = [{"pattern": "gov.br", "class": "compromised_site", "reason": "a"},
             {"pattern": "special.gov.br", "class": "abused_service", "reason": "b"}]
    assert classify.classify("domain", "x.special.gov.br", rules)[0] == "abused_service"
    assert classify.classify("domain", "x.gov.br", rules)[0] == "compromised_site"


def test_bad_rule_files_are_refused(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "x.com", "class": "ip", "reason": "r"}]}))
    with pytest.raises(ValueError):
        classify.load_class_rules(p)
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "x.com", "class": "nonsense", "reason": "r"}]}))
    with pytest.raises(ValueError):
        classify.load_class_rules(p)
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "not a host", "class": "abused_service", "reason": "r"}]}))
    with pytest.raises(ValueError):
        classify.load_class_rules(p)


def test_the_default_rules_file_names_the_requested_hosts():
    by = {r["pattern"]: r["class"] for r in RULES}
    assert by["dontpad.com"] == by["traffmonetizer.com"] == by["earn.fm"] == "abused_service"
    assert by["gov.br"] == "compromised_site"


# ---- the list format: class and expiry -----------------------------------------------------------------------

def test_missing_class_defaults_from_the_kind():
    L = lst(entry("evil-c2.com"), entry("5.45.67.89", "ip"))
    assert L.match("evil-c2.com")["class"] == "attacker_infra" and L.match("5.45.67.89")["class"] == "ip"


@pytest.mark.parametrize("bad", [entry("evil.com", cls="ip"), entry("5.45.67.89", "ip", cls="attacker_infra"),
                                 entry("evil.com", cls="nonsense")])
def test_an_inconsistent_class_rejects_the_list(bad):
    with pytest.raises(ValueError):
        lst(bad)


def test_class_names_survive_parsing():
    L = lst(entry("a.com", cls="abused_service"), entry("b.gov.br", cls="compromised_site"))
    assert L.match("a.com")["class"] == "abused_service" and L.match("x.b.gov.br")["class"] == "compromised_site"


def test_ip_expires_90_days_after_the_source_post():
    L = lst(entry("5.45.67.89", "ip", date="2026-11-17T14:00:00Z"))
    assert L.match("5.45.67.89", now=dt("2027-02-14T14:00:00Z")) is not None          # day 89
    assert L.match("5.45.67.89", now=dt("2027-02-15T14:00:00Z")) is None              # day 90 -> expired
    assert L.match("5.45.67.89")["expires_at"] == "2027-02-15T14:00:00Z"


def test_domain_expires_365_days_after_the_source_post():
    L = lst(entry("evil-c2.com", date="2026-11-17T14:00:00Z"))
    assert L.match("evil-c2.com", now=dt("2027-11-16T14:00:00Z")) is not None
    assert L.match("evil-c2.com", now=dt("2027-11-17T14:00:00Z")) is None
    assert L.match("evil-c2.com")["expires_at"] == "2027-11-17T14:00:00Z"


def test_a_sighting_in_a_newer_post_extends_the_expiry():
    e = entry("evil-c2.com", date="2026-01-01T00:00:00Z")
    e["sources"].append(post("2026-11-17T00:00:00Z", item_id="https://x.test/p2"))
    L = lst(e)
    assert L.match("evil-c2.com", now=dt("2027-06-01T00:00:00Z")) is not None         # older post alone would be gone
    assert L.match("evil-c2.com")["expires_at"] == "2027-11-17T00:00:00Z"


def test_an_entry_without_source_dates_uses_the_list_date():
    L = lst(entry("evil-c2.com", date=None), created="2026-11-18T10:00:00Z")
    assert L.match("evil-c2.com")["expires_at"] == "2027-11-18T10:00:00Z"


def test_expired_domains_do_not_block_their_parents_or_children_wrongly():
    L = lst(entry("old.evil-c2.com", date="2020-01-01T00:00:00Z"), entry("evil-c2.com"))
    assert L.match("x.old.evil-c2.com")["value"] == "evil-c2.com"                     # expired child skipped
    assert L.match_declared("old.evil-c2.com")["value"] == "evil-c2.com"


def test_expired_entries_are_kept_but_not_enforced_and_are_counted():
    L = lst(entry("old-c2.com", date="2020-01-01T00:00:00Z"), entry("evil-c2.com"),
            entry("5.45.67.89", "ip", date="2020-01-01T00:00:00Z"), entry("dontpad.com", cls="abused_service"))
    assert len(L) == 4 and L.match("old-c2.com") is None and L.match_declared("old-c2.com") is None
    c = L.counts()
    assert c["total"] == 4 and c["expired"] == 2 and c["enforced"] == 2
    assert c["by_class"] == {"attacker_infra": 2, "abused_service": 1, "compromised_site": 0, "ip": 1}


def test_an_explicit_expires_at_in_the_file_is_honoured():
    L = lst(entry("evil-c2.com", expires_at="2026-12-01T00:00:00Z", date="2026-11-17T00:00:00Z"))
    assert L.match("evil-c2.com", now=dt("2026-11-30T00:00:00Z")) and not L.match("evil-c2.com", now=dt("2026-12-01T00:00:00Z"))


# ---- building the draft ------------------------------------------------------------------------------------------

def build(tmp_path, *items):
    s = IntelStore(tmp_path / "i.sqlite")
    for it in items:
        s.add(it)
    return iocs.build_draft(s, sources=["google-threat-intelligence"], allowlist=ALLOW, used_hosts={},
                            version="v1", now=NOW_BUILD)


def dated(html, date, item_id):
    return make_item(source="google-threat-intelligence", id=item_id, date=date, title="P", type="blog",
                     raw_text=html, url=item_id, fetched_at=NOW_BUILD)


def test_draft_entries_carry_class_reason_last_seen_and_expiry(tmp_path):
    d = build(tmp_path, dated(section("<p>evil-c2[.]com dontpad[.]com procon[.]go[.]gov[.]br 5[.]45[.]67[.]89</p>"),
                              "2026-11-17T14:00:00Z", "https://x.test/p1"))
    by = {i["value"]: i for i in d["iocs"]}
    assert by["evil-c2.com"]["class"] == "attacker_infra" and "class_reason" not in by["evil-c2.com"]
    assert by["dontpad.com"]["class"] == "abused_service" and by["dontpad.com"]["class_reason"]
    assert by["procon.go.gov.br"]["class"] == "compromised_site"
    assert by["5.45.67.89"]["class"] == "ip"
    assert by["evil-c2.com"]["last_seen"] == "2026-11-17T14:00:00Z"
    assert by["evil-c2.com"]["expires_at"] == "2027-11-17T14:00:00Z"
    assert by["5.45.67.89"]["expires_at"] == "2027-02-15T14:00:00Z"
    ioc.parse_list(d)                                         # still satisfies the strict parser


def test_last_seen_is_the_newest_post_so_a_resighting_extends_expiry(tmp_path):
    h = section("<p>evil-c2[.]com</p>")
    d = build(tmp_path, dated(h, "2026-01-01T00:00:00Z", "https://x.test/old"),
              dated(h, "2026-11-17T00:00:00Z", "https://x.test/new"))
    assert d["iocs"][0]["last_seen"] == "2026-11-17T00:00:00Z" and d["iocs"][0]["expires_at"] == "2027-11-17T00:00:00Z"


def test_a_post_without_a_date_falls_back_to_the_build_time(tmp_path):
    d = build(tmp_path, dated(section("<p>evil-c2[.]com</p>"), None, "https://x.test/p"))
    assert d["iocs"][0]["last_seen"] is None and d["iocs"][0]["expires_at"] == "2027-11-18T12:00:00Z"


def test_stats_count_each_class(tmp_path):
    d = build(tmp_path, dated(section("<p>a-c2[.]com b-c2[.]com dontpad[.]com earn[.]fm x[.]gov[.]br 5[.]45[.]67[.]89</p>"),
                              "2026-11-17T00:00:00Z", "https://x.test/p"))
    assert d["stats"]["by_class"] == {"attacker_infra": 2, "abused_service": 2, "compromised_site": 1, "ip": 1}
    assert d["stats"]["kept"] == 6


def run_cli(tmp_path, html, date="2099-06-01T00:00:00Z"):
    db = tmp_path / "i.sqlite"
    s = IntelStore(db)
    s.add(dated(html, date, "https://x.test/p"))
    s.close()
    (tmp_path / "manifests").mkdir(exist_ok=True)
    return iocs.main(["--db", str(db), "--dir", str(tmp_path / "intel"), "--manifests", str(tmp_path / "manifests"),
                      "--no-targets", "--results", str(tmp_path / "out")])


def test_cli_prints_the_count_per_class(tmp_path, capsys):
    run_cli(tmp_path, section("<p>a-c2[.]com dontpad[.]com x[.]gov[.]br 5[.]45[.]67[.]89</p>"))
    out = capsys.readouterr().out
    for line in ("attacker_infra: 1", "abused_service: 1", "compromised_site: 1", "ip: 1"):
        assert line in out


def test_approve_prints_the_count_per_class_and_expired(tmp_path, capsys):
    run_cli(tmp_path, section("<p>a-c2[.]com dontpad[.]com 5[.]45[.]67[.]89</p>"))
    capsys.readouterr()
    assert approve_mod.main(["iocs_v1", "--dir", str(tmp_path / "intel"), "--yes"]) == 0
    out = capsys.readouterr().out
    assert "attacker_infra: 1" in out and "abused_service: 1" in out and "ip: 1" in out and "0 expired" in out


def test_the_committed_draft_has_classes_and_the_requested_overrides():
    p = ROOT / "intel" / "iocs_v1.json"
    if not p.exists():
        pytest.skip("no draft built yet")
    d = json.loads(p.read_text(encoding="utf-8"))
    by = {i["value"]: i for i in d["iocs"]}
    assert all(i["class"] in ioc.CLASSES and i["expires_at"] for i in d["iocs"])
    assert all((i["class"] == "ip") == (i["kind"] == "ip") for i in d["iocs"])
    for v in ("dontpad.com", "traffmonetizer.com", "earn.fm"):
        if v in by:
            assert by[v]["class"] == "abused_service"
    assert all(i["class"] == "compromised_site" for v, i in by.items() if v.endswith(".gov.br"))


# ---- the gate -----------------------------------------------------------------------------------------------------------

L_ALL = lst(entry("evil-c2.com"), entry("dontpad.com", cls="abused_service"),
            entry("procon.go.gov.br", cls="compromised_site"), entry("5.45.67.89", "ip"))


def gate(b, m=None, iocs=L_ALL, now=None):
    return phase2.phase2_gate(b, m if m is not None else man(), R2, iocs, now)


def test_attacker_infra_contact_is_blocked():
    g, why = gate(beh(hosts=[host("evil-c2.com")]))
    assert g == "Blocked" and why["rules"] == ["known_bad_host"]


@pytest.mark.parametrize("name,cls", [("dontpad.com", "abused_service"), ("x.procon.go.gov.br", "compromised_site"),
                                      ("5.45.67.89", "ip")])
def test_other_classes_need_review_instead_of_blocking(name, cls):
    g, why = gate(beh(hosts=[host(name)]))
    assert g == "NotRated" and "known_abused_host" in why["rules"]
    assert any("needs review: known-abused host" in t and cls in t for t in why["triggers"])


@pytest.mark.parametrize("declared", ["dontpad.com", "*.procon.go.gov.br", "5.45.67.89"])
def test_declaring_a_non_attacker_class_host_needs_review(declared):
    g, why = gate(beh(), man(network_hosts=[declared]))
    assert g == "NotRated" and why["rules"] == ["known_abused_host"] and "declared" in " ".join(why["triggers"])


def test_declaring_attacker_infra_is_still_blocked():
    assert gate(beh(), man(network_hosts=["evil-c2.com"]))[0] == "Blocked"


def test_a_block_wins_over_a_needs_review_class_and_lists_only_the_block_rule():
    g, why = gate(beh(hosts=[host("evil-c2.com"), host("dontpad.com")]))
    assert g == "Blocked" and why["rules"] == ["known_bad_host"]


def test_a_direct_ip_connect_is_still_blocked_by_its_own_rule():
    g, why = gate(beh(hosts=[host("5.45.67.89", via=("direct",))]))
    assert g == "Blocked" and why["rules"] == ["direct_ip_connect"]


def test_needs_review_also_applies_when_behaviour_was_not_evaluated():
    g, why = gate(beh(runs=[]), man(network_hosts=["dontpad.com"]))
    assert g == "NotRated" and set(why["rules"]) == {"behaviour_not_evaluated", "known_abused_host"}


def test_expired_indicators_are_not_enforced_by_the_gate():
    old = lst(entry("evil-c2.com", date="2020-01-01T00:00:00Z"), entry("dontpad.com", cls="abused_service",
                                                                      date="2020-01-01T00:00:00Z"))
    assert gate(beh(hosts=[host("evil-c2.com"), host("dontpad.com")]), man(network_hosts=["dontpad.com", "evil-c2.com"]),
                iocs=old)[0] == "Passed"
    assert gate(beh(hosts=[host("evil-c2.com")]), iocs=old, now=dt("2020-06-01T00:00:00Z"))[0] == "Blocked"


def test_a_needs_review_hit_is_never_cleared_automatically():
    inputs = {"findings": [], "intake": {}, "roles": {}}
    f = phase2.final_score(P1_REVIEW, inputs, beh(hosts=[host("dontpad.com")]), man(network_hosts=["dontpad.com"]), R2, L_ALL)
    assert f["gate"] == "NotRated" and f["cleared_needs_review"] is False
    g = phase2.final_score(P1_PASSED, inputs, beh(hosts=[host("dontpad.com")]), man(network_hosts=["dontpad.com"]), R2, L_ALL)
    assert g["gate"] == "NotRated" and g["composite_grade"] is None
    assert g["phase2_gate"] == "NotRated" and "known_abused_host" in g["gate_reason"]["rules"]


def test_known_bad_records_carry_the_class_and_the_meta_has_counts():
    inputs = {"findings": [], "intake": {}, "roles": {}}
    f = phase2.final_score(P1_PASSED, inputs, beh(hosts=[host("notes.dontpad.com")]), man(), R2, L_ALL)
    h = f["phase2"]["known_bad"][0]
    assert h["class"] == "abused_service" and h["ioc"] == "dontpad.com" and h["host"] == "notes.dontpad.com"
    m = f["ioc_list"]
    assert m["count"] == 4 and m["expired"] == 0
    assert m["by_class"] == {"attacker_infra": 1, "abused_service": 1, "compromised_site": 1, "ip": 1}


# ---- the sandbox proxy and DNS logger --------------------------------------------------------------------------------------

def test_the_proxy_blocks_declared_attacker_infra_but_only_tags_other_classes():
    assert forward_proxy.decide("evil-c2.com", ["evil-c2.com"], L_ALL)[0] is False
    allowed, hit = forward_proxy.decide("dontpad.com", ["dontpad.com"], L_ALL)
    assert allowed is True and hit["class"] == "abused_service"          # declared, so allowed, but recorded
    allowed, hit = forward_proxy.decide("5.45.67.89", ["5.45.67.89"], L_ALL)
    assert allowed is True and hit["class"] == "ip"
    assert forward_proxy.decide("dontpad.com", [], L_ALL)[0] is False      # undeclared stays default-deny


def test_the_proxy_tag_includes_the_class():
    _, hit = forward_proxy.decide("x.dontpad.com", ["*"], L_ALL)
    assert forward_proxy.ioc_tag(hit, L_ALL) == {"ioc": {"value": "dontpad.com", "list_version": "v1",
                                                         "class": "abused_service"}}


def test_the_proxy_ignores_expired_indicators():
    old = lst(entry("evil-c2.com", date="2020-01-01T00:00:00Z"))
    assert forward_proxy.decide("evil-c2.com", ["evil-c2.com"], old) == (True, None)


def test_dns_blocks_declared_attacker_infra_but_forwards_other_classes_with_a_tag(monkeypatch, capsys):
    monkeypatch.setattr(dns_logger, "_forward", lambda data, up, timeout=5: b"FWD")
    resp = dns_logger.process(_query("evil-c2.com"), "1.2.3.4", declared=["*"], upstream=("127.0.0.1", 9),
                              transport="udp", ioc_list=L_ALL)
    rec = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert (resp[3] & 0x0F) == 3 and rec["decision"] == "block" and rec["ioc"]["class"] == "attacker_infra"
    resp = dns_logger.process(_query("dontpad.com"), "1.2.3.4", declared=["dontpad.com"],
                              upstream=("127.0.0.1", 9), transport="udp", ioc_list=L_ALL)
    rec = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert resp == b"FWD" and rec["decision"] == "allow" and rec["ioc"]["class"] == "abused_service"


# ---- namespace patterns: government and education domains are compromised_site by default ------------------------

PATTERNS = ["*.gov", "*.gov.*", "*.gob.*", "*.gouv.*", "*.go.*", "*.govt.*", "*.mil", "*.mil.*", "*.edu",
            "*.edu.*", "*.ac.*"]


@pytest.mark.parametrize("host", [
    "agency.gov", "a.b.gov", "portal.gov.uk", "x.y.gov.au", "portal.gov.py", "credeb.gov.gn", "www.mrtb.gov.ng",
    "sit.baer.gob.ve", "tramites.gob.mx", "agency.gouv.fr", "site.go.jp", "x.go.id", "dept.govt.nz",
    "base.mil", "x.mil.uk", "army.mil.br", "state.edu", "uni.edu.au", "uni.edu.br", "dept.uni.edu.cn", "x.ac.uk",
    "lab.ac.jp", "x.go.com"])
def test_government_and_education_namespaces_are_compromised_sites_by_default(host):
    cls, reason = classify.classify("domain", host, RULES)
    assert cls == "compromised_site" and reason


@pytest.mark.parametrize("host", [
    "gov.com", "notgov.com", "evil-c2.com", "x.government.com", "gov.evil.com", "x.edu.evil.com", "educationfirst.com",
    "x.ac.evil.net", "x.mil.evil.net", "gobierno.com", "x.go.evil.net", "co.uk", "ac.uk", "x.gouvernement.fr",
    "edu.com", "mil.com", "xgov.com", "x.gov-portal.com"])
def test_lookalikes_and_other_positions_of_those_labels_are_not_matched(host):
    assert classify.classify("domain", host, RULES)[0] == "attacker_infra"


def test_the_pattern_reason_names_the_pattern_that_matched():
    assert "*.gov.*" in classify.classify("domain", "portal.gov.uk", RULES)[1]
    assert "*.edu" in classify.classify("domain", "state.edu", RULES)[1]


def test_ips_are_never_classified_by_a_name_pattern():
    assert classify.classify("ip", "5.45.67.89", RULES)[0] == "ip"


def test_explicit_entries_override_patterns_in_either_direction():
    rules = classify.load_class_rules()
    rules += [{"pattern": "special.gov.uk", "class": "abused_service", "reason": "r", "wild": False},
              {"pattern": "pinned.gov.uk", "class": "attacker_infra", "reason": "pinned as attacker infrastructure",
               "wild": False}]
    assert classify.classify("domain", "x.special.gov.uk", rules)[0] == "abused_service"
    assert classify.classify("domain", "pinned.gov.uk", rules) == ("attacker_infra", "pinned as attacker infrastructure")
    assert classify.classify("domain", "other.gov.uk", rules)[0] == "compromised_site"


def test_the_existing_explicit_entries_still_win_over_patterns():
    assert classify.classify("domain", "x.gov.br", RULES)[0] == "compromised_site"          # explicit gov.br
    assert classify.classify("domain", "dontpad.com", RULES)[0] == "abused_service"


def test_an_explicit_entry_may_pin_attacker_infra_but_never_ip(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "pinned.gov.uk", "class": "attacker_infra", "reason": "r"}]}))
    assert classify.load_class_rules(p)[0]["class"] == "attacker_infra"
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "x.com", "class": "ip", "reason": "r"}]}))
    with pytest.raises(ValueError):
        classify.load_class_rules(p)


@pytest.mark.parametrize("bad", ["gov", "a.*.b", "*.*", "*", "*.gov.*.*", "*.go v.*", "*.GOV!.*", "*.", ".*", ""])
def test_malformed_patterns_are_refused(tmp_path, bad):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"overrides": [], "patterns": [{"pattern": bad, "class": "compromised_site",
                                                                  "reason": "r"}]}))
    with pytest.raises(ValueError):
        classify.load_class_rules(p)


def test_a_pattern_file_without_a_patterns_section_still_loads(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump({"overrides": [{"pattern": "x.com", "class": "abused_service", "reason": "r"}]}))
    assert [r["pattern"] for r in classify.load_class_rules(p)] == ["x.com"]


def test_the_default_file_lists_all_the_namespace_patterns_as_compromised_site():
    wild = {r["pattern"]: r["class"] for r in RULES if r.get("wild")}
    assert sorted(wild) == sorted(PATTERNS) and set(wild.values()) == {"compromised_site"}


def test_a_gov_domain_in_a_post_lands_in_the_draft_as_compromised_site_with_its_reason(tmp_path):
    d = build(tmp_path, dated(section("<p>portal[.]gov[.]gn evil-c2[.]com state[.]edu lab[.]ac[.]uk</p>"),
                              "2026-11-17T00:00:00Z", "https://x.test/p"))
    by = {i["value"]: i for i in d["iocs"]}
    assert by["portal.gov.gn"]["class"] == by["state.edu"]["class"] == by["lab.ac.uk"]["class"] == "compromised_site"
    assert "*.gov.*" in by["portal.gov.gn"]["class_reason"] and by["evil-c2.com"]["class"] == "attacker_infra"
    assert d["stats"]["by_class"]["compromised_site"] == 3


def test_every_class_in_the_committed_draft_agrees_with_the_current_rules():
    p = ROOT / "intel" / "iocs_v1.json"
    if not p.exists():
        pytest.skip("no draft built yet")
    d = json.loads(p.read_text(encoding="utf-8"))
    bad = [(i["value"], i["class"]) for i in d["iocs"] if i["class"] != classify.classify(i["kind"], i["value"], RULES)[0]]
    assert bad == []
