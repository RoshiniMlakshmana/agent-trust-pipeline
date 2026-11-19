"""P3-2: report.md and the web UI show the IOC list version and date, and for a known-bad hit the
IOC's source post. Same wording rules (no safe/secure/approved), same escaping."""
import re

import pytest

from report import build_report
from report import phase2_view as pv
from sandbox import ioc
from scoring import load_rubric, phase2
from tests.test_ioc_list import doc
from tests.test_scoring_phase2 import P1_PASSED, R2, beh, host, man
from web import render

RUBRIC = load_rubric()
SHA, MK = "a" * 64, "b" * 64
BANNED = re.compile(r"\b(safe|secure|approved)\b", re.I)
POST = {"item_id": "https://cloud.google.com/blog/topics/threat-intelligence/p1",
        "title": "Operation <b>Night</b> | secure the approved things", "date": "2099-06-01T00:00:00Z",
        "url": "https://cloud.google.com/blog/topics/threat-intelligence/p1", "section": "Network Indicators"}
LIST = ioc.parse_list(doc(entries=[
    {"value": "evil-c2.com", "kind": "domain", "sources": [POST]},
    {"value": "5.45.67.89", "kind": "ip", "sources": [POST]}]))


def final_for(b, m, iocs):
    return phase2.final_score(P1_PASSED, {"findings": [], "intake": {}, "roles": {}}, b, m, R2, iocs)


def report(b=None, m=None, iocs=LIST):
    b = b if b is not None else beh()
    m = m if m is not None else man()
    intake = {"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
              "files": [], "rejected_files": [],
              "seller_manifest": {"provided": True, "declared": m, "sha256": MK, "file": "m.json"}}
    return build_report(
        intake=intake, findings=[], score={**P1_PASSED, "not_evaluated": [], "not_applicable": [],
                                           "rubric_version": "v1.7"}, summaries={}, versions={}, roles={},
        rubric=RUBRIC, scanned_at="2026-11-18 00:00 UTC", source_name="t", semgrep_ruleset="r",
        grype_db={}, phase2={"final": final_for(b, m, iocs), "behaviour": b})


def scan(b=None, m=None, iocs=LIST):
    b = b if b is not None else beh()
    m = m if m is not None else man()
    return {"sha": SHA, "manifest_key": MK, "key": f"{SHA}/{MK}",
            "score": {**P1_PASSED, "not_evaluated": [], "not_applicable": [], "rubric_version": "v1.7"},
            "intake": {"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
                       "files": [], "rejected_files": [],
                       "seller_manifest": {"provided": True, "declared": m, "sha256": MK, "file": "m.json"}},
            "findings": [], "meta": {}, "judge": None, "roles": {}, "source_name": "t",
            "scanned_at": "2026-11-18 00:00 UTC", "versions": {}, "grype_db": {}, "semgrep_ruleset": "r",
            "phase2": {"final": final_for(b, m, iocs), "behaviour": b}}


def text(html):
    return re.sub(r"<[^>]+>", " ", html)


HIT = beh(hosts=[host("c2.evil-c2.com")])


# ---- the list version and date ---------------------------------------------------------------------------

def test_report_header_shows_the_ioc_list_version_and_dates():
    md = report()
    assert "- **IOC list:** version v1, dated 2026-11-18, in force since 2026-11-19, 2 indicators" in md


def test_report_header_says_when_no_list_is_in_force():
    assert "- **IOC list:** none in force" in report(iocs=None)


def test_phase1_only_reports_have_no_ioc_line():
    md = build_report(
        intake={"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
                "files": [], "rejected_files": []},
        findings=[], score={**P1_PASSED, "not_evaluated": [], "rubric_version": "v1.7"}, summaries={},
        versions={}, roles={}, rubric=RUBRIC, scanned_at="x", source_name="t", semgrep_ruleset="r", grype_db={})
    assert "IOC list" not in md


def test_view_exposes_the_list_meta_and_no_hits_when_clean():
    v = pv.build_view({"final": final_for(beh(), man(), LIST), "behaviour": beh()}, man(), R2, P1_PASSED)
    assert v["ioc"]["list"]["version"] == "v1" and v["ioc"]["hits"] == []


def test_old_score_files_without_ioc_fields_still_render():
    f = final_for(beh(), man(), LIST)
    f.pop("ioc_list")
    f["phase2"].pop("known_bad")
    v = pv.build_view({"final": f, "behaviour": beh()}, man(), R2, P1_PASSED)
    assert v["ioc"] == {"list": None, "hits": []}


# ---- a hit ---------------------------------------------------------------------------------------------------

def test_a_contacted_known_bad_host_is_the_outcome_with_its_source_post():
    md = report(HIT)
    out = md.split("## Outcome", 1)[1].split("\n## ", 1)[0]
    assert "**Blocked**" in out and "`known_bad_host`" in out and "c2.evil-c2.com" in out
    assert POST["url"] in out


def test_the_gates_table_names_the_known_bad_rule():
    md = report(HIT)
    assert "| Phase 2 (sandbox) | Blocked | known_bad_host |" in md.split("## Gates", 1)[1]


def test_known_bad_hosts_section_lists_host_how_ioc_and_post():
    md = report(HIT, man(network_hosts=["*.evil-c2.com"]))
    s = md.split("### Known-bad hosts", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    assert "| host | how | IOC | class | source post | post date |" in s
    assert "| c2.evil-c2.com | contacted | evil-c2.com | attacker_infra |" in s
    assert "| *.evil-c2.com | declared | evil-c2.com | attacker_infra |" in s
    assert POST["url"] in s and "2099-06-01" in s


def test_a_declared_known_bad_host_alone_is_reported():
    md = report(beh(), man(network_hosts=["evil-c2.com"]))
    assert "**Blocked**" in md.split("## Outcome", 1)[1] and "| evil-c2.com | declared |" in md


def test_no_hits_with_a_list_in_force_is_stated():
    assert "No contacted or declared host is on the known-bad list (version v1)." in report()


def test_no_list_in_force_is_stated_in_the_hosts_section():
    assert "No known-bad host list is in force." in report(iocs=None)


def test_post_text_is_masked_and_cell_safe_in_the_report():
    md = report(HIT)
    assert not BANNED.search(md)
    assert "[wording removed]" in md and "secure the" not in md
    row = next(ln for ln in md.splitlines() if ln.startswith("| c2.evil-c2.com | contacted"))
    assert row.count("|") == 8 and "\\|" in row        # 7 cell delimiters + the escaped pipe in the title


def test_footer_is_absent_when_blocked():
    assert "No blocking issues found" not in report(HIT)


# ---- the web UI --------------------------------------------------------------------------------------------------------

def test_web_meta_table_shows_the_ioc_list():
    h = render.result(scan(), RUBRIC)
    assert "<tr><th>IOC list</th><td>version v1, dated 2026-11-18, in force since 2026-11-19, 2 indicators</td></tr>" in h
    assert "<tr><th>IOC list</th><td>none in force</td></tr>" in render.result(scan(iocs=None), RUBRIC)


def test_web_known_bad_table_and_escaping():
    h = render.result(scan(HIT, man(network_hosts=["evil-c2.com"])), RUBRIC)
    assert "<h3>Known-bad hosts</h3>" in h
    assert "<td>c2.evil-c2.com</td><td>contacted</td><td>evil-c2.com</td>" in h
    assert POST["url"] in h and "<b>Night</b>" not in h and "&lt;b&gt;Night&lt;/b&gt;" in h
    assert '<p class="gate gate-blocked">Blocked</p>' in h
    assert not BANNED.search(text(h))


def test_web_states_when_no_host_is_on_the_list():
    assert "No contacted or declared host is on the known-bad list (version v1)." in render.result(scan(), RUBRIC)
    assert "No known-bad host list is in force." in render.result(scan(iocs=None), RUBRIC)


def test_the_known_bad_rule_has_a_plain_english_reason_in_the_results_doc():
    from scoring import results_doc
    assert "known-bad" in results_doc.rule_text("known_bad_host")
