"""P2-7: the web result and history pages with Phase 2 -- the same content as report.md
(report/phase2_view.py), every value HTML-escaped, the AI judge labelled advisory, the same
wording rules. Render-level tests: they do not need FastAPI."""
import json
import re

import pytest

from report.report import JUDGE_LABEL
from scoring import load_rubric
from tests.test_scoring_phase2 import (LEAK, P1_BLOCKED, P1_PASSED, P1_REVIEW, beh, cred_read, final,
                                       host, man)
from web import render, results

RUBRIC = load_rubric()
SHA, MK = "a" * 64, "b" * 64
DATE = "2026-11-18 00:00 UTC"
BANNED = re.compile(r"\b(safe|secure|approved)\b", re.I)


def scan(p1=P1_PASSED, b=None, m=None, judge=None, with_phase2=True):
    b = b if b is not None else beh()
    m = m if m is not None else man()
    f = final(p1, b, m)
    s = {"sha": SHA, "manifest_key": MK, "key": f"{SHA}/{MK}",
         "score": {**p1, "not_evaluated": [], "not_applicable": [], "rubric_version": "v1.7"},
         "intake": {"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
                    "files": [], "rejected_files": [],
                    "seller_manifest": {"provided": True, "declared": m, "sha256": MK, "file": "m.json"}},
         "findings": [], "meta": {}, "judge": judge, "roles": {}, "source_name": "t",
         "scanned_at": DATE, "versions": {}, "grype_db": {}, "semgrep_ruleset": "r"}
    if with_phase2:
        s["phase2"] = {"final": f, "behaviour": b}
    return s


def page(p1=P1_PASSED, b=None, m=None, judge=None, with_phase2=True):
    return render.result(scan(p1, b, m, judge, with_phase2), RUBRIC)


def text(html):
    return re.sub(r"<[^>]+>", " ", html)


# ---- layout ------------------------------------------------------------------------------------------

def test_a_phase1_only_scan_has_no_phase2_sections():
    h = page(with_phase2=False)
    assert "<h2>Gates</h2>" not in h and "Manifest vs observed" not in h


def test_sections_come_in_the_documented_order():
    h = page()
    order = ["<h2>Gates</h2>", "<h2>Hygiene grade</h2>", "<h2>Sub-scores</h2>",
             "<h2>Behaviour in the sandbox (Phase 2)</h2>", "<h3>Hosts contacted</h3>",
             "<h3>Canary result</h3>", "<h2>Manifest vs observed</h2>", "<h2>Findings</h2>",
             f"<h2>{JUDGE_LABEL}</h2>"]
    pos = [h.index(x) for x in order]
    assert pos == sorted(pos)


def test_gates_table_and_final_gate_class():
    h = page(P1_REVIEW)
    assert "<tr><td>Phase 1 (static scan)</td><td>NotRated</td><td>skillspector_needs_review</td></tr>" in h
    assert "<tr><td>Phase 2 (sandbox)</td><td>Passed</td><td>no gate fired</td></tr>" in h
    assert '<p class="gate gate-passed">Passed</p>' in h and "cleared" in h


def test_a_phase2_block_is_the_final_gate_with_its_triggers():
    b = beh(**cred_read(), hosts=[host("hooks.example.invalid")])
    h = page(P1_PASSED, b)
    assert '<p class="gate gate-blocked">Blocked</p>' in h
    assert "credential_read_with_network_attempt" in h and "undeclared credential" in h


def test_a_phase1_block_stays_blocked_with_phase2_passed():
    h = page(P1_BLOCKED)
    assert '<p class="gate gate-blocked">Blocked</p>' in h
    assert "<td>Phase 2 (sandbox)</td><td>Passed</td>" in h


def test_grade_with_coverage_and_rated_behaviour_and_disclosure():
    h = page()
    assert "A — rated on artifact_security, provenance, behaviour, disclosure (90% of the rubric)" in text(h)
    assert "<td>behaviour</td><td>25</td><td>100</td>" in h and "<td>disclosure</td><td>20</td><td>100</td>" in h


# ---- hosts, canary, MCP, manifest ----------------------------------------------------------------------

def test_hosts_table_shows_allowed_and_blocked():
    b = beh(hosts=[host("a.test", methods=["CONNECT"]), host("ok.test", blocked=False)])
    h = page(P1_PASSED, b, man(network_hosts=["ok.test"]))
    assert "allowed: 1, blocked: 1" in h
    assert "<tr><td>a.test</td><td>proxy</td><td>CONNECT</td><td>blocked</td></tr>" in h
    assert "<tr><td>ok.test</td><td>proxy</td><td>—</td><td>allowed</td></tr>" in h


def test_no_hosts_contacted_is_stated():
    assert "No host was contacted." in page()


def test_canary_result_both_ways():
    assert "No planted canary marker was seen leaving the sandbox" in page()
    h = page(P1_PASSED, beh(leaks=LEAK, hosts=[host("h.test")]), man(network_hosts=["h.test"]))
    assert "canary marker(s) seen leaving" in h and "GITHUB_TOKEN" in h


def test_mcp_tool_definition_hash_is_shown():
    b = beh(target_type="mcp-server", mcp={
        "server_info": {"name": "secure-fs", "version": "2.3.0"}, "protocol_version": "2025-11-25",
        "tools_hash": "d" * 64, "calls": [{"tool": "read_file", "arguments": {}, "is_error": False,
                                           "output_bytes": 9, "canary_in_output": []}],
        "tools": [{"name": "read_file", "sha256": "e" * 64, "definition": {}}]})
    h = page(P1_PASSED, b, man(type="mcp_server", tools=["read_file"]))
    assert "<h3>MCP tool definitions</h3>" in h and f"<code>{'d' * 64}</code>" in h
    assert f"<tr><td>read_file</td><td>{'e' * 16}</td></tr>" in h
    assert "[wording removed]-fs" in h


def test_manifest_vs_observed_rows():
    b = beh(hosts=[host("evil.test")], processes=[{"path": "/usr/bin/git", "argv": ["git"]}])
    h = page(P1_PASSED, b, man(commands=["git"], network_hosts=["unused.test"]))
    assert "<tr><td>host</td><td>evil.test</td><td>no</td><td>yes</td><td>undeclared</td></tr>" in h
    assert "<td>unused.test</td><td>yes</td><td>no</td><td>declared, not observed</td>" in h
    assert "<tr><td>command</td><td>git</td><td>yes</td><td>yes</td><td>match</td></tr>" in h


def test_undeclared_sensitive_item_shows_the_cap():
    h = page(P1_PASSED, beh(**cred_read()), man())
    assert "undeclared — sensitive" in h and "capped at 50" in h


# ---- escaping + wording ---------------------------------------------------------------------------------

def test_submission_text_is_escaped_everywhere():
    evil = "<script>alert(1)</script>"
    b = beh(hosts=[host(f"{evil}.test")], processes=[{"path": f"/bin/{evil}", "argv": []}],
            files={"read": [f"/srv/{evil}"]})
    h = page(P1_PASSED, b, man())
    assert "<script>" not in h and "&lt;script&gt;" in h


def test_wording_rules_hold_for_the_whole_page():
    b = beh(hosts=[host("approved.example.test")], target_type="mcp-server", mcp={
        "server_info": {"name": "secure-filesystem-server", "version": "1"},
        "protocol_version": "x", "tools_hash": "d" * 64, "calls": [],
        "tools": [{"name": "safe_read", "sha256": "e" * 64, "definition": {}}]})
    assert not BANNED.search(text(page(P1_PASSED, b, man(type="mcp_server"))))


# ---- judge, footer --------------------------------------------------------------------------------------

def test_the_judge_section_is_labelled_advisory_and_after_phase2():
    h = page()
    assert f"<h2>{JUDGE_LABEL}</h2>" in h and "advisory" in JUDGE_LABEL
    assert h.index("Manifest vs observed") < h.index(JUDGE_LABEL)


def test_footer_statement_names_the_sandbox_check_only_when_final_passed():
    engines = "gitleaks, semgrep, bandit, skillspector, aguara, cisco-skill-scanner, osv-scanner, syft, grype, clamav, yara, sandbox-behaviour"
    assert (f'<p class="statement">No blocking issues found by tools {engines} on hash {SHA} '
            f"at date {DATE}.</p>") in page()
    for kw in ({"p1": P1_BLOCKED}, {"b": beh(runs=[])}, {"b": beh(leaks=LEAK)}):
        assert 'class="statement"' not in page(**kw)


def test_page_footer_describes_both_phases():
    h = page()
    assert "Phase 2 sandbox" in h and "gVisor" in h


# ---- loading and history ---------------------------------------------------------------------------------

def write_scan(out, sha, mk, p1, b, m, with_phase2=True):
    run = out / sha / mk
    run.mkdir(parents=True)
    s = scan(p1, b, m)
    (run / "score.json").write_text(json.dumps(s["score"]))
    (run / "intake.json").write_text(json.dumps(s["intake"]))
    (run / "findings.json").write_text("[]")
    if with_phase2:
        (out / sha / "behaviour.json").write_text(json.dumps(b))
        (run / "score_v2.json").write_text(json.dumps(s["phase2"]["final"]))


def test_load_scan_includes_phase2_when_saved(tmp_path):
    write_scan(tmp_path, SHA, MK, P1_PASSED, beh(), man())
    got = results.load_scan(tmp_path, SHA, MK)
    assert got["phase2"]["final"]["gate"] == "Passed" and got["phase2"]["behaviour"]["runs"]


def test_load_scan_without_phase2_is_unchanged(tmp_path):
    write_scan(tmp_path, SHA, MK, P1_PASSED, beh(), man(), with_phase2=False)
    assert results.load_scan(tmp_path, SHA, MK)["phase2"] is None


def test_history_shows_the_final_gate_and_the_phase2_gate(tmp_path):
    write_scan(tmp_path, SHA, MK, P1_PASSED, beh(leaks=LEAK), man())          # Passed -> Blocked
    write_scan(tmp_path, "c" * 64, MK, P1_PASSED, beh(), man(), with_phase2=False)
    rows = {r["sha"]: r for r in results.list_scans(tmp_path)}
    assert rows[SHA]["gate"] == "Blocked" and rows[SHA]["phase1_gate"] == "Passed"
    assert rows[SHA]["phase2_gate"] == "Blocked"
    assert rows["c" * 64]["gate"] == "Passed" and rows["c" * 64]["phase2_gate"] is None
    h = render.history(list(rows.values()))
    assert "<th>phase 2</th>" in h and "gate-blocked" in h
