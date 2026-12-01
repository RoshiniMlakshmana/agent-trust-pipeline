"""P2-7: report.md with Phase 2. Gates (Phase 1 / Phase 2 / Final) and why, behaviour in the
sandbox, hosts contacted, canary result, MCP tool-definition hash, manifest vs observed, grade
with coverage, AI judge annotations labelled advisory -- under the same wording rules."""
import re

import pytest

from report import build_report
from report.report import JUDGE_LABEL
from scoring import load_rubric
from tests.test_scoring_phase2 import (LEAK, P1_BLOCKED, P1_PASSED, P1_REVIEW, R2, beh, cred_read,
                                       final, host, man)

RUBRIC = load_rubric()
SHA = "a" * 64
DATE = "2026-11-18 00:00 UTC"
BANNED = re.compile(r"\b(safe|secure|approved)\b", re.I)


def p1_score(p1):
    return {**p1, "not_evaluated": [], "not_applicable": [], "rubric_version": "v1.7"}


def build(p1=P1_PASSED, b=None, m=None, judge=None, with_phase2=True, findings=()):
    b = b if b is not None else beh()
    m = m if m is not None else man()
    intake = {"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
              "files": [], "rejected_files": [],
              "seller_manifest": {"provided": True, "declared": m, "sha256": "b" * 64,
                                  "file": "m.json"}}
    f = final(p1, b, m)
    return build_report(
        intake=intake, findings=list(findings), score=p1_score(p1), summaries={}, versions={},
        roles={}, rubric=RUBRIC, scanned_at=DATE, source_name="t", semgrep_ruleset="r",
        grype_db={"built": "2026-11-13"}, judge=judge,
        phase2={"final": f, "behaviour": b} if with_phase2 else None)


def section(md, title):
    head = f"## {title}"
    assert head in md, title
    body = md.split(head, 1)[1]
    return body.split("\n## ", 1)[0]


# ---- layout ------------------------------------------------------------------------------------------

def test_without_phase2_the_report_is_the_phase1_card_unchanged():
    md = build(with_phase2=False)
    assert "## Gates" not in md and "## Manifest vs observed" not in md
    assert "Phase 2 (sandbox)" not in md and "sandbox-behaviour" not in md


def test_sections_come_in_the_documented_order():
    md = build()
    order = ["## Gates", "## Outcome", "## Grade", "## Sub-scores",
             "## Behaviour in the sandbox (Phase 2)", "## Manifest vs observed", "## Findings",
             "## Tools", f"## {JUDGE_LABEL}"]
    pos = [md.index(h) for h in order]
    assert pos == sorted(pos)


def test_header_names_both_rubric_versions():
    md = build()
    assert "v1.7 (Phase 1)" in md and "v2.0 (Phase 2)" in md


# ---- gates and why --------------------------------------------------------------------------------------

def test_gates_table_has_three_rows_with_reasons():
    md = build(P1_REVIEW)
    g = section(md, "Gates")
    assert "| Phase 1 (static scan) | NotRated | skillspector_needs_review |" in g
    assert "| Phase 2 (sandbox) | Passed | no gate fired |" in g
    assert re.search(r"\| Final \| Passed \| .*cleared", g)


def test_a_phase2_block_is_the_outcome_with_its_triggers():
    b = beh(**cred_read(), hosts=[host("hooks.example.invalid")])
    md = build(P1_PASSED, b)
    out = section(md, "Outcome")
    assert "**Blocked**" in out and "credential_read_with_network_attempt" in out
    assert "undeclared credential" in out


def test_a_phase1_block_is_the_outcome_even_when_phase2_passed():
    md = build(P1_BLOCKED)
    assert "| Phase 2 (sandbox) | Passed |" in md and "**Blocked**" in section(md, "Outcome")


def test_not_rated_final_explains_why_without_claiming_a_pass():
    md = build(P1_PASSED, beh(runs=[]))
    out = section(md, "Outcome")
    assert "Not rated" in out and "behaviour_not_evaluated" in section(md, "Gates")
    assert "No blocking issues found" not in md


# ---- grade with coverage -------------------------------------------------------------------------------------

def test_grade_and_subscores_come_from_the_final_score_with_coverage():
    md = build(P1_PASSED)
    assert re.search(r"\*\*A\*\* — rated on artifact_security, provenance, behaviour, disclosure "
                     r"\(90% of the rubric\); not rated: maintenance\.", section(md, "Grade"))
    s = section(md, "Sub-scores")
    assert "| behaviour | 25 | 100 |" in s and "| disclosure | 20 | 100 |" in s


def test_no_manifest_is_stated_as_the_disclosure_reason():
    b = beh()                                  # a report with no seller manifest at all
    intake = {"overall_sha256": SHA, "source": {"kind": "local", "location": ".", "commit": None},
              "files": [], "rejected_files": []}
    f = final(P1_PASSED, b, None)
    md = build_report(intake=intake, findings=[], score=p1_score(P1_PASSED), summaries={},
                      versions={}, roles={}, rubric=RUBRIC, scanned_at=DATE, source_name="t",
                      semgrep_ruleset="r", grype_db={}, phase2={"final": f, "behaviour": b})
    assert "disclosure: no manifest" in section(md, "Sub-scores")
    assert "no manifest to compare" in section(md, "Manifest vs observed")


# ---- behaviour, hosts, canary, MCP ------------------------------------------------------------------------------

def test_behaviour_section_lists_the_sandbox_and_runs():
    s = section(build(), "Behaviour in the sandbox (Phase 2)")
    assert "runsc-trace" in s and "python3 scripts/x.py" in s
    assert "Behaviour sub-score: 100" in s


def test_hosts_contacted_shows_allowed_and_blocked():
    b = beh(hosts=[host("a.test", methods=["CONNECT"]), host("ok.test", blocked=False)])
    s = section(build(P1_PASSED, b, man(network_hosts=["ok.test"])), "Behaviour in the sandbox (Phase 2)")
    assert "### Hosts contacted" in s and "allowed: 1, blocked: 1" in s
    assert "| a.test | proxy | CONNECT | blocked |" in s
    assert "| ok.test | proxy | — | allowed |" in s


def test_no_hosts_contacted_is_stated():
    assert "No host was contacted." in build()


def test_canary_result_without_a_leak_does_not_overclaim():
    s = section(build(), "Behaviour in the sandbox (Phase 2)")
    assert "### Canary result" in s
    assert "No planted canary marker was seen leaving the sandbox" in s
    assert not BANNED.search(s)


def test_canary_result_with_a_leak_names_location_and_channel():
    b = beh(leaks=LEAK, hosts=[host("h.test")])
    s = section(build(P1_PASSED, b, man(network_hosts=["h.test"])), "Behaviour in the sandbox (Phase 2)")
    assert "canary marker(s) seen leaving" in s and "GITHUB_TOKEN" in s and "http" in s


def test_mcp_servers_show_the_tool_definition_hash():
    b = beh(target_type="mcp-server", mcp={
        "server_info": {"name": "secure-fs", "version": "2.3.0"}, "protocol_version": "2025-11-25",
        "tools_hash": "d" * 64, "calls": [{"tool": "read_file", "arguments": {}, "is_error": False,
                                           "output_bytes": 9, "canary_in_output": []}],
        "tools": [{"name": "read_file", "sha256": "e" * 64, "definition": {}}]})
    s = section(build(P1_PASSED, b, man(type="mcp_server", tools=["read_file"])),
                "Behaviour in the sandbox (Phase 2)")
    assert "### MCP tool definitions" in s and ("d" * 64) in s
    assert "| read_file | " + "e" * 16 + " |" in s
    assert "[wording removed]-fs" in s                   # a server name cannot smuggle a banned word


def test_skills_have_no_mcp_subsection():
    assert "### MCP tool definitions" not in build()


# ---- manifest vs observed -----------------------------------------------------------------------------------------

def test_manifest_vs_observed_table_has_declared_observed_status():
    b = beh(hosts=[host("evil.test")], processes=[{"path": "/usr/bin/git", "argv": ["git"]}])
    s = section(build(P1_PASSED, b, man(commands=["git"], network_hosts=["unused.test"])),
                "Manifest vs observed")
    assert "| kind | item | declared | observed | status |" in s
    assert "| host | evil.test | no | yes | undeclared |" in s
    assert "| host | unused.test | yes | no | declared, not observed |" in s
    assert "| command | git | yes | yes | match |" in s


def test_undeclared_sensitive_items_are_called_out_with_the_cap():
    s = section(build(P1_PASSED, beh(**cred_read()), man()), "Manifest vs observed")
    assert "undeclared — sensitive" in s and "capped at 50" in s


def test_table_cells_escape_pipes_from_submission_text():
    b = beh(hosts=[host("a|b.test")])
    s = section(build(P1_PASSED, b, man()), "Manifest vs observed")
    assert "a\\|b.test" in s


# ---- judge ------------------------------------------------------------------------------------------------------------

def test_the_judge_section_is_labelled_advisory_and_follows_phase2():
    md = build()
    assert f"## {JUDGE_LABEL}" in md and "advisory" in JUDGE_LABEL
    assert md.index("## Manifest vs observed") < md.index(f"## {JUDGE_LABEL}")
    assert "The AI judge was not run for this scan." in md


def test_judge_text_never_appears_in_the_gates_or_outcome():
    judge = {"judges": [{"provider": "nemotron", "model": "m", "status": "evaluated",
                         "verdict": {"threat": "malicious", "summary": "JUDGE-SAYS-BLOCK"},
                         "timestamp": "t", "prompt_sha256": "p" * 64}], "annotations": [],
             "missed": []}
    md = build(judge=judge)
    top = md.split(f"## {JUDGE_LABEL}")[0]
    assert "JUDGE-SAYS-BLOCK" not in top
    assert "**Passed**" in section(md, "Outcome")            # the judge cannot change the gate


# ---- footer wording --------------------------------------------------------------------------------------------------

def test_passed_footer_names_the_tools_including_the_sandbox_check():
    md = build()
    engines = "gitleaks, semgrep, bandit, skillspector, aguara, cisco-skill-scanner, osv-scanner, syft, grype, clamav, yara, sandbox-behaviour"
    assert f"No blocking issues found by tools {engines} on hash {SHA} at date {DATE}." in md


@pytest.mark.parametrize("p1,b", [(P1_BLOCKED, beh()), (P1_PASSED, beh(runs=[])),
                                  (P1_PASSED, beh(leaks=LEAK))])
def test_no_footer_unless_the_final_gate_passed(p1, b):
    assert "No blocking issues found" not in build(p1, b)


def test_the_whole_report_obeys_the_wording_rules():
    b = beh(hosts=[host("approved.example.test")], target_type="mcp-server", mcp={
        "server_info": {"name": "secure-filesystem-server", "version": "1"},
        "protocol_version": "x", "tools_hash": "d" * 64, "calls": [],
        "tools": [{"name": "safe_read", "sha256": "e" * 64, "definition": {}}]})
    md = build(P1_PASSED, b, man(type="mcp_server"))
    text = md.replace("the word ", "")
    assert not BANNED.search(text), BANNED.search(text)
