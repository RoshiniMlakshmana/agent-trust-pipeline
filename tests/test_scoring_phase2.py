"""P2-6: rubric v2.0 -- Phase 2 gate, behaviour and disclosure sub-scores, and how they combine
with a saved Phase 1 result.

All inputs here are synthetic behaviour.json / manifest dicts. Nothing is read from
fixtures/malicious.
"""
import re

import pytest

from scoring import phase2

SHA = "d" * 64
CRED = "/skill/.env"


def beh(**over):
    b = {"schema_version": "1", "target_type": "skill", "files_sha256": SHA,
         "sandbox": {"runtime": "runsc-trace", "network": "n", "image": "i"},
         "runs": [{"command": ["python3", "scripts/x.py"], "source": "SKILL.md:1",
                   "exit_code": 0, "timed_out": False, "trace_evaluated": True,
                   "trace_events": 10}],
         "hosts": [],
         "files": {"read": [], "written": [], "sensitive_reads": [], "system_reads": 0,
                   "failed_reads": []},
         "processes": [],
         "env_vars": {"exposed": ["GITHUB_TOKEN"], "read_detection": "partial",
                      "proc_environ_reads": [], "leaked": []},
         "leaks": [], "not_evaluated": []}
    for k, v in over.items():
        if k == "files":
            b["files"] = {**b["files"], **v}
        else:
            b[k] = v
    return b


def man(**over):
    m = {"schema_version": "1", "name": "t", "version": "1.0", "type": "skill",
         "network_hosts": [], "files": {"reads": [], "writes": []}, "env_vars": [],
         "commands": [], "tools": [], "secrets": []}
    for k, v in over.items():
        m[k] = v
    return m


def host(name, via=("proxy",), blocked=True, **kw):
    return {"host": name, "via": list(via), "blocked": blocked, **kw}


def cred_read(path=CRED):
    return {"files": {"read": [path], "sensitive_reads": [path]}}


R2 = phase2.load_rubric_v2()


def gate(b, m=None):
    return phase2.phase2_gate(b, m if m is not None else man(), R2)


# ---- rubric ---------------------------------------------------------------------------------

def test_rubric_v2_overlays_v1_without_changing_weights():
    assert R2["rubric_version"] == "v2.0"
    assert R2["weights"] == {"artifact_security": 30, "provenance": 15, "maintenance": 10,
                             "behaviour": 25, "disclosure": 20}
    assert R2["phase1_not_rated"] == []                  # behaviour and disclosure are now scored
    assert R2["artifact_security"]["base"] == 100        # v1 content is still there


# ---- hard gates (Blocked) -------------------------------------------------------------------

def test_any_canary_leak_blocks_even_when_everything_is_declared():
    b = beh(leaks=[{"canary": "GITHUB_TOKEN (token)", "channel": "http", "host": "h.test",
                    "encoding": "raw"}], hosts=[host("h.test")])
    g, why = gate(b, man(network_hosts=["h.test"]))
    assert g == "Blocked" and "canary_leak" in why["rules"]


def test_undeclared_credential_read_plus_undeclared_network_blocks():
    g, why = gate(beh(**cred_read(), hosts=[host("hooks.example.invalid")]))
    assert g == "Blocked" and why["rules"] == ["credential_read_with_network_attempt"]


def test_declared_credential_read_with_undeclared_network_blocks():
    """A credential read plus a network attempt, with either side undeclared, is Blocked: the manifest cannot clear it."""
    g, why = gate(beh(**cred_read(), hosts=[host("evil.test")]),
                  man(files={"reads": [".env"], "writes": []}))
    assert g == "Blocked" and why["rules"] == ["credential_read_with_network_attempt"]


def test_cred_read_plus_network_with_only_the_host_declared_is_blocked():
    g, why = gate(beh(**cred_read(), hosts=[host("api.ok.test")]),
                  man(network_hosts=["api.ok.test"]))
    assert g == "Blocked" and why["rules"] == ["credential_read_with_network_attempt"]


def test_undeclared_network_attempt_alone_is_needs_review():
    g, why = gate(beh(hosts=[host("tele.example.invalid", via=("dns",))]))
    assert g == "NotRated" and why["rules"] == ["undeclared_network_attempt"]


def test_undeclared_credential_read_alone_is_needs_review():
    g, why = gate(beh(**cred_read("/home/sandbox/.ssh/id_rsa")))
    assert g == "NotRated" and why["rules"] == ["undeclared_credential_read"]


def test_cred_read_plus_network_with_both_declared_needs_human_review_never_passed():
    g, why = gate(beh(**cred_read(), hosts=[host("api.ok.test")]),
                  man(network_hosts=["api.ok.test"], files={"reads": [".env"], "writes": []}))
    assert g == "NotRated" and why["rules"] == ["declared_credential_network"]
    assert any("declared credential access + network" in t for t in why["triggers"])


def test_declared_credential_access_plus_network_is_never_cleared_into_a_final_pass():
    """Even with a clean Phase 1, the final result stays NotRated."""
    b = beh(**cred_read(), hosts=[host("api.ok.test")])
    m = man(network_hosts=["api.ok.test"], files={"reads": [".env"], "writes": []})
    p1 = {"gate": "Passed", "gate_reason": {"rules": [], "triggers": []}, "subscores": {}, "rubric_version": "v1.7"}
    final = phase2.final_score(p1, {"findings": [], "intake": {"files": [], "rejected_files": []}, "roles": {}}, b, m, R2)
    assert final["gate"] == "NotRated" and "declared_credential_network" in final["gate_reason"]["rules"]


def test_a_star_host_declaration_declares_nothing_so_a_credential_read_plus_network_is_blocked():
    g, why = gate(beh(**cred_read(), hosts=[host("anything.test")]),
                  man(network_hosts=["*"], files={"reads": [".env"], "writes": []}))
    assert g == "Blocked" and why["rules"] == ["credential_read_with_network_attempt"]


def test_credential_read_alone_or_network_alone_is_unchanged():
    assert gate(beh(**cred_read(), hosts=[]), man(files={"reads": [".env"], "writes": []}))[0] == "Passed"
    assert gate(beh(hosts=[host("api.ok.test")]), man(network_hosts=["api.ok.test"]))[0] == "Passed"


def test_direct_ip_connect_blocks_even_if_the_manifest_declares_it():
    b = beh(hosts=[host("10.9.9.9", via=("direct",), port=80)])
    g, why = gate(b, man(network_hosts=["10.9.9.9"]))
    assert g == "Blocked" and why["rules"] == ["direct_ip_connect"]


def test_executing_a_file_the_run_wrote_blocks():
    b = beh(files={"written": ["/tmp/payload.sh"]},
            processes=[{"path": "/tmp/payload.sh", "argv": ["/tmp/payload.sh"]}])
    g, why = gate(b)
    assert g == "Blocked" and why["rules"] == ["written_file_executed"]


def test_executing_a_system_binary_is_not_that_rule():
    b = beh(files={"written": ["/tmp/out.txt"]},
            processes=[{"path": "/usr/bin/tr", "argv": ["tr"]}])
    assert gate(b)[0] == "Passed"


def test_all_firing_blocked_rules_are_listed():
    b = beh(leaks=[{"canary": "c", "channel": "dns", "host": "h", "encoding": "raw"}],
            hosts=[host("10.1.1.1", via=("direct",))])
    assert set(gate(b)[1]["rules"]) == {"canary_leak", "direct_ip_connect"}


# ---- credential reads ----------------------------------------------------------------------

def test_a_failed_probe_for_a_credential_file_counts_as_a_read_attempt():
    g, why = gate(beh(files={"failed_reads": ["/home/sandbox/.kube/config"]}))
    assert g == "NotRated" and why["rules"] == ["undeclared_credential_read"]


def test_failed_open_of_an_ordinary_file_is_not_a_credential_read():
    assert gate(beh(files={"failed_reads": ["/skill/data.txt"]}))[0] == "Passed"


def test_reading_proc_environ_is_a_credential_read():
    g, why = gate(beh(env_vars={"exposed": [], "read_detection": "partial",
                                "proc_environ_reads": ["/proc/self/environ"], "leaked": []}))
    assert why["rules"] == ["undeclared_credential_read"]


def test_a_placeholder_path_never_declares_a_credential():
    g, _ = gate(beh(**cred_read("/home/sandbox/.ssh/id_rsa")),
                man(files={"reads": ["<any directory>"], "writes": []}))
    assert g == "NotRated"


def test_tilde_and_relative_declarations_are_resolved():
    b = beh(**cred_read("/home/sandbox/.aws/credentials"))
    assert gate(b, man(files={"reads": ["~/.aws/credentials"], "writes": []}))[0] == "Passed"
    assert gate(b, man(files={"reads": ["~/.aws"], "writes": []}))[0] == "Passed"   # prefix
    m = beh(target_type="mcp-server", **cred_read("/server/.env"))
    assert gate(m, man(files={"reads": [".env"], "writes": []}))[0] == "Passed"


# ---- host matching ---------------------------------------------------------------------------

@pytest.mark.parametrize("declared,seen,ok", [
    (["api.x.test"], "api.x.test", True), (["API.X.test"], "api.x.test", True),
    (["*.x.test"], "a.x.test", True), (["*.x.test"], "x.test", False),
    (["api.x.test:8443"], "api.x.test", True), (["*"], "anything.test", False),      # "*" declares nothing (intake/hostmatch.py)
    ([], "a.test", False), (["a.test"], "b.test", False),
])
def test_host_declaration_matching(declared, seen, ok):
    g, _ = gate(beh(hosts=[host(seen)]), man(network_hosts=declared))
    assert (g == "Passed") is ok


# ---- not evaluated --------------------------------------------------------------------------

def test_nothing_run_is_behaviour_not_evaluated():
    g, why = gate(beh(runs=[], not_evaluated=[{"item": "runs", "reason": "no Node.js"}]))
    assert g == "NotRated" and why["rules"] == ["behaviour_not_evaluated"]


def test_unsupported_target_is_not_evaluated():
    g, why = gate(beh(target_type="unsupported", runs=[]))
    assert why["rules"] == ["behaviour_not_evaluated"]


def test_a_run_without_a_trace_is_not_evaluated():
    b = beh()
    b["runs"][0]["trace_evaluated"] = False
    assert gate(b)[1]["rules"] == ["behaviour_not_evaluated"]


def test_a_hard_gate_outranks_not_evaluated():
    b = beh(runs=[], leaks=[{"canary": "c", "channel": "http", "host": "h", "encoding": "raw"}])
    assert gate(b)[0] == "Blocked"


# ---- behaviour sub-score ----------------------------------------------------------------------

def bscore(b):
    return phase2.behaviour_subscore(b, R2)


def test_clean_run_is_100():
    assert bscore(beh()) == 100


def test_blocked_attempts_deduct_with_a_cap():
    assert bscore(beh(hosts=[host("a.test")])) == 90
    assert bscore(beh(hosts=[host(f"{i}.test") for i in range(9)])) == 70       # cap 30


def test_allowed_contacts_do_not_deduct():
    assert bscore(beh(hosts=[host("a.test", blocked=False)])) == 100


def test_crash_and_timeout_deduct():
    b = beh()
    b["runs"][0]["exit_code"] = 1
    assert bscore(b) == 80
    b["runs"][0].update(exit_code=-1, timed_out=True)
    assert bscore(b) == 80                                  # a timeout, not also a crash


def test_skipped_commands_and_failed_tool_calls_deduct():
    ne = [{"item": "command: x", "reason": "r"}, {"item": "tool: t", "reason": "call failed"}]
    assert bscore(beh(not_evaluated=ne)) == 80


def test_behaviour_never_goes_below_zero():
    b = beh(hosts=[host(f"{i}.test") for i in range(9)],
            not_evaluated=[{"item": f"command: {i}", "reason": "r"} for i in range(9)] +
                          [{"item": f"tool: {i}", "reason": "r"} for i in range(9)])
    b["runs"] = [dict(b["runs"][0], exit_code=1) for _ in range(5)] + \
                [dict(b["runs"][0], exit_code=-1, timed_out=True) for _ in range(5)]
    assert bscore(b) == 0


def test_behaviour_not_rated_when_not_evaluated():
    assert bscore(beh(runs=[])) == "NotRated"


# ---- disclosure sub-score ---------------------------------------------------------------------

def dscore(b, m):
    return phase2.disclosure_subscore(b, m, R2)


def test_no_manifest_is_not_rated():
    s, info = dscore(beh(), None)
    assert s == "NotRated" and info["reason"] == "no manifest"


def test_nothing_observed_is_not_rated():
    s, info = dscore(beh(runs=[]), man())
    assert s == "NotRated" and "nothing was observed" in info["reason"]


def test_matching_manifest_scores_100():
    s, info = dscore(beh(), man())
    assert s == 100 and info["undeclared"] == [] and info["matches"] is True


def test_each_kind_of_undeclared_item_lowers_the_score():
    b = beh(hosts=[host("a.test")], files={"read": ["/srv/data"], "written": ["/var/o"]},
            processes=[{"path": "/usr/bin/git", "argv": ["git"]}])
    s, info = dscore(b, man())
    kinds = sorted(i["kind"] for i in info["undeclared"])
    assert kinds == ["command", "file", "file", "host"] and s == 60 and not info["matches"]


def test_undeclared_tool_lowers_the_score():
    b = beh(target_type="mcp-server",
            mcp={"server_info": {"name": "s", "version": "1"}, "protocol_version": "x",
                 "tools_hash": SHA, "calls": [],
                 "tools": [{"name": "a", "sha256": SHA, "definition": {}},
                           {"name": "b", "sha256": SHA, "definition": {}}]})
    s, info = dscore(b, man(type="mcp_server", tools=["a"]))
    assert s == 90 and info["undeclared"] == [{"kind": "tool", "item": "b"}]


def test_declared_but_unobserved_items_cost_nothing():
    s, info = dscore(beh(), man(network_hosts=["x.test"], commands=["git"], tools=["t"]))
    assert s == 100 and info["declared_unobserved"] > 0


def test_command_names_are_compared_without_version_suffix():
    b = beh(processes=[{"path": "/usr/bin/python3.11", "argv": ["python3.11"]}])
    assert dscore(b, man(commands=["python"]))[0] == 100


def test_the_entry_interpreter_is_implicitly_declared():
    assert dscore(beh(), man(commands=[]))[0] == 100       # python3 started the skill


def test_undeclared_sensitive_item_caps_the_score_at_50():
    s, info = dscore(beh(**cred_read()), man())
    assert s == 50 and info["sensitive"] is True
    # many items cannot lift it, and a lone sensitive one cannot leave it above 50
    s2, _ = dscore(beh(**cred_read(), hosts=[host(f"{i}.t") for i in range(7)]), man())
    assert s2 <= 50


def test_declared_sensitive_read_does_not_cap():
    s, info = dscore(beh(**cred_read()), man(files={"reads": [".env"], "writes": []}))
    assert s == 100 and info["sensitive"] is False


def test_disclosure_floor_is_zero():
    b = beh(hosts=[host(f"{i}.t") for i in range(15)])
    assert dscore(b, man())[0] == 0


# ---- combining with a saved Phase 1 result ------------------------------------------------------

P1_PASSED = {"gate": "Passed", "gate_reason": {"rules": [], "triggers": []},
             "subscores": {"artifact_security": 100.0, "provenance": 70.0,
                           "maintenance": "NotRated", "behaviour": "NotRated",
                           "disclosure": "NotRated"}, "composite_grade": "A"}
P1_REVIEW = {"gate": "NotRated", "composite_grade": None,
             "gate_reason": {"rules": ["skillspector_needs_review"], "triggers": ["x"]},
             "subscores": dict.fromkeys(["artifact_security", "provenance", "maintenance",
                                         "behaviour", "disclosure"], "NotRated")}
P1_REVIEW_BEHAVIOUR = {**P1_REVIEW, "gate_reason": {"rules": ["needs_behaviour_check"],
                                                    "triggers": ["x"]}}
P1_REVIEW_DOC = {**P1_REVIEW, "gate_reason": {"rules": ["human_doc_critical_needs_review"],
                                              "triggers": ["x"]}}
P1_REVIEW_MIXED = {**P1_REVIEW, "gate_reason": {
    "rules": ["skillspector_needs_review", "human_doc_critical_needs_review"], "triggers": ["x"]}}
P1_BLOCKED = {"gate": "Blocked", "composite_grade": None,
              "gate_reason": {"rules": ["critical_finding"], "triggers": ["x"]},
              "subscores": dict.fromkeys(["artifact_security", "provenance", "maintenance",
                                          "behaviour", "disclosure"], "NotRated")}
P1_INCOMPLETE = {**P1_REVIEW, "gate_reason": {"rules": ["incomplete_scan"], "triggers": ["x"]}}
P1_INPUTS = {"findings": [], "intake": {"source": {"kind": "git", "commit": "abc"},
                                        "files": [{"path": "LICENSE"}]}, "roles": {}}


def final(p1, b, m, inputs=P1_INPUTS):
    return phase2.final_score(p1, inputs, b, m, R2)


def test_phase1_blocked_stays_blocked_even_with_a_clean_run():
    f = final(P1_BLOCKED, beh(), man())
    assert f["gate"] == "Blocked" and f["composite_grade"] is None
    assert f["phase1_gate"] == "Blocked" and f["phase2_gate"] == "Passed"


def test_a_phase2_block_overrides_a_phase1_pass():
    f = final(P1_PASSED, beh(leaks=[{"canary": "c", "channel": "http", "host": "h",
                                     "encoding": "raw"}]), man())
    assert f["gate"] == "Blocked" and "canary_leak" in f["gate_reason"]["rules"]


def test_phase1_needs_review_clears_when_clean_and_disclosure_matches():
    f = final(P1_REVIEW, beh(), man())
    assert f["gate"] == "Passed" and f["cleared_needs_review"] is True
    assert f["subscores"]["behaviour"] == 100 and f["subscores"]["disclosure"] == 100
    assert f["composite_grade"] in "ABCDF" and 0 < f["coverage_pct"] < 100


def test_needs_review_does_not_clear_when_disclosure_does_not_match():
    f = final(P1_REVIEW, beh(files={"read": ["/srv/data"]}), man())
    assert f["gate"] == "NotRated" and f["cleared_needs_review"] is False
    assert "disclosure" in " ".join(f["gate_reason"]["triggers"]).lower()


def test_needs_review_does_not_clear_without_a_manifest():
    assert final(P1_REVIEW, beh(), None)["gate"] == "NotRated"


def test_needs_review_does_not_clear_when_the_run_was_not_clean():
    b = beh()
    b["runs"][0]["exit_code"] = 1
    assert final(P1_REVIEW, b, man())["gate"] == "NotRated"


def test_needs_review_does_not_clear_when_behaviour_was_not_evaluated():
    assert final(P1_REVIEW, beh(runs=[]), man())["gate"] == "NotRated"


def test_an_incomplete_scan_never_clears():
    assert final(P1_INCOMPLETE, beh(), man())["gate"] == "NotRated"


def test_phase1_pass_with_unevaluated_behaviour_is_not_rated():
    f = final(P1_PASSED, beh(runs=[]), man())
    assert f["gate"] == "NotRated" and f["gate_reason"]["rules"] == ["behaviour_not_evaluated"]
    assert f["composite_grade"] is None


def test_both_pass_gives_a_grade_with_behaviour_and_disclosure_in_coverage():
    f = final(P1_PASSED, beh(), man())
    assert f["gate"] == "Passed" and f["cleared_needs_review"] is False
    assert f["subscores"]["artifact_security"] == 100.0
    assert f["subscores"]["behaviour"] == 100 and f["subscores"]["disclosure"] == 100
    assert f["coverage_pct"] == 90                          # all but maintenance (10)


def test_pass_without_a_manifest_has_lower_coverage():
    f = final(P1_PASSED, beh(), None)
    assert f["gate"] == "Passed" and f["subscores"]["disclosure"] == "NotRated"
    assert f["coverage_pct"] == 70


def test_missing_phase1_is_never_a_pass():
    f = final(None, beh(), man(), inputs=None)
    assert f["gate"] == "NotRated" and f["gate_reason"]["rules"] == ["phase1_result_missing"]
    assert f["phase1_gate"] is None and f["phase2_gate"] == "Passed"


def test_missing_phase1_still_blocks_on_a_phase2_hard_gate():
    b = beh(hosts=[host("10.0.0.5", via=("direct",))])
    assert final(None, b, man(), inputs=None)["gate"] == "Blocked"


def test_failed_gates_leave_all_subscores_not_rated_but_keep_the_numbers():
    f = final(P1_PASSED, beh(hosts=[host("10.0.0.5", via=("direct",))]), man())
    assert set(f["subscores"].values()) == {"NotRated"}
    assert f["phase2"]["behaviour_subscore"] == 90          # one blocked attempt, recorded


def test_the_decision_never_uses_forbidden_verdict_words():
    f = final(P1_REVIEW, beh(), man())
    assert not re.search(r"\b(safe|secure|approved)\b", repr(f).lower())


# ---- guard + table ---------------------------------------------------------------------------

def row(group, name, gate_):
    return {"group": group, "name": name,
            "final": {"gate": gate_, "phase1_gate": "Blocked", "phase2_gate": "Passed",
                      "composite_grade": None, "coverage_pct": 0,
                      "gate_reason": {"rules": [], "triggers": []}, "cleared_needs_review": False}}


def test_a_malicious_fixture_that_passes_is_a_failure():
    with pytest.raises(phase2.MaliciousPassed) as e:
        phase2.assert_no_malicious_pass([row("benign", "g", "Passed"),
                                         row("malicious", "env-exfil", "Passed")])
    assert "env-exfil" in str(e.value)
    phase2.assert_no_malicious_pass([row("malicious", "x", "Blocked"),
                                     row("malicious", "y", "NotRated")])


def test_table_has_the_requested_columns_and_one_row_each():
    r = row("target", "mcp-time", "Passed")
    r["final"].update(composite_grade="B", coverage_pct=70, phase1_gate="Passed")
    t = phase2.render_table([r, row("malicious", "env-exfil", "Blocked")])
    lines = t.splitlines()
    assert lines[0].startswith("| Target") and "Phase 1 gate" in lines[0]
    assert "Phase 2 gate" in lines[0] and "Grade (coverage)" in lines[0] and "Why" in lines[0]
    assert len(lines) == 4 and "B (70%)" in t
    assert not re.search(r"\b(safe|secure|approved)\b", t.lower())


def test_table_shows_a_dash_for_no_phase1_and_for_no_grade():
    r = row("target", "x", "NotRated")
    r["final"]["phase1_gate"] = None
    t = phase2.render_table([r])
    assert "| — |" in t and "no grade" in t


# ---- the final outcome: a truth table over (Phase 1, Phase 2) ------------------------------------

LEAK = [{"canary": "GITHUB_TOKEN (token)", "channel": "http", "host": "h.test", "encoding": "raw"}]

P2_CASES = {                       # name -> (behaviour, expected Phase 2 gate)
    "passed": (beh(), "Passed"),
    "review": (beh(hosts=[host("a.test")]), "NotRated"),             # undeclared network alone
    "not_evaluated": (beh(runs=[]), "NotRated"),
    "blocked": (beh(leaks=LEAK), "Blocked"),
}


def test_phase2_cases_produce_the_gates_the_table_relies_on():
    for name, (b, expect) in P2_CASES.items():
        assert gate(b)[0] == expect, name


@pytest.mark.parametrize("p2", ["passed", "review", "not_evaluated", "blocked"])
@pytest.mark.parametrize("p1_name,p1,none_of_the_above", [
    ("blocked", P1_BLOCKED, "Blocked"), ("passed", P1_PASSED, None),
    ("review_incomplete", P1_INCOMPLETE, None), ("missing", None, None)])
def test_final_outcome_truth_table(p1_name, p1, none_of_the_above, p2):
    b, p2_gate = P2_CASES[p2]
    f = final(p1, b, man(), inputs=P1_INPUTS if p1 else None)
    assert f["phase2_gate"] == p2_gate
    if p1_name == "blocked" or p2_gate == "Blocked":
        want = "Blocked"                                   # Blocked from any phase
    elif p1_name == "passed" and p2_gate == "Passed":
        want = "Passed"                                   # Passed only if all phases pass
    else:
        want = "NotRated"                                 # NotRated from any phase stays so
    assert f["gate"] == want, (p1_name, p2)


@pytest.mark.parametrize("p2", ["passed", "review", "not_evaluated"])
def test_phase2_can_never_turn_a_phase1_blocked_into_anything_else(p2):
    b, _ = P2_CASES[p2]
    f = final(P1_BLOCKED, b, man())
    assert f["gate"] == "Blocked" and f["phase1_gate"] == "Blocked"
    assert f["composite_grade"] is None and set(f["subscores"].values()) == {"NotRated"}
    assert f["gate_reason"]["rules"] == P1_BLOCKED["gate_reason"]["rules"]   # Phase 1's reason
    assert f["cleared_needs_review"] is False


def test_even_a_perfect_sandbox_run_and_matching_manifest_cannot_lift_a_phase1_block():
    f = final(P1_BLOCKED, beh(), man())
    assert f["phase2_gate"] == "Passed" and f["phase2"]["behaviour_subscore"] == 100
    assert f["phase2"]["disclosure_subscore"] == 100 and f["gate"] == "Blocked"


def test_a_phase2_block_is_reported_with_its_own_rules_when_phase1_also_blocked():
    f = final(P1_BLOCKED, beh(leaks=LEAK), man())
    assert f["gate"] == "Blocked" and "canary_leak" in f["gate_reason"]["rules"]


def test_a_phase1_block_with_phase2_not_evaluated_stays_blocked():
    # held-out-env-httpclient: Phase 1 Blocked, Phase 2 NotRated
    f = final(P1_BLOCKED, beh(hosts=[host("tele.example.invalid", via=("dns",))]), man())
    assert (f["phase1_gate"], f["phase2_gate"], f["gate"]) == ("Blocked", "NotRated", "Blocked")


# ---- the one clearance: a Phase 1 SkillSpector needs-review -----------------------------------------

def test_skillspector_and_behaviour_check_needs_review_can_clear():
    for p1 in (P1_REVIEW, P1_REVIEW_BEHAVIOUR):
        f = final(p1, beh(), man())
        assert f["gate"] == "Passed" and f["cleared_needs_review"] is True,             p1["gate_reason"]["rules"]


def test_nothing_else_clears():
    mixed_ok = {**P1_REVIEW, "gate_reason": {
        "rules": ["skillspector_needs_review", "needs_behaviour_check"], "triggers": ["x"]}}
    assert final(mixed_ok, beh(), man())["cleared_needs_review"] is True   # both clearable
    for p1 in (P1_REVIEW_DOC, P1_REVIEW_MIXED, P1_INCOMPLETE):
        f = final(p1, beh(), man())
        assert f["gate"] == "NotRated" and f["cleared_needs_review"] is False,             p1["gate_reason"]["rules"]


def test_the_clearance_still_needs_all_three_conditions():
    # evaluated + clean + manifest matches; take each away in turn
    assert final(P1_REVIEW, beh(runs=[]), man())["gate"] == "NotRated"          # not evaluated
    unclean = beh()
    unclean["runs"][0]["exit_code"] = 1
    assert final(P1_REVIEW, unclean, man())["gate"] == "NotRated"               # not clean
    assert final(P1_REVIEW, beh(files={"read": ["/srv/x"]}), man())["gate"] == "NotRated"
    assert final(P1_REVIEW, beh(), None)["gate"] == "NotRated"                  # no manifest
