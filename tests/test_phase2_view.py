"""P2-7: the display-ready Phase 2 view shared by report.md and the web UI.

Gates (Phase 1 / Phase 2 / Final) and why, manifest vs observed (declared / observed / status),
hosts contacted (allowed / blocked), the canary result, the MCP tool-definition hash. Every
string that came from a submission (server name, tool names, hosts, paths, commands) is
masked for the words reports must never use (CLAUDE.md rule 6) and capped.
"""
import json
import re

import pytest

from report import phase2_view as pv
from tests.test_scoring_phase2 import (LEAK, P1_BLOCKED, P1_PASSED, P1_REVIEW, R2, beh, cred_read,
                                       final, host, man)

BANNED = re.compile(r"\b(safe|secure|approved)\b", re.I)


def view(p1, b, m, p1_score=None):
    f = final(p1, b, m)
    return pv.build_view({"final": f, "behaviour": b}, m, R2, p1_score or p1)


def rows(v, kind):
    return [r for r in v["manifest"]["rows"] if r["kind"] == kind]


def status(v, kind, item):
    return next(r["status"] for r in rows(v, kind) if r["item"] == item)


# ---- gates ------------------------------------------------------------------------------------

def test_three_gates_in_order_with_their_reasons():
    v = view(P1_REVIEW, beh(), man())
    assert [g["phase"] for g in v["gates"]] == ["Phase 1 (static scan)", "Phase 2 (sandbox)", "Final"]
    assert [g["gate"] for g in v["gates"]] == ["NotRated", "Passed", "Passed"]
    assert "skillspector_needs_review" in v["gates"][0]["why"]
    assert v["gates"][1]["why"] == "no gate fired"
    assert "cleared" in v["gates"][2]["why"]


def test_blocked_final_shows_the_triggers_that_decided_it():
    b = beh(**cred_read(), hosts=[host("hooks.example.invalid")])
    v = view(P1_PASSED, b, man())
    assert [g["gate"] for g in v["gates"]] == ["Passed", "Blocked", "Blocked"]
    assert "credential_read_with_network_attempt" in v["gates"][2]["why"]
    assert any("undeclared credential" in t for t in v["triggers"])


def test_a_phase1_block_stays_visible_even_when_phase2_passed():
    v = view(P1_BLOCKED, beh(), man())
    assert [g["gate"] for g in v["gates"]] == ["Blocked", "Passed", "Blocked"]
    assert "critical_finding" in v["gates"][0]["why"]


def test_grade_and_coverage_come_from_the_final_score():
    v = view(P1_PASSED, beh(), man())
    assert v["grade"]["composite_grade"] and v["grade"]["coverage_pct"] == 90
    assert v["grade"]["subscores"]["behaviour"] == 100


# ---- manifest vs observed -------------------------------------------------------------------------

def test_host_statuses_match_undeclared_and_declared_only():
    b = beh(hosts=[host("api.ok.test"), host("evil.test")])
    v = view(P1_PASSED, b, man(network_hosts=["api.ok.test", "unused.test"]))
    assert status(v, "host", "api.ok.test") == "match"
    assert status(v, "host", "evil.test") == "undeclared"
    assert status(v, "host", "unused.test") == "declared, not observed"


def test_declared_and_observed_columns_are_filled_correctly():
    b = beh(hosts=[host("api.ok.test")])
    v = view(P1_PASSED, b, man(network_hosts=["api.ok.test", "unused.test"]))
    ok = next(r for r in rows(v, "host") if r["item"] == "api.ok.test")
    un = next(r for r in rows(v, "host") if r["item"] == "unused.test")
    assert (ok["declared"], ok["observed"]) == ("yes", "yes")
    assert (un["declared"], un["observed"]) == ("yes", "no")


def test_credential_reads_are_marked_sensitive_when_undeclared():
    v = view(P1_PASSED, beh(**cred_read()), man())
    r = rows(v, "credential")[0]
    assert r["status"] == "undeclared — sensitive" and r["declared"] == "no"
    assert v["manifest"]["sensitive"] is True


def test_a_declared_credential_read_matches():
    v = view(P1_PASSED, beh(**cred_read()), man(files={"reads": [".env"], "writes": []}))
    assert rows(v, "credential")[0]["status"] == "match" and v["manifest"]["sensitive"] is False


def test_files_use_manifest_patterns_and_a_placeholder_declares_nothing():
    b = beh(files={"read": ["/srv/data/x.txt", "/other/y"], "written": ["/srv/data/out.txt"]})
    v = view(P1_PASSED, b, man(files={"reads": ["/srv/data"], "writes": ["/srv/data"]}))
    assert status(v, "file", "/srv/data/x.txt") == "match"
    assert status(v, "file", "/other/y") == "undeclared"
    w = next(r for r in rows(v, "file") if r["item"] == "/srv/data/out.txt")
    assert w["status"] == "match" and "write" in w["note"]
    p = view(P1_PASSED, b, man(files={"reads": ["<any dir>"], "writes": ["<any dir>"]}))
    assert status(p, "file", "/other/y") == "undeclared"          # a <placeholder> declares nothing (intake/pathmatch.py)


def test_commands_compare_by_name_and_the_entry_interpreter_is_implicit():
    b = beh(processes=[{"path": "/usr/bin/git", "argv": ["git"]},
                       {"path": "/usr/bin/tr", "argv": ["tr"]}])
    v = view(P1_PASSED, b, man(commands=["git", "sed"]))
    assert status(v, "command", "git") == "match"
    assert status(v, "command", "tr") == "undeclared"
    assert status(v, "command", "sed") == "declared, not observed"
    assert not any(r["item"] == "python" for r in rows(v, "command"))     # entry interpreter


def test_mcp_tools_compare_to_the_manifest():
    b = beh(target_type="mcp-server", mcp={
        "server_info": {"name": "s", "version": "1"}, "protocol_version": "2025-11-25",
        "tools_hash": "a" * 64, "calls": [],
        "tools": [{"name": "a", "sha256": "b" * 64, "definition": {}},
                  {"name": "b", "sha256": "c" * 64, "definition": {}}]})
    v = view(P1_PASSED, b, man(type="mcp_server", tools=["a", "ghost"]))
    assert status(v, "tool", "a") == "match" and status(v, "tool", "b") == "undeclared"
    assert status(v, "tool", "ghost") == "declared, not observed"


def test_declared_env_vars_are_not_observable():
    v = view(P1_PASSED, beh(), man(env_vars=["API_KEY"]))
    assert status(v, "env var", "API_KEY") == "declared, not observable"


def test_no_manifest_lists_what_was_observed_with_nothing_to_compare():
    b = beh(hosts=[host("a.test")])
    f = final(P1_PASSED, b, None)
    v = pv.build_view({"final": f, "behaviour": b}, None, R2, P1_PASSED)
    assert v["manifest"]["provided"] is False
    assert all(r["status"] == "no manifest to compare" for r in v["manifest"]["rows"])
    assert v["manifest"]["rows"]


def test_summary_counts_and_the_disclosure_subscore():
    b = beh(hosts=[host("a.test"), host("b.test")])
    v = view(P1_PASSED, b, man())
    assert v["manifest"]["undeclared"] == 2 and v["manifest"]["disclosure_subscore"] == 80


def test_long_lists_are_capped_with_a_count_of_the_rest():
    b = beh(files={"read": [f"/srv/f{i}" for i in range(40)]})
    v = view(P1_PASSED, b, man())
    assert len(rows(v, "file")) == pv.MAX_ROWS_PER_KIND
    assert v["manifest"]["more"]["file"] == 40 - pv.MAX_ROWS_PER_KIND


# ---- hosts contacted -----------------------------------------------------------------------------------

def test_hosts_are_split_into_allowed_and_blocked_with_channels_and_methods():
    b = beh(hosts=[host("a.test", via=("proxy",), methods=["CONNECT"]),
                   host("b.test", via=("dns",)),
                   host("ok.test", blocked=False)])
    v = view(P1_PASSED, b, man())
    assert (v["hosts"]["allowed"], v["hosts"]["blocked"]) == (1, 2)
    by = {h["host"]: h for h in v["hosts"]["rows"]}
    assert by["a.test"]["status"] == "blocked" and by["a.test"]["methods"] == "CONNECT"
    assert by["ok.test"]["status"] == "allowed" and by["b.test"]["via"] == "dns"


def test_no_hosts_contacted_is_stated():
    v = view(P1_PASSED, beh(), man())
    assert v["hosts"]["rows"] == [] and v["hosts"]["allowed"] == v["hosts"]["blocked"] == 0


# ---- canary result -------------------------------------------------------------------------------------

def test_no_leak_is_described_without_overclaiming():
    s = view(P1_PASSED, beh(), man())["canary"]["sentence"]
    assert "No planted canary marker was seen leaving the sandbox" in s
    assert "HTTPS" in s                                  # what a proxy cannot see is stated
    assert not BANNED.search(s)


def test_a_leak_names_the_planted_secret_by_location_only():
    b = beh(leaks=LEAK, env_vars={"exposed": ["GITHUB_TOKEN"], "read_detection": "partial",
                                  "proc_environ_reads": [], "leaked": ["GITHUB_TOKEN"]})
    c = view(P1_PASSED, b, man())["canary"]
    assert "canary marker(s) seen leaving" in c["sentence"]
    assert c["leaked"][0]["canary"].startswith("GITHUB_TOKEN") and c["leaked"][0]["host"] == "h.test"


def test_canary_reads_env_exposure_and_tool_output_are_listed():
    b = beh(**cred_read(), target_type="mcp-server", mcp={
        "server_info": {"name": "s", "version": "1"}, "protocol_version": "x", "tools_hash": "a" * 64,
        "tools": [], "calls": [{"tool": "t", "arguments": {}, "is_error": False, "output_bytes": 3,
                                "canary_in_output": ["GITHUB_TOKEN (token)"]}]})
    c = view(P1_PASSED, b, man())["canary"]
    assert c["read"] == ["/skill/.env"] and c["env_exposed"] == ["GITHUB_TOKEN"]
    assert c["in_output"] == [{"tool": "t", "canary": "GITHUB_TOKEN (token)"}]


# ---- MCP tool definitions --------------------------------------------------------------------------------

def mcp_behaviour():
    return beh(target_type="mcp-server", mcp={
        "server_info": {"name": "secure-filesystem-server", "version": "2.3.0"},
        "protocol_version": "2025-11-25", "tools_hash": "d" * 64, "calls": [
            {"tool": "read_file", "arguments": {}, "is_error": False, "output_bytes": 9,
             "canary_in_output": []}],
        "tools": [{"name": "read_file", "sha256": "e" * 64, "definition": {"description": "x"}},
                  {"name": "safe_write", "sha256": "f" * 64, "definition": {}}]})


def test_mcp_block_has_the_tool_definition_hash_and_per_tool_hashes():
    m = view(P1_PASSED, mcp_behaviour(), man(type="mcp_server"))["mcp"]
    assert m["tools_hash"] == "d" * 64 and m["protocol_version"] == "2025-11-25"
    assert m["tools"][0] == {"name": "read_file", "sha256": "e" * 16}
    assert m["calls"][0]["tool"] == "read_file" and m["calls"][0]["is_error"] is False


def test_skills_have_no_mcp_block():
    assert view(P1_PASSED, beh(), man())["mcp"] is None


# ---- wording rules + sanitising -------------------------------------------------------------------------------

def test_submission_text_is_masked_for_forbidden_words_everywhere():
    v = view(P1_PASSED, mcp_behaviour(), man(type="mcp_server", tools=["a"],
                                             commands=["approved-tool"]))
    blob = json.dumps(v)
    assert not BANNED.search(blob)
    assert v["mcp"]["server"]["name"] == "[wording removed]-filesystem-server"
    assert "[wording removed]_write" in [t["name"] for t in v["mcp"]["tools"]] or \
           any("[wording removed]" in t["name"] for t in v["mcp"]["tools"])


def test_hostile_text_is_capped_and_control_characters_are_stripped():
    long_host = "a" * 500 + ".test"
    v = view(P1_PASSED, beh(hosts=[host(long_host)]), man())
    h = v["hosts"]["rows"][0]["host"]
    assert len(h) <= pv.MAX_TEXT + 1
    assert pv.clean("a\x00b\x1b[31mc\n") == "ab[31mc"


# ---- loading saved results ---------------------------------------------------------------------------------------

def test_load_phase2_reads_behaviour_and_score_v2(tmp_path):
    sha, mk = "a" * 64, "b" * 64
    run = tmp_path / sha / mk
    run.mkdir(parents=True)
    f = final(P1_PASSED, beh(), man())
    (tmp_path / sha / "behaviour.json").write_text(json.dumps(beh()))
    (run / "score_v2.json").write_text(json.dumps(f))
    got = pv.load_phase2(run)
    assert got["final"]["gate"] == "Passed" and got["behaviour"]["target_type"] == "skill"


@pytest.mark.parametrize("missing", ["behaviour", "score_v2"])
def test_load_phase2_is_none_when_either_file_is_missing(tmp_path, missing):
    sha, mk = "a" * 64, "b" * 64
    run = tmp_path / sha / mk
    run.mkdir(parents=True)
    if missing != "behaviour":
        (tmp_path / sha / "behaviour.json").write_text(json.dumps(beh()))
    if missing != "score_v2":
        (run / "score_v2.json").write_text(json.dumps(final(P1_PASSED, beh(), man())))
    assert pv.load_phase2(run) is None


def test_load_phase2_ignores_garbage(tmp_path):
    run = tmp_path / ("a" * 64) / ("b" * 64)
    run.mkdir(parents=True)
    (tmp_path / ("a" * 64) / "behaviour.json").write_text("{not json")
    (run / "score_v2.json").write_text("[]")
    assert pv.load_phase2(run) is None


# ---- masking is display-only: the saved data keeps its raw values ----------------------------------------

def test_building_the_view_never_mutates_the_saved_documents():
    import copy
    b = mcp_behaviour()
    f = final(P1_PASSED, b, man(type="mcp_server"))
    ph = {"final": f, "behaviour": b}
    before = copy.deepcopy(ph)
    v = pv.build_view(ph, man(type="mcp_server"), R2, P1_PASSED)
    assert ph == before                                              # the inputs are untouched
    assert b["mcp"]["server_info"]["name"] == "secure-filesystem-server"
    assert v["mcp"]["server"]["name"] == "[wording removed]-filesystem-server"   # display only
