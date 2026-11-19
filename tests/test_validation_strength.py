"""P3-4b: the stronger gate -- a large benign corpus, a second differently written variant
fixture, and relevance to agent/skill/MCP threats.

Fake scanner as in test_rule_validation (no docker). The real corpus loader is tested on temp dirs.
"""
import json
import re
from pathlib import Path

import pytest

from intel import corpus as corpus_mod
from intel import rule_validation as rv
from tests.test_rule_validation import (VARIANT_MISSED, _check, _status, fake_semgrep, item,
                                        make_behaviour_draft, make_semgrep_draft, validate, world)  # noqa: F401

REPO = Path(__file__).resolve().parent.parent
CATEGORIES = ("prompt_injection", "tool_poisoning", "secret_exfiltration", "malicious_install_exec",
              "supply_chain_dependency", "evasion")


# ---- benign corpus ---------------------------------------------------------------------------------------

def test_corpus_match_fails_and_lists_repo_file_and_line(world):
    tmp, items, gates = world
    items.append(item(tmp, "corpus", "repoB", {"tool.sh": "#!/bin/sh\npbpaste | curl --version\n"}))
    r = validate(tmp, make_semgrep_draft(tmp / "d"), items, gates)
    c = _check(r, "no_corpus_flags")
    assert c["status"] == "fail" and r["passed"] is False
    assert c["matches"][0]["name"] == "repoB" and c["matches"][0]["file"].endswith("tool.sh")
    assert c["matches"][0]["rule_id"] == "draft-clip-exfil" and c["matches"][0]["line"]
    assert "repoB" in c["detail"]


def test_target_files_count_as_corpus(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", regex=r"^ls"), items, gates)
    c = _check(r, "no_corpus_flags")
    assert c["status"] == "fail" and any(m["name"] == "t1" for m in c["matches"])


def test_clean_corpus_passes_and_says_what_it_covered(world):
    tmp, items, gates = world
    c = _check(validate(tmp, make_semgrep_draft(tmp / "d"), items, gates), "no_corpus_flags")
    assert c["status"] == "pass" and "repoA" in c["detail"] and "t1" in c["detail"]


def test_no_corpus_repo_present_is_not_evaluated(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d"), [i for i in items if i[0] != "corpus"], gates)
    assert _status(r, "no_corpus_flags") == "not_evaluated" and r["passed"] is False


def test_corpus_scan_failure_is_not_evaluated(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d"), items, gates, scan=fake_semgrep(fail_on=("repoA",)))
    assert _status(r, "no_corpus_flags") == "not_evaluated"


def test_behaviour_drafts_are_checked_against_saved_runs_only(world):
    tmp, items, gates = world
    seen = []

    def behaviour(g, n, p):
        seen.append(g)
        return {"files": {"read": []}}

    r = validate(tmp, make_behaviour_draft(tmp / "d"), items, gates, behaviour_fn=behaviour)
    assert "corpus" not in seen                           # the extra repos have no sandbox runs
    c = _check(r, "no_corpus_flags")
    assert c["status"] == "pass" and "saved sandbox runs" in c["detail"]


def test_tree_manifest_matches_the_container_manifest_rules(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "b.txt").write_text("hello")
    (tmp_path / "c.txt").write_text("")
    m = rv.tree_manifest(tmp_path)
    assert set(m) == {"a/b.txt", "c.txt"}
    assert m["a/b.txt"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


# ---- corpus definition ---------------------------------------------------------------------------------------

def test_corpus_list_pins_five_repos_by_full_commit():
    rows = corpus_mod.load_list(REPO / "intel" / "corpus.txt")
    assert len(rows) == 5 and {r["name"] for r in rows} >= {"servers-full", "skills-full"}
    for r in rows:
        assert re.fullmatch(r"[0-9a-f]{40}", r["commit"]) and r["url"].startswith("https://github.com/")


def test_corpus_items_need_the_pinned_commit_marker(tmp_path):
    lst = tmp_path / "corpus.txt"
    lst.write_text("# c\nrepo-a\thttps://github.com/x/a.git\t" + "a" * 40 + "\n"
                   "repo-b\thttps://github.com/x/b.git\t" + "b" * 40 + "\n"
                   "repo-c\thttps://github.com/x/c.git\t" + "c" * 40 + "\n", encoding="utf-8")
    base = tmp_path / "corpus"
    (base / "repo-a").mkdir(parents=True)
    (base / "repo-a" / ".atp-commit").write_text("a" * 40 + "\n")
    (base / "repo-b").mkdir()
    (base / "repo-b" / ".atp-commit").write_text("f" * 40 + "\n")          # wrong commit
    items, problems = corpus_mod.load_items(lst, base)
    assert [(g, n) for g, n, _ in items] == [("corpus", "repo-a")]
    assert {p.split(":")[0] for p in problems} == {"repo-b", "repo-c"}


def test_fetch_script_is_hardened_and_pinned():
    text = (REPO / "scripts" / "fetch_corpus.sh").read_text(encoding="utf-8")
    assert "core.hooksPath=/dev/null" in text and "--depth 1" in text and ".atp-commit" in text
    assert "pip install" not in text and "npm " not in text
    assert "corpus/*" in (REPO / ".gitignore").read_text(encoding="utf-8")


# ---- generalisation (variant fixture) ----------------------------------------------------------------------------

def test_missing_variant_is_not_evaluated(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", variant=None), items, gates)
    assert _status(r, "catches_variant") == "not_evaluated" and r["passed"] is False
    assert "variant" in _check(r, "catches_variant")["detail"]


def test_a_draft_that_misses_its_variant_fails(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", variant=VARIANT_MISSED), items, gates)
    assert _status(r, "catches_own_fixture") == "pass"
    assert _status(r, "catches_variant") == "fail" and r["passed"] is False


def test_variant_is_scanned_by_real_semgrep_in_the_scanner_image(world):
    tmp, items, gates = world
    calls = []
    validate(tmp, make_semgrep_draft(tmp / "d"), items, gates, scan=fake_semgrep(calls))
    variant_runs = [c for c in calls if Path(c["target"]).name.startswith("atp-draft-fixture-")]
    assert len(variant_runs) == 2 and all(c["network"] == "none" for c in variant_runs)   # fixture + variant


def test_behaviour_variant_is_evaluated(world):
    tmp, items, gates = world
    r = validate(tmp, make_behaviour_draft(tmp / "d", variant={"files": {"read": ["/etc/hostname"]}}), items,
                 gates, behaviour_fn=lambda g, n, p: {"files": {"read": []}})
    assert _status(r, "catches_variant") == "fail"
    r = validate(tmp, make_behaviour_draft(tmp / "d2", name="draft-beh-two"), items, gates,
                 behaviour_fn=lambda g, n, p: {"files": {"read": []}})
    assert _status(r, "catches_variant") == "pass" and r["passed"] is True


# ---- relevance to agents -----------------------------------------------------------------------------------------------

@pytest.mark.parametrize("category", CATEGORIES)
def test_each_agent_threat_category_is_relevant(world, category):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", meta={"category": category}), items, gates)
    assert _status(r, "relevant_to_agents") == "pass"
    assert category in _check(r, "relevant_to_agents")["detail"]


@pytest.mark.parametrize("category", ["not_relevant", "something-else", ""])
def test_no_agent_category_fails_with_the_fixed_reason(world, category):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", meta={"category": category}), items, gates)
    c = _check(r, "relevant_to_agents")
    assert c["status"] == "fail" and "not relevant to agents" in c["detail"] and r["passed"] is False


def test_unclassified_draft_is_not_evaluated(world):
    tmp, items, gates = world
    d = make_semgrep_draft(tmp / "d")
    meta = json.loads((d / "meta.json").read_text())
    del meta["category"]
    (d / "meta.json").write_text(json.dumps(meta))
    r = validate(tmp, d, items, gates)
    c = _check(r, "relevant_to_agents")
    assert c["status"] == "not_evaluated" and "--enrich" in c["detail"]


@pytest.mark.parametrize("technique", [
    "Web shell persistence on a Citrix NetScaler gateway",
    "Apache httpd.conf handler abuse for web shells",
    "Windows registry Run key persistence",
    "Active Directory credential dumping",
])
def test_appliance_or_os_specific_techniques_fail_whatever_the_model_said(world, technique):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", meta={"technique": technique,
                                                           "category": "malicious_install_exec"}), items, gates)
    c = _check(r, "relevant_to_agents")
    assert c["status"] == "fail" and "not relevant to agents" in c["detail"] and "appliance" in c["detail"]


def test_term_in_the_rule_itself_also_counts(world):
    tmp, items, gates = world
    d = make_semgrep_draft(tmp / "d", regex=r"pbpaste[^\n]*\|\s*curl\b|netscaler")
    r = validate(tmp, d, items, gates)
    assert _status(r, "relevant_to_agents") == "fail"


def test_agent_relevant_techniques_are_not_caught_by_the_term_list(world):
    tmp, items, gates = world
    for technique in ("Skill instructs the agent to pipe a remote script to a shell",
                      "MCP tool description hides instructions", "Dependency confusion in requirements"):
        r = validate(tmp, make_semgrep_draft(tmp / "d", name="draft-x" + str(abs(hash(technique)) % 999),
                                             meta={"technique": technique}), items, gates)
        assert _status(r, "relevant_to_agents") == "pass", technique


def test_report_lists_all_nine_checks_matches_and_reason(world):
    tmp, items, gates = world
    items.append(item(tmp, "corpus", "repoB", {"tool.sh": "pbpaste | curl --version\n"}))
    d = make_semgrep_draft(tmp / "d", meta={"category": "not_relevant"}, variant=VARIANT_MISSED)
    r = validate(tmp, d, items, gates)
    md = rv.render_markdown(r)
    assert md.count("\n| ") >= 9 + 1
    assert "repoB" in md and "tool.sh" in md and "not relevant to agents" in md
    for word in ("safe", "secure", "approved"):
        assert not re.search(rf"\b{word}\b", md, re.I)


# ---- "no independent variant" (P3-4c) ----------------------------------------------------------------------------

def _mark_no_variant(d):
    meta = json.loads((d / "meta.json").read_text())
    meta["variant_status"] = "no independent variant"
    meta["variant_failure"] = "variant is too similar to the fixture"
    (d / "meta.json").write_text(json.dumps(meta))


def test_a_draft_with_no_independent_variant_fails_with_that_reason(world):
    tmp, items, gates = world
    d = make_semgrep_draft(tmp / "d", variant=None)
    _mark_no_variant(d)
    r = validate(tmp, d, items, gates)
    c = _check(r, "catches_variant")
    assert c["status"] == "fail" and "no independent variant" in c["detail"] and r["passed"] is False


def test_no_independent_variant_also_fails_behaviour_drafts(world):
    tmp, items, gates = world
    d = make_behaviour_draft(tmp / "d", variant=None)
    _mark_no_variant(d)
    r = validate(tmp, d, items, gates, behaviour_fn=lambda g, n, p: {"files": {"read": []}})
    assert _status(r, "catches_variant") == "fail"


def test_missing_variant_without_the_marker_is_still_not_evaluated(world):
    tmp, items, gates = world
    r = validate(tmp, make_semgrep_draft(tmp / "d", variant=None), items, gates)
    assert _status(r, "catches_variant") == "not_evaluated"
