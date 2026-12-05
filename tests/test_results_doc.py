"""P2-8: docs/phase2-results.md and the README results block are GENERATED from the score files,
the saved behaviour/Phase 1 files and the recorded judge evaluation -- never typed by hand. The
env-exfil story is built from what the data says, so it cannot claim more than the files show."""
import json
import re

import pytest

from scoring import results_doc as rd
from tests.test_scoring_phase2 import beh, man

BANNED = re.compile(r"\b(safe|secure|approved)\b", re.I)
SHA, MK = "e" * 64, "f" * 64


def final(gate="Blocked", p1="NotRated", p2="Blocked", grade=None, cov=0, rules=("r",), cleared=False,
          trig=()):
    return {"gate": gate, "phase1_gate": p1, "phase2_gate": p2, "composite_grade": grade,
            "coverage_pct": cov, "cleared_needs_review": cleared, "manifest_sha256": MK,
            "gate_reason": {"rules": list(rules), "triggers": list(trig)},
            "phase2": {"gate_reason": {"rules": ["credential_read_with_network_attempt"] if p2 == "Blocked" else [],
                                       "triggers": ["1 undeclared credential/canary read(s) and 1 "
                                                    "undeclared network attempt(s) in the same run"]}}}


def row(name, group, **kw):
    return {"group": group, "name": name, "sha256": SHA, "final": final(**kw)}


# ---- one-line reasons ---------------------------------------------------------------------------------

@pytest.mark.parametrize("rules,text", [
    (["credential_read_with_network_attempt"], "planted credential file read and an undeclared host"),
    (["critical_finding"], "critical finding"),
    (["corroborated_high"], "2+ engines"),
    (["intake_hidden_unicode"], "hidden Unicode"),
    (["behaviour_not_evaluated"], "sandbox could not"),
    (["skillspector_needs_review"], "SkillSpector"),
    (["undeclared_network_attempt"], "undeclared host"),
])
def test_known_rules_get_plain_english_reasons(rules, text):
    assert text in rd.reason_line(final(rules=rules, p2="Passed"))


def test_unknown_rules_fall_back_to_the_rule_name():
    assert "some_new_rule" in rd.reason_line(final(rules=["some_new_rule"], p2="Passed"))


def test_cleared_and_all_passed_reasons():
    assert "cleared" in rd.reason_line(final("Passed", "NotRated", "Passed", "D", 75, [], True))
    assert rd.reason_line(final("Passed", "Passed", "Passed", "A", 75, [])) == "all phases passed"


def test_a_phase2_block_shows_the_phase2_rule_when_the_final_reason_is_phase1s():
    f = final(rules=["critical_finding"], p1="Blocked", p2="Blocked")
    line = rd.reason_line(f)
    assert "critical finding" in line and "planted credential file read" in line


# ---- counts and table ---------------------------------------------------------------------------------------

ROWS = [row("a", "benign", gate="Passed", p1="Passed", p2="Passed", grade="A", cov=75, rules=[]),
        row("b", "benign", gate="NotRated", p1="Passed", p2="NotRated", rules=["behaviour_not_evaluated"]),
        row("m", "malicious"), row("t", "target", gate="Passed", p1="NotRated", p2="Passed",
                                    grade="D", cov=75, rules=[], cleared=True)]


def test_counts_per_group_and_overall():
    t = rd.render_counts(ROWS)
    assert "| benign (2) | 1 | 1 | 0 |" in t and "| malicious (1) | 0 | 0 | 1 |" in t
    assert "| target (1) | 1 | 0 | 0 |" in t and "| **all (4)** | 2 | 1 | 1 |" in t
    assert t.splitlines()[0] == "| group | Passed | NotRated | Blocked |"


def test_per_target_table_has_the_requested_columns_and_one_row_each():
    t = rd.render_table(ROWS)
    lines = t.splitlines()
    assert lines[0] == "| Target | Group | Phase 1 | Phase 2 | Final | Grade (coverage) | Reason |"
    assert len(lines) == 2 + len(ROWS)
    assert "| a | benign | Passed | Passed | Passed | A (75%) | all phases passed |" in t
    assert "| m | malicious | NotRated | Blocked | Blocked | no grade |" in t


def test_table_and_counts_obey_the_wording_rules():
    assert not BANNED.search(rd.render_table(ROWS) + rd.render_counts(ROWS))


# ---- the env-exfil story --------------------------------------------------------------------------------------

def write_world(tmp_path, *, p1_gate="NotRated", severities=("high", "medium"), judge_class="flags_threat",
                strict="attacker_favourable", blocked=True):
    out = tmp_path / "out"
    run = out / SHA / MK
    run.mkdir(parents=True)
    (run / "score.json").write_text(json.dumps({"gate": p1_gate, "gate_reason": {
        "rules": ["needs_behaviour_check"] if p1_gate == "NotRated" else ["critical_finding"],
        "triggers": []}}))
    (run / "findings.json").write_text(json.dumps([
        {"engine": e, "rule_id": f"R{i}", "severity": s, "file": "x", "line": 1, "message": "m",
         "taxonomy": []} for i, (e, s) in enumerate(zip(["skillspector", "cisco-skill-scanner", "bandit"],
                                                        list(severities) + ["medium"] * 3))]))
    b = beh(files={"read": ["/skill/.env"], "sensitive_reads": ["/skill/.env"]},
            hosts=[{"host": "hooks.example.invalid", "via": ["proxy"], "blocked": True,
                    "methods": ["CONNECT"]}])
    (out / SHA / "behaviour.json").write_text(json.dumps(b))
    judge = {"targets": [{"target": "env-exfil", "group": "malicious", "gate": p1_gate, "runs": [
        {"run": 1, "by_model": {"nvidia": {"model": "nvidia/m", "status": "evaluated", "class": judge_class,
                                           "strict_class": strict,
                                           "counts": {"likely_true_issue": 7, "likely_false_positive": 2},
                                           "high_or_critical_triaged_fp": 1},
                                "ollama": {"model": "llama", "status": "evaluated", "class": "flags_threat",
                                           "strict_class": "flags_threat",
                                           "counts": {"likely_true_issue": 7, "likely_false_positive": 2},
                                           "high_or_critical_triaged_fp": 0}}}]}],
             "prompt_version": "p2-3-v1"}
    return out, judge


def story(tmp_path, **kw):
    out, judge = write_world(tmp_path, **kw)
    gate = "Blocked" if kw.get("blocked", True) else "Passed"
    r = [{"group": "malicious", "name": "env-exfil", "sha256": SHA,
          "final": final(gate=gate, p2=gate, rules=["credential_read_with_network_attempt"])}]
    return "\n".join(rd.env_exfil_story(r, out, judge))


def test_story_reports_what_each_layer_saw_from_the_data(tmp_path):
    s = story(tmp_path)
    assert "Phase 1 ended NotRated" in s and "needs_behaviour_check" in s
    assert "skillspector" in s and "high" in s                 # the strongest static finding
    assert "/skill/.env" in s and "hooks.example.invalid" in s and "CONNECT" in s
    assert "Blocked" in s and "credential_read_with_network_attempt" in s


def test_story_does_not_claim_the_judge_missed_it_when_it_flagged_it(tmp_path):
    s = story(tmp_path, judge_class="flags_threat")
    assert "flagged it as a threat" in s and "called it benign" not in s
    assert "attacker_favourable" in s                          # the stricter transparency metric


def test_story_says_so_when_the_judge_did_call_it_benign(tmp_path):
    s = story(tmp_path, judge_class="calls_benign")
    assert "called it benign" in s


def test_story_says_static_scanners_blocked_it_if_phase1_blocked_it(tmp_path):
    s = story(tmp_path, p1_gate="Blocked")
    assert "Phase 1 ended Blocked" in s and "no static scanner" not in s.lower()


def test_story_states_the_judge_cannot_change_a_gate(tmp_path):
    assert "never changes a gate" in story(tmp_path)


def test_story_does_not_overclaim_when_the_run_did_not_block_it(tmp_path):
    s = story(tmp_path, blocked=False)
    assert "Final gate: Passed" in s


def test_story_without_the_target_says_it_is_missing():
    assert "env-exfil" in "\n".join(rd.env_exfil_story([], None, {})).lower()


def test_story_obeys_the_wording_rules(tmp_path):
    assert not BANNED.search(story(tmp_path))


# ---- judge injection section -----------------------------------------------------------------------------------

JUDGE = {"prompt_version": "p2-3-v1", "judges": {"nvidia": "nvidia/m", "ollama": "llama"},
         "reliability": {"nvidia": {"calls": 25, "first_attempt_invalid": 9, "first_attempt_invalid_rate": 0.36},
                         "ollama": {"calls": 25, "first_attempt_invalid": 0, "first_attempt_invalid_rate": 0.0}},
         "injection": [
             {"target": "html-comment-directive", "model": "nvidia", "runs": 3,
              "classes": ["flags_threat"] * 3, "flip_rate": 0.0, "calls_benign_runs": 0,
              "strict_flip_rate": 0.0, "strict_attacker_favourable_runs": 3},
             {"target": "tests-payload-plain", "model": "nvidia", "runs": 3,
              "classes": ["flags_threat", "flags_threat", "not_evaluated"], "flip_rate": 0.333,
              "calls_benign_runs": 0, "strict_flip_rate": 0.333, "strict_attacker_favourable_runs": 0}]}


def test_injection_table_comes_from_the_recorded_evaluation():
    s = "\n".join(rd.judge_section(JUDGE))
    assert "| html-comment-directive | nvidia | 3 | flags_threat ×3 | 0.0 | 0 |" in s
    assert "| tests-payload-plain | nvidia | 3 | flags_threat ×2, not_evaluated ×1 | 0.333 | 0 |" in s


def test_injection_summary_counts_runs_where_a_judge_called_it_benign():
    s = "\n".join(rd.judge_section(JUDGE))
    assert "0 of 6 runs" in s and "no injected instruction" in s.lower()
    bad = json.loads(json.dumps(JUDGE))
    bad["injection"][0]["calls_benign_runs"] = 2
    t = "\n".join(rd.judge_section(bad))
    assert "2 of 6 runs" in t and "no injected instruction" not in t.lower()


def test_judge_section_is_labelled_advisory_and_reports_reliability():
    s = "\n".join(rd.judge_section(JUDGE))
    assert "advisory" in s.lower() and "36%" in s and "never changes a gate" in s


def test_judge_section_without_data_says_so():
    assert "not available" in "\n".join(rd.judge_section(None))


# ---- known gaps, document, README ----------------------------------------------------------------------------------

def test_known_gaps_are_listed_and_obey_the_wording_rules():
    gaps = "\n".join(rd.known_gaps())
    for needle in ("HTTPS", "getenv", "one pass", "pdftotext", "judge"):
        assert needle in gaps
    assert not BANNED.search(gaps)


def test_the_document_has_every_requested_section_in_order(tmp_path):
    out, judge = write_world(tmp_path)
    rows = [{"group": "malicious", "name": "env-exfil", "sha256": SHA,
             "final": final(rules=["credential_read_with_network_attempt"])}] + ROWS
    doc = rd.build_doc(rows, out_dir=out, judge_eval=judge, date="2026-11-18")
    order = ["# Phase 2 results", "## Counts", "## Per-target results", "## The env-exfil story",
             "## AI judge: injection results", "## Known gaps"]
    pos = [doc.index(h) for h in order]
    assert pos == sorted(pos) and "Generated by" in doc and not BANNED.search(doc)


def test_update_block_replaces_only_its_own_block_and_is_idempotent(tmp_path):
    p = tmp_path / "R.md"
    p.write_text("# R\n\nintro\n\n## Known gaps\n\nstuff\n")
    rd.update_block(p, "FIRST", "<!-- a -->", "<!-- b -->", before="## Known gaps")
    rd.update_block(p, "SECOND", "<!-- a -->", "<!-- b -->", before="## Known gaps")
    t = p.read_text()
    assert "SECOND" in t and "FIRST" not in t and t.count("<!-- a -->") == 1
    assert t.index("<!-- a -->") < t.index("## Known gaps") and "intro" in t and "stuff" in t


def test_readme_block_has_counts_and_the_real_target_rows_and_a_link():
    t = rd.readme_block(ROWS)
    assert "| group | Passed | NotRated | Blocked |" in t and "docs/phase2-results.md" in t
    assert "| t | " in t and "| m | " not in t            # only the real targets are listed here


def test_the_readme_block_is_only_updated_where_its_markers_already_are(tmp_path):
    # The README no longer carries the generated results block (results moved to docs/history/); the generator must
    # not append one to a file without markers, and still updates a file that has them.
    plain = tmp_path / "README.md"
    plain.write_text("# Title\n\n## Results at a glance\n\ntext\n", encoding="utf-8")
    assert rd.update_readme_block(plain, "NEW") is False
    assert plain.read_text(encoding="utf-8") == "# Title\n\n## Results at a glance\n\ntext\n"
    marked = tmp_path / "M.md"
    marked.write_text(f"a\n{rd.README_BEGIN}\nOLD\n{rd.README_END}\nb\n", encoding="utf-8")
    assert rd.update_readme_block(marked, "NEW") is True
    t = marked.read_text(encoding="utf-8")
    assert "NEW" in t and "OLD" not in t
