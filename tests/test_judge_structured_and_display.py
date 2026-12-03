"""Display + judge-output fixes (no rule, gate or verdict change):
1) one consolidated, structured judge summary; 2) whole-word banned-word filter; 3) the malware row names the signatures;
4) the verdict box lists ALL reasons."""
import json

from judge.judge import mask_wording, run_judges
from report.report import judge_section_md, judge_view
from web import scanpage, summary
from tests.test_ui_summary import intake as ui_intake, scan, score
from tests.test_judge_fixes import _findings, _intake, _tree
from judge.judge import CHUNK_SIZE


# ---- 2) banned words: whole words only --------------------------------------------------------------------------------

def test_security_secured_and_similar_words_are_left_alone():
    t = "Improves security; the host was secured. This is unsafe, approve it safely."
    assert mask_wording(t) == t
    assert "[wording removed]" not in mask_wording("Security review of security_boot.py and approvals.md")


def test_underscore_and_hyphen_count_as_word_boundaries():
    assert mask_wording("safe_write approved-tool") == "[wording removed]_write [wording removed]-tool"


def test_the_whole_banned_words_are_still_masked():
    for w in ("safe", "Secure", "APPROVED"):
        assert mask_wording(f"this is {w} to use") == "this is [wording removed] to use"


# ---- 1) one consolidated structured summary ----------------------------------------------------------------------------

class FakeJudge:
    provider, model = "nemotron", "m"
    config = {"role": "primary"}

    def __init__(self, reply=None, reason=None):
        self.reply, self.reason, self.completes = reply, reason, []

    def judge(self, *, files_hash, manifest_key, messages, prompt_version, part=None, **kw):
        return {"provider": self.provider, "model": self.model, "status": "evaluated", "prompt_version": prompt_version,
                "prompt_sha256": "p", "attempts": 1, "invalid_attempts": 0, "cached": False, "timestamp": "t",
                "verdict": {"finding_assessments": [], "manifest_mismatches": [], "summary": f"The submission is thing {part}.",
                            "missed_issues": [{"file": f"f{part}.py", "line": 3, "severity": "high", "description": f"odd {part}"}]}}

    def complete(self, messages):
        self.completes.append(messages)
        return self.reply, self.reason


GOOD = json.dumps({"what_it_is": "A small tool that formats dates. It runs locally.",
                   "main_risks": [f"risk {i}" for i in range(8)],
                   "likely_false_alarms": [f"fa {i}" for i in range(6)],
                   "reviewer_checks": [f"check {i}" for i in range(6)]})


def _run(j, tmp_path, n=2 * CHUNK_SIZE + 5):
    return run_judges([j], intake=_intake(["a.py"]), findings=_findings(n), root=_tree(tmp_path), manifest_key="no-manifest")


def test_one_consolidation_call_gives_one_structured_summary_with_the_limits(tmp_path):
    j = FakeJudge(GOOD)
    st = _run(j, tmp_path)["judges"][0]["verdict"]["structured"]
    assert len(j.completes) == 1                                           # ONE final call, not one per chunk
    assert st["what_it_is"].startswith("A small tool")
    assert len(st["main_risks"]) == 5 and len(st["likely_false_alarms"]) == 3 and len(st["reviewer_checks"]) == 3
    assert st["source"] == "model"
    body = json.dumps(j.completes[0])
    assert "The submission is thing 1/3" in body and "untrusted" in body.lower()        # chunk summaries go in as data


def test_consolidation_failure_falls_back_to_a_short_structured_summary_never_a_crash(tmp_path):
    for j in (FakeJudge("not json at all"), FakeJudge(None, "no key"), FakeJudge(json.dumps({"main_risks": ["x"]}))):
        st = _run(j, tmp_path)["judges"][0]["verdict"]["structured"]
        assert st["source"] == "fallback" and st["what_it_is"]
        assert st["what_it_is"].count("The submission is") == 1                  # not three repeated paragraphs
        assert len(st["main_risks"]) <= 5


def test_the_consolidation_never_touches_findings_or_gate_inputs(tmp_path):
    d = _run(FakeJudge(GOOD), tmp_path)
    assert d["advisory"] is True and "gate" not in d


def _doc_with(st, missed=()):
    rec = {"provider": "nemotron", "model": "m", "status": "evaluated", "role": "primary", "timestamp": "t", "prompt_sha256": "p",
           "verdict": {"summary": "The submission is X. The submission is Y.", "structured": st, "finding_assessments": [],
                       "manifest_mismatches": [], "missed_issues": list(missed)}}
    return {"judges": [rec], "findings_shown": [], "hypotheses": [], "claims_dropped": []}


ST = {"what_it_is": "A date tool.", "main_risks": ["Reads .env in a.py"], "likely_false_alarms": ["Test file noise"],
      "reviewer_checks": ["Open a.py"], "source": "model"}


def test_view_report_and_page_show_the_four_sections_and_not_the_repeated_paragraphs():
    d = _doc_with(ST, [{"file": "a.py", "line": 1, "severity": "high", "description": "d"}])
    v = judge_view(d)["judges"][0]
    assert v["structured"]["what_it_is"] == "A date tool." and v["summary"] == ""
    md = chr(10).join(judge_section_md(d))
    for label in ("What it is", "Main risks", "Likely false alarms", "What a reviewer should check"):
        assert label in md
    assert "The submission is" not in md
    html = scanpage.judge_card_html(summary.judge_notes(scan(judge=d)), None)
    for label in ("What it is", "Main risks", "Likely false alarms", "What a reviewer should check", "Advisory only"):
        assert label in html
    assert "The submission is" not in html


def test_show_n_more_stays_for_per_file_notes():
    missed = [{"file": f"f{i}.py", "line": 1, "severity": "high", "description": "d"} for i in range(6)]
    html = scanpage.judge_card_html(summary.judge_notes(scan(judge=_doc_with(ST, missed))), None)
    assert "Show 3 more" in html


# ---- 3) the malware row names the signatures ---------------------------------------------------------------------------

def _av(engine, rule, file, sev):
    return {"engine": engine, "engine_version": "1", "rule_id": rule, "file": file, "line": None, "severity": sev,
            "message": "m", "taxonomy": []}


def _row(findings, rules=()):
    from scoring import load_rubric
    s = scan(sc=score("NotRated", rules=list(rules)), fnd=findings)
    return next(r for r in summary.checks(s, load_rubric()) if r["key"] == "malware")


def test_malware_row_names_the_rule_and_says_documentation_only_needs_review():
    r = _row([_av("yara", "HKTL_Mimikatz_Gen", "README.md", "medium")])
    assert r["risk"] == "yes"
    assert "HKTL_Mimikatz_Gen" in r["meaning"] and "README.md" in r["meaning"]
    assert "documentation only" in r["meaning"] and "needs review" in r["meaning"]
    assert "known-tool pattern" not in r["meaning"] and "Matches a known malicious pattern" not in r["meaning"]


def test_malware_row_names_a_blocking_clamav_signature():
    r = _row([_av("clamav", "Win.Tool.Mimikatz-9862700-0", "x64/mimikatz.exe", "critical")])
    assert "Win.Tool.Mimikatz-9862700-0" in r["meaning"] and "x64/mimikatz.exe" in r["meaning"]
    assert "documentation only" not in r["meaning"]


# ---- 4) the verdict box lists all reasons ------------------------------------------------------------------------------

def test_the_verdict_lists_every_reason_not_just_the_first():
    sc = score("NotRated", rules=["insufficient_code_coverage", "corroborated_high_needs_review", "malware_signature_needs_review"],
               triggers=["high from 3 engines on README.md: aguara,skillspector,cisco-skill-scanner -- needs review"])
    v = summary.verdict(scan(sc=sc))
    assert len(v["reasons"]) == 3
    assert "could not be analysed" in v["reasons"][0] and "README.md" in v["reasons"][1]
    html = scanpage.verdict_html(v)
    assert all(r.split(" (")[0][:30] in html for r in v["reasons"])


def test_one_reason_still_one_sentence():
    v = summary.verdict(scan(sc=score("Blocked", rules=["critical_finding"])))
    assert v["reasons"] == [v["sentence"]]
