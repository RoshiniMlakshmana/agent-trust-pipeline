"""Bandit: progress-bar prefix, unparseable files as partial coverage, and a separate checks row.

Root cause (LaZagne scan, 2026-12-03): Bandit 1.9.4 printed a progress bar ("Working... ━━━ 100% 0:00:01",
tests/golden/bandit/progress-bar-prefix.txt, captured from the real run) on stdout before the JSON on a large
target, so the whole engine became "unparsable JSON output". Fix: run with -q and parse past any non-JSON prefix.
Files Bandit cannot parse (e.g. Python 2) are listed in its own `errors` (tests/golden/bandit/parse-errors.json,
a real run on one Python 2 and one Python 3 file); they are partial coverage, and Bandit is a failed engine only
if it analysed nothing.
"""
import json
from pathlib import Path

from scanners.runner import ToolRun
from scanners.semgrep_bandit import bandit_adapter

from scoring.score import incomplete_engines, load_rubric
from web import summary

GOLDEN = Path(__file__).resolve().parent / "golden" / "bandit"
PREFIX = (GOLDEN / "progress-bar-prefix.txt").read_text(encoding="utf-8")
WITH_FINDINGS = (GOLDEN / "with-findings.json").read_text(encoding="utf-8")
PARSE_ERRORS = (GOLDEN / "parse-errors.json").read_text(encoding="utf-8")
RUBRIC = load_rubric()


def _scan(stdout, seen=None):
    def scan_fn(argv, target_dir, timeout, *, image, network="none", mount="/target", extra_mounts=None):
        if seen is not None:
            seen.append(list(argv))
        if argv[:2] == ["bandit", "--version"]:
            return ToolRun(0, "bandit 1.9.4\n", "")
        return ToolRun(0, stdout, "")
    return scan_fn


def test_bandit_runs_quiet_so_no_progress_bar_is_printed(tmp_path):
    seen = []
    bandit_adapter.run(tmp_path, scan_fn=_scan(WITH_FINDINGS, seen), version_fn=lambda: "1.9.4")
    assert "-q" in seen[0]


def test_a_progress_bar_before_the_json_does_not_fail_the_engine(tmp_path):
    assert PREFIX.startswith("Working...")
    r = bandit_adapter.run(tmp_path, scan_fn=_scan(PREFIX + WITH_FINDINGS), version_fn=lambda: "1.9.4")
    assert r.not_evaluated == [] and len(r.findings) == 4


def test_output_with_no_json_at_all_is_still_not_evaluated(tmp_path):
    r = bandit_adapter.run(tmp_path, scan_fn=_scan(PREFIX), version_fn=lambda: "1.9.4")
    assert r.findings == [] and "unparsable JSON" in r.not_evaluated[0]["reason"]
    assert "check" not in r.not_evaluated[0]          # a whole-engine failure


def test_unparseable_files_are_partial_coverage_not_an_engine_failure(tmp_path):
    r = bandit_adapter.run(tmp_path, scan_fn=_scan(PARSE_ERRORS), version_fn=lambda: "1.9.4")
    assert r.findings and all(f["engine"] == "bandit" for f in r.findings)
    assert r.not_evaluated == [{"engine": "bandit", "check": "parse",
                                "reason": "1 file could not be parsed (partial coverage): old.py"}]
    assert incomplete_engines(r.not_evaluated, []) == []          # not a whole-engine failure -> no incomplete_scan
    assert r.summary["files_scanned"] == {"bandit": 1}            # only the file it analysed


def test_bandit_failed_only_if_it_analysed_nothing(tmp_path):
    raw = json.loads(PARSE_ERRORS)
    raw["results"] = []
    raw["metrics"] = {k: v for k, v in raw["metrics"].items() if k != "/target/ok.py"}
    r = bandit_adapter.run(tmp_path, scan_fn=_scan(json.dumps(raw)), version_fn=lambda: "1.9.4")
    assert r.findings == []
    assert r.not_evaluated == [{"engine": "bandit",
                                "reason": "no file could be analysed: 1 file could not be parsed: old.py"}]
    assert incomplete_engines(r.not_evaluated, []) == ["bandit"]


def test_many_unparseable_files_are_counted_and_the_list_is_shortened(tmp_path):
    raw = json.loads(PARSE_ERRORS)
    raw["errors"] = [{"filename": f"/target/py2/m{i}.py", "reason": "syntax error while parsing AST from file"}
                     for i in range(7)]
    r = bandit_adapter.run(tmp_path, scan_fn=_scan(json.dumps(raw)), version_fn=lambda: "1.9.4")
    reason = r.not_evaluated[0]["reason"]
    assert reason.startswith("7 files could not be parsed (partial coverage): py2/m0.py")
    assert "(+2 more)" in reason and "/target" not in reason


# ---- the checks table: Semgrep and Bandit are separate rows -------------------------------------------------------

def _scan_doc(findings=(), not_evaluated=()):
    files = [{"path": "a.py", "sha256": "0" * 64, "size": 1}]
    return {"sha": "a" * 64, "manifest_key": "no-manifest", "key": "k",
            "score": {"gate": "NotRated", "not_evaluated": list(not_evaluated), "not_applicable": [],
                      "gate_reason": {"rules": [], "triggers": []}},
            "intake": {"files": files, "rejected_files": []}, "findings": list(findings), "meta": {},
            "judge": None, "phase2": None, "roles": {}, "source_name": "demo", "scanned_at": "x",
            "versions": {}, "grype_db": {}, "semgrep_ruleset": "x"}


def _row(rows, key):
    return next(r for r in rows if r["key"] == key)


def test_semgrep_and_bandit_have_their_own_rows():
    rows = summary.checks(_scan_doc(), RUBRIC)
    keys = [r["key"] for r in rows]
    assert "semgrep" in keys and "bandit" in keys and "code" not in keys
    assert _row(rows, "semgrep")["tool"] == "Semgrep" and _row(rows, "bandit")["tool"] == "Bandit"


def test_a_bandit_failure_does_not_hide_semgrep_findings():
    f = {"engine": "semgrep", "rule_id": "r", "file": "a.py", "line": 3, "severity": "high", "message": "m",
         "taxonomy": []}
    ne = [{"engine": "bandit", "reason": "unparsable JSON output: Expecting value"}]
    rows = summary.checks(_scan_doc([f], ne), RUBRIC)
    assert _row(rows, "semgrep")["risk"] == "yes" and _row(rows, "semgrep")["where"] == "a.py:3"
    assert _row(rows, "bandit")["risk"] == "notchecked"


def test_a_semgrep_failure_does_not_hide_bandit_findings():
    f = {"engine": "bandit", "rule_id": "B602", "file": "a.py", "line": 2, "severity": "high", "message": "m",
         "taxonomy": []}
    ne = [{"engine": "semgrep", "reason": "scan not completed: timeout"}]
    rows = summary.checks(_scan_doc([f], ne), RUBRIC)
    assert _row(rows, "bandit")["risk"] == "yes" and _row(rows, "semgrep")["risk"] == "notchecked"


def test_the_bandit_row_says_how_many_files_could_not_be_parsed():
    ne = [{"engine": "bandit", "check": "parse", "reason": "3 files could not be parsed (partial coverage): a.py"}]
    r = _row(summary.checks(_scan_doc((), ne), RUBRIC), "bandit")
    assert r["risk"] == "no" and "3 files could not be parsed" in r["meaning"]
