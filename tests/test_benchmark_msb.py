"""scripts/benchmark_msb.py: an incomplete scan is never counted as a pass (CLAUDE.md rule 4).

A record keeps the whole-engine not_evaluated entries from score.json (not the offline SkillSpector
dependency check, not engines that do not apply to the target). classify() puts any record that has
one into "incomplete", even if its gate says Passed, so a scanner outage can never show up as a miss
or a clean result in the benchmark numbers.
"""
import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("benchmark_msb", REPO / "scripts" / "benchmark_msb.py")
msb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(msb)

META = {"id": "X1", "label": 1, "source": "SRC1", "redacted": False}


def _write(d: Path, gate="Passed", not_evaluated=(), files=("SKILL.md",)):
    d.mkdir(parents=True)
    (d / "score.json").write_text(json.dumps({
        "gate": gate, "gate_reason": {"rules": [], "triggers": []}, "composite_grade": "A",
        "not_evaluated": list(not_evaluated)}), encoding="utf-8")
    (d / "findings.json").write_text("[]", encoding="utf-8")
    (d / "intake.json").write_text(json.dumps({
        "files": [{"path": p, "sha256": "0" * 64, "size_bytes": 1} for p in files], "rejected_files": []}),
        encoding="utf-8")
    return d


def test_record_keeps_whole_engine_failures(tmp_path):
    d = _write(tmp_path / "a", not_evaluated=[
        {"engine": "aguara", "reason": "scan not completed: timeout"},
        {"engine": "skillspector", "reason": "offline", "check": "dependency_check"}])
    rec = msb.record_from_dir(d, dict(META))
    assert rec["incomplete"] == ["aguara"]


def test_dependency_check_and_inapplicable_engines_are_not_incomplete(tmp_path):
    d = _write(tmp_path / "b", not_evaluated=[
        {"engine": "skillspector", "reason": "offline", "check": "dependency_check"},
        {"engine": "syft", "reason": "no manifest"}])        # SKILL.md only: dependency engines do not apply
    rec = msb.record_from_dir(d, dict(META))
    assert rec["incomplete"] == []
    assert msb.classify(rec) == "passed"


def test_passed_with_incomplete_engine_is_never_passed():
    rec = {**META, "gate": "Passed", "rules": [], "incomplete": ["gitleaks"]}
    assert msb.classify(rec) == "incomplete"


def test_old_records_without_the_field_still_classify():
    assert msb.classify({**META, "gate": "Passed", "rules": []}) == "passed"
    assert msb.classify({**META, "gate": "Blocked", "rules": ["x"]}) == "blocked"
    assert msb.classify({**META, "error": "timeout"}) == "error"


def test_blocked_still_wins_over_incomplete():
    assert msb.classify({**META, "gate": "Blocked", "rules": ["x"], "incomplete": ["aguara"]}) == "blocked"


def test_the_v18_needs_review_rules_count_as_needs_review_not_incomplete():
    for rule in ("single_engine_critical_needs_review", "corroborated_high_needs_review"):
        assert msb.classify({**META, "gate": "NotRated", "rules": [rule], "incomplete": []}) == "review"
    assert msb.classify({**META, "gate": "NotRated", "rules": ["incomplete_scan"], "incomplete": []}) == "incomplete"
