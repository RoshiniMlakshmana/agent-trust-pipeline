"""v1.6: an incomplete scan is never a pass (CLAUDE.md rule 4).

If any engine that APPLIES to the target failed as a whole engine (scan error, timeout,
version-probe failure, staging failure), the gate is NotRated "incomplete scan: <engines>"
with no grade. Not triggered by:
  - engines that are not applicable (Cisco without a SKILL.md; osv-scanner/syft/grype
    without a dependency manifest or lockfile) -- decided in scoring from intake;
  - partial checks inside a scan that ran (entries with `check`, e.g. SkillSpector's
    offline dependency_check) or per-file entries (`file`).
A Blocked result from findings still wins.
"""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from scoring import load_rubric, score_submission
from tests.test_scoring import file_entry, finding, intake

REPO = Path(__file__).resolve().parent.parent
SCORE_SCHEMA = json.loads((REPO / "schemas" / "score.schema.json").read_text(encoding="utf-8"))
ALL = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara", "cisco-skill-scanner",
       "osv-scanner", "syft", "grype"]
CORE = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara"]


def _v(doc):
    Draft202012Validator(SCORE_SCHEMA).validate(doc)


def ne(engine, reason="scan not completed: timeout after 300.0s", **kw):
    return {"engine": engine, "reason": reason, **kw}


def skill_and_deps():
    """A target every engine applies to: a SKILL.md and a dependency manifest."""
    return intake(files=[file_entry("SKILL.md"), file_entry("requirements.txt"),
                         file_entry("scripts/run.py")])


def mcp_server():
    """An MCP server with a manifest but no SKILL.md (Cisco not applicable)."""
    return intake(files=[file_entry("README.md"), file_entry("pyproject.toml"),
                         file_entry("src/server.py")])


def plain_skillless():
    """No SKILL.md and no manifest: Cisco + all dependency engines not applicable."""
    return intake(files=[file_entry("README.md"), file_entry("main.py")])


def _incomplete_trigger(d):
    return [t for t in d["gate_reason"]["triggers"] if t.startswith("incomplete scan: ")]


# --- required cases ---------------------------------------------------------

def test_no_engine_ran_is_notrated():
    nes = [ne(e, "target staging timeout: timeout after 120.0s") for e in ALL]
    d = score_submission([], skill_and_deps(), not_evaluated=nes)
    assert d["gate"] == "NotRated"
    assert d["composite_grade"] is None
    assert "incomplete_scan" in d["gate_reason"]["rules"]
    assert _incomplete_trigger(d) == ["incomplete scan: " + ", ".join(ALL)]
    assert all(v == "NotRated" for v in d["subscores"].values())
    _v(d)


def test_one_core_engine_timed_out_is_notrated():
    d = score_submission([], mcp_server(), not_evaluated=[ne("gitleaks")])
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["incomplete_scan"]
    assert _incomplete_trigger(d) == ["incomplete scan: gitleaks"]
    _v(d)


def test_cisco_not_applicable_has_no_effect():
    nes = [ne("cisco-skill-scanner", "no JSON output (exit 1): No skills found to scan.")]
    d = score_submission([], mcp_server(), not_evaluated=nes)
    assert d["gate"] == "Passed"
    assert d["composite_grade"] is not None
    assert "cisco-skill-scanner" in d["not_applicable"]
    _v(d)


# --- more cases --------------------------------------------------------------

def test_version_probe_failure_is_notrated():
    d = score_submission([], mcp_server(),
                         not_evaluated=[ne("aguara", "version probe timeout: timeout after 300.0s")])
    assert d["gate"] == "NotRated"
    assert _incomplete_trigger(d) == ["incomplete scan: aguara"]


def test_cisco_failure_counts_when_a_skill_md_is_present():
    nes = [ne("cisco-skill-scanner", "could not run scanner: docker failed")]
    d = score_submission([], skill_and_deps(), not_evaluated=nes)
    assert d["gate"] == "NotRated"
    assert _incomplete_trigger(d) == ["incomplete scan: cisco-skill-scanner"]
    assert "cisco-skill-scanner" not in d["not_applicable"]


def test_skill_md_in_subdirectory_makes_cisco_applicable():
    t = intake(files=[file_entry("docx/SKILL.md"), file_entry("docx/scripts/a.py")])
    d = score_submission([], t, not_evaluated=[ne("cisco-skill-scanner")])
    assert d["gate"] == "NotRated"


def test_dependency_engines_not_applicable_without_manifest():
    nes = [ne("osv-scanner", "no JSON output (exit 128): no package sources found"),
           ne("syft"), ne("grype")]
    d = score_submission([], plain_skillless(), not_evaluated=nes)
    assert d["gate"] == "Passed"
    assert {"osv-scanner", "syft", "grype", "cisco-skill-scanner"} <= set(d["not_applicable"])


def test_dependency_engine_failure_counts_with_a_lockfile():
    t = intake(files=[file_entry("src/index.ts"), file_entry("package-lock.json")])
    d = score_submission([], t, not_evaluated=[ne("osv-scanner")])
    assert d["gate"] == "NotRated"
    assert _incomplete_trigger(d) == ["incomplete scan: osv-scanner"]


def test_staging_failure_on_skillless_target_lists_only_applicable_engines():
    nes = [ne(e, "target staging timeout: timeout after 120.0s") for e in ALL]
    d = score_submission([], plain_skillless(), not_evaluated=nes)
    assert d["gate"] == "NotRated"
    assert _incomplete_trigger(d) == ["incomplete scan: " + ", ".join(CORE)]


def test_partial_check_does_not_trigger():
    nes = [ne("skillspector", "offline (--network none): OSV lookup not performed",
              check="dependency_check")]
    d = score_submission([], skill_and_deps(), not_evaluated=nes)
    assert d["gate"] == "Passed"


def test_per_file_entry_does_not_trigger():
    nes = [ne("semgrep", "could not parse file", file="src/weird.py")]
    d = score_submission([], skill_and_deps(), not_evaluated=nes)
    assert d["gate"] == "Passed"


def test_blocked_wins_over_incomplete():
    d = score_submission([finding("aguara", "scripts/run.py", "critical"), finding("semgrep", "scripts/run.py", "high")], skill_and_deps(),
                         not_evaluated=[ne("gitleaks")])
    assert d["gate"] == "Blocked"
    assert "incomplete_scan" not in d["gate_reason"]["rules"]
    _v(d)


def test_incomplete_adds_to_other_notrated_rules():
    fs = [finding("aguara", "README.md", "critical", rule_id="SUPPLY_018",
                  taxonomy=["supply-chain"], message="spawn or exec")]
    d = score_submission(fs, mcp_server(), not_evaluated=[ne("bandit")])
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["rules"] == ["human_doc_critical_needs_review", "incomplete_scan"]
    assert _incomplete_trigger(d) == ["incomplete scan: bandit"]


def test_not_applicable_always_recorded_and_sorted():
    d = score_submission([], plain_skillless())
    assert d["not_applicable"] == sorted(d["not_applicable"])
    assert d["not_applicable"] == ["cisco-skill-scanner", "grype", "osv-scanner", "syft"]
    d2 = score_submission([], skill_and_deps())
    assert d2["not_applicable"] == []
    _v(d)
    _v(d2)


def test_rubric_v16_lists_applicability():
    r = load_rubric()
    assert r["rubric_version"] in ("v1.6", "v1.7", "v1.8", "v1.9", "v1.10", "v1.11", "v1.12")   # applicability added in v1.6
    app = r["applicability"]
    assert app["skill_engines"] == ["cisco-skill-scanner"]
    assert set(app["dependency_engines"]) == {"osv-scanner", "syft", "grype"}
    assert "requirements*.txt" in app["dependency_manifest_globs"]
