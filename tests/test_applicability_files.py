"""v1.7: an engine with no files it can scan is "not applicable" (decided in scoring).

  - bandit: no Python files (.py) in the target;
  - semgrep: no files in a language the vendored rules cover (Python, JavaScript/
    TypeScript, shell -- scanners/semgrep/rules/);
  - gitleaks: no text files at all (intake accepted nothing).
A not-applicable engine never triggers "incomplete scan" (neither by failing nor by
reporting 0 scanned files) and is not named in the "No blocking issues" footer.
"""
import json
import re
import shutil
from pathlib import Path

import pytest
import yaml

import run as pipeline
from report.report import footer_engines, passed_footer
from scoring import load_rubric, score_submission
from tests.test_pipeline_e2e import CACHE, REPO, _scan_fn_for
from tests.test_scoring import file_entry, intake

RUBRIC = load_rubric()


def target(*paths):
    return intake(files=[file_entry(p) for p in paths])


def ts_only():
    """A TypeScript-only MCP server: no Python, no SKILL.md."""
    return target("README.md", "package.json", "package-lock.json", "src/index.ts",
                  "src/tools.ts", "tsconfig.json")


def na(d):
    return d["not_applicable"]


# --- which engines are applicable -------------------------------------------

def test_typescript_only_target_bandit_not_applicable():
    d = score_submission([], ts_only())
    assert "bandit" in na(d)
    assert "semgrep" not in na(d)          # its rules cover TypeScript
    assert "gitleaks" not in na(d)
    assert "cisco-skill-scanner" in na(d)  # no SKILL.md (v1.6)
    assert "osv-scanner" not in na(d)      # package-lock.json is a manifest


def test_python_target_bandit_and_semgrep_applicable():
    d = score_submission([], target("SKILL.md", "scripts/run.py"))
    assert "bandit" not in na(d) and "semgrep" not in na(d)


@pytest.mark.parametrize("path", ["install.sh", "x.bash", "a.js", "b.mjs", "c.cjs", "d.jsx",
                                  "e.ts", "f.tsx", "g.mts", "h.cts", "i.py"])
def test_semgrep_applicable_for_each_covered_language(path):
    assert "semgrep" not in na(score_submission([], target("README.md", path)))


def test_markdown_only_target_semgrep_and_bandit_not_applicable():
    d = score_submission([], target("SKILL.md", "README.md", "notes.txt"))
    assert {"bandit", "semgrep"} <= set(na(d))
    assert "gitleaks" not in na(d)          # there are text files


def test_no_text_files_gitleaks_not_applicable():
    t = intake(files=[], rejected=[{"path": "tool.pyc", "sha256": "a" * 64,
                                    "reason": "compiled Python bytecode (.pyc)"}])
    d = score_submission([], t)
    assert {"gitleaks", "bandit", "semgrep"} <= set(na(d))


def test_extension_match_is_case_insensitive():
    assert "bandit" not in na(score_submission([], target("Tool.PY")))


# --- incomplete scan is not triggered by a not-applicable engine -------------

def test_bandit_failure_on_typescript_target_is_not_incomplete():
    ne = [{"engine": "bandit", "reason": "scan not completed: timeout after 300.0s"}]
    d = score_submission([], ts_only(), not_evaluated=ne)
    assert d["gate"] == "Passed"


def test_bandit_failure_on_python_target_is_incomplete():
    ne = [{"engine": "bandit", "reason": "scan not completed: timeout after 300.0s"}]
    d = score_submission([], target("scripts/run.py"), not_evaluated=ne)
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["triggers"] == ["incomplete scan: bandit"]


def test_zero_files_from_not_applicable_engines_is_ignored():
    # TS-only: bandit reports 0 (nothing for it) but semgrep/aguara scanned files.
    d = score_submission([], ts_only(),
                         summaries={"files_scanned": {"bandit": 0, "semgrep": 2, "aguara": 5}})
    assert d["gate"] == "Passed"


def test_zero_files_rule_uses_applicable_engines_only():
    # Markdown-only: semgrep and bandit are not applicable; aguara applies and saw 0 files.
    md = target("SKILL.md", "README.md")
    d = score_submission([], md, summaries={"files_scanned": {"bandit": 0, "semgrep": 0, "aguara": 0}})
    assert d["gate"] == "NotRated"
    assert d["gate_reason"]["triggers"] == ["incomplete scan: engines scanned 0 files (aguara)"]
    ok = score_submission([], md, summaries={"files_scanned": {"bandit": 0, "semgrep": 0, "aguara": 2}})
    assert ok["gate"] == "Passed"


# --- footer --------------------------------------------------------------------

def test_footer_omits_not_applicable_bandit_on_typescript_target():
    d = score_submission([], ts_only())
    f = passed_footer(d, "h", "D")
    assert "bandit" not in f and "semgrep" in f and "gitleaks" in f
    assert footer_engines(d) == ["gitleaks", "semgrep", "skillspector", "aguara",
                                 "osv-scanner", "syft", "grype", "clamav", "yara"]


def test_pipeline_typescript_only_target(tmp_path):
    """End to end: a TS-only folder (real intake/adapters/scoring/report, cached outputs)."""
    src = tmp_path / "ts-server"
    (src / "src").mkdir(parents=True)
    (src / "src" / "index.ts").write_text("export const x: number = 1;\n", encoding="utf-8")
    (src / "README.md").write_text("# ts server\n", encoding="utf-8")
    (src / "package.json").write_text('{"name": "ts-server", "version": "1.0.0"}\n', encoding="utf-8")
    out_dir, score, report_md = pipeline.run_pipeline(
        str(src), out_root=str(tmp_path / "out"), scan_fn=_scan_fn_for(CACHE["benign.greeter"]),
        scanned_at="2026-11-17 00:00 UTC", source_name="ts-server")
    assert "bandit" in score["not_applicable"]
    assert score["gate"] == "Passed"
    footer = report_md.split("No blocking issues found by tools ", 1)[1].split(" on hash", 1)[0]
    assert "bandit" not in footer.split(", ")
    assert "- **bandit**: not applicable — no Python files (.py) in the target" in report_md


# --- rubric ------------------------------------------------------------------

def test_rubric_v17_file_applicability():
    assert RUBRIC["rubric_version"] == "v1.10"
    app = RUBRIC["applicability"]
    assert app["bandit_extensions"] == [".py"]
    assert app["gitleaks"] == "any_text_file"


def test_semgrep_extensions_cover_every_language_in_the_vendored_rules():
    """If a rules file adds a language, the rubric must say which files it scans."""
    exts = set(RUBRIC["applicability"]["semgrep_extensions"])
    lang_exts = {"python": {".py"}, "javascript": {".js"}, "typescript": {".ts"}}
    for f in sorted((REPO / "scanners" / "semgrep" / "rules").glob("*.yaml")):
        for rule in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("rules", []):
            for lang in rule.get("languages", []):
                if lang == "generic":
                    includes = (rule.get("paths") or {}).get("include") or []
                    assert includes, f"{rule['id']}: a generic rule must restrict paths"
                    for pat in includes:
                        assert re.fullmatch(r"\*\.[a-z]+", pat), pat
                        assert pat[1:] in exts, f"{rule['id']}: {pat} not in semgrep_extensions"
                else:
                    assert lang in lang_exts, f"{rule['id']}: unmapped language {lang}"
                    assert lang_exts[lang] <= exts, f"{rule['id']}: {lang} files not listed"
