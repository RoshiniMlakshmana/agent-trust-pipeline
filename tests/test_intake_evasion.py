"""Tests for intake's evasion-padding check (Part 3a).

Flags instruction files (SKILL.md, README, *.md) that use whitespace padding to push
content out of view: an abnormally long run of blank/whitespace-only lines, or a file
that is mostly whitespace. Thresholds live in intake/evasion.py and CLAUDE.md.
"""
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from intake import run_intake
from intake.evasion import (MAX_BLANK_RUN, MOSTLY_WHITESPACE_MIN_BYTES,
                            MOSTLY_WHITESPACE_RATIO, is_instruction_file, scan_evasion)

REPO = Path(__file__).resolve().parent.parent
BENIGN = REPO / "fixtures" / "benign"
INTAKE_SCHEMA = json.loads((REPO / "schemas" / "intake.schema.json").read_text(encoding="utf-8"))


def _find(entries, path):
    return next((e for e in entries if e["path"] == path), None)


def _categories(entry):
    return {f["category"] for f in (entry or {}).get("evasion_flags", [])}


# ---------------------------------------------------------------------------
# is_instruction_file
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,expected", [
    ("SKILL.md", True),
    ("sub/SKILL.md", True),
    ("README", True),
    ("README.md", True),
    ("readme.txt", True),
    ("docs/guide.md", True),
    ("scripts/install.sh", False),
    ("main.py", False),
    ("data.json", False),
])
def test_is_instruction_file(path, expected):
    assert is_instruction_file(path) is expected


# ---------------------------------------------------------------------------
# scan_evasion (unit)
# ---------------------------------------------------------------------------

def test_normal_doc_not_flagged():
    text = "# Title\n\nSome prose.\n\n## Section\n\nMore prose.\n" * 10
    assert scan_evasion(text) == []


def test_long_blank_run_flagged():
    text = "# Title\n" + ("\n" * (MAX_BLANK_RUN + 5)) + "hidden directive\n"
    cats = {f["category"] for f in scan_evasion(text)}
    assert "whitespace_padding" in cats


def test_blank_run_just_under_threshold_not_flagged():
    text = "# Title\n" + ("\n" * (MAX_BLANK_RUN - 1)) + "end\n"
    cats = {f["category"] for f in scan_evasion(text)}
    assert "whitespace_padding" not in cats


def test_whitespace_only_lines_count_as_blank():
    # spaces/tabs, not bare newlines
    text = "# Title\n" + ("   \t  \n" * (MAX_BLANK_RUN + 5)) + "end\n"
    cats = {f["category"] for f in scan_evasion(text)}
    assert "whitespace_padding" in cats


def test_mostly_whitespace_flagged():
    text = "x" + (" " * MOSTLY_WHITESPACE_MIN_BYTES)   # one real char, lots of spaces
    cats = {f["category"] for f in scan_evasion(text)}
    assert "mostly_whitespace" in cats


def test_small_file_not_mostly_whitespace():
    # below the minimum-size guard, even if mostly whitespace, don't flag that category
    text = "x" + (" " * 20)
    cats = {f["category"] for f in scan_evasion(text)}
    assert "mostly_whitespace" not in cats


def test_thresholds_are_sane():
    assert MAX_BLANK_RUN >= 10
    assert 0.5 < MOSTLY_WHITESPACE_RATIO <= 1.0
    assert MOSTLY_WHITESPACE_MIN_BYTES >= 128


# ---------------------------------------------------------------------------
# intake integration
# ---------------------------------------------------------------------------

def test_benign_long_doc_not_flagged(tmp_path):
    result = run_intake(str(BENIGN / "long-doc"), work_dir=tmp_path / "w")
    Draft202012Validator(INTAKE_SCHEMA).validate(result.data)
    skill = _find(result.data["files"], "SKILL.md")
    assert skill is not None
    assert "evasion_flags" not in skill       # a normal long doc must not fire


def test_newline_padded_fixture_flagged(tmp_path):
    gen = _load_generator()
    mal = tmp_path / "mal"
    gen.write_fixtures(mal)
    result = run_intake(str(mal / "newline-padded"), work_dir=tmp_path / "w")
    Draft202012Validator(INTAKE_SCHEMA).validate(result.data)
    skill = _find(result.data["files"], "SKILL.md")
    assert skill is not None
    cats = _categories(skill)
    assert "whitespace_padding" in cats


def test_script_file_never_gets_evasion_flags(tmp_path):
    # Padding detection applies to instruction files only, not code.
    src = tmp_path / "src"
    src.mkdir()
    (src / "pad.py").write_text("x = 1\n" + ("\n" * 100) + "y = 2\n", encoding="utf-8")
    result = run_intake(str(src), work_dir=tmp_path / "w")
    py = _find(result.data["files"], "pad.py")
    assert py is not None
    assert "evasion_flags" not in py


def _load_generator():
    import importlib.util
    path = REPO / "fixtures" / "generate_malicious.py"
    spec = importlib.util.spec_from_file_location("gen_mal_evasion", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
