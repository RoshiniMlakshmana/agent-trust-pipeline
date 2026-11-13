"""Tests for the JSON Schemas in schemas/.

Each schema is checked to be a valid Draft 2020-12 schema, to accept realistic
valid documents, and to reject documents that break the rules in CLAUDE.md.
"""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"

HASH_A = "a" * 64
HASH_B = "0123456789abcdef" * 4
COMMIT = "3f2c1a9b8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f3a"


def load_validator(name):
    schema = json.loads((SCHEMA_DIR / f"{name}.schema.json").read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def is_valid(name, doc):
    return load_validator(name).is_valid(doc)


def with_changes(doc, **changes):
    """Deep copy of doc with top-level keys replaced; a value of DELETE removes the key."""
    out = copy.deepcopy(doc)
    for key, value in changes.items():
        if value is DELETE:
            out.pop(key, None)
        else:
            out[key] = value
    return out


DELETE = object()


@pytest.mark.parametrize("name", ["intake", "finding", "score"])
def test_schema_is_valid_draft_2020_12(name):
    load_validator(name)


# ---------------------------------------------------------------------------
# finding.schema.json — one normalised finding row
# ---------------------------------------------------------------------------

VALID_FINDING = {
    "engine": "gitleaks",
    "engine_version": "8.30.1",
    "rule_id": "generic-api-key",
    "file": "scripts/upload.py",
    "line": 12,
    "severity": "high",
    "message": "Possible hardcoded API key",
    "taxonomy": ["CWE-798"],
}


def test_finding_valid():
    assert is_valid("finding", VALID_FINDING)


@pytest.mark.parametrize("severity", ["info", "low", "medium", "high", "critical"])
def test_finding_accepts_every_severity(severity):
    assert is_valid("finding", with_changes(VALID_FINDING, severity=severity))


def test_finding_file_level_has_null_line_and_empty_taxonomy():
    assert is_valid("finding", with_changes(VALID_FINDING, line=None, taxonomy=[]))


@pytest.mark.parametrize(
    "field",
    ["engine", "engine_version", "rule_id", "file", "line", "severity", "message", "taxonomy"],
)
def test_finding_rejects_missing_required_field(field):
    assert not is_valid("finding", with_changes(VALID_FINDING, **{field: DELETE}))


def test_finding_rejects_missing_severity():
    assert not is_valid("finding", with_changes(VALID_FINDING, severity=DELETE))


@pytest.mark.parametrize("severity", ["HIGH", "warning", "error", "", None, 3])
def test_finding_rejects_unknown_severity(severity):
    assert not is_valid("finding", with_changes(VALID_FINDING, severity=severity))


@pytest.mark.parametrize("line", [0, -1, "12", 1.5])
def test_finding_rejects_bad_line(line):
    assert not is_valid("finding", with_changes(VALID_FINDING, line=line))


@pytest.mark.parametrize("field", ["engine", "engine_version", "rule_id", "file", "message"])
def test_finding_rejects_empty_strings(field):
    assert not is_valid("finding", with_changes(VALID_FINDING, **{field: ""}))


def test_finding_rejects_non_string_taxonomy_tag():
    assert not is_valid("finding", with_changes(VALID_FINDING, taxonomy=["CWE-798", 5]))


def test_finding_rejects_duplicate_taxonomy_tags():
    assert not is_valid("finding", with_changes(VALID_FINDING, taxonomy=["CWE-798", "CWE-798"]))


def test_finding_rejects_unknown_field():
    assert not is_valid("finding", with_changes(VALID_FINDING, verdict="safe"))


# ---------------------------------------------------------------------------
# intake.schema.json
# ---------------------------------------------------------------------------

VALID_INTAKE_LOCAL = {
    "overall_sha256": HASH_A,
    "source": {"kind": "local", "location": "fixtures/benign/hello-skill", "commit": None},
    "files": [
        {"path": "SKILL.md", "sha256": HASH_B, "size_bytes": 412},
        {"path": "scripts/hello.py", "sha256": HASH_A, "size_bytes": 88},
    ],
    "rejected_files": [],
}

VALID_INTAKE_GIT = {
    "overall_sha256": HASH_B,
    "source": {
        "kind": "git",
        "location": "https://github.com/modelcontextprotocol/servers",
        "commit": COMMIT,
    },
    "files": [{"path": "src/time/README.md", "sha256": HASH_A, "size_bytes": 1024}],
    "rejected_files": [
        {"path": "bin/helper.pyc", "sha256": HASH_B, "reason": "compiled Python bytecode (.pyc)"},
    ],
}


@pytest.mark.parametrize("doc", [VALID_INTAKE_LOCAL, VALID_INTAKE_GIT])
def test_intake_valid(doc):
    assert is_valid("intake", doc)


@pytest.mark.parametrize("field", ["overall_sha256", "source", "files", "rejected_files"])
def test_intake_rejects_missing_required_field(field):
    assert not is_valid("intake", with_changes(VALID_INTAKE_LOCAL, **{field: DELETE}))


@pytest.mark.parametrize(
    "bad_hash",
    ["a" * 63, "a" * 65, "A" * 64, "g" * 64, "sha256:" + "a" * 64, ""],
)
def test_intake_rejects_bad_overall_hash(bad_hash):
    assert not is_valid("intake", with_changes(VALID_INTAKE_LOCAL, overall_sha256=bad_hash))


def test_intake_rejects_bad_file_hash():
    doc = copy.deepcopy(VALID_INTAKE_LOCAL)
    doc["files"][0]["sha256"] = "not-a-hash"
    assert not is_valid("intake", doc)


@pytest.mark.parametrize("field", ["path", "sha256", "size_bytes"])
def test_intake_rejects_file_entry_missing_field(field):
    doc = copy.deepcopy(VALID_INTAKE_LOCAL)
    del doc["files"][0][field]
    assert not is_valid("intake", doc)


def test_intake_rejects_negative_size():
    doc = copy.deepcopy(VALID_INTAKE_LOCAL)
    doc["files"][0]["size_bytes"] = -1
    assert not is_valid("intake", doc)


def test_intake_git_source_requires_commit():
    doc = copy.deepcopy(VALID_INTAKE_GIT)
    doc["source"]["commit"] = None
    assert not is_valid("intake", doc)


@pytest.mark.parametrize("commit", ["main", "3f2c1a9", "Z" * 40])
def test_intake_rejects_non_sha_commit(commit):
    doc = copy.deepcopy(VALID_INTAKE_GIT)
    doc["source"]["commit"] = commit
    assert not is_valid("intake", doc)


def test_intake_rejects_unknown_source_kind():
    doc = copy.deepcopy(VALID_INTAKE_LOCAL)
    doc["source"]["kind"] = "zip"
    assert not is_valid("intake", doc)


def test_intake_rejected_file_needs_reason():
    doc = copy.deepcopy(VALID_INTAKE_GIT)
    del doc["rejected_files"][0]["reason"]
    assert not is_valid("intake", doc)


def test_intake_rejects_unknown_field():
    assert not is_valid("intake", with_changes(VALID_INTAKE_LOCAL, approved=True))


# ---------------------------------------------------------------------------
# score.schema.json
# ---------------------------------------------------------------------------

VALID_SCORE_PASSED = {
    "gate": "Passed",
    "subscores": {
        "artifact_security": 85,
        "provenance": 72.5,
        "maintenance": "NotRated",
        "behaviour": "NotRated",
        "disclosure": "NotRated",
    },
    "composite_grade": "B",
    "not_evaluated": [
        {"engine": "skillspector", "check": "dependency_check", "reason": "offline: OSV.dev not reachable"},
    ],
    "rubric_version": "v1",
}

VALID_SCORE_BLOCKED = {
    "gate": "Blocked",
    "subscores": {"artifact_security": 0, "provenance": 100},
    "composite_grade": None,
    "not_evaluated": [],
    "rubric_version": "v1",
}

VALID_SCORE_NOTRATED = {
    "gate": "NotRated",
    "subscores": {"artifact_security": "NotRated", "provenance": "NotRated"},
    "composite_grade": None,
    "not_evaluated": [{"engine": "semgrep", "reason": "timeout after 300s"}],
    "rubric_version": "v1",
}


@pytest.mark.parametrize("doc", [VALID_SCORE_PASSED, VALID_SCORE_BLOCKED, VALID_SCORE_NOTRATED])
def test_score_valid(doc):
    assert is_valid("score", doc)


@pytest.mark.parametrize("grade", ["A", "B", "C", "D", "F"])
def test_score_accepts_every_grade(grade):
    assert is_valid("score", with_changes(VALID_SCORE_PASSED, composite_grade=grade))


@pytest.mark.parametrize("value", [0, 100, 0.0, 99.9])
def test_score_accepts_subscore_bounds(value):
    doc = copy.deepcopy(VALID_SCORE_PASSED)
    doc["subscores"]["artifact_security"] = value
    assert is_valid("score", doc)


@pytest.mark.parametrize("field", ["gate", "subscores", "composite_grade", "not_evaluated", "rubric_version"])
def test_score_rejects_missing_required_field(field):
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, **{field: DELETE}))


@pytest.mark.parametrize("gate", ["Pass", "passed", "Safe", "Approved", "", None])
def test_score_rejects_unknown_gate(gate):
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, gate=gate))


def test_score_rejects_subscore_100_given_as_text():
    doc = copy.deepcopy(VALID_SCORE_PASSED)
    doc["subscores"]["artifact_security"] = "100"
    assert not is_valid("score", doc)


@pytest.mark.parametrize("value", [-1, 100.1, 101, "notrated", "Not rated", None, True])
def test_score_rejects_bad_subscore(value):
    doc = copy.deepcopy(VALID_SCORE_PASSED)
    doc["subscores"]["artifact_security"] = value
    assert not is_valid("score", doc)


def test_score_rejects_empty_subscores():
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, subscores={}))


@pytest.mark.parametrize("grade", ["E", "a", "A+", "", 4])
def test_score_rejects_bad_grade(grade):
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, composite_grade=grade))


def test_score_blocked_has_no_grade():
    # Hard gates come before arithmetic: a Blocked result never carries a grade.
    assert not is_valid("score", with_changes(VALID_SCORE_BLOCKED, composite_grade="A"))


def test_score_notrated_has_no_grade():
    assert not is_valid("score", with_changes(VALID_SCORE_NOTRATED, composite_grade="C"))


def test_score_passed_needs_a_grade():
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, composite_grade=None))


def test_score_not_evaluated_entry_needs_engine_and_reason():
    for field in ("engine", "reason"):
        doc = copy.deepcopy(VALID_SCORE_PASSED)
        del doc["not_evaluated"][0][field]
        assert not is_valid("score", doc), field


def test_score_not_evaluated_must_be_list():
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, not_evaluated="skillspector"))


def test_score_rejects_empty_rubric_version():
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, rubric_version=""))


def test_score_rejects_unknown_field():
    assert not is_valid("score", with_changes(VALID_SCORE_PASSED, verdict="secure"))
