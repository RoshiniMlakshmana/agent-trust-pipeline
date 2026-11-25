"""A submitted file that cannot be copied on this OS never crashes a scan and never passes.

Causes: a filename Windows cannot write (reserved name, ':' '*' '?' ..., trailing dot or space, too long),
or the OS refusing the file (e.g. Windows Defender: WinError 225 "contains a virus or potentially unwanted
software"). Intake records the file in rejected_files with reason "unreadable (...)" and a hash of the marker
(path-bound, so the overall hash still changes if the submission changes), the rest is copied and scanned, and
scoring makes the result NotRated "incomplete scan: unsupported filename" or
"incomplete scan: file blocked by the OS or antivirus". Blocked from findings still wins.
"""
import json
import os
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

import run as pipeline
from intake import fetch
from intake.core import run_intake
from scoring import score_submission
from tests.test_scoring import file_entry, intake as mk_intake
from tests.test_rule4_pipeline import _docker_gone

REPO = Path(__file__).resolve().parent.parent
INTAKE_SCHEMA = json.loads((REPO / "schemas" / "intake.schema.json").read_text(encoding="utf-8"))


def _winerr(code):
    e = OSError(22, "Invalid argument")
    e.winerror = code
    return e


@pytest.mark.parametrize("name,bad", [
    ("SKILL.md", False), ("scripts/run.py", False), ("a b.md", False), ("notes.v2.md", False),
    ("con.md", True), ("NUL", True), ("dir/aux.txt", True), ("a:b.md", True), ("what?.md", True),
    ("x*.md", True), ("trail.", True), ("trail ", True), ('q"uote.md', True), ("a|b", True), ("a<b>.md", True),
    ("x" * 300 + ".md", True)])
def test_unsupported_filename_check(name, bad):
    assert fetch.unsupported_filename(name, windows=True) is bad


def test_classification_of_copy_errors():
    assert fetch.classify_copy_error("SKILL.md", _winerr(225)) == "blocked"
    assert fetch.classify_copy_error("x" * 300 + ".md", OSError(22, "Invalid argument")) == "filename"      # any OS
    if os.name == "nt":
        assert fetch.classify_copy_error("con.md", OSError(22, "Invalid argument")) == "filename"
    assert fetch.classify_copy_error("ok.md", OSError(22, "Invalid argument")) == "unreadable"
    assert fetch.classify_copy_error("ok.md", PermissionError(13, "denied")) == "unreadable"


def _src(tmp_path):
    src = tmp_path / "src"
    (src / "sub").mkdir(parents=True)
    (src / "SKILL.md").write_text("# Skill\nSay hello.\n", encoding="utf-8")
    (src / "sub" / "bad.md").write_text("x\n", encoding="utf-8")
    (src / "sub" / "good.md").write_text("y\n", encoding="utf-8")
    return src


def _fail_for(monkeypatch, names, exc):
    real = fetch._copy_file

    def fake(s, d):
        if Path(s).name in names:
            raise exc
        return real(s, d)
    monkeypatch.setattr(fetch, "_copy_file", fake)


def test_unwritable_file_is_recorded_not_fatal(tmp_path, monkeypatch):
    _fail_for(monkeypatch, {"bad.md"}, _winerr(225))
    r = run_intake(str(_src(tmp_path)), work_dir=tmp_path / "w")
    Draft202012Validator(INTAKE_SCHEMA).validate(r.data)
    assert [e["path"] for e in r.data["files"]] == ["SKILL.md", "sub/good.md"]       # the rest is still taken
    (rej,) = r.data["rejected_files"]
    assert rej["path"] == "sub/bad.md" and rej["reason"].startswith("unreadable (blocked by the OS")
    assert len(rej["sha256"]) == 64


def test_overall_hash_changes_with_an_unreadable_file(tmp_path, monkeypatch):
    src = _src(tmp_path)
    ok = run_intake(str(src), work_dir=tmp_path / "w1").data["overall_sha256"]
    _fail_for(monkeypatch, {"bad.md"}, _winerr(225))
    bad = run_intake(str(src), work_dir=tmp_path / "w2").data["overall_sha256"]
    assert ok != bad


def test_filename_failure_reason(tmp_path, monkeypatch):
    _fail_for(monkeypatch, {"bad.md"}, OSError(22, "Invalid argument"))
    # the name itself is fine here, so it is reported as a generic unreadable file
    r = run_intake(str(_src(tmp_path)), work_dir=tmp_path / "w")
    assert r.data["rejected_files"][0]["reason"].startswith("unreadable (could not be copied)")


def _score(reason):
    it = mk_intake(files=[file_entry("SKILL.md")])
    it["rejected_files"] = [{"path": "sub/bad.md", "sha256": "0" * 64, "reason": reason}]
    return score_submission([], it)


def test_scoring_unsupported_filename_is_notrated():
    d = _score("unreadable (unsupported filename on this OS): [Errno 22] Invalid argument")
    assert d["gate"] == "NotRated" and d["composite_grade"] is None
    assert "incomplete_scan" in d["gate_reason"]["rules"]
    assert "incomplete scan: unsupported filename" in d["gate_reason"]["triggers"]


def test_scoring_blocked_by_os_is_notrated():
    d = _score("unreadable (blocked by the OS or antivirus): [WinError 225] virus")
    assert d["gate"] == "NotRated"
    assert "incomplete scan: file blocked by the OS or antivirus" in d["gate_reason"]["triggers"]


def test_ordinary_rejection_is_unaffected():
    d = _score("extension '.exe' is not on the allowlist")
    assert d["gate"] == "Passed"


def test_whole_pipeline_does_not_crash_and_is_notrated(tmp_path, monkeypatch):
    _fail_for(monkeypatch, {"bad.md"}, _winerr(225))
    monkeypatch.setattr(pipeline, "image_metadata", lambda image: None)
    out_dir, score, report_md = pipeline.run_pipeline(
        str(_src(tmp_path)), out_root=str(tmp_path / "o"), scan_fn=_docker_gone,
        scanned_at="2026-11-24 00:00 UTC", source_name="s")
    assert score["gate"] == "NotRated"
    assert (out_dir / "score.json").exists() and (out_dir / "report.md").exists()
    assert "No blocking issues found" not in report_md


def test_empty_submission_is_notrated_never_passed(tmp_path):
    """e.g. an antivirus quarantined the only file before intake: nothing was received, so nothing was checked."""
    (tmp_path / "empty").mkdir()
    r = run_intake(str(tmp_path / "empty"), work_dir=tmp_path / "w")
    d = score_submission([], r.data)
    assert d["gate"] == "NotRated" and d["composite_grade"] is None
    assert "incomplete scan: no files received" in d["gate_reason"]["triggers"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_copied_directories_keep_their_readable_mode_under_a_restrictive_umask(tmp_path):
    """The UI service runs with umask 077. A directory created with mkdir would be 0700 and the scanner containers
    (a different uid) would see an empty target; shutil.copytree used to restore the source's mode, so must we."""
    src = _src(tmp_path)
    for d in (src, src / "sub"):
        os.chmod(d, 0o755)
    old = os.umask(0o077)
    try:
        fetch.copy_local(src, tmp_path / "dest")
    finally:
        os.umask(old)
    for d in (tmp_path / "dest", tmp_path / "dest" / "sub"):
        assert (d.stat().st_mode & 0o755) == 0o755, d
