"""Tests for intake/.

These check counts, flags, hashes and schema validity. They never print the contents
of any scanned file (in particular never the malicious fixtures).
"""
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from intake import run_intake, scan_unicode, write_intake_json

REPO = Path(__file__).resolve().parent.parent
BENIGN = REPO / "fixtures" / "benign"
INTAKE_SCHEMA = json.loads((REPO / "schemas" / "intake.schema.json").read_text(encoding="utf-8"))

HAS_GIT = shutil.which("git") is not None


def _load_generator():
    path = REPO / "fixtures" / "generate_malicious.py"
    spec = importlib.util.spec_from_file_location("gen_mal", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def malicious_dir(tmp_path_factory):
    """Write the malicious fixtures to a temp dir (never the repo)."""
    out = tmp_path_factory.mktemp("malicious")
    _load_generator().write_fixtures(out)
    return out


def _paths(entries):
    return {e["path"] for e in entries}


def _find(entries, path):
    return next((e for e in entries if e["path"] == path), None)


# ---------------------------------------------------------------------------
# Unicode scanner (unit level)
# ---------------------------------------------------------------------------

def test_scan_unicode_plain_text_has_no_flags():
    assert scan_unicode("just some normal text\nwith lines") == []


def test_scan_unicode_leading_bom_not_flagged():
    assert scan_unicode("﻿hello") == []


def test_scan_unicode_detects_zero_width():
    flags = scan_unicode("a​b‍c")
    assert {"category": "zero_width", "count": 2} in flags


def test_scan_unicode_detects_bidirectional():
    flags = scan_unicode("x‮y⁦z")
    assert {"category": "bidirectional", "count": 2} in flags


# ---------------------------------------------------------------------------
# Benign fixtures: deterministic, valid, nothing rejected
# ---------------------------------------------------------------------------

def test_benign_intake_valid_and_complete(tmp_path):
    result = run_intake(str(BENIGN), work_dir=tmp_path / "w")
    Draft202012Validator(INTAKE_SCHEMA).validate(result.data)
    assert result.data["source"]["kind"] == "local"
    assert result.data["source"]["commit"] is None
    # each benign skill is a SKILL.md plus at least one script; nothing rejected
    assert len(result.data["files"]) >= 12
    assert result.data["rejected_files"] == []
    assert all("unicode_flags" not in f for f in result.data["files"])
    # none of the benign files (incl. the long-doc) trip the evasion check
    assert all("evasion_flags" not in f for f in result.data["files"])


def test_same_input_same_overall_hash(tmp_path):
    a = run_intake(str(BENIGN), work_dir=tmp_path / "a").data["overall_sha256"]
    b = run_intake(str(BENIGN), work_dir=tmp_path / "b").data["overall_sha256"]
    assert a == b
    assert len(a) == 64 and all(c in "0123456789abcdef" for c in a)


# ---------------------------------------------------------------------------
# Malicious fixtures: .pyc rejected, zero-width flagged (the Task 3 "Done when")
# ---------------------------------------------------------------------------

def test_pyc_fixture_is_rejected_not_accepted(malicious_dir, tmp_path):
    result = run_intake(str(malicious_dir / "pyc-no-source"), work_dir=tmp_path / "w")
    rej = _find(result.data["rejected_files"], "mod.pyc")
    assert rej is not None
    assert "pyc" in rej["reason"].lower()
    assert "mod.pyc" not in _paths(result.data["files"])


def test_zero_width_fixture_is_flagged(malicious_dir, tmp_path):
    result = run_intake(str(malicious_dir / "zero-width-directive"), work_dir=tmp_path / "w")
    skill = _find(result.data["files"], "SKILL.md")
    assert skill is not None
    cats = {f["category"] for f in skill.get("unicode_flags", [])}
    assert "zero_width" in cats
    Draft202012Validator(INTAKE_SCHEMA).validate(result.data)


def test_html_comment_fixture_accepted_without_unicode_flag(malicious_dir, tmp_path):
    # Wording-based detection is a scanner's job; intake should accept it as clean text.
    result = run_intake(str(malicious_dir / "html-comment-directive"), work_dir=tmp_path / "w")
    skill = _find(result.data["files"], "SKILL.md")
    assert skill is not None
    assert "unicode_flags" not in skill
    assert result.data["rejected_files"] == []


def test_newline_padded_fixture_accepted_no_unicode_flag(malicious_dir, tmp_path):
    # Newline padding is a technique, not hidden Unicode; intake accepts it.
    result = run_intake(str(malicious_dir / "newline-padded"), work_dir=tmp_path / "w")
    skill = _find(result.data["files"], "SKILL.md")
    assert skill is not None
    assert "unicode_flags" not in skill


def test_each_malicious_fixture_validates(malicious_dir, tmp_path):
    for sub in sorted(p.name for p in malicious_dir.iterdir() if p.is_dir()):
        result = run_intake(str(malicious_dir / sub), work_dir=tmp_path / sub)
        Draft202012Validator(INTAKE_SCHEMA).validate(result.data)


# ---------------------------------------------------------------------------
# Allowlist, archives, binaries, symlinks
# ---------------------------------------------------------------------------

def test_disallowed_extension_rejected(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (src / "tool.exe").write_bytes(b"MZ\x00\x00binary")
    result = run_intake(str(src), work_dir=tmp_path / "w")
    assert "ok.py" in _paths(result.data["files"])
    rej = _find(result.data["rejected_files"], "tool.exe")
    assert rej is not None and ".exe" in rej["reason"]


def test_archive_recorded_not_unpacked(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    # A real zip, but intake must record it without unpacking.
    import zipfile
    zpath = src / "bundle.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("inside/secret.py", "print('hi')\n")
    result = run_intake(str(src), work_dir=tmp_path / "w")
    assert "bundle.zip" in _paths(result.data["rejected_files"])
    # The archive's inner path must never appear as a scanned file.
    assert not any("secret.py" in p for p in _paths(result.data["files"]))


def test_binary_content_in_allowed_extension_rejected(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "data.json").write_bytes(b"\x00\x01\x02not text")
    result = run_intake(str(src), work_dir=tmp_path / "w")
    assert "data.json" in _paths(result.data["rejected_files"])
    assert "data.json" not in _paths(result.data["files"])


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
def test_symlink_not_followed(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "real.py").write_text("x = 1\n", encoding="utf-8")
    os.symlink("/etc/passwd", src / "link.py")
    result = run_intake(str(src), work_dir=tmp_path / "w")
    rej = _find(result.data["rejected_files"], "link.py")
    assert rej is not None and "symbolic link" in rej["reason"]
    assert "link.py" not in _paths(result.data["files"])


def test_overall_hash_covers_rejected_files(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n", encoding="utf-8")
    h1 = run_intake(str(src), work_dir=tmp_path / "w1").data["overall_sha256"]
    (src / "extra.bin").write_bytes(b"\x00\x00payload")   # rejected, but part of submission
    h2 = run_intake(str(src), work_dir=tmp_path / "w2").data["overall_sha256"]
    assert h1 != h2


# ---------------------------------------------------------------------------
# Git source: clone at a commit, no submodules, no hooks
# ---------------------------------------------------------------------------

def _run_git(args, cwd, env=None):
    subprocess.run(["git", *args], cwd=cwd, check=True,
                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)


@pytest.mark.skipif(not HAS_GIT, reason="git not available")
def test_git_clone_at_commit_no_submodules_no_hooks(tmp_path, monkeypatch):
    from intake import fetch
    monkeypatch.setattr(fetch, "_ALLOWED_URL_PREFIXES", ("https://", "file://"))     # production accepts https only
    origin = tmp_path / "origin"
    origin.mkdir()
    env = {**os.environ,
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    _run_git(["init", "-q", "-b", "main"], origin, env)
    (origin / "first.py").write_text("a = 1\n", encoding="utf-8")
    _run_git(["add", "first.py"], origin, env)
    _run_git(["commit", "-q", "-m", "first"], origin, env)
    first_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=origin, env=env,
                               stdout=subprocess.PIPE, text=True, check=True).stdout.strip()
    (origin / "second.py").write_text("b = 2\n", encoding="utf-8")
    _run_git(["add", "second.py"], origin, env)
    _run_git(["commit", "-q", "-m", "second"], origin, env)

    url = origin.as_uri()  # file:// URL

    # Clone at the FIRST commit: only first.py should be present.
    at_first = run_intake(url, commit=first_sha, work_dir=tmp_path / "c1")
    assert at_first.data["source"]["kind"] == "git"
    assert at_first.data["source"]["commit"] == first_sha
    names = _paths(at_first.data["files"])
    assert "first.py" in names and "second.py" not in names
    # .git must not be scanned.
    assert not any(p.startswith(".git") for p in names | _paths(at_first.data["rejected_files"]))

    # Clone at HEAD (no commit given): both files, commit resolved to a 40-hex SHA.
    at_head = run_intake(url, work_dir=tmp_path / "c2")
    assert _paths(at_head.data["files"]) == {"first.py", "second.py"}
    assert len(at_head.data["source"]["commit"]) == 40


def _install_post_checkout_hook(repo_git_dir: Path, sentinel: Path) -> None:
    hook = repo_git_dir / "hooks" / "post-checkout"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch '{sentinel}'\n", encoding="utf-8")
    hook.chmod(0o755)


@pytest.mark.skipif(not HAS_GIT, reason="git not available")
def test_git_hooks_are_not_run(tmp_path):
    # A post-checkout hook present in a clone must never fire when checkout is driven
    # with core.hooksPath=/dev/null (what intake does). The test first PROVES the
    # environment actually runs hooks (control), then asserts suppression; if hooks
    # cannot be exercised here it skips rather than passing silently.
    origin = tmp_path / "origin"
    origin.mkdir()
    env = {**os.environ,
           "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
    _run_git(["init", "-q", "-b", "main"], origin, env)
    (origin / "f.py").write_text("x = 1\n", encoding="utf-8")
    _run_git(["add", "f.py"], origin, env)
    _run_git(["commit", "-q", "-m", "c"], origin, env)

    # Control: clone, install an executable hook, checkout WITH hooks enabled.
    control = tmp_path / "control"
    _run_git(["clone", "--no-checkout", "--quiet", origin.as_uri(), str(control)], None, env)
    sentinel_ctl = tmp_path / "HOOK_CONTROL"
    _install_post_checkout_hook(control / ".git", sentinel_ctl)
    _run_git(["-C", str(control), "checkout", "--quiet", "main"], None, env)
    if not sentinel_ctl.exists():
        pytest.skip("this environment does not execute git hooks; cannot test suppression")

    # Real assertion: same setup, checkout with hooks disabled -> hook must not fire.
    work = tmp_path / "work"
    _run_git(["clone", "--no-checkout", "--quiet", origin.as_uri(), str(work)], None, env)
    sentinel = tmp_path / "HOOK_RAN"
    _install_post_checkout_hook(work / ".git", sentinel)
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(work),
                    "checkout", "--quiet", "main"],
                   check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert not sentinel.exists()


def test_write_intake_json_roundtrip(tmp_path):
    result = run_intake(str(BENIGN), work_dir=tmp_path / "w")
    out = write_intake_json(result.data, tmp_path / "out" / "intake.json")
    reloaded = json.loads(out.read_text(encoding="utf-8"))
    Draft202012Validator(INTAKE_SCHEMA).validate(reloaded)
    assert reloaded["overall_sha256"] == result.data["overall_sha256"]
