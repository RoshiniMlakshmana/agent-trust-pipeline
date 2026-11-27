"""A git source is cloned into a WSL-native work directory (never under /mnt/, where chmod fails), hardened, and its
working tree is then copied into the intake work dir; the clone is always removed. Hostile settings (hooks, submodules,
symlinks) are neither executed nor followed. A timeout, an oversize repo or a non-https URL fails closed (GitFetchError:
nothing is rated). Tests use local file:// repositories, allowed only through the test switch."""
import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from intake import fetch
from intake.core import run_intake

HAS_GIT = subprocess.run(["git", "--version"], capture_output=True).returncode == 0
pytestmark = pytest.mark.skipif(not HAS_GIT, reason="git not available")

ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}


def git(args, cwd, env=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True, env=env or ENV).stdout.strip()


@pytest.fixture(autouse=True)
def allow_local_urls(monkeypatch):
    monkeypatch.setattr(fetch, "_ALLOWED_URL_PREFIXES", ("https://", "file://"))


def make_repo(tmp_path, name="origin", files=None):
    repo = tmp_path / name
    repo.mkdir()
    git(["init", "-q", "-b", "main"], repo)
    for rel, text in (files or {"a.py": "x = 1\n"}).items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    git(["add", "-A"], repo)
    git(["commit", "-q", "-m", "c"], repo)
    return repo


# ---- where the clone happens -------------------------------------------------------------------------------------------------

def test_the_clone_directory_is_never_under_mnt(tmp_path, monkeypatch):
    seen = []
    real = fetch._git
    monkeypatch.setattr(fetch, "_git", lambda args, cwd=None, **kw: (seen.append((args, cwd)), real(args, cwd=cwd, **kw))[1])
    monkeypatch.setenv("TMPDIR", "/mnt/c/Users/x/out/.work/tmp")          # what the UI service sets
    monkeypatch.setenv("HOME", "/mnt/c/Users/x")
    monkeypatch.delenv("ATP_CLONE_ROOT", raising=False)
    root = fetch.native_clone_root()
    assert not str(root).replace("\\", "/").startswith("/mnt/")
    repo = make_repo(tmp_path)
    dest = tmp_path / "work"
    fetch.clone_git(repo.as_uri(), None, dest)
    clone_targets = [a[-1] for a, _ in seen if a and a[0] == "clone"]
    assert clone_targets and all(not str(t).replace("\\", "/").startswith("/mnt/") and Path(t) != dest for t in clone_targets)
    assert (dest / "a.py").read_text(encoding="utf-8") == "x = 1\n"      # the tree was copied to the intake work dir


def test_the_native_root_can_be_set_and_is_used(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_CLONE_ROOT", str(tmp_path / "native"))
    assert fetch.native_clone_root() == tmp_path / "native"


def test_the_clone_is_removed_afterwards_and_on_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_CLONE_ROOT", str(tmp_path / "native"))
    repo = make_repo(tmp_path)
    fetch.clone_git(repo.as_uri(), None, tmp_path / "w1")
    assert list((tmp_path / "native").iterdir()) == []
    with pytest.raises(fetch.GitFetchError):
        fetch.clone_git((tmp_path / "missing").as_uri(), None, tmp_path / "w2")
    assert list((tmp_path / "native").iterdir()) == []


def test_run_intake_still_works_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_CLONE_ROOT", str(tmp_path / "native"))
    repo = make_repo(tmp_path, files={"SKILL.md": "# s\n", "run.py": "print(1)\n"})
    r = run_intake(repo.as_uri(), work_dir=tmp_path / "w")
    assert {f["path"] for f in r.data["files"]} == {"SKILL.md", "run.py"} and len(r.data["source"]["commit"]) == 40


# ---- hardening ---------------------------------------------------------------------------------------------------------------

def test_only_https_urls_are_accepted_in_production(tmp_path, monkeypatch):
    monkeypatch.setattr(fetch, "_ALLOWED_URL_PREFIXES", ("https://",))
    for url in ("file:///etc", "http://github.com/a/b", "ssh://git@github.com/a/b", "git://github.com/a/b", "git@github.com:a/b.git"):
        with pytest.raises(fetch.GitFetchError):
            fetch.clone_git(url, None, tmp_path / "w")


def test_the_clone_is_shallow_and_hardened(tmp_path, monkeypatch):
    seen = []
    real = fetch._git
    monkeypatch.setattr(fetch, "_git", lambda args, cwd=None, **kw: (seen.append(list(args)), real(args, cwd=cwd, **kw))[1])
    fetch.clone_git(make_repo(tmp_path).as_uri(), None, tmp_path / "w")
    clone = next(a for a in seen if a[0] == "clone" or "clone" in a)
    flat = " ".join(clone)
    for needed in ("--depth", "--no-recurse-submodules"):
        assert needed in flat, needed


def test_the_git_environment_is_locked_down(monkeypatch):
    env = fetch.git_env()
    assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GIT_LFS_SKIP_SMUDGE"] == "1" and env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert env["GIT_ALLOW_PROTOCOL"] in ("https", "https:file")
    base = fetch.git_base_args()
    assert "core.hooksPath=/dev/null" in base and "core.symlinks=false" in base


def test_a_commit_is_fetched_shallow_and_resolved(tmp_path):
    repo = make_repo(tmp_path)
    first = git(["rev-parse", "HEAD"], repo)
    (repo / "b.py").write_text("y = 2\n", encoding="utf-8")
    git(["add", "-A"], repo)
    git(["commit", "-q", "-m", "second"], repo)
    dest = tmp_path / "w"
    assert fetch.clone_git(repo.as_uri(), first, dest) == first
    assert (dest / "a.py").exists() and not (dest / "b.py").exists()


def test_a_git_hook_from_a_template_never_runs(tmp_path):
    tpl = tmp_path / "tpl" / "hooks"
    tpl.mkdir(parents=True)
    sentinel = tmp_path / "HOOK_RAN"
    hook = tpl / "post-checkout"
    hook.write_text(f"#!/bin/sh\ntouch '{sentinel}'\n", encoding="utf-8")
    hook.chmod(0o755)
    env = {**ENV, "GIT_TEMPLATE_DIR": str(tmp_path / "tpl")}
    repo = make_repo(tmp_path)
    # control: with the template and hooks enabled, a checkout fires the hook (else this environment cannot test it)
    ctl = tmp_path / "ctl"
    git(["clone", "-q", "--no-checkout", repo.as_uri(), str(ctl)], None, env)
    git(["checkout", "-q", "main"], ctl, env)
    if not sentinel.exists():
        pytest.skip("this environment does not execute git hooks")
    sentinel.unlink()
    os.environ["GIT_TEMPLATE_DIR"] = str(tmp_path / "tpl")
    try:
        fetch.clone_git(repo.as_uri(), None, tmp_path / "w")
    finally:
        del os.environ["GIT_TEMPLATE_DIR"]
    assert not sentinel.exists()


def test_submodules_are_not_fetched(tmp_path):
    sub = make_repo(tmp_path, "sub", {"MARKER_FROM_SUBMODULE.txt": "m\n"})
    repo = make_repo(tmp_path)
    git(["-c", "protocol.file.allow=always", "submodule", "add", "-q", sub.as_uri(), "vendor"], repo)
    git(["commit", "-q", "-m", "sub"], repo)
    dest = tmp_path / "w"
    fetch.clone_git(repo.as_uri(), None, dest)
    assert not list(dest.rglob("MARKER_FROM_SUBMODULE.txt"))


@pytest.mark.skipif(os.name == "nt", reason="needs symlinks")
def test_a_symlink_in_the_repo_is_not_followed(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-HOST-FILE\n", encoding="utf-8")
    repo = make_repo(tmp_path)
    os.symlink(str(secret), repo / "link.txt")
    git(["add", "-A"], repo)
    git(["commit", "-q", "-m", "link"], repo)
    dest = tmp_path / "w"
    fetch.clone_git(repo.as_uri(), None, dest)
    link = dest / "link.txt"
    assert not link.is_symlink()                                         # core.symlinks=false: a plain file, not a link
    assert "TOP-SECRET-HOST-FILE" not in (link.read_text(encoding="utf-8") if link.exists() else "")


# ---- fail closed ------------------------------------------------------------------------------------------------------------

def test_a_timeout_fails_closed_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_CLONE_ROOT", str(tmp_path / "native"))
    real = fetch._git

    def slow(args, cwd=None, **kw):
        if "clone" in args:
            raise subprocess.TimeoutExpired("git", 1)
        return real(args, cwd=cwd, **kw)
    monkeypatch.setattr(fetch, "_git", slow)
    with pytest.raises(fetch.GitFetchError, match="timed out"):
        fetch.clone_git(make_repo(tmp_path).as_uri(), None, tmp_path / "w")
    assert list((tmp_path / "native").iterdir()) == []


def test_an_oversize_repository_fails_closed_before_it_is_copied(tmp_path, monkeypatch):
    monkeypatch.setenv("ATP_CLONE_ROOT", str(tmp_path / "native"))
    monkeypatch.setattr(fetch, "MAX_REPO_BYTES", 100)
    repo = make_repo(tmp_path, files={"big.txt": "x" * 5000})
    dest = tmp_path / "w"
    with pytest.raises(fetch.GitFetchError, match="too large"):
        fetch.clone_git(repo.as_uri(), None, dest)
    assert not any(dest.rglob("*.txt")) and list((tmp_path / "native").iterdir()) == []


def test_a_failed_clone_is_an_error_not_a_pass(tmp_path):
    with pytest.raises(fetch.GitFetchError):
        run_intake((tmp_path / "nope").as_uri(), work_dir=tmp_path / "w")
