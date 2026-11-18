"""Get the submission into a local working directory.

Local folder  -> copied (symlinks preserved, not followed; .git skipped).
Git URL       -> cloned at a given commit, with no submodules and no hooks.

Submitted code is only ever copied and read, never run (CLAUDE.md rule 1). The git
steps run git itself, not the submitted code.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

_GIT_URL_PREFIXES = ("http://", "https://", "git://", "ssh://", "file://", "git@")


@dataclass
class Source:
    kind: str          # "local" or "git"
    location: str      # folder path or git URL, as submitted
    commit: str | None # resolved 40-char SHA for git, else None


def is_git_url(source: str) -> bool:
    if source.startswith(_GIT_URL_PREFIXES):
        return True
    # A local directory wins even if it somehow ends with .git.
    if os.path.isdir(source):
        return False
    return source.endswith(".git")


def _git(args: list[str], cwd: str | None = None) -> str:
    """Run git with system config, hooks and auth prompts disabled."""
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",      # never block on credentials
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_ALLOW_PROTOCOL": "file:git:http:https:ssh",
        "GIT_LFS_SKIP_SMUDGE": "1",
    }
    base = ["git", "-c", "core.hooksPath=/dev/null", "-c", "advice.detachedHead=false"]
    result = subprocess.run(
        base + args, cwd=cwd, env=env, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
    )
    return result.stdout.strip()


def clone_git(url: str, commit: str | None, dest: Path) -> str:
    """Clone url into dest at commit (or HEAD), no submodules, no hooks.

    Returns the resolved 40-char commit SHA. The .git directory is removed afterwards
    so only the working tree is scanned.
    """
    dest.mkdir(parents=True, exist_ok=True)
    _git(["clone", "--no-recurse-submodules", "--no-checkout", "--quiet", url, str(dest)])
    target = commit if commit else "HEAD"
    _git(["checkout", "--quiet", target], cwd=str(dest))
    resolved = _git(["rev-parse", "HEAD"], cwd=str(dest))
    shutil.rmtree(dest / ".git", ignore_errors=True)
    return resolved


def copy_local(src: Path, dest: Path) -> None:
    """Copy a local folder into dest. Symlinks are preserved (not followed); .git skipped."""
    if not src.is_dir():
        raise NotADirectoryError(f"local source is not a directory: {src}")
    shutil.copytree(
        src, dest, symlinks=True, dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".git"),
    )
