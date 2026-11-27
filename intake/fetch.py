"""Get the submission into a local working directory.

Local folder  -> copied (symlinks preserved, not followed; .git skipped).
Git URL       -> cloned at a given commit, with no submodules and no hooks.

Submitted code is only ever copied and read, never run (CLAUDE.md rule 1). The git
steps run git itself, not the submitted code.
"""
from __future__ import annotations

import errno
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


_WIN_BAD_CHARS = set('<>:"|?*')
_WIN_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
WINERROR_VIRUS = 225            # "file contains a virus or potentially unwanted software" (Windows Defender etc.)


def unsupported_filename(rel: str, windows: bool | None = None) -> bool:
    """True if some component of the relative path cannot be written on this OS. Windows: reserved device
    names (CON, NUL, COM1 ..., with or without an extension), the characters < > : " | ? * , a trailing dot or
    space, control characters. Any OS: a component longer than 255 characters. Only used to explain a copy
    that already failed, never to reject a file up front."""
    windows = (os.name == "nt") if windows is None else windows
    for part in rel.replace("\\", "/").split("/"):
        if len(part) > 255:
            return True
        if windows and part:
            if (set(part) & _WIN_BAD_CHARS or any(ord(c) < 32 for c in part)
                    or part[-1] in ". " or part.split(".")[0].rstrip().lower() in _WIN_RESERVED):
                return True
    return False


def classify_copy_error(rel: str, exc: BaseException) -> str:
    """'blocked' (the OS or an antivirus refused the file), 'filename' (the name cannot be written here),
    or 'unreadable' (anything else)."""
    if getattr(exc, "winerror", None) == WINERROR_VIRUS:
        return "blocked"
    if unsupported_filename(rel) or getattr(exc, "errno", None) == errno.ENAMETOOLONG:
        return "filename"
    return "unreadable"


def _describe(exc: BaseException) -> str:
    """Short error text without host paths."""
    winerror = getattr(exc, "winerror", None)
    msg = getattr(exc, "strerror", None) or type(exc).__name__
    if winerror:
        return f"[WinError {winerror}] {msg}"
    return f"[Errno {exc.errno}] {msg}" if getattr(exc, "errno", None) else msg


def _copy_file(src: Path, dest: Path) -> None:
    shutil.copy2(src, dest)


# A copy refused with "Operation not permitted" / "Permission denied" / "busy" is often momentary (another process holds
# the file, an antivirus is scanning it). Retried ONCE; an antivirus block, a bad name or any other error is never retried.
_TRANSIENT_ERRNOS = (errno.EPERM, errno.EACCES, errno.EBUSY)
_RETRY_PAUSE = 0.3


def _is_transient_copy_error(exc: BaseException, rel: str) -> bool:
    return (isinstance(exc, OSError) and getattr(exc, "errno", None) in _TRANSIENT_ERRNOS
            and classify_copy_error(rel, exc) == "unreadable")


def _copy_with_retry(s: Path, d: Path, rel: str, retries) -> None:
    try:
        _copy_file(s, d)
        return
    except OSError as exc:
        if not _is_transient_copy_error(exc, rel):
            raise
        first = _describe(exc)
    import time
    time.sleep(_RETRY_PAUSE)
    try:
        _copy_file(s, d)
    except OSError:
        if retries is not None:
            retries.append({"step": "copy", "path": rel, "error": first, "outcome": "failed"})
        raise
    if retries is not None:
        retries.append({"step": "copy", "path": rel, "error": first, "outcome": "recovered"})


def copy_local(src: Path, dest: Path, retries: list | None = None) -> list[dict]:
    """Copy a local folder into dest. Symlinks are preserved (not followed); .git skipped.

    A file or directory that cannot be copied (a name this OS cannot write, or a file the OS or an antivirus
    refuses) does not stop the copy: it is returned as {"path", "kind", "detail"} (kind from
    classify_copy_error) so intake can record it and scoring can make the scan NotRated. The rest is copied.
    """
    src, dest = Path(src), Path(dest)
    if not src.is_dir():
        raise NotADirectoryError(f"local source is not a directory: {src}")
    failures: list[dict] = []
    copied_dirs: list[tuple[Path, Path]] = []

    def fail(rel: str, exc: BaseException) -> None:
        failures.append({"path": rel, "kind": classify_copy_error(rel, exc), "detail": _describe(exc)})

    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        here = Path(dirpath)
        rel_dir = here.relative_to(src)
        target_dir = dest / rel_dir
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            fail(rel_dir.as_posix(), exc)
            dirnames[:] = []
            continue
        copied_dirs.append((here, target_dir))
        links = [d for d in dirnames if (here / d).is_symlink()]
        dirnames[:] = sorted(d for d in dirnames if d != ".git" and d not in links)
        for name in sorted(filenames + links):
            if name == ".git":
                continue
            s, rel = here / name, (rel_dir / name).as_posix()
            try:
                if s.is_symlink():
                    os.symlink(os.readlink(s), target_dir / name)
                else:
                    _copy_with_retry(s, target_dir / name, rel, retries)
            except OSError as exc:
                fail(rel, exc)
    # Like shutil.copytree: give every copied directory its source's mode and times, deepest first. A directory made
    # by mkdir alone gets the process umask (the UI service runs with 077 -> 0700), and the scanner containers,
    # which run as another uid, would then see an empty target.
    for src_dir, dst_dir in reversed(copied_dirs):
        try:
            shutil.copystat(src_dir, dst_dir)
        except OSError:
            pass
    return failures
