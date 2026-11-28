"""Input validation for the local web UI.

Nothing reaches git or the pipeline unless it passes here:
  - git URL: https://github.com/<owner>/<repo>[.git][/] only. No other scheme or host, no
    userinfo, port, query, fragment, extra path or percent-encoding. Normalised to
    https://github.com/<owner>/<repo>.git.
  - commit: optional, 7-40 hex characters (lower-cased). Never a branch or an option.
  - folder: must be one of the scannable folders found under targets/ (exact match).
"""
from __future__ import annotations

import re
from pathlib import Path

# GitHub owner: 1-39 alnum/hyphen, not starting with a hyphen. Repo: 1-100 of
# alnum . _ - , not starting with a hyphen or dot, and not "." / "..".
_URL_RE = re.compile(
    r"https://github\.com/"
    r"(?P<owner>[A-Za-z0-9][A-Za-z0-9-]{0,38})/"
    r"(?P<repo>[A-Za-z0-9_][A-Za-z0-9._-]{0,99}?)"
    r"(?:\.git)?/?",
    re.IGNORECASE)
_COMMIT_RE = re.compile(r"[0-9a-f]{7,40}")
HASH_RE = re.compile(r"[0-9a-f]{64}")
# Second part of a result key: the seller manifest's sha256, or "no-manifest".
MANIFEST_KEY_RE = re.compile(r"[0-9a-f]{64}|no-manifest")

# A folder under targets/ is offered for scanning if it directly holds one of these.
_MARKERS = ("skill.md", "package.json", "pyproject.toml", "readme.md", "requirements.txt")
_MAX_DEPTH = 4


class ValidationError(ValueError):
    """User input rejected; the message is shown to the user (escaped)."""


def validate_git_url(url) -> str:
    url = (url or "").strip()
    if not url:
        raise ValidationError("Enter a git URL.")
    m = _URL_RE.fullmatch(url)
    if not m or not url.lower().startswith("https://github.com/"):
        raise ValidationError("Only https://github.com/<owner>/<repo> URLs are accepted.")
    owner, repo = m.group("owner"), m.group("repo")
    if repo in (".", "..") or repo.endswith("."):
        raise ValidationError("Only https://github.com/<owner>/<repo> URLs are accepted.")
    return f"https://github.com/{owner}/{repo}.git"


_TREE_RE = re.compile(
    r"(?P<base>https://github\.com/[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}?)"
    r"/tree/(?P<ref>[A-Za-z0-9][A-Za-z0-9._-]{0,99})(?:/(?P<path>[^?#]*?))?/?", re.IGNORECASE)
_SEG_RE = re.compile(r"[A-Za-z0-9_@+][A-Za-z0-9_.@+ -]{0,99}")


def validate_subpath(path) -> str:
    """A folder path inside the repository: relative, no "..", no absolute path, plain segments."""
    p = (path or "").strip().strip("/")
    if not p:
        return ""
    if "\\" in p or "%" in p or "\x00" in p or p.startswith("~") or re.match(r"^[A-Za-z]:", p):
        raise ValidationError("That folder path is not accepted: use a plain relative folder path.")
    parts = p.split("/")
    if ".." in parts:
        raise ValidationError("That folder path is not accepted: '..' is not allowed.")
    if len(parts) > 12 or len(p) > 300 or any(not _SEG_RE.fullmatch(s) or s in (".",) or s.endswith(".") for s in parts):
        raise ValidationError("That folder path is not accepted: use a plain relative folder path.")
    return "/".join(parts)


def parse_github_link(url) -> tuple:
    """-> (clone_url, ref, subpath). Accepts https://github.com/<owner>/<repo> and
    https://github.com/<owner>/<repo>/tree/<ref>[/<folder>]. ref is a branch/tag name without "/" (or a commit SHA)."""
    raw = (url or "").strip()
    if not raw:
        raise ValidationError("Enter a git URL.")
    low = raw.lower()
    if low.startswith("https://github.com/") and "/tree/" in low:
        m = _TREE_RE.fullmatch(raw)
        tail = raw.split("/tree/", 1)[1]
        if "//" in tail:
            raise ValidationError("That folder path is not accepted: use a plain relative folder path.")
        if ".." in tail.split("/"):
            raise ValidationError("That folder path is not accepted: '..' is not allowed.")
        if not m:
            raise ValidationError("Only https://github.com/<owner>/<repo> or .../tree/<branch>/<folder> links are accepted.")
        return validate_git_url(m.group("base")), m.group("ref"), validate_subpath(m.group("path"))
    return validate_git_url(raw), "", ""


def validate_commit(commit) -> str:
    commit = (commit or "").strip().lower()
    if not commit:
        return ""
    if not _COMMIT_RE.fullmatch(commit):
        raise ValidationError("A commit must be 7-40 hexadecimal characters (a SHA).")
    return commit


def list_target_folders(targets_root) -> list:
    """Scannable folders under targets_root, as sorted relative posix paths."""
    root = Path(targets_root)
    if not root.is_dir():
        return []
    root = root.resolve()
    found = []

    def walk(d: Path, depth: int):
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        names = {e.name.lower() for e in entries if e.is_file() and not e.is_symlink()}
        if d != root and any(m in names for m in _MARKERS):
            found.append(d.relative_to(root).as_posix())
            return                       # a scannable folder; don't offer its sub-folders
        if depth >= _MAX_DEPTH:
            return
        for e in entries:
            if e.is_dir() and not e.is_symlink() and not e.name.startswith("."):
                walk(e, depth + 1)

    walk(root, 0)
    return sorted(found)


def list_scan_folders(targets_root, extra_roots=None) -> list:
    """targets/ folders plus folders under extra roots ({label: path}, e.g. fixtures/benign), as sorted choices;
    an extra folder is offered as "<label>/<relative path>"."""
    found = list(list_target_folders(targets_root))
    for label, root in (extra_roots or {}).items():
        found += [f"{label}/{rel}" for rel in list_target_folders(root)]
    return sorted(found)


def list_manifests(manifests_root) -> list:
    """Seller manifests offered in the UI: *.json files under manifests_root (no symlinks,
    no dot-directories), as sorted relative posix paths."""
    root = Path(manifests_root)
    if not root.is_dir():
        return []
    root = root.resolve()
    found = []
    for p in sorted(root.rglob("*.json")):
        rel = p.relative_to(root)
        if any(part.startswith(".") for part in rel.parts):
            continue
        if p.is_symlink() or not p.is_file() or root not in p.resolve().parents:
            continue                     # never offer a link or anything outside the root
        found.append(rel.as_posix())
    return found


def validate_manifest_choice(choice, manifests_root):
    """'' -> None (no manifest). Otherwise it must be exactly one of list_manifests();
    returns the resolved path."""
    choice = choice or ""
    if choice == "":
        return None
    if choice not in list_manifests(manifests_root):
        raise ValidationError("Pick one of the listed manifests, or (none).")
    root = Path(manifests_root).resolve()
    path = (root / choice).resolve()
    if root not in path.parents:
        raise ValidationError("Pick one of the listed manifests, or (none).")
    return path


def validate_folder(folder, targets_root, extra_roots=None) -> Path:
    folder = folder or ""
    msg = "Pick one of the listed folders."
    if folder not in list_scan_folders(targets_root, extra_roots):
        raise ValidationError(msg)
    for label, root in (extra_roots or {}).items():
        if folder.startswith(label + "/") and folder[len(label) + 1:] in list_target_folders(root):
            path = (Path(root) / folder[len(label) + 1:]).resolve()
            if Path(root).resolve() not in path.parents:
                raise ValidationError(msg)
            return path
    path = (Path(targets_root) / folder).resolve()
    if Path(targets_root).resolve() not in path.parents:
        raise ValidationError(msg)
    return path
