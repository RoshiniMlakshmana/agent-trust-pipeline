"""Find the agent inside a downloaded repository, and check what it reaches outside its own folder.

Nothing here runs or imports submitted code: it lists folders and reads a few small text files (names and import
lines). It changes no rule, gate or verdict by itself.

Markers of an agent folder: a SKILL.md; a package.json or pyproject.toml that depends on an MCP SDK; a seller manifest
file (atp-manifest.json, seller-manifest.json or manifest.json that loads as a seller manifest).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MAX_DEPTH = 5
_SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor", "site-packages"}
_MANIFEST_NAMES = ("atp-manifest.json", "seller-manifest.json", "manifest.json")
_MAX_READ = 256 * 1024

_NPM_MCP = re.compile(r'"(?:@modelcontextprotocol/sdk|fastmcp|mcp-framework|@modelcontextprotocol/server[\w-]*)"')
_PY_MCP = re.compile(r'(?im)(?:^|["\'\s,\[])(?:mcp|fastmcp)(?:\[[^\]]*\])?\s*(?:[<>=!~;,"\']|$)')


class AgentPathError(Exception):
    """The requested folder does not exist in the repository (or tries to leave it)."""


class NeedsChoice(Exception):
    """Several agent folders were found: the user chooses one. Not a failure."""

    def __init__(self, candidates):
        super().__init__("several agent folders were found")
        self.candidates = list(candidates)


def _read(p: Path) -> str:
    try:
        with open(p, "rb") as f:
            return f.read(_MAX_READ).decode("utf-8", "replace")
    except OSError:
        return ""


def _is_manifest(p: Path) -> bool:
    try:
        from intake.seller_manifest import load_manifest
        load_manifest(p)
        return True
    except Exception:
        return False


def has_marker(d: Path) -> bool:
    try:
        names = {e.name: e for e in d.iterdir() if e.is_file() and not e.is_symlink()}
    except OSError:
        return False
    if any(n.lower() == "skill.md" for n in names):
        return True
    if "package.json" in names and _NPM_MCP.search(_read(names["package.json"])):
        return True
    if "pyproject.toml" in names and _PY_MCP.search(_read(names["pyproject.toml"])):
        return True
    return any(n in names and _is_manifest(names[n]) for n in _MANIFEST_NAMES)


def find_candidates(root) -> list:
    """Repository-relative posix paths of the agent folders; "" means the repository root.
    If the root itself is an agent folder it is the only candidate; otherwise the outermost agent folders."""
    root = Path(root)
    if has_marker(root):
        return [""]
    found = []

    def walk(d: Path, depth: int):
        try:
            subs = sorted(e for e in d.iterdir() if e.is_dir() and not e.is_symlink()
                          and e.name not in _SKIP_DIRS and not e.name.startswith("."))
        except OSError:
            return
        for s in subs:
            if has_marker(s):
                found.append(s.relative_to(root).as_posix())      # outermost only: no walk inside it
            elif depth < MAX_DEPTH:
                walk(s, depth + 1)

    walk(root, 1)
    return found


def resolve_subpath(root, subpath: str) -> Path:
    """The folder `subpath` inside `root`, or AgentPathError. Rejects "..", absolute paths and anything missing."""
    sp = (subpath or "").strip().strip("/")
    if not sp:
        return Path(root)
    parts = sp.replace("\\", "/").split("/")
    if sp.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", sp) or ".." in parts or "" in parts or "\x00" in sp:
        raise AgentPathError("That folder path is not accepted.")
    base = Path(root).resolve()
    target = (base / "/".join(parts)).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        raise AgentPathError("That folder path is not accepted.") from None
    if not target.is_dir():
        raise AgentPathError("That folder was not found in the repository.")
    return target


# ---- what the chosen folder reaches outside itself ------------------------------------------------------------------

_PY_REL = re.compile(r"(?m)^\s*from\s+(\.+)\s*([\w.]*)\s+import\b")
_JS_REL = re.compile(r"""(?:from\s+|require\(\s*|import\(\s*|import\s+)['"](\.{1,2}/[^'"\n]*|\.\.)['"]""")
_PKG_PATH = re.compile(r'"(?:file|link|portal):(\.{1,2}/[^"]*|\.\.)"')
_TOML_PATH = re.compile(r'''path\s*=\s*["'](\.\.?/[^"']*|\.\.)["']''')
_REQ_PATH = re.compile(r"(?m)^\s*(?:-e|-r|--requirement|--editable)\s+(\.\.?/\S*|\.\.)")
_CODE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
_JS_TRY = ("", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", "/index.js", "/index.ts")
_MAX_FILES = 3000
_MAX_REPORT = 20


def _inside(p: Path, base: Path) -> bool:
    try:
        p.relative_to(base)
        return True
    except ValueError:
        return False


def outside_references(root, chosen: str) -> list:
    """Repository-relative paths that code in the chosen folder imports or depends on but that lie outside it.
    Only references that resolve to something that exists in the repository are reported; nothing is read or run
    beyond the import lines."""
    root = Path(root).resolve()
    if not chosen:
        return []
    base = (root / chosen).resolve()
    out, seen = [], 0

    def add(target: Path):
        if _inside(target, root) and not _inside(target, base):
            rel = target.relative_to(root).as_posix() or "."
            if rel not in out and len(out) < _MAX_REPORT:
                out.append(rel)

    for dirpath, dirs, files in _walk(base):
        for name in files:
            seen += 1
            if seen > _MAX_FILES:
                return out
            f = Path(dirpath) / name
            low = name.lower()
            ext = f.suffix.lower()
            if ext in _CODE_EXT:
                text = _read(f)
                here = f.parent
                if ext == ".py":
                    for m in _PY_REL.finditer(text):
                        up = here
                        for _ in range(len(m.group(1)) - 1):
                            up = up.parent
                        mod = m.group(2).split(".")[0] if m.group(2) else ""
                        tgt = up / mod if mod else up
                        if not _inside(up, base):
                            for cand in ((tgt, tgt.with_suffix(".py")) if mod else (up,)):
                                if cand.exists():
                                    add(cand)
                                    break
                else:
                    for m in _JS_REL.finditer(text):
                        tgt = (here / m.group(1)).resolve()
                        if not _inside(tgt, base):
                            for sfx in _JS_TRY:
                                cand = Path(str(tgt) + sfx)
                                if cand.exists():
                                    add(cand)
                                    break
            elif low == "package.json":
                for m in _PKG_PATH.finditer(_read(f)):
                    tgt = (f.parent / m.group(1)).resolve()
                    if tgt.exists():
                        add(tgt)
            elif low == "pyproject.toml":
                for m in _TOML_PATH.finditer(_read(f)):
                    tgt = (f.parent / m.group(1)).resolve()
                    if tgt.exists():
                        add(tgt)
            elif low.startswith("requirements") and low.endswith(".txt"):
                for m in _REQ_PATH.finditer(_read(f)):
                    tgt = (f.parent / m.group(1)).resolve()
                    if tgt.exists():
                        add(tgt)
    return out


def _walk(base: Path):
    import os
    for dirpath, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()]
        yield dirpath, dirs, [f for f in files if not (Path(dirpath) / f).is_symlink()]
