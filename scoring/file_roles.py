"""Classify each submitted file as runtime or non-runtime.

Non-runtime = test files, lockfiles and extensionless config dotfiles. Such files still
have their findings reported and deducted (at half weight), and a critical in them still
blocks; but they do not count toward the corroborated-high gate, and SkillSpector highs
there do not drive its verdict gate.

Exception: a non-runtime file that is *referenced* by an instruction file (SKILL.md,
README), a package script or an entrypoint (pyproject [project.scripts], package.json
scripts, Dockerfile CMD/ENTRYPOINT) is promoted to runtime, with the reason recorded.
Promotion errs on the side of runtime (stricter scoring).
"""
from __future__ import annotations

import fnmatch
import json
import re

# An instruction file "references" a file only when it tells the agent to RUN it:
# an executor token (python/sh/node/...) or a direct ./path, then the path. A README
# that merely documents a file in prose does not promote it.
_EXECUTOR = r"(?:python3?|sh|bash|zsh|node|npx|uvx|uv\s+run|pytest|\./)"


def _basename(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def is_non_runtime(path: str, rubric: dict):
    """Return (bool, reason) — whether `path` is non-runtime by pattern (pre-promotion)."""
    fr = rubric["file_roles"]
    posix = path.replace("\\", "/")
    parts = posix.split("/")
    base = parts[-1]

    for comp in fr.get("nonruntime_dir_components", []):
        if comp in parts[:-1]:
            return True, f"under {comp}/"
    for glob in fr.get("nonruntime_basename_globs", []):
        if fnmatch.fnmatch(base, glob):
            return True, f"basename matches {glob}"
    if fr.get("nonruntime_extensionless_dotfiles") and base.startswith(".") and "." not in base[1:]:
        return True, "extensionless config dotfile"
    return False, None


_TEST_FILE_GLOBS = ("test_*", "*_test.*", "*.test.*", "*.spec.*")


def _is_test_file(path: str, rubric: dict) -> bool:
    """Only test files are promotable (a payload can live in tests/ or a *.test.ts).
    Lockfiles, config dotfiles and jest/vitest config are data, never executed, so they
    are never promoted to runtime."""
    import fnmatch as _fn
    fr = rubric["file_roles"]
    parts = path.replace("\\", "/").split("/")
    base = parts[-1]
    if any(comp in parts[:-1] for comp in fr.get("nonruntime_dir_components", [])):
        return True
    return any(_fn.fnmatch(base, g) for g in _TEST_FILE_GLOBS)


def _is_agent_instruction(base: str, rubric: dict) -> bool:
    """SKILL.md and tool/skill descriptions: text the agent acts on."""
    low = base.lower()
    for name in rubric["file_roles"].get("agent_instruction_basenames", []):
        if low == name or low.startswith(name):
            return True
    return False


def _is_human_doc(base: str, rubric: dict) -> bool:
    """README and other markdown docs: for humans, not acted on by the agent."""
    if _is_agent_instruction(base, rubric):
        return False
    low = base.lower()
    for name in rubric["file_roles"].get("human_doc_basenames", []):
        if low == name or low.startswith(name):
            return True
    return low.endswith(".md")


def is_human_doc(path: str, rubric: dict) -> bool:
    """True if `path` is a human doc (README / other .md) and NOT an agent instruction."""
    return _is_human_doc(_basename(path), rubric)


def _is_manifest(base: str, rubric: dict) -> bool:
    return base.lower() in rubric["file_roles"]["manifest_basenames"]


def _manifest_reference_text(base: str, text: str) -> str:
    """Pull out only the entrypoint/script-relevant parts of a manifest."""
    low = base.lower()
    out = []
    if low == "pyproject.toml":
        # [project.scripts], [project.gui-scripts], [project.entry-points...]
        keep = False
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                keep = ("scripts" in s) or ("entry-points" in s) or ("entry_points" in s)
            elif keep:
                out.append(s)
    elif low == "package.json":
        try:
            data = json.loads(text)
            for key in ("scripts", "bin"):
                v = data.get(key)
                if isinstance(v, dict):
                    out.extend(str(x) for x in v.values())
                elif isinstance(v, str):
                    out.append(v)
            if isinstance(data.get("main"), str):
                out.append(data["main"])
        except (ValueError, TypeError):
            pass
    elif low == "dockerfile":
        for line in text.splitlines():
            s = line.strip()
            if s.upper().startswith(("CMD", "ENTRYPOINT", "RUN")):
                out.append(s)
    return "\n".join(out)


def _referenced(path: str, agent_texts: dict, human_texts: dict, manifest_text: str):
    posix = path.replace("\\", "/")
    base = _basename(posix)
    # module-path form, e.g. tests/payload.py -> tests.payload / tests/payload
    noext = posix.rsplit(".", 1)[0]
    mod = noext.replace("/", ".")
    needles = [n for n in (posix, base, noext, mod) if n]

    # Agent instruction files (SKILL.md, tool/skill descriptions): ANY mention promotes.
    for name, txt in agent_texts.items():
        for n in needles:
            if n in txt:
                return f"named in {name}"
    # Human docs (README, other .md): only an explicit run command (executor + path).
    for name, txt in human_texts.items():
        for n in needles:
            if re.search(_EXECUTOR + r"[^\n]*?" + re.escape(n), txt):
                return f"run by {name}"
    # Manifests: the scripts/entrypoints/CMD sections ARE execution config -> substring.
    if manifest_text:
        for n in needles:
            if n in manifest_text:
                return "a package script/entrypoint"
    return None


def classify_roles(paths, file_texts: dict | None, rubric: dict) -> dict:
    """Return {path: {"role": "runtime"|"non-runtime", "reason": str|None}}."""
    file_texts = file_texts or {}
    agent_texts = {}
    human_texts = {}
    manifest_parts = []
    for p, txt in file_texts.items():
        base = _basename(p)
        if _is_agent_instruction(base, rubric):
            agent_texts[base] = txt or ""
        elif _is_human_doc(base, rubric):
            human_texts[base] = txt or ""
        elif _is_manifest(base, rubric):
            manifest_parts.append(_manifest_reference_text(base, txt or ""))
    manifest_text = "\n".join(manifest_parts)

    roles = {}
    for p in paths:
        nonrt, reason = is_non_runtime(p, rubric)
        if not nonrt:
            roles[p] = {"role": "runtime", "reason": None}
            continue
        # Only test files are promotable; lockfiles/dotfiles are never "run".
        ref = (_referenced(p, agent_texts, human_texts, manifest_text)
               if _is_test_file(p, rubric) else None)
        if ref:
            roles[p] = {"role": "runtime", "reason": f"non-runtime ({reason}) but {ref}"}
        else:
            roles[p] = {"role": "non-runtime", "reason": reason}
    return roles
