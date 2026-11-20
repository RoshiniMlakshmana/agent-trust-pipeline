"""The detection versions a listing was last checked with (P3-6).

    {"semgrep_ruleset", "behaviour_rules", "ioc_list", "scanner_image", "rubric"}

When any of them changes (a draft rule was approved, a new IOC list, a rebuilt scanner image or a new rubric),
`python -m listing recheck-all` re-checks every listed agent. A listing records the versions it passed or was last
re-checked with (`checked_with` in its record); a re-check that could not be completed does not update it, so
the next run tries again.
"""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
KEYS = ("semgrep_ruleset", "behaviour_rules", "ioc_list", "scanner_image", "rubric")


def _read(path: Path, default: str) -> str:
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return default
    return text or default


def _default_ioc():
    """(version, sha256) of the approved known-bad host list in force, or None."""
    import json

    from sandbox import ioc
    lst = ioc.load_approved()
    if lst is None:
        return None
    try:
        sha = json.loads((ioc.INTEL_DIR / ioc.POINTER_NAME).read_text(encoding="utf-8"))["sha256"]
    except (OSError, ValueError, KeyError):
        sha = ""
    return lst.version, sha


def _default_rubric() -> str:
    from scoring import phase2
    return str(phase2.load_rubric_v2()["rubric_version"])


def current_versions(image=None, *, repo=REPO, image_id_fn=None, ioc_fn=None, rubric_fn=None) -> dict:
    """The detection versions in force now. Anything that cannot be determined is named "unknown"/"none", never guessed."""
    from scanners import runner
    image = image or runner.DEFAULT_IMAGE
    found = (ioc_fn or _default_ioc)()
    return {
        "semgrep_ruleset": _read(Path(repo) / "scanners" / "semgrep" / "rules" / "VERSION", "unknown"),
        "behaviour_rules": _read(Path(repo) / "sandbox" / "rules" / "VERSION", "none"),
        "ioc_list": f"{found[0]}:{str(found[1])[:12]}" if found else "none",
        "scanner_image": (image_id_fn or runner.image_id)(image),
        "rubric": (rubric_fn or _default_rubric)(),
    }


def changed(before, after) -> list:
    """Names of the versions that differ. Nothing recorded before means everything is new."""
    before = before if isinstance(before, dict) else {}
    return sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
