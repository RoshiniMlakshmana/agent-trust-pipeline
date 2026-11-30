"""Coverage gate (rubric v1.9, fail closed): how much of the runtime code did a code engine actually analyse?

Intake refuses most compiled and non-Python/JS/TS/shell code, and Semgrep and Bandit read only Python, JavaScript,
TypeScript and shell, so a C, Go, Rust or Java repository (or one made of binaries) has almost nothing analysed. The
other engines (SkillSpector, Aguara, intent rules) read the accepted text files, which includes those same languages
only when intake accepted them; a file intake refused was never read by any engine. So a code file counts as
analysed only when its language is one the engines read AND intake accepted it.

Counted: runtime files (not tests/lock files) whose extension is a known programming language or a compiled binary,
accepted or refused. Not counted: prose, data and config files (README, JSON, YAML, Dockerfile, ...). A target with no
code at all (a skill made of instructions) has nothing to cover, so this check does not apply to it.
"""
from __future__ import annotations

from pathlib import PurePosixPath


def _language_of(path: str, ext_map: dict) -> str | None:
    return ext_map.get(PurePosixPath(path.replace("\\", "/")).suffix.lower())


def coverage(intake: dict, rubric: dict, role_of) -> dict | None:
    """{runtime_code_files, analysed, pct, languages:[{name, files, analysed}]} or None when there is no runtime code."""
    cfg = rubric.get("coverage") or {}
    ext_map = {}
    for name, exts in (cfg.get("languages") or {}).items():
        for x in exts:
            ext_map[x.lower()] = name
    analysed_langs = set(cfg.get("analysed_languages") or [])
    accepted = {e.get("path", "") for e in intake.get("files", [])}
    rows = {}
    total = done = 0
    for p in sorted(accepted | {e.get("path", "") for e in intake.get("rejected_files", [])}):
        lang = _language_of(p, ext_map) if p else None
        if lang is None or role_of(p) != "runtime":
            continue
        ok = lang in analysed_langs and p in accepted
        r = rows.setdefault(lang, {"name": lang, "files": 0, "analysed": 0})
        r["files"] += 1
        r["analysed"] += 1 if ok else 0
        total += 1
        done += 1 if ok else 0
    if not total:
        return None
    langs = sorted(rows.values(), key=lambda r: (-r["files"], r["name"]))
    return {"runtime_code_files": total, "analysed": done, "pct": int(100 * done / total),
            "languages": [{"name": r["name"], "files": r["files"], "analysed": r["analysed"] == r["files"]
                           and r["name"] in analysed_langs} for r in langs]}


def coverage_triggers(cov: dict | None, rubric: dict) -> list:
    """Gate triggers (empty = enough was analysed). Under the minimum share of runtime code files analysed, or the
    largest language has no engine."""
    if not cov:
        return []
    cfg = rubric.get("coverage") or {}
    minimum = float(cfg.get("min_analysed_fraction", 0.5)) * 100
    reason = cfg.get("reason", "Most of this code could not be analysed by our scanners - needs human review")
    langs = cov["languages"]
    unanalysed = [f"{l['name']} ({l['files']} file{'s' if l['files'] != 1 else ''})" for l in langs if not l["analysed"]]
    why = []
    if cov["pct"] < minimum:
        why.append(f"{cov['analysed']} of {cov['runtime_code_files']} runtime code files analysed ({cov['pct']}%, "
                   f"minimum {int(minimum)}%)")
    best_read = max((l["files"] for l in langs if l["analysed"]), default=0)
    if langs and not langs[0]["analysed"] and langs[0]["files"] > best_read and not (cov["pct"] < minimum):
        why.append(f"the largest language, {langs[0]['name']}, has no engine that analyses it")
    if not why:
        return []
    return [f"{reason}: " + "; ".join(why) + "; not analysed: " + ", ".join(unanalysed)]
