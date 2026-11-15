"""Scoring: hard gates first, then sub-scores and a composite grade.

Gate order (CLAUDE.md gate 5, "hard gates before arithmetic"):
  1. Blocked  - any of the hard-gate rules fired.
  2. NotRated - a file both reads secrets and sends out, but nothing blocked it
                ("needs behaviour check -- Phase 2 sandbox").
  3. Passed   - otherwise; sub-scores and a grade are computed.

Every decision carries a gate_reason {rules, triggers} naming what fired.
Weights/deductions live in rubric_v1.yaml. NotRated never counts as 100: a NotRated
sub-score is excluded from the composite entirely.
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from intake.evasion import is_instruction_file

_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_RUBRIC_DIR = Path(__file__).resolve().parent
_LICENCE_NAMES = ("license", "licence", "copying")


def load_rubric(path: str | Path = None) -> dict:
    path = Path(path) if path else _RUBRIC_DIR / "rubric_v1.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _is_high_or_worse(sev: str) -> bool:
    return _SEV_RANK.get(sev, -1) >= _SEV_RANK["high"]


def corroborated_high_files(findings: list) -> dict:
    """file -> set(engines) for files with a >=high finding from 2+ distinct engines."""
    by_file: dict = {}
    for f in findings:
        if _is_high_or_worse(f.get("severity", "")):
            by_file.setdefault(f.get("file", ""), set()).add(f.get("engine", ""))
    return {fp: eng for fp, eng in by_file.items() if len(eng) >= 2}


def _licence_present(intake: dict) -> bool:
    for f in intake.get("files", []):
        base = f.get("path", "").rsplit("/", 1)[-1].lower()
        stem = base.split(".", 1)[0]
        if stem in _LICENCE_NAMES:
            return True
    return False


# ---------------------------------------------------------------------------
# gate
# ---------------------------------------------------------------------------

def evaluate_gate(findings: list, intake: dict, summaries: dict, rubric: dict):
    """Return (gate, gate_reason). gate in {Blocked, NotRated, Passed}."""
    rules: list = []
    triggers: list = []

    # --- Blocked rules (all evaluated; all fired ones recorded) ---
    criticals = [f for f in findings if f.get("severity") == "critical"]
    if criticals:
        rules.append("critical_finding")
        triggers += [f"critical: {f.get('engine')} {f.get('rule_id')} @ {f.get('file')}"
                     for f in criticals]

    if (summaries.get("skillspector") or {}).get("recommendation") == "DO_NOT_INSTALL":
        rules.append("skillspector_do_not_install")
        triggers.append("skillspector verdict: DO_NOT_INSTALL")

    reject_subs = rubric["hard_gate_rejection_reasons"]
    for rj in intake.get("rejected_files", []):
        reason = (rj.get("reason") or "").lower()
        if any(sub in reason for sub in reject_subs):
            rules.append("intake_hard_gate_rejection")
            triggers.append(f"intake rejected {rj.get('path')}: {rj.get('reason')}")

    for f in intake.get("files", []):
        if f.get("evasion_flags"):
            rules.append("intake_evasion_padding")
            cats = ",".join(e["category"] for e in f["evasion_flags"])
            triggers.append(f"intake evasion in {f.get('path')}: {cats}")

    for f in intake.get("files", []):
        if is_instruction_file(f.get("path", "")) and f.get("unicode_flags"):
            rules.append("intake_hidden_unicode")
            cats = ",".join(e["category"] for e in f["unicode_flags"])
            triggers.append(f"intake hidden unicode in {f.get('path')}: {cats}")

    corr = corroborated_high_files(findings)
    if corr:
        rules.append("corroborated_high")
        for fp, engs in sorted(corr.items()):
            triggers.append(f"high from {len(engs)} engines on {fp}: {','.join(sorted(engs))}")

    if rules:
        # de-duplicate rule names, preserve order
        seen = []
        for r in rules:
            if r not in seen:
                seen.append(r)
        return "Blocked", {"rules": seen, "triggers": triggers}

    # --- NotRated: secret-read + outbound on the same file ---
    secret_rules = set(rubric["notrated"]["secret_reference_rules"])
    outbound_rules = set(rubric["notrated"]["outbound_rules"])
    by_file: dict = {}
    for f in findings:
        entry = by_file.setdefault(f.get("file", ""), {"secret": [], "outbound": []})
        if f.get("rule_id") in secret_rules:
            entry["secret"].append(f)
        if f.get("rule_id") in outbound_rules:
            entry["outbound"].append(f)
    for fp, e in sorted(by_file.items()):
        if e["secret"] and e["outbound"]:
            trig = (f"{fp}: reads secrets ("
                    + ",".join(sorted({f['rule_id'] for f in e['secret']}))
                    + ") and sends out ("
                    + ",".join(sorted({f['rule_id'] for f in e['outbound']})) + ")")
            return "NotRated", {"rules": ["needs_behaviour_check"], "triggers": [trig]}

    return "Passed", {"rules": [], "triggers": []}


# ---------------------------------------------------------------------------
# sub-scores + grade
# ---------------------------------------------------------------------------

def _artifact_security(findings: list, rubric: dict) -> float:
    cfg = rubric["artifact_security"]
    score = float(cfg["base"])
    for f in findings:
        score -= cfg["deductions"].get(f.get("severity", "info"), 0)
    return max(0.0, min(100.0, score))


def _provenance(intake: dict, rubric: dict):
    """Provenance score 0-100, or "NotRated" when there is nothing to rate.

    A local submission with no source repo and no licence file has no provenance
    signal at all; that is unrated, not a measured zero, so it is NotRated (excluded
    from the composite) rather than scored 0.
    """
    comp = rubric["provenance"]["components"]
    src = intake.get("source", {}) or {}
    is_git = src.get("kind") == "git"
    has_licence = _licence_present(intake)
    if not is_git and not has_licence:
        return "NotRated"

    total = 0
    if is_git:
        total += comp["source_repo_present"]
        if src.get("commit"):
            total += comp["pinned_commit"]
    if has_licence:
        total += comp["licence_present"]
    return float(min(100, total))


def compute_subscores(findings: list, intake: dict, rubric: dict,
                      maintenance_metadata: dict | None = None) -> dict:
    subscores: dict = {
        "artifact_security": _artifact_security(findings, rubric),
        "provenance": _provenance(intake, rubric),
        "maintenance": "NotRated",
        "behaviour": "NotRated",
        "disclosure": "NotRated",
    }
    for name in rubric.get("phase1_not_rated", []):
        subscores[name] = "NotRated"
    return subscores


def composite_grade(subscores: dict, rubric: dict, corroborated: bool) -> str:
    weights = rubric["weights"]
    rated = {k: v for k, v in subscores.items() if isinstance(v, (int, float))}
    total_w = sum(weights[k] for k in rated)
    if total_w == 0:
        return "F"
    composite = sum(v * weights[k] for k, v in rated.items()) / total_w

    bands = rubric["grade_bands"]
    grade = "F"
    for letter in ("A", "B", "C", "D", "F"):
        if composite >= bands[letter]:
            grade = letter
            break
    # cap a corroborated high at the configured grade (defensive; also hard-gates)
    if corroborated:
        cap = rubric["grade_cap_corroborated_high"]
        order = ["A", "B", "C", "D", "F"]
        if order.index(grade) < order.index(cap):
            grade = cap
    return grade


# ---------------------------------------------------------------------------
# top-level
# ---------------------------------------------------------------------------

def score_submission(findings: list, intake: dict, summaries: dict | None = None,
                     not_evaluated: list | None = None, rubric: dict | None = None,
                     maintenance_metadata: dict | None = None) -> dict:
    rubric = rubric or load_rubric()
    summaries = summaries or {}
    gate, gate_reason = evaluate_gate(findings, intake, summaries, rubric)

    if gate in ("Blocked", "NotRated"):
        subscores = {
            "artifact_security": "NotRated", "provenance": "NotRated",
            "maintenance": "NotRated", "behaviour": "NotRated", "disclosure": "NotRated",
        }
        grade = None
    else:
        subscores = compute_subscores(findings, intake, rubric, maintenance_metadata)
        grade = composite_grade(subscores, rubric, corroborated=bool(corroborated_high_files(findings)))

    return {
        "gate": gate,
        "subscores": subscores,
        "composite_grade": grade,
        "not_evaluated": list(not_evaluated or []),
        "rubric_version": rubric["rubric_version"],
        "gate_reason": gate_reason,
    }
