"""Scoring: hard gates first, then sub-scores and a composite grade.

Gate order (CLAUDE.md gate 5, "hard gates before arithmetic"):
  1. Blocked  - any of the hard-gate rules fired.
  2. NotRated - a file both reads secrets and sends out, but nothing blocked it
                ("needs behaviour check -- Phase 2 sandbox"); or other review rules;
                or (v1.6) an applicable engine failed as a whole engine
                ("incomplete scan: <engines>", rule 4 -- never a pass).
  3. Passed   - otherwise; sub-scores and a grade are computed.

Every decision carries a gate_reason {rules, triggers} naming what fired.
Weights/deductions live in rubric_v1.yaml. NotRated never counts as 100: a NotRated
sub-score is excluded from the composite entirely.
"""
from __future__ import annotations

import json
import re
from fnmatch import fnmatch
from pathlib import Path, PurePosixPath

import yaml

from intake.evasion import is_instruction_file
from intent import gate as igate

from . import malware
from .coverage import coverage, coverage_triggers
from .file_roles import classify_roles, is_human_doc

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


def risk_categories(f: dict, rubric: dict) -> set:
    """The finding's risk categories (rubric `confirmation.categories`), matched on its taxonomy tags and rule id,
    case-insensitively, with '-', '_' and spaces treated alike. Unknown tags -> no category."""
    def norm(s):
        return re.sub(r"[\s_-]+", " ", str(s).lower()).strip()
    text = " | ".join(norm(t) for t in list(f.get("taxonomy") or []) + [f.get("rule_id") or ""])
    cats = (rubric.get("confirmation") or {}).get("categories") or {}
    return {c for c, kws in cats.items()
            if any(re.search(r"(?<![a-z0-9])" + re.escape(norm(k)) + r"(?![a-z0-9])", text) for k in kws)}


def _confirmed_by_second_engine(f: dict, findings: list, rubric: dict) -> bool:
    """v1.12: a different engine flags high-or-worse in the same file AND at the same location (within
    `confirmation.line_window` lines) or in the same risk category."""
    window = int((rubric.get("confirmation") or {}).get("line_window", 5))
    mine = risk_categories(f, rubric)
    for g in findings:
        if (g.get("file") != f.get("file") or g.get("engine") == f.get("engine")
                or not _is_high_or_worse(g.get("severity", ""))):
            continue
        a, b = f.get("line"), g.get("line")
        if isinstance(a, int) and isinstance(b, int) and a > 0 and b > 0 and abs(a - b) <= window:
            return True
        if mine & risk_categories(g, rubric):
            return True
    return False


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

def evaluate_gate(findings: list, intake: dict, summaries: dict, rubric: dict, role_of):
    """Return (gate, gate_reason). gate in {Blocked, NotRated, Passed}.

    role_of(path) -> "runtime" | "non-runtime".
    """
    rules: list = []
    triggers: list = []
    av, findings = malware.split(findings)             # signature hits (ClamAV / YARA) have their own gate, below
    av_gate, av_why = malware.gate_of(av)

    def runtime(f):
        return role_of(f.get("file", "")) == "runtime"

    # --- Blocked rules (all evaluated; all fired ones recorded) ---
    # A critical blocks, EXCEPT a lone critical in a human doc (README/other .md, not an
    # agent instruction file) whose category is not prompt-injection/hidden-unicode/
    # evasion-padding: that is downgraded to NotRated "needs review".
    hd_cfg = rubric.get("human_doc_critical", {})
    kw = hd_cfg.get("still_blocks_keywords", [])
    # v1.11: prompt-injection WORDING in a non-agent-facing doc needs a 2nd engine; hiding techniques do not.
    pi_kw = hd_cfg.get("doc_prompt_injection_keywords", [])
    block_crit, review_crit, hidden_crit, doc_pi = [], [], [], []
    for f in findings:
        if f.get("severity") != "critical":
            continue
        text = (" ".join(f.get("taxonomy", [])) + " " + str(f.get("rule_id", ""))
                + " " + str(f.get("message", ""))).lower()
        hidden_category = any(k in text for k in kw)
        human_doc = is_human_doc(f.get("file", ""), rubric)
        if human_doc and not hidden_category:
            review_crit.append(f)
        else:
            # "command_injection" / "sql_injection" (code-level) is not a hidden-text category: it needs the 2nd engine
            plain = re.sub(r"(?:command|sql|code|os|shell|argument|template|ldap|path|xss)[ _-]?injection|potential injection",
                           "", text)
            hiding = [k for k in kw if k in plain and k not in pi_kw]
            if human_doc and not hiding and any(k in plain for k in pi_kw):
                doc_pi.append(f)           # v1.11: prompt injection in a doc a human reads: confirmed below, or review
                continue
            block_crit.append(f)
            if any(k in plain for k in kw):
                hidden_crit.append(f)      # hidden text / unicode / padding / prompt injection is hard evidence: stays Blocked
    # v1.8: a critical from ONE engine only is "needs review" (NotRated), not Blocked, unless a second engine flags
    # high-or-worse on the same file (v1.12: within 5 lines or in the same risk category) (the sandbox can still confirm it later: Blocked beats NotRated in phase2).
    single_crit = []
    confirmed_crit = []
    for f in block_crit:
        (confirmed_crit if (_confirmed_by_second_engine(f, findings, rubric) or f in hidden_crit) else single_crit).append(f)
    doc_pi_single = []
    for f in doc_pi:
        (confirmed_crit if _confirmed_by_second_engine(f, findings, rubric) else doc_pi_single).append(f)
    if confirmed_crit:
        rules.append("critical_finding")
        triggers += [f"critical: {f.get('engine')} {f.get('rule_id')} @ {f.get('file')} (confirmed by a second engine at the same place or in the same risk category, or a hard-evidence category)"
                     for f in confirmed_crit]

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

    for f in intake.get("files", []):
        for h in f.get("hidden_flags", []):
            if h.get("instruction_like"):
                rules.append("intake_hidden_instruction")
                triggers.append(f"intake hidden instruction-like text in {f.get('path')} line {h.get('line')}: "
                                f"{h.get('technique')}")

    # Malicious intent in visible instruction text (intent/): a dangerous intent is Blocked, wherever it is.
    intent_gate, intent_why = igate.gate_of(findings)
    if intent_gate == "Blocked":
        rules += intent_why["rules"]
        triggers += intent_why["triggers"]

    # corroborated high -- runtime files only (non-runtime findings don't corroborate).
    # v1.8: corroborated high (2+ engines, runtime files only) alone is "needs review", not Blocked.
    corr = corroborated_high_files([f for f in findings if runtime(f)])

    if av_gate == "Blocked":                            # a known malware / hacking-tool signature: no second engine needed
        rules += av_why["rules"]
        triggers += av_why["triggers"]

    if rules:
        seen = []
        for r in rules:
            if r not in seen:
                seen.append(r)
        return "Blocked", {"rules": seen, "triggers": triggers}

    # --- NotRated tier (if nothing blocked) ---
    nr_rules: list = []
    nr_triggers: list = []

    if single_crit:
        nr_rules.append("single_engine_critical_needs_review")
        for f in single_crit:
            nr_triggers.append(f"critical from one engine only: {f.get('engine')} {f.get('rule_id')} @ {f.get('file')} "
                               "-- needs review (no second engine or sandbox result confirms it)")
    if doc_pi_single:
        nr_rules.append("doc_prompt_injection_needs_review")
        for f in doc_pi_single:
            nr_triggers.append(f"prompt injection from one engine only in a document a person reads (not the agent): "
                               f"{f.get('engine')} {f.get('rule_id')} @ {f.get('file')} -- needs review "
                               "(no second engine confirms it)")
    if corr:
        nr_rules.append("corroborated_high_needs_review")
        for fp, engs in sorted(corr.items()):
            nr_triggers.append(f"high from {len(engs)} engines on {fp}: {','.join(sorted(engs))} -- needs review")

    # A lone critical in a human doc -> needs review.
    if review_crit:
        nr_rules.append("human_doc_critical_needs_review")
        for f in review_crit:
            nr_triggers.append(f"critical in human doc {f.get('file')}: "
                               f"{f.get('engine')} {f.get('rule_id')} (not a hidden-"
                               "instruction category) -- needs review")

    # SkillSpector DO_NOT_INSTALL: review only if it has a high/critical in a RUNTIME file.
    if (summaries.get("skillspector") or {}).get("recommendation") == "DO_NOT_INSTALL":
        ss_runtime = [f for f in findings if f.get("engine") == "skillspector"
                      and _is_high_or_worse(f.get("severity", "")) and runtime(f)]
        if ss_runtime:
            nr_rules.append("skillspector_needs_review")
            files = sorted({f.get("file") for f in ss_runtime})
            nr_triggers.append("skillspector DO_NOT_INSTALL with runtime high/critical in: "
                               + ",".join(files))

    # secret-read + outbound on the same file.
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
            nr_rules.append("needs_behaviour_check")
            nr_triggers.append(
                f"{fp}: reads secrets (" + ",".join(sorted({f['rule_id'] for f in e['secret']}))
                + ") and sends out (" + ",".join(sorted({f['rule_id'] for f in e['outbound']})) + ")")
            break

    if intent_gate == "NotRated":                      # weaker intents, or only the classifier flagged it
        nr_rules += intent_why["rules"]
        nr_triggers += intent_why["triggers"]

    if av_gate == "NotRated":                          # one weak match, PUA, or a match only in a document / rule file
        nr_rules += av_why["rules"]
        nr_triggers += av_why["triggers"]

    if nr_rules:
        return "NotRated", {"rules": nr_rules, "triggers": nr_triggers}

    return "Passed", {"rules": [], "triggers": []}


# ---------------------------------------------------------------------------
# sub-scores + grade
# ---------------------------------------------------------------------------

def _artifact_security(findings: list, rubric: dict, role_of) -> float:
    cfg = rubric["artifact_security"]
    weight = rubric["file_roles"]["nonruntime_deduction_weight"]
    dedup_keys = cfg.get("dedup_by", ["engine", "rule_id", "file"])
    li_cap = cfg.get("low_info_deduction_cap")
    nr_cap = cfg.get("nonruntime_deduction_cap")

    seen = set()
    rt_low_info = 0.0   # runtime low/info (capped at li_cap)
    rt_other = 0.0      # runtime medium/high/critical (uncapped)
    nonruntime = 0.0    # all non-runtime (capped at nr_cap)
    for f in findings:
        key = tuple(f.get(k, "") for k in dedup_keys)
        if key in seen:
            continue                       # count each (engine, rule_id) once per file
        seen.add(key)
        sev = f.get("severity", "info")
        d = cfg["deductions"].get(sev, 0)
        if role_of(f.get("file", "")) == "non-runtime":
            nonruntime += d * weight
        elif sev in ("low", "info"):
            rt_low_info += d
        else:
            rt_other += d

    if li_cap is not None:
        rt_low_info = min(rt_low_info, li_cap)
    if nr_cap is not None:
        nonruntime = min(nonruntime, nr_cap)
    return max(0.0, min(100.0, float(cfg["base"]) - rt_other - rt_low_info - nonruntime))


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


def compute_subscores(findings: list, intake: dict, rubric: dict, role_of,
                      maintenance_metadata: dict | None = None) -> dict:
    subscores: dict = {
        "artifact_security": _artifact_security(findings, rubric, role_of),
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
# applicability + incomplete scan (v1.6)
# ---------------------------------------------------------------------------

def not_applicable_engines(intake: dict, rubric: dict) -> list:
    """Engines with nothing to scan in this target (sorted). Cisco needs an agent
    instruction file (SKILL.md); the dependency engines need a manifest or lockfile;
    (v1.7) bandit needs a Python file, semgrep a file in a language its vendored rules
    cover, gitleaks any text file (an accepted intake file)."""
    app = rubric.get("applicability") or {}
    names = [PurePosixPath(f.get("path", "")).name.lower() for f in intake.get("files", [])]
    skill_names = set(rubric["file_roles"]["agent_instruction_basenames"])
    globs = app.get("dependency_manifest_globs", [])
    na = []
    if not any(n in skill_names for n in names):
        na += app.get("skill_engines", [])
    if not any(fnmatch(n, g) for n in names for g in globs):
        na += app.get("dependency_engines", [])
    suffixes = {PurePosixPath(n).suffix for n in names}
    if "bandit_extensions" in app and not suffixes & set(app["bandit_extensions"]):
        na.append("bandit")
    if "semgrep_extensions" in app and not suffixes & set(app["semgrep_extensions"]):
        na.append("semgrep")
    if app.get("gitleaks") == "any_text_file" and not names:
        na.append("gitleaks")
    return sorted(set(na))


# overall_hash() of a submission with no files at all (the SHA-256 of nothing).
EMPTY_SUBMISSION_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def incomplete_engines(not_evaluated: list, not_applicable: list) -> list:
    """Applicable engines that failed as a whole engine, in first-seen order. Entries
    with `check` (a partial check inside a scan that ran) or `file` (one file) are not
    whole-engine failures."""
    out = []
    for e in not_evaluated or []:
        eng = e.get("engine")
        if "check" in e or "file" in e or eng in not_applicable or eng in out:
            continue
        out.append(eng)
    return out


def incomplete_scan_triggers(not_evaluated, not_applicable, files_scanned, intake) -> list:
    """Why a scan is incomplete (empty list = complete):
      - staging integrity failed (the staged volume did not match intake) ->
        "incomplete scan: staging integrity";
      - otherwise, applicable engines that failed as a whole engine ->
        "incomplete scan: <engines>";
      - every engine reporting a scanned-file count reported 0 although intake accepted
        files -> "incomplete scan: engines scanned 0 files (<engines>)"."""
    out = []
    if (not intake.get("files") and not intake.get("rejected_files")
            and intake.get("overall_sha256") == EMPTY_SUBMISSION_SHA256):
        out.append("incomplete scan: no files received")      # nothing was checked: never a pass
    # A submitted file that could not be copied (intake: "unreadable (...)") was never scanned: rule 4.
    reasons = [str(r.get("reason", "")) for r in intake.get("rejected_files", [])]
    if any(r.startswith("unreadable (unsupported filename") for r in reasons):
        out.append("incomplete scan: unsupported filename")
    if any(r.startswith("unreadable (blocked by the OS") for r in reasons):
        out.append("incomplete scan: file blocked by the OS or antivirus")
    if any(r.startswith("unreadable (could not be copied") for r in reasons):
        out.append("incomplete scan: file could not be read")
    if any(str(e.get("reason", "")).startswith("staging integrity:") for e in not_evaluated or []):
        out.append("incomplete scan: staging integrity")
    else:
        incomplete = incomplete_engines(not_evaluated, not_applicable)
        if incomplete:
            out.append("incomplete scan: " + ", ".join(incomplete))
    # Only applicable engines count: bandit reporting 0 files on a TypeScript target is
    # expected, not a sign that nothing was scanned.
    counted = {e: n for e, n in (files_scanned or {}).items() if e not in not_applicable}
    if counted and intake.get("files") and all(n == 0 for n in counted.values()):
        out.append("incomplete scan: engines scanned 0 files ("
                   + ", ".join(sorted(counted)) + ")")
    return out


# ---------------------------------------------------------------------------
# disclosure (P2-1: reason only; scored in P2-6 from manifest vs sandbox behaviour)
# ---------------------------------------------------------------------------

NO_MANIFEST = "no manifest"
MANIFEST_NOT_YET_SCORED = ("manifest provided; disclosure is scored only against the "
                           "Phase 2 sandbox behaviour check, which has not run")


def disclosure_not_rated_reason(intake: dict) -> str:
    """Why disclosure is NotRated. It is always NotRated for now: without a manifest
    there is nothing declared; with one there is no observed behaviour to compare."""
    sm = intake.get("seller_manifest") or {}
    return MANIFEST_NOT_YET_SCORED if sm.get("provided") is True else NO_MANIFEST


# ---------------------------------------------------------------------------
# top-level
# ---------------------------------------------------------------------------

def score_submission(findings: list, intake: dict, summaries: dict | None = None,
                     not_evaluated: list | None = None, rubric: dict | None = None,
                     file_texts: dict | None = None,
                     maintenance_metadata: dict | None = None) -> dict:
    rubric = rubric or load_rubric()
    summaries = summaries or {}

    # Classify every file that appears (findings, accepted, rejected).
    paths = {f.get("file", "") for f in findings}
    paths |= {e.get("path", "") for e in intake.get("files", [])}
    paths |= {e.get("path", "") for e in intake.get("rejected_files", [])}
    paths.discard("")
    roles = classify_roles(sorted(paths), file_texts, rubric)

    def role_of(p):
        return (roles.get(p) or {}).get("role", "runtime")

    gate, gate_reason = evaluate_gate(findings, intake, summaries, rubric, role_of)

    # Rule 4: an incomplete scan is never a pass. Blocked (from findings) still wins.
    not_applicable = not_applicable_engines(intake, rubric)
    files_scanned = dict(summaries.get("files_scanned") or {})
    triggers = incomplete_scan_triggers(not_evaluated, not_applicable, files_scanned, intake)
    if triggers and gate != "Blocked":
        if gate == "NotRated":
            gate_reason = {"rules": gate_reason["rules"] + ["incomplete_scan"],
                           "triggers": gate_reason["triggers"] + triggers}
        else:
            gate, gate_reason = "NotRated", {"rules": ["incomplete_scan"], "triggers": triggers}

    # Coverage gate (v1.9, fail closed): code no engine analysed is never a pass. Blocked still wins.
    cov = coverage(intake, rubric, role_of)
    cov_triggers = coverage_triggers(cov, rubric)
    if cov_triggers and gate != "Blocked":
        if gate == "NotRated":
            gate_reason = {"rules": gate_reason["rules"] + ["insufficient_code_coverage"],
                           "triggers": gate_reason["triggers"] + cov_triggers}
        else:
            gate, gate_reason = "NotRated", {"rules": ["insufficient_code_coverage"], "triggers": cov_triggers}

    if gate in ("Blocked", "NotRated"):
        subscores = {
            "artifact_security": "NotRated", "provenance": "NotRated",
            "maintenance": "NotRated", "behaviour": "NotRated", "disclosure": "NotRated",
        }
        grade = None
    else:
        subscores = compute_subscores(findings, intake, rubric, role_of, maintenance_metadata)
        runtime_findings = [f for f in findings if role_of(f.get("file", "")) == "runtime"]
        grade = composite_grade(subscores, rubric,
                                corroborated=bool(corroborated_high_files(runtime_findings)))

    out = {
        "gate": gate,
        "subscores": subscores,
        "not_rated_reasons": {"disclosure": disclosure_not_rated_reason(intake)},
        "composite_grade": grade,
        "not_evaluated": list(not_evaluated or []),
        "not_applicable": not_applicable,
        **({"code_coverage": cov} if cov else {}),
        **({"files_scanned": files_scanned} if files_scanned else {}),
        "rubric_version": rubric["rubric_version"],
        "gate_reason": gate_reason,
    }
    # Record non-runtime classifications and any promotions (with reasons).
    recorded = [{"path": p, "role": r["role"], **({"reason": r["reason"]} if r.get("reason") else {})}
                for p, r in sorted(roles.items()) if r["role"] == "non-runtime" or r.get("reason")]
    if recorded:
        out["file_roles"] = recorded
    return out
