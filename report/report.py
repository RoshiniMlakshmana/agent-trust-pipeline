"""Build the buyer-facing evidence card (report.md).

Wording rules (CLAUDE.md): never "safe", "secure" or "approved"; the Passed footer is
exactly "No blocking issues found by tools X, Y, Z on hash H at date D." No matched
snippets or secret values ever appear (the adapters already strip them).

The section logic (outcome, coverage, findings table with collapsed noise, scanner
disagreements, not evaluated / not applicable, tools, footer) lives in small helpers so
the web UI (web/) renders exactly the same content as report.md.
"""
from __future__ import annotations

FINDING_ENGINES = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                   "cisco-skill-scanner", "osv-scanner", "grype"]
TOOL_ENGINES = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                "cisco-skill-scanner", "osv-scanner", "syft", "grype"]
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SUBSCORE_ORDER = ["artifact_security", "provenance", "maintenance", "behaviour", "disclosure"]
_SUBSCORE_ORDER = SUBSCORE_ORDER


# ---------------------------------------------------------------------------
# shared section helpers (report.md and the web UI)
# ---------------------------------------------------------------------------

def role_of(roles, path):
    return (roles.get(path) or {}).get("role", "runtime")


_role_of = role_of


def coverage(subscores, weights):
    rated = [k for k in SUBSCORE_ORDER if isinstance(subscores.get(k), (int, float))]
    not_rated = [k for k in SUBSCORE_ORDER if subscores.get(k) == "NotRated"]
    total = sum(weights[k] for k in SUBSCORE_ORDER)
    pct = round(sum(weights[k] for k in rated) / total * 100) if total else 0
    return rated, not_rated, pct


_coverage = coverage


def fmt_value(v):
    return "NotRated" if v == "NotRated" else f"{v:.0f}"


_fmt_val = fmt_value


def outcome_sentence(gate):
    """(headline word, explanation) for the gate."""
    if gate == "Passed":
        return "Passed", "no blocking issues found by the tools listed below."
    if gate == "Blocked":
        return "Blocked", "this submission did not pass a hard gate."
    return "Not rated", "needs review (a behaviour check in a Phase 2 sandbox)."


def grade_sentence(score, rubric):
    """Plain-text grade line WITH coverage (or why there is no grade)."""
    if score["composite_grade"] is None:
        return (f"No grade — the result is {score['gate']}. Hard gates come before "
                "arithmetic, so a gated submission is not graded.")
    rated, not_rated, pct = coverage(score["subscores"], rubric["weights"])
    nr = ", ".join(not_rated) if not_rated else "none"
    return (f"{score['composite_grade']} — rated on {', '.join(rated)} "
            f"({pct}% of the rubric); not rated: {nr}.")


def finding_rows(findings, roles):
    """(rows, collapsed). rows = [(finding, role, n_engines_on_file)] sorted runtime
    first, then by severity; collapsed = {(engine, rule_id): {occ, files, msg}} for
    low/info findings in non-runtime files (one summary line each)."""
    file_engines = {}
    for f in findings:
        if f.get("engine") in FINDING_ENGINES:
            file_engines.setdefault(f.get("file", ""), set()).add(f["engine"])
    seen = set()
    rows = []
    collapsed = {}
    for f in findings:
        key = (f.get("engine"), f.get("rule_id"), f.get("file"), f.get("line"))
        if key in seen:
            continue
        seen.add(key)
        role = role_of(roles, f.get("file", ""))
        sev = f.get("severity", "info")
        if role == "non-runtime" and sev in ("low", "info"):
            g = collapsed.setdefault((f.get("engine"), f.get("rule_id")),
                                     {"occ": set(), "files": set(), "msg": f.get("message", "")})
            g["occ"].add((f.get("file"), f.get("line")))
            g["files"].add(f.get("file"))
        else:
            rows.append((f, role, len(file_engines.get(f.get("file", ""), set()))))
    rows.sort(key=lambda r: (r[1] != "runtime", -_SEV_RANK.get(r[0].get("severity", "info"), 0),
                             r[0].get("file", "")))
    return rows, collapsed


def collapsed_label(engine, rule_id, group):
    msg = (group["msg"] or "").strip()
    short = (msg[:60] + "…") if len(msg) > 60 else msg
    return f"{engine} {rule_id}" + (f": {short}" if short else "")


def disagreements(findings):
    """[(path, "engine=severity, ...")] for files where engines assigned different
    severities."""
    per_file = {}
    for f in findings:
        if f.get("engine") not in FINDING_ENGINES:
            continue
        per_file.setdefault(f.get("file", ""), {})
        eng = per_file[f["file"]].setdefault(f["engine"], 0)
        per_file[f["file"]][f["engine"]] = max(eng, _SEV_RANK.get(f.get("severity", "info"), 0))
    inv = {v: k for k, v in _SEV_RANK.items()}
    out = []
    for path, engs in sorted(per_file.items()):
        if len(set(engs.values())) > 1:
            out.append((path, ", ".join(f"{e}={inv[s]}" for e, s in sorted(engs.items()))))
    return out


def _whole_engine_na(score):
    na = score.get("not_applicable") or []
    return lambda e: e["engine"] in na and not e.get("check") and not e.get("file")


def not_evaluated_entries(score):
    """not_evaluated entries that are NOT a not-applicable engine's whole-engine entry."""
    is_na = _whole_engine_na(score)
    return [e for e in score.get("not_evaluated", []) if not is_na(e)]


def not_applicable_entries(score, rubric):
    """[(engine, why, scanner's own message or None)] for scoring's not_applicable."""
    app = rubric.get("applicability") or {}
    is_na = _whole_engine_na(score)
    out = []
    for eng in score.get("not_applicable") or []:
        if eng in app.get("skill_engines", []):
            why = "no agent instruction file (SKILL.md) in the target"
        elif eng in app.get("dependency_engines", []):
            why = "no dependency manifest or lockfile in the target"
        elif eng == "bandit":
            why = "no Python files (.py) in the target"
        elif eng == "semgrep":
            why = ("no files in a language the vendored Semgrep rules cover "
                   "(Python, JavaScript/TypeScript, shell) in the target")
        elif eng == "gitleaks":
            why = "no text files in the target"
        else:
            why = "nothing for this engine to scan in the target"
        said = [e["reason"] for e in score.get("not_evaluated", [])
                if e["engine"] == eng and is_na(e)]
        out.append((eng, why, said[0] if said else None))
    return out


def tool_rows(versions, semgrep_ruleset, grype_db):
    rows = [(eng, versions.get(eng, "unknown")) for eng in TOOL_ENGINES]
    rows.append(("semgrep ruleset", semgrep_ruleset))
    rows.append(("grype vuln DB (built)", (grype_db or {}).get("built") or "unknown"))
    return rows


def footer_engines(score):
    """Engines that actually ran and applied to the target: every Phase 1 engine except
    scoring's not_applicable ones and any that failed as a whole engine (a not_evaluated
    entry with no `check` and no `file`). A skipped partial check does not remove one."""
    na = set(score.get("not_applicable") or [])
    failed = {e["engine"] for e in score.get("not_evaluated", [])
              if not e.get("check") and not e.get("file")}
    return [eng for eng in TOOL_ENGINES if eng not in na and eng not in failed]


def manifest_summary(intake):
    """One line describing the seller manifest: 'none', or name/version/type + its hash."""
    sm = intake.get("seller_manifest") or {}
    if sm.get("provided") is not True:
        return "none"
    d = sm.get("declared") or {}
    return (f"{d.get('name', '?')} {d.get('version', '?')} ({d.get('type', '?')}), "
            f"sha256 {sm.get('sha256', '?')}")


def not_rated_reason_lines(score):
    """['disclosure: no manifest', ...] for sub-scores that are NotRated with a reason."""
    reasons = score.get("not_rated_reasons") or {}
    return [f"{k}: {reasons[k]}" for k in SUBSCORE_ORDER
            if k in reasons and score.get("subscores", {}).get(k, "NotRated") == "NotRated"]


def passed_footer(score, sha, scanned_at):
    """The exact CLAUDE.md sentence for a Passed result, naming only the engines that ran
    and applied (footer_engines), else None."""
    if score["gate"] != "Passed":
        return None
    return (f"No blocking issues found by tools {', '.join(footer_engines(score))} on hash "
            f"{sha} at date {scanned_at}.")


# ---------------------------------------------------------------------------
# report.md
# ---------------------------------------------------------------------------

def build_report(*, intake, findings, score, summaries, versions, roles, rubric,
                 scanned_at, source_name, semgrep_ruleset, grype_db):
    sha = intake["overall_sha256"]
    src = intake["source"]
    gate = score["gate"]
    L = []

    # 1. Header -----------------------------------------------------------------
    L += [f"# Trust evidence card — {source_name}", ""]
    L += [f"- **Source:** {src['location']} ({src['kind']})",
          f"- **Commit:** `{src['commit']}`" if src.get("commit") else "- **Commit:** —",
          f"- **Overall SHA-256:** `{sha}`",
          f"- **Scanned:** {scanned_at}",
          f"- **Rubric:** {score['rubric_version']}",
          f"- **Seller manifest:** {manifest_summary(intake)}", ""]

    # 2. Outcome ----------------------------------------------------------------
    gr = score.get("gate_reason", {"rules": [], "triggers": []})
    head, why = outcome_sentence(gate)
    L += ["## Outcome", f"**{head}** — {why}"]
    if gate in ("Blocked", "NotRated") and gr.get("rules"):
        L += ["", f"Rule(s) fired: {', '.join('`'+r+'`' for r in gr['rules'])}", ""]
        for t in gr.get("triggers", []):
            L.append(f"- {t}")
    L.append("")

    # 3. Grade with coverage ----------------------------------------------------
    L += ["## Grade"]
    if score["composite_grade"] is None:
        L += [f"No grade — the result is **{gate}**. Hard gates come before arithmetic, "
              "so a gated submission is not graded."]
    else:
        rated, not_rated, pct = coverage(score["subscores"], rubric["weights"])
        nr = ", ".join(not_rated) if not_rated else "none"
        L += [f"**{score['composite_grade']}** — rated on {', '.join(rated)} "
              f"({pct}% of the rubric); not rated: {nr}."]
    L.append("")

    # 4. Sub-scores table -------------------------------------------------------
    L += ["## Sub-scores", "", "| sub-score | weight | value |", "|---|---|---|"]
    for k in SUBSCORE_ORDER:
        L.append(f"| {k} | {rubric['weights'][k]} | {fmt_value(score['subscores'].get(k, 'NotRated'))} |")
    reasons = not_rated_reason_lines(score)
    if reasons:
        L += ["", "Not rated because:", ""] + [f"- {r}" for r in reasons]
    L.append("")

    # 5. Findings table ---------------------------------------------------------
    # Show all runtime findings and all medium+ findings in full; collapse low/info
    # findings in non-runtime files into one summary line per (engine, rule_id).
    rows, collapsed = finding_rows(findings, roles)
    L += ["## Findings", ""]
    if rows:
        L += ["| file | line | severity | engine | rule | role | flagged by |",
              "|---|---|---|---|---|---|---|"]
        m = len(FINDING_ENGINES)
        for f, role, n in rows:
            line = f.get("line") if f.get("line") is not None else "—"
            L.append(f"| {f.get('file')} | {line} | {f.get('severity')} | {f.get('engine')} "
                     f"| {f.get('rule_id')} | {role} | {n} of {m} engines |")
    elif not collapsed:
        L.append("No findings reported by any tool.")

    if collapsed:
        L += ["", "Collapsed (low/info findings in non-runtime files; full list in "
              "findings.json):", ""]
        for (eng, rid), g in sorted(collapsed.items()):
            L.append(f"- {collapsed_label(eng, rid, g)} — {len(g['occ'])} occurrences in "
                     f"{len(g['files'])} non-runtime files")
    L.append("")

    # 6. Scanners disagreed -----------------------------------------------------
    L += ["## Scanners disagreed", ""]
    dis = disagreements(findings)
    if dis:
        L += ["Files where engines assigned different severities:", ""]
        L += [f"- `{path}`: {parts}" for path, parts in dis]
    else:
        L += ["No severity disagreements among the engines that flagged a file."]
    L.append("")

    # 7. Not evaluated / not applicable ----------------------------------------
    # Engines with nothing to scan in this target (scoring's `not_applicable`) are listed
    # separately as "not applicable", with their whole-engine entries; partial checks
    # (`check`/`file`) of such an engine stay under "Not evaluated".
    L += ["## Not evaluated", ""]
    ne = not_evaluated_entries(score)
    if ne:
        for e in ne:
            where = f" ({e['check']})" if e.get("check") else ""
            fil = f" [{e['file']}]" if e.get("file") else ""
            L.append(f"- **{e['engine']}**{where}{fil}: {e['reason']}")
    else:
        L.append("Nothing was skipped.")
    L.append("")

    na = not_applicable_entries(score, rubric)
    if na:
        L += ["## Not applicable", ""]
        for eng, why, said in na:
            L.append(f"- **{eng}**: not applicable — {why}"
                     + (f" (scanner: {said})" if said else ""))
        L.append("")

    # 8. Tools ------------------------------------------------------------------
    L += ["## Tools", "", "| tool | version |", "|---|---|"]
    for tool, ver in tool_rows(versions, semgrep_ruleset, grype_db):
        L.append(f"| {tool} | {ver} |")
    L.append("")

    # 9. Footer -----------------------------------------------------------------
    footer = passed_footer(score, sha, scanned_at)
    if footer:
        L += ["---", footer]
    L.append("")
    return "\n".join(L)
