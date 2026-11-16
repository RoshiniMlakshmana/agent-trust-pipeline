"""Build the buyer-facing evidence card (report.md).

Wording rules (CLAUDE.md): never "safe", "secure" or "approved"; the Passed footer is
exactly "No blocking issues found by tools X, Y, Z on hash H at date D." No matched
snippets or secret values ever appear (the adapters already strip them).
"""
from __future__ import annotations

FINDING_ENGINES = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                   "cisco-skill-scanner", "osv-scanner", "grype"]
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SUBSCORE_ORDER = ["artifact_security", "provenance", "maintenance", "behaviour", "disclosure"]


def _role_of(roles, path):
    return (roles.get(path) or {}).get("role", "runtime")


def _coverage(subscores, weights):
    rated = [k for k in _SUBSCORE_ORDER if isinstance(subscores.get(k), (int, float))]
    not_rated = [k for k in _SUBSCORE_ORDER if subscores.get(k) == "NotRated"]
    total = sum(weights[k] for k in _SUBSCORE_ORDER)
    pct = round(sum(weights[k] for k in rated) / total * 100) if total else 0
    return rated, not_rated, pct


def _fmt_val(v):
    return "NotRated" if v == "NotRated" else f"{v:.0f}"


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
          f"- **Rubric:** {score['rubric_version']}", ""]

    # 2. Outcome ----------------------------------------------------------------
    gr = score.get("gate_reason", {"rules": [], "triggers": []})
    L += ["## Outcome"]
    if gate == "Passed":
        L += ["**Passed** — no blocking issues found by the tools listed below."]
    elif gate == "Blocked":
        L += ["**Blocked** — this submission did not pass a hard gate."]
    else:
        L += ["**Not rated** — needs review (a behaviour check in a Phase 2 sandbox)."]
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
        rated, not_rated, pct = _coverage(score["subscores"], rubric["weights"])
        nr = ", ".join(not_rated) if not_rated else "none"
        L += [f"**{score['composite_grade']}** — rated on {', '.join(rated)} "
              f"({pct}% of the rubric); not rated: {nr}."]
    L.append("")

    # 4. Sub-scores table -------------------------------------------------------
    L += ["## Sub-scores", "", "| sub-score | weight | value |", "|---|---|---|"]
    for k in _SUBSCORE_ORDER:
        L.append(f"| {k} | {rubric['weights'][k]} | {_fmt_val(score['subscores'].get(k, 'NotRated'))} |")
    L.append("")

    # 5. Findings table ---------------------------------------------------------
    # distinct findings; "flagged by N of M engines" = distinct engines on that file.
    file_engines = {}
    for f in findings:
        if f.get("engine") in FINDING_ENGINES:
            file_engines.setdefault(f.get("file", ""), set()).add(f["engine"])
    # Show all runtime findings and all medium+ findings in full; collapse low/info
    # findings in non-runtime files into one summary line per (engine, rule_id).
    seen = set()
    rows = []
    collapsed = {}   # (engine, rule_id) -> {occ: set((file,line)), files: set, msg}
    for f in findings:
        key = (f.get("engine"), f.get("rule_id"), f.get("file"), f.get("line"))
        if key in seen:
            continue
        seen.add(key)
        role = _role_of(roles, f.get("file", ""))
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
            msg = (g["msg"] or "").strip()
            short = (msg[:60] + "…") if len(msg) > 60 else msg
            label = f"{eng} {rid}" + (f": {short}" if short else "")
            L.append(f"- {label} — {len(g['occ'])} occurrences in {len(g['files'])} "
                     "non-runtime files")
    L.append("")

    # 6. Scanners disagreed -----------------------------------------------------
    L += ["## Scanners disagreed", ""]
    disagreements = []
    per_file = {}
    for f in findings:
        if f.get("engine") not in FINDING_ENGINES:
            continue
        per_file.setdefault(f.get("file", ""), {})
        eng = per_file[f["file"]].setdefault(f["engine"], 0)
        per_file[f["file"]][f["engine"]] = max(eng, _SEV_RANK.get(f.get("severity", "info"), 0))
    inv = {v: k for k, v in _SEV_RANK.items()}
    for path, engs in sorted(per_file.items()):
        if len(set(engs.values())) > 1:   # different severities for the same file
            parts = ", ".join(f"{e}={inv[s]}" for e, s in sorted(engs.items()))
            disagreements.append(f"- `{path}`: {parts}")
    if disagreements:
        L += ["Files where engines assigned different severities:", ""] + disagreements
    else:
        L += ["No severity disagreements among the engines that flagged a file."]
    L.append("")

    # 7. Not evaluated ----------------------------------------------------------
    # Engines with nothing to scan in this target (scoring's `not_applicable`) are listed
    # separately as "not applicable", with their whole-engine entries; partial checks
    # (`check`/`file`) of such an engine stay under "Not evaluated".
    na = score.get("not_applicable") or []
    app = rubric.get("applicability") or {}

    def whole_engine_na(e):
        return e["engine"] in na and not e.get("check") and not e.get("file")

    L += ["## Not evaluated", ""]
    ne = [e for e in score.get("not_evaluated", []) if not whole_engine_na(e)]
    if ne:
        for e in ne:
            where = f" ({e['check']})" if e.get("check") else ""
            fil = f" [{e['file']}]" if e.get("file") else ""
            L.append(f"- **{e['engine']}**{where}{fil}: {e['reason']}")
    else:
        L.append("Nothing was skipped.")
    L.append("")

    if na:
        L += ["## Not applicable", ""]
        for eng in na:
            if eng in app.get("skill_engines", []):
                why = "no agent instruction file (SKILL.md) in the target"
            elif eng in app.get("dependency_engines", []):
                why = "no dependency manifest or lockfile in the target"
            else:
                why = "nothing for this engine to scan in the target"
            said = [e["reason"] for e in score.get("not_evaluated", [])
                    if e["engine"] == eng and whole_engine_na(e)]
            L.append(f"- **{eng}**: not applicable — {why}"
                     + (f" (scanner: {said[0]})" if said else ""))
        L.append("")

    # 8. Tools ------------------------------------------------------------------
    L += ["## Tools", "", "| tool | version |", "|---|---|"]
    label = {"cisco-skill-scanner": "cisco-skill-scanner"}
    for eng in ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                "cisco-skill-scanner", "osv-scanner", "syft", "grype"]:
        L.append(f"| {label.get(eng, eng)} | {versions.get(eng, 'unknown')} |")
    L.append(f"| semgrep ruleset | {semgrep_ruleset} |")
    built = (grype_db or {}).get("built") or "unknown"
    L.append(f"| grype vuln DB (built) | {built} |")
    L.append("")

    # 9. Footer -----------------------------------------------------------------
    if gate == "Passed":
        tools = ", ".join(["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                           "cisco-skill-scanner", "osv-scanner", "syft", "grype"])
        date = scanned_at
        L += ["---",
              f"No blocking issues found by tools {tools} on hash {sha} at date {date}."]
    L.append("")
    return "\n".join(L)
