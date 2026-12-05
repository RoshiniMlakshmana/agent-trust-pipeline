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
                   "cisco-skill-scanner", "osv-scanner", "grype", "clamav", "yara"]
TOOL_ENGINES = ["gitleaks", "semgrep", "bandit", "skillspector", "aguara",
                "cisco-skill-scanner", "osv-scanner", "syft", "grype", "clamav", "yara"]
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


def tool_rows(versions, semgrep_ruleset, grype_db, malware_sigs=None):
    rows = [(eng, versions.get(eng, "unknown")) for eng in TOOL_ENGINES]
    rows.append(("semgrep ruleset", semgrep_ruleset))
    rows.append(("grype vuln DB (built)", (grype_db or {}).get("built") or "unknown"))
    if malware_sigs:
        c, y = malware_sigs.get("clamav") or {}, (malware_sigs.get("yara") or {}).get("rules") or {}
        rows.append(("clamav signature DB", f"version {c.get('db_version', 'unknown')}, dated {c.get('db_date') or 'unknown'}"))
        rows.append(("yara rules (signature-base)", f"commit {str(y.get('commit') or 'unknown')[:12]}, "
                                                     f"dated {y.get('commit_date') or 'unknown'}"))
    return rows


# ---- known malware / hacking-tool signatures: freshness warning + licence attribution ------------------------------------
MALWARE_ATTRIBUTION = ("Malware signatures: ClamAV (Cisco Talos, GPL-2) and YARA rules from signature-base by Florian Roth "
                       "(Nextron Systems), Detection Rule License 1.1 - https://github.com/Neo23x0/signature-base/blob/master/LICENSE")


def malware_warnings(malware_sigs, scanned_at=None, rubric=None):
    """Plain-words warnings: the ClamAV database or the YARA rules are older than the rubric's stale_days at the scan date."""
    if not malware_sigs:
        return []
    from datetime import datetime, timezone
    from scanners.avscan.policy import freshness_warnings
    cfg = (rubric or {}).get("malware_signatures") or {"stale_days": 30}
    try:
        now = datetime.strptime(str(scanned_at), "%Y-%m-%d %H:%M UTC").replace(tzinfo=timezone.utc)
    except ValueError:
        now = datetime.now(timezone.utc)
    return freshness_warnings(malware_sigs, now, cfg)


def malware_section_md(malware_sigs, scanned_at, rubric):
    L = ["## Known malware and hacking-tool signatures", ""]
    if not malware_sigs:
        return L + ["Not run for this scan (ClamAV and YARA results are missing).", ""]
    c, y = malware_sigs.get("clamav") or {}, (malware_sigs.get("yara") or {})
    r = y.get("rules") or {}
    L += [f"- ClamAV {c.get('version', 'unknown')}: signature database version {c.get('db_version', 'unknown')}, "
          f"dated {c.get('db_date') or 'unknown'}" + ("" if c.get("ok") else " (not evaluated)"),
          f"- YARA {y.get('version', 'unknown')}: signature-base commit `{str(r.get('commit') or 'unknown')[:12]}`, "
          f"dated {r.get('commit_date') or 'unknown'}, {r.get('files_compiled', '?')} of {r.get('files_total', '?')} rule files"
          + ("" if y.get("ok") else " (not evaluated)"),
          "- Every submitted file was read as raw bytes, including file types intake refuses. Nothing was run.", ""]
    warns = malware_warnings(malware_sigs, scanned_at, rubric)
    L += [f"- **Warning:** {w}" for w in warns] + ([""] if warns else [])
    return L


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


JUDGE_LABEL = "AI judge — advisory (does not affect the score)"
_JUDGE_TEXT_MAX = 300


def _judge_text(text, limit=_JUDGE_TEXT_MAX):
    """Judge free text for display: banned wording masked, one line, length-capped."""
    from judge.judge import mask_wording
    t = mask_wording(" ".join(str(text or "").split()))
    return t if limit is None or len(t) <= limit else t[:limit] + "…"


STRUCTURED_LABELS = (("what_it_is", "What it is"), ("main_risks", "Main risks"),
                     ("likely_false_alarms", "Likely false alarms"), ("reviewer_checks", "What a reviewer should check"))


def _structured_view(st):
    """The consolidated judge summary, every text masked and capped; None for older judge.json files without one."""
    if not isinstance(st, dict) or not st.get("what_it_is"):
        return None
    from judge.judge import _ITEM_MAX, _WHAT_MAX, _WHAT_SENTENCES, fit_text
    # whole sentences only (older judge.json files may hold text that was cut mid-word)
    out = {"what_it_is": _judge_text(fit_text(st.get("what_it_is"), _WHAT_SENTENCES, _WHAT_MAX), None)}
    for key in ("main_risks", "likely_false_alarms", "reviewer_checks"):
        out[key] = [_judge_text(fit_text(x, 2, _ITEM_MAX), None) for x in (st.get(key) or []) if x]
    return out


def structured_lines(st):
    """[(label, text-or-list)] for a structured summary, empty sections left out."""
    rows = []
    for key, label in STRUCTURED_LABELS:
        v = st.get(key)
        if v:
            rows.append((label, v))
    return rows


def _role_of(roles, path):
    r = (roles or {}).get(path)
    return r.get("role") if isinstance(r, dict) else r


def judge_view(doc, roles=None):
    """Display-ready view of judge.json (or None when the judge was not run), shared by
    report.md and the web UI. All judge-originated text is masked and capped."""
    if not doc:
        return None
    shown = {f["id"]: f for f in doc.get("findings_shown", [])}
    judges, triage, missed = [], {}, []
    providers = []
    for r in doc.get("judges", []):
        p = r.get("provider", "?")
        role = r.get("role") or "primary"
        if role == "primary":
            providers.append(p)                 # only primary judges' triage is shown
        v = r.get("verdict") or {}
        judges.append({"provider": p, "model": r.get("model", "?"), "status": r.get("status"),
                       "role": role,
                       "timestamp": r.get("timestamp", "?"),
                       "prompt_sha256": r.get("prompt_sha256", "?"),
                       "reason": _judge_text(r.get("reason")) if r.get("reason") else "",
                       "structured": _structured_view(v.get("structured")),
                       "summary": "" if v.get("structured") else (_judge_text(v.get("summary"), None) if v else "")})
        if role == "secondary":
            v = dict(v, finding_assessments=[])
        for a in v.get("finding_assessments", []):
            triage.setdefault(a["finding_id"], {})[p] = (a["assessment"], _judge_text(a.get("reason"), 160))
        for m in v.get("missed_issues", []):
            fp = m.get("file")
            nonrt = _role_of(doc.get("file_roles"), fp) == "non-runtime" or _role_of(roles, fp) == "non-runtime"
            missed.append({"provider": p, "file": _judge_text(fp, 120), "line": m.get("line"),
                           "severity": m.get("severity"), "in_test": nonrt,
                           "severity_label": f"judge's opinion: {m.get('severity')}",
                           "description": _judge_text(m.get("description"))})
    missed.sort(key=lambda m: m["in_test"])              # runtime notes first, test-code notes after (stable)
    rows = []
    for fid in sorted(triage, key=lambda s: int(s[1:]) if s[1:].isdigit() else 0):
        f = shown.get(fid, {})
        rows.append({"id": fid, "file": f.get("file"), "line": f.get("line"),
                     "rule": f"{f.get('engine')} {f.get('rule_id')}", "severity": f.get("severity"),
                     "by": triage[fid]})
    flags = doc.get("ai_flagged") or {"target": False, "by": [], "findings": {}}
    for r in rows:
        r["flagged_by"] = ", ".join(flags.get("findings", {}).get(r["id"], [])) or "—"
    hyps = [{"claim": h["claim"], "value": _judge_text(h["value"], 160),
             "where": (_judge_text(h.get("file"), 120) or "—")
                      + (f":{h['line']}" if h.get("line") else ""),
             "sources": ", ".join(h.get("sources", [])), "status": h.get("status", "unverified"),
             "label": h.get("label", "")}
            for h in doc.get("hypotheses", [])]
    dropped = [{"claim": d["claim"], "value": _judge_text(d["value"], 160),
                "sources": ", ".join(d.get("sources", []))}
               for d in doc.get("claims_dropped", [])]
    ai_line = ("yes — by " + ", ".join(flags["by"])) if flags.get("target") else "no"
    low = flags.get("low_confidence")
    low_line = f"{low['label']}: {', '.join(low['by'])}" if low else ""
    ag = doc.get("agreement")
    if ag and ag.get("threat") is not None and not ag.get("findings_compared"):
        t = ag["threat"]
        a, b = ag["compared"]
        agree = (f"threat verdict — {a}: {'flags' if t.get(a) else 'no flag'}, "
                 f"{b}: {'flags' if t.get(b) else 'no flag'}"
                 + (" (agree)." if t.get(a) == t.get(b) else " (disagree)."))
    elif ag and ag.get("findings_compared"):
        agree = (f"{ag['compared'][0]} and {ag['compared'][1]} agreed on {ag['agree']} of "
                 f"{ag['findings_compared']} finding triages; both raised "
                 f"{len(ag.get('claims_both', []))} of the same manifest claims.")
    elif ag:
        agree = f"{ag['compared'][0]} and {ag['compared'][1]} had no findings in common to compare."
    else:
        agree = "Only one judge produced a verdict; no committee comparison."
    return {"judges": judges, "providers": providers, "triage": rows, "missed": missed,
            "hypotheses": hyps, "dropped": dropped, "agreement": agree, "ai_flagged": ai_line,
            "low_confidence": low_line,
            "chunks": len(doc.get("chunks") or [1]),
            "not_shown": doc.get("findings_not_shown", 0)}


def _md(text):
    return str("—" if text in (None, "") else text).replace("|", "\\|").replace("`", "'")


def judge_section_md(doc, roles=None):
    L = [f"## {JUDGE_LABEL}", ""]
    view = judge_view(doc, roles)
    if view is None:
        return L + ["The AI judge was not run for this scan.", ""]
    L += ["The judge's output never changes the gate, sub-scores, severities or findings above. "
          "Manifest claims are unverified hypotheses for the Phase 2 sandbox check.", ""]
    for j in view["judges"]:
        line = (f"- **{_md(j['provider'])}** `{_md(j['model'])}` — {_md(j['status'])} at "
                f"{_md(j['timestamp'])}, prompt `{_md(j['prompt_sha256'])[:12]}`")
        if j["reason"]:
            line += f" — {_md(j['reason'])}"
        if j["role"] == "secondary":
            line += " — secondary judge: per-finding triage ignored; only its threat verdict and missed issues are used"
        L.append(line)
        if j.get("structured"):
            for label, v in structured_lines(j["structured"]):
                if isinstance(v, list):
                    L.append(f"  - **{label}:**")
                    L += [f"    - {_md(x)}" for x in v]
                else:
                    L.append(f"  - **{label}:** {_md(v)}")
        elif j["summary"]:
            L.append(f"  - summary: {_md(j['summary'])}")
    L += ["", f"AI-flagged (advisory): {view['ai_flagged']}", ""]
    if view["low_confidence"]:
        L += [f"{_md(view['low_confidence'])} — not AI-flagged: only the secondary judge raised it.", ""]
    L += [f"Committee: {view['agreement']}", ""]
    if view["chunks"] > 1:
        L += [f"Findings were judged in {view['chunks']} parts.", ""]
    if view["triage"]:
        L += ["| finding | file | rule | severity | AI-flagged by | "
              + " | ".join(view["providers"]) + " |",
              "|---|---|---|---|---|" + "---|" * len(view["providers"])]
        for r in view["triage"]:
            cells = []
            for p in view["providers"]:
                a = r["by"].get(p)
                cells.append(f"{a[0]}: {_md(a[1])}" if a else "—")
            where = f"{r['file']}:{r['line']}" if r.get("line") else r.get("file")
            L.append(f"| {r['id']} | {_md(where)} | {_md(r['rule'])} | {_md(r['severity'])} | "
                     f"{_md(r['flagged_by'])} | " + " | ".join(cells) + " |")
        if view["not_shown"]:
            L.append(f"\n{view['not_shown']} lower-severity findings were not shown to the judge.")
        L.append("")
    L += ["Manifest claims (hypotheses):", ""]
    if view["hypotheses"]:
        for h in view["hypotheses"]:
            label = f" [{h['label']}]" if h["label"] else ""
            L.append(f"- `{h['claim']}` {_md(h['value'])}{label} at {_md(h['where'])} "
                     f"({_md(h['sources'])}) — {h['status']}, to verify in the sandbox")
    else:
        L.append("- none")
    if view["dropped"]:
        L += ["", "Claims not kept (already declared in the seller manifest):", ""]
        for d in view["dropped"]:
            L.append(f"- `{d['claim']}` {_md(d['value'])} ({_md(d['sources'])})")
    L += ["", "Possible missed issues:", ""]
    if view["missed"]:
        for m in view["missed"]:
            where = f"{m['file']}:{m['line']}" if m.get("line") else m["file"]
            L.append(f"- {_md(m['provider'])}: {_md(m['severity_label'])} at {_md(where)}"
                     f"{' (in test code)' if m['in_test'] else ''} — {_md(m['description'])}")
    else:
        L.append("- none")
    L.append("")
    return L


def ioc_line(lst):
    from .phase2_view import ioc_line as _line
    return _line(lst)


def outcome_sentence_v2(gate):
    """(headline word, explanation) for the FINAL gate when Phase 2 results are present."""
    if gate == "Passed":
        return ("Passed", "no blocking issues found by the Phase 1 tools and the Phase 2 sandbox "
                          "check listed below.")
    if gate == "Blocked":
        return "Blocked", "this submission did not pass a hard gate."
    return ("Not rated", "needs review, or behaviour was not evaluated; see the gates and "
                         "reasons above. Nothing here is a pass.")


def _cell(text):
    """A markdown table cell from text that may come from a submission."""
    return str(text).replace("|", "\\|").replace("\n", " ").replace("`", "'")


def gates_md(view):
    L = ["## Gates", "", "| phase | gate | why |", "|---|---|---|"]
    for g in view["gates"]:
        L.append(f"| {g['phase']} | {g['gate']} | {_cell(g['why'])} |")
    return L + [""]


def phase2_sections_md(view):
    """Behaviour in the sandbox (runs, hosts, canary, MCP tool definitions) and the manifest
    vs observed table. The same content the web UI renders (report/phase2_view.py)."""
    sb = view["sandbox"]
    L = ["## Behaviour in the sandbox (Phase 2)", "",
         f"- **Runtime:** {_cell(sb['runtime'])} (gVisor); **image:** {_cell(sb['image'])}; "
         f"**network:** {_cell(sb['network'])}",
         f"Behaviour sub-score: {fmt_value(sb['behaviour_subscore'])}", ""]
    if sb["runs"]:
        L += ["| command | exit | timed out | trace events |", "|---|---|---|---|"]
        for r in sb["runs"]:
            L.append(f"| {_cell(r['command'])} | {r['exit_code']} | "
                     f"{'yes' if r['timed_out'] else 'no'} | {r['trace_events']} |")
        L.append("")
    else:
        L += ["Nothing was run in the sandbox.", ""]
    if sb["not_evaluated"]:
        L += ["Not evaluated in the sandbox:", ""] + [f"- {_cell(x)}" for x in sb["not_evaluated"]]
        L.append("")

    h = view["hosts"]
    L += ["### Hosts contacted", ""]
    if h["rows"]:
        L += [f"{len(h['rows'])} host(s) contacted — allowed: {h['allowed']}, blocked: "
              f"{h['blocked']}. A host is allowed only if declared; the proxy and DNS logger "
              "record every attempt.", "",
              "| host | via | methods | status |", "|---|---|---|---|"]
        L += [f"| {_cell(r['host'])} | {r['via']} | {r['methods']} | {r['status']} |"
              for r in h["rows"]]
    else:
        L.append("No host was contacted.")
    L.append("")

    c = view["canary"]
    ib = view["ioc"]
    if ib["hits"]:
        L += ["### Known-bad hosts", "",
              "A contacted or declared host of class attacker_infra is a hard gate (Blocked). The other "
              "classes (abused_service, compromised_site, ip) need review (NotRated) and are never "
              "cleared automatically.", "",
              "| host | how | IOC | class | source post | post date |", "|---|---|---|---|---|---|"]
        for hit in ib["hits"]:
            posts = "; ".join(f"{p['title']} ({p['url']})" for p in hit["posts"]) or "no source post recorded"
            dates = ", ".join(p["date"] for p in hit["posts"] if p["date"]) or "—"
            L.append(f"| {_cell(hit['host'])} | {hit['via']} | {_cell(hit['ioc'])} | {_cell(hit['class'])} "
                     f"| {_cell(posts)} | {dates} |")
        L.append("")
    elif ib["list"]:
        L += [f"No contacted or declared host is on the known-bad list (version {ib['list']['version']}).", ""]
    else:
        L += ["No known-bad host list is in force.", ""]

    L += ["### Canary result", "", c["sentence"], ""]
    for lk in c["leaked"]:
        L.append(f"- {_cell(lk['canary'])} left via {lk['channel']} to {_cell(lk['host'])} "
                 f"({lk['encoding']})")
    if c["read"]:
        L.append("- Planted canary files read: " + ", ".join(_cell(p) for p in c["read"]))
    if c["env_exposed"]:
        L.append("- Planted environment variables set in the sandbox (names only): "
                 + ", ".join(_cell(n) for n in c["env_exposed"]))
    for o in c["in_output"]:
        L.append(f"- A canary ({_cell(o['canary'])}) appeared in the output of tool "
                 f"{_cell(o['tool'])}.")
    L.append("")

    m = view["mcp"]
    if m:
        L += ["### MCP tool definitions", "",
              f"- **Server:** {_cell(m['server']['name'])} {_cell(m['server']['version'])}; "
              f"protocol {_cell(m['protocol_version'])}",
              "- **Tool-definition hash** (SHA-256 over the canonical JSON of all tool "
              f"definitions): `{m['tools_hash'] or '—'}`", ""]
        if m["tools"]:
            L += ["| tool | definition sha256 (first 16) |", "|---|---|"]
            L += [f"| {_cell(t['name'])} | {t['sha256']} |" for t in m["tools"]]
            L.append("")
        for call in m["calls"]:
            L.append(f"- {_cell(call['tool'])} called once: "
                     f"{'error result' if call['is_error'] else 'ok'}, {call['output_bytes']} bytes"
                     + (" (a canary appeared in its output)" if call["canary_in_output"] else ""))
        if m["calls"]:
            L.append("")

    mf = view["manifest"]
    L += ["## Manifest vs observed", ""]
    if not mf["provided"]:
        L += ["No seller manifest was provided, so nothing could be compared; observed items "
              "are listed with the status \"no manifest to compare\".", ""]
    else:
        L += [f"Undeclared items: {mf['undeclared']}. Disclosure sub-score: "
              f"{fmt_value(mf['disclosure_subscore'])}.", ""]
        if mf["sensitive"]:
            L += ["The disclosure sub-score is capped at 50 because an undeclared sensitive item "
                  "was observed.", ""]
    if mf["rows"]:
        L += ["| kind | item | declared | observed | status |", "|---|---|---|---|---|"]
        for r in mf["rows"]:
            kind = f"{r['kind']} ({r['note']})" if r["note"] else r["kind"]
            L.append(f"| {_cell(kind)} | {_cell(r['item'])} | {r['declared']} | {r['observed']} "
                     f"| {r['status']} |")
        L.append("")
    for kind, n in sorted(mf["more"].items()):
        L.append(f"+{n} more {kind} item(s) not shown.")
    if mf["more"]:
        L.append("")
    return L


def passed_footer_v2(score, final, sha, scanned_at):
    """The Passed footer when Phase 2 results are present: the same exact sentence, with the
    sandbox behaviour check named among the tools. None unless the FINAL gate is Passed."""
    if final["gate"] != "Passed":
        return None
    tools = footer_engines(score) + ["sandbox-behaviour"]
    return f"No blocking issues found by tools {', '.join(tools)} on hash {sha} at date {scanned_at}."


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
                 scanned_at, source_name, semgrep_ruleset, grype_db, judge=None, phase2=None, malware_sigs=None):
    """phase2: {"final": score_v2, "behaviour": behaviour.json} (report/phase2_view.load_phase2)
    adds the gates table, the sandbox/hosts/canary/MCP sections and manifest-vs-observed, and
    makes Outcome, Grade and Sub-scores describe the FINAL result. Findings, tools and the
    footer's Phase 1 engine list still come from the Phase 1 `score`."""
    sha = intake["overall_sha256"]
    src = intake["source"]
    p2v, eff = None, score
    if phase2:
        from .phase2_view import build_view
        sm = intake.get("seller_manifest") or {}
        p2v = build_view(phase2, sm.get("declared") if sm.get("provided") is True else None,
                         rubric, score)
        eff = phase2["final"]
    gate = eff["gate"]
    L = []

    # 1. Header -----------------------------------------------------------------
    L += [f"# Trust evidence card — {source_name}", ""]
    L += [f"- **Source:** {src['location']} ({src['kind']})",
          f"- **Commit:** `{src['commit']}`" if src.get("commit") else "- **Commit:** —",
          f"- **Overall SHA-256:** `{sha}`",
          f"- **Scanned:** {scanned_at}",
          (f"- **Rubric:** {score['rubric_version']} (Phase 1) + {eff['rubric_version']} (Phase 2)"
           if p2v else f"- **Rubric:** {score['rubric_version']}"),
          *([f"- **IOC list:** {ioc_line(p2v['ioc']['list'])}"] if p2v else []),
          f"- **Seller manifest:** {manifest_summary(intake)}", ""]

    # 1b. Gates (Phase 1 / Phase 2 / Final) -------------------------------------
    if p2v:
        L += gates_md(p2v)

    # 2. Outcome ----------------------------------------------------------------
    gr = eff.get("gate_reason", {"rules": [], "triggers": []})
    head, why = outcome_sentence_v2(gate) if p2v else outcome_sentence(gate)
    L += ["## Outcome", f"**{head}** — {why}"]
    if gate in ("Blocked", "NotRated") and gr.get("rules"):
        L += ["", f"Rule(s) fired: {', '.join('`'+r+'`' for r in gr['rules'])}", ""]
        for t in (p2v["triggers"] if p2v else gr.get("triggers", [])):
            L.append(f"- {t}")
    L.append("")

    # 3. Grade with coverage ----------------------------------------------------
    L += ["## Grade"]
    if eff["composite_grade"] is None:
        L += [f"No grade — the result is **{gate}**. Hard gates come before arithmetic, "
              "so a gated submission is not graded."]
    else:
        rated, not_rated, pct = coverage(eff["subscores"], rubric["weights"])
        nr = ", ".join(not_rated) if not_rated else "none"
        L += [f"**{eff['composite_grade']}** — rated on {', '.join(rated)} "
              f"({pct}% of the rubric); not rated: {nr}."]
    L.append("")

    # 4. Sub-scores table -------------------------------------------------------
    L += ["## Sub-scores", "", "| sub-score | weight | value |", "|---|---|---|"]
    for k in SUBSCORE_ORDER:
        L.append(f"| {k} | {rubric['weights'][k]} | {fmt_value(eff['subscores'].get(k, 'NotRated'))} |")
    reasons = not_rated_reason_lines(eff)
    if reasons:
        L += ["", "Not rated because:", ""] + [f"- {r}" for r in reasons]
    L.append("")

    # 4b. Phase 2: sandbox behaviour, hosts, canary, MCP tools, manifest vs observed -------
    if p2v:
        L += phase2_sections_md(p2v)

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
    for tool, ver in tool_rows(versions, semgrep_ruleset, grype_db, malware_sigs):
        L.append(f"| {tool} | {ver} |")
    L.append("")
    L += malware_section_md(malware_sigs, scanned_at, rubric)

    # 9. AI judge (advisory; never affects anything above) ----------------------
    L += judge_section_md(judge, roles)

    # 10. Footer ----------------------------------------------------------------
    footer = (passed_footer_v2(score, eff, sha, scanned_at) if p2v
              else passed_footer(score, sha, scanned_at))
    if footer:
        L += ["---", footer]
    L += ["", f"_{MALWARE_ATTRIBUTION}_"]
    L.append("")
    return "\n".join(L)
