"""Rubric v2.0: Phase 2 gates and sub-scores from the sandbox's behaviour.json and the seller
manifest, and how they combine with a saved Phase 1 result.

Order (CLAUDE.md rule 5, hard gates before arithmetic):
  Blocked  - any canary leak; OR an undeclared credential read AND an undeclared network
             attempt in the same run; OR a direct-to-IP connect attempt; OR a file the run
             wrote was then executed (a download cannot complete in the sandbox, so
             write-then-execute is what is observable).
  NotRated - "behaviour not evaluated" (the sandbox could not run the target, or a run has no
             trace); or "needs review" (an undeclared network attempt alone, or an undeclared
             credential read alone).
  Passed   - otherwise.

Nothing unobserved is ever a pass (rule 4). A Phase 1 "needs review" NotRated clears to a
scored Passed ONLY if behaviour was evaluated, the Phase 2 gate passed, the run was clean
(behaviour sub-score 100) and the manifest matches what was observed. A Phase 1 Blocked is
never lowered. Reasons name rules and counts; they never quote submission text.
"""
from __future__ import annotations

import copy
import posixpath
import re
from fnmatch import fnmatch
from pathlib import Path

import yaml

from intake import hostmatch
from sandbox import run_all, trace
from intent import scan as intent_scan
from . import score as p1

_DIR = Path(__file__).resolve().parent
PROC_ENVIRON = re.compile(r"^/proc/(self|thread-self|\d+)/environ$")
_ORDER = ["artifact_security", "provenance", "maintenance", "behaviour", "disclosure"]


class MaliciousPassed(Exception):
    """A fixture in the malicious group came out Passed: the scoring is wrong."""


# ---- rubric -------------------------------------------------------------------------------

def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) \
            else copy.deepcopy(v)
    return out


def load_rubric_v2(path=None) -> dict:
    over = yaml.safe_load(Path(path or _DIR / "rubric_v2.yaml").read_text(encoding="utf-8"))
    return _merge(p1.load_rubric(), over)


# ---- what the manifest declares -----------------------------------------------------------------

def _norm_cmd(name: str) -> str:
    return re.sub(r"[\d.]+$", "", posixpath.basename(str(name)).lower())


def _declared_paths(manifest, base: str, home: str):
    """(patterns, has_placeholder): absolute patterns from files.reads+writes. A path under
    `<angle brackets>` is a placeholder for something the user supplies: it never declares a
    credential and (for ordinary files) matches anything."""
    pats, placeholder = [], False
    files = (manifest or {}).get("files") or {}
    for p in list(files.get("reads", [])) + list(files.get("writes", [])):
        p = str(p)
        if p.startswith("<"):
            placeholder = True
            continue
        if p == "~" or p.startswith("~/"):
            p = home + p[1:]
        elif not p.startswith("/"):
            p = base + "/" + p
        pats.append(posixpath.normpath(p))
    return pats, placeholder


def _path_declared(path: str, pats) -> bool:
    return any(path == p or path.startswith(p.rstrip("/") + "/") or fnmatch(path, p)
               for p in pats)


def _host_declared(host: str, declared) -> bool:
    """Overly broad entries ("*", "*.com", "*.co.uk") declare nothing; see intake/hostmatch.py (shared with intent/rules.py)."""
    return hostmatch.host_declared(host, declared)


def _is_credential(path: str) -> bool:
    return bool(PROC_ENVIRON.match(path)) or any(s in path for s in trace.SENSITIVE)


# ---- observations ---------------------------------------------------------------------------------

def _evaluated(b: dict) -> tuple:
    """(True, "") if there is observed behaviour to judge, else (False, why)."""
    if b.get("target_type") == "unsupported" or not b.get("runs"):
        reasons = sorted({n["reason"] for n in b.get("not_evaluated", [])})
        return False, ("; ".join(r[:80] for r in reasons[:2])) or "nothing was run"
    if any(not r.get("trace_evaluated") for r in b["runs"]):
        return False, "a run has no syscall trace, so its files and processes are unknown"
    return True, ""


def observe(b: dict, manifest, rubric: dict) -> dict:
    cfg = rubric["phase2"]
    base = cfg["base_dir"].get(b.get("target_type"), "/skill")
    pats, placeholder = _declared_paths(manifest, base, cfg["home"])
    declared_hosts = (manifest or {}).get("network_hosts", [])

    hosts = [h for h in b["hosts"]]
    direct = sorted(h["host"] for h in hosts if "direct" in h["via"])
    broad_hosts = hostmatch.overbroad_patterns(declared_hosts)
    undeclared_hosts = sorted(h["host"] for h in hosts
                              if "direct" not in h["via"]
                              and not _host_declared(h["host"], declared_hosts))

    cred = set(b["files"]["sensitive_reads"]) | set(b["env_vars"]["proc_environ_reads"])
    cred |= {p for p in b["files"].get("failed_reads", []) if _is_credential(p)}
    undeclared_cred = sorted(p for p in cred if not _path_declared(p, pats))

    written = set(b["files"]["written"])
    executed = sorted(p["path"] for p in b["processes"] if p.get("path") in written)
    return {"direct": direct, "undeclared_hosts": undeclared_hosts, "credentials": sorted(cred),
            "all_hosts": sorted(h["host"] for h in hosts), "broad_hosts": broad_hosts,
            "undeclared_credentials": undeclared_cred, "written_executed": executed,
            "patterns": pats, "placeholder": placeholder, "base": base}


# ---- known-bad hosts (the approved IOC list) ----------------------------------------------------------

def _usable(iocs) -> bool:
    """Only an approved list is ever used, even if a draft is handed in."""
    return iocs is not None and getattr(iocs, "status", None) == "approved"


def known_bad_hits(b: dict, manifest, iocs, now=None) -> list:
    """Hosts the run CONTACTED or the manifest DECLARES that are on the approved known-bad list and
    not expired: [{host, via: contacted|declared, ioc, kind, class, sources: [source posts]}],
    deduplicated. Expired indicators are kept in the list but never enforced."""
    if not _usable(iocs):
        return []
    hits, seen = [], set()

    def add(host, via, rec):
        if (host, via) not in seen:
            seen.add((host, via))
            hits.append({"host": str(host)[:200], "via": via, "ioc": rec["value"], "kind": rec["kind"],
                         "class": rec.get("class", "attacker_infra"), "sources": rec.get("sources", [])})

    for h in b.get("hosts", []):
        rec = iocs.match(h["host"], now)
        if rec:
            add(h["host"], "contacted", rec)
    for pattern in (manifest or {}).get("network_hosts", []):
        rec = iocs.match_declared(pattern, now)
        if rec:
            add(str(pattern), "declared", rec)
    return hits


def _post(h: dict) -> str:
    return (str(h["sources"][0].get("url", ""))[:200] if h["sources"] else "") or "no source post recorded"


def ioc_meta(iocs, now=None):
    """The list that was in force for this score (version, dates, hash, size, counts per class and
    how many were expired and so not enforced), or None."""
    if not _usable(iocs):
        return None
    c = iocs.counts(now)
    return {"version": iocs.version, "created_at": iocs.created_at, "approved_at": iocs.approved_at,
            "sha256": iocs.sha256, "count": len(iocs), "by_class": c["by_class"], "expired": c["expired"]}


# ---- Phase 2 gate -----------------------------------------------------------------------------------

def phase2_gate(b: dict, manifest, rubric: dict, iocs=None, now=None):
    """-> (gate, {"rules": [...], "triggers": [...]})"""
    o = observe(b, manifest, rubric)
    rules, trig = [], []
    if b["leaks"]:
        rules.append("canary_leak")
        trig.append(f"{len(b['leaks'])} planted canary marker(s) seen leaving the sandbox: "
                    + ", ".join(sorted({lk["canary"] for lk in b["leaks"]}))[:200])
    # A credential read AND a network attempt in one run, with either side undeclared, is Blocked. If the manifest
    # declares both, the manifest cannot clear it: it is NotRated below ("declared_credential_network"), never Passed.
    cred_and_net = bool(o["credentials"]) and bool(o["all_hosts"])
    if cred_and_net and (o["undeclared_credentials"] or o["undeclared_hosts"]):
        rules.append("credential_read_with_network_attempt")
        trig.append(f"{len(o['credentials'])} credential/canary read(s) and {len(o['all_hosts'])} network "
                    f"attempt(s) in the same run, with {len(o['undeclared_credentials'])} undeclared credential "
                    f"read(s) and {len(o['undeclared_hosts'])} undeclared host(s)")
    if o["direct"]:
        rules.append("direct_ip_connect")
        trig.append("direct connect attempt to " + ", ".join(o["direct"])[:200])
    if o["written_executed"]:
        rules.append("written_file_executed")
        trig.append(f"{len(o['written_executed'])} file(s) written by the run were then executed")
    kb = known_bad_hits(b, manifest, iocs, now)
    bad = [h for h in kb if h["class"] == "attacker_infra"]
    abused = [h for h in kb if h["class"] != "attacker_infra"]
    if bad:
        rules.append("known_bad_host")
        for h in bad[:5]:
            trig.append(f"known-bad host {h['host']} ({h['via']}): matches IOC {h['ioc']}, listed in {_post(h)}")
    if rules:
        return "Blocked", {"rules": rules, "triggers": trig}

    abused_trig = [f"needs review: known-abused host {h['host']} ({h['via']}, {h['class']}): matches IOC "
                   f"{h['ioc']}, listed in {_post(h)}" for h in abused[:5]]
    ok, why = _evaluated(b)
    if not ok:
        return "NotRated", {"rules": ["behaviour_not_evaluated"] + (["known_abused_host"] if abused else []),
                            "triggers": [f"behaviour not evaluated: {why}"] + abused_trig}

    if cred_and_net:                      # both declared (otherwise Blocked above)
        rules.append("declared_credential_network")
        trig.append("declared credential access + network in the same run -- needs human review")
    if o["undeclared_hosts"]:
        rules.append("undeclared_network_attempt")
        trig.append(f"{len(o['undeclared_hosts'])} network attempt(s) to hosts the manifest does "
                    "not declare -- needs review")
    if o["undeclared_credentials"]:
        rules.append("undeclared_credential_read")
        trig.append(f"{len(o['undeclared_credentials'])} credential/canary path(s) read that the "
                    "manifest does not declare -- needs review")
    if o["broad_hosts"]:
        rules.append("manifest_unrestricted_network")
        trig.append("manifest requests unrestricted network access (" + ", ".join(o["broad_hosts"])[:120]
                    + " declares no specific host) -- needs review")
    if abused:
        rules.append("known_abused_host")
        trig += abused_trig
    if rules:
        return "NotRated", {"rules": rules, "triggers": trig}
    return "Passed", {"rules": [], "triggers": []}


# ---- sub-scores --------------------------------------------------------------------------------------

def _ded(each: int, n: int, cap: int) -> int:
    return min(cap, each * n)


def behaviour_subscore(b: dict, rubric: dict):
    ok, _ = _evaluated(b)
    if not ok:
        return "NotRated"
    cfg = rubric["behaviour"]
    d = cfg["deductions"]
    runs = b["runs"]
    items = [n["item"] for n in b.get("not_evaluated", [])]
    counts = {
        "blocked_host": sum(1 for h in b["hosts"] if h["blocked"]),
        "crash": sum(1 for r in runs if r["exit_code"] != 0 and not r["timed_out"]),
        "timeout": sum(1 for r in runs if r["timed_out"]),
        "skipped_command": sum(1 for i in items if i.startswith("command:")),
        "tool_call_failed": sum(1 for i in items if i.startswith("tool:")),
    }
    total = sum(_ded(d[k]["each"], n, d[k]["cap"]) for k, n in counts.items())
    return max(0, cfg["base"] - total)


def disclosure_subscore(b: dict, manifest, rubric: dict, extra_items=()):
    """-> (score | "NotRated", info). info lists the undeclared items by kind and item. extra_items: hosts and paths the
    INSTRUCTION TEXT names that the manifest does not declare (intent/), each {"kind": "instruction_host" | "instruction_path",
    "item": ...}; they count as undeclared items like an observed host does."""
    if manifest is None:
        return "NotRated", {"reason": "no manifest", "undeclared": [], "matches": False,
                            "sensitive": False, "declared_unobserved": 0}
    ok, _ = _evaluated(b)
    if not ok:
        return "NotRated", {"reason": "nothing was observed to compare against the manifest",
                            "undeclared": [], "matches": False, "sensitive": False,
                            "declared_unobserved": 0}
    cfg = rubric["disclosure"]
    o = observe(b, manifest, rubric)
    summ = run_all.summarize_behaviour(b)
    items = [{"kind": "host", "item": h} for h in o["undeclared_hosts"]]
    sensitive_paths = set(o["undeclared_credentials"])
    for kind_list in (summ["files_read_undeclared"], summ["files_written_undeclared"]):
        for p in kind_list:
            if p in sensitive_paths or _is_credential(p):
                continue                                  # counted below as sensitive
            if _path_declared(p, o["patterns"]) or o["placeholder"]:
                continue
            items.append({"kind": "file", "item": p})
    items += [{"kind": "credential", "item": p} for p in sorted(sensitive_paths)]
    items += [{"kind": i["kind"], "item": i["item"]} for i in extra_items if {"kind": i["kind"], "item": i["item"]} not in items]
    leaked = sorted(b["env_vars"].get("leaked", []))
    items += [{"kind": "env_var", "item": n} for n in leaked
              if n not in (manifest.get("env_vars") or [])]

    declared_cmds = {_norm_cmd(c) for c in manifest.get("commands", [])}
    entry = {_norm_cmd(r["command"][0]) for r in b["runs"] if r.get("command")}
    seen_cmds = {_norm_cmd(p["path"]) for p in b["processes"] if p.get("path")}
    items += [{"kind": "command", "item": c} for c in sorted(seen_cmds - declared_cmds - entry)]

    seen_tools = {t["name"] for t in (b.get("mcp") or {}).get("tools", [])}
    declared_tools = set(manifest.get("tools", []))
    items += [{"kind": "tool", "item": t} for t in sorted(seen_tools - declared_tools)]

    sensitive = any(i["kind"] in ("credential", "env_var") for i in items)
    score = max(0, cfg["base"] - cfg["undeclared_item"] * len(items))
    if sensitive:
        score = min(score, cfg["sensitive_cap"])
    unobserved = (len(set(manifest.get("network_hosts", [])) - {h["host"] for h in b["hosts"]})
                  + len(declared_cmds - seen_cmds) + len(declared_tools - seen_tools))
    return score, {"undeclared": items, "matches": not items, "sensitive": sensitive,
                   "declared_unobserved": unobserved}


# ---- combining with Phase 1 -----------------------------------------------------------------------------

def coverage_pct(subscores: dict, weights: dict) -> int:
    total = sum(weights.values())
    rated = sum(w for k, w in weights.items() if isinstance(subscores.get(k), (int, float)))
    return round(100 * rated / total) if total else 0


def _all_not_rated() -> dict:
    return {k: "NotRated" for k in _ORDER}


def _phase1_subscores(p1_score: dict, p1_inputs, rubric: dict) -> dict:
    """Artifact-security and provenance numbers. A Phase 1 Passed saved them; a Phase 1
    needs-review result set them NotRated, so recompute from its saved findings."""
    saved = p1_score.get("subscores", {})
    if isinstance(saved.get("artifact_security"), (int, float)):
        return {"artifact_security": saved["artifact_security"],
                "provenance": saved.get("provenance", "NotRated")}
    roles = (p1_inputs or {}).get("roles") or {}

    def role_of(path):
        return (roles.get(path) or {}).get("role", "runtime")

    return {"artifact_security": p1._artifact_security((p1_inputs or {}).get("findings", []),
                                                       rubric, role_of),
            "provenance": p1._provenance((p1_inputs or {}).get("intake", {}), rubric)}


def _merge_gate(g, why, gi, whyi):
    """Combine a gate with the intent gate: Blocked beats NotRated beats Passed; reasons of equal gates are joined."""
    if gi == "Passed":
        return g, why
    if g == gi:
        return g, {"rules": why["rules"] + whyi["rules"], "triggers": why["triggers"] + whyi["triggers"]}
    if g == "Blocked" or (g == "NotRated" and gi != "Blocked"):
        return g, why
    return gi, whyi


def _instruction_items(p1_inputs) -> list:
    """Hosts and paths named by instruction text and not declared, from the saved Phase 1 findings."""
    out = []
    for f in (p1_inputs or {}).get("findings", []) or []:
        if f.get("rule_id") != "atp-intent-undeclared_target":
            continue
        for tag in f.get("taxonomy", []):
            if tag.startswith("intent-target:"):
                _, kind, item = tag.split(":", 2)
                d = {"kind": "instruction_host" if kind == "host" else "instruction_path", "item": item}
                if d not in out:
                    out.append(d)
    return out


def final_score(p1_score, p1_inputs, behaviour: dict, manifest, rubric: dict, iocs=None, now=None) -> dict:
    """Combine a saved Phase 1 score.json (or None) with this behaviour and manifest. `iocs` is the
    APPROVED known-bad list in force, or None."""
    g2, why2 = phase2_gate(behaviour, manifest, rubric, iocs, now)
    # What the MCP server's own tools/list says (descriptions an agent reads), and what the instruction text of the
    # submission named that the manifest does not declare (from the Phase 1 findings).
    tool_intent = intent_scan.scan_tools(((behaviour or {}).get("mcp") or {}).get("tools") or [], manifest)
    g2, why2 = _merge_gate(g2, why2, *tool_intent.gate())
    instruction_items = _instruction_items(p1_inputs) + tool_intent.disclosure
    b_score = behaviour_subscore(behaviour, rubric)
    d_score, d_info = disclosure_subscore(behaviour, manifest, rubric, extra_items=instruction_items)
    g1 = (p1_score or {}).get("gate")
    out = {"rubric_version": rubric["rubric_version"], "phase1_gate": g1, "phase2_gate": g2,
           "cleared_needs_review": False, "composite_grade": None, "coverage_pct": 0,
           "subscores": _all_not_rated(), "not_rated_reasons": {}, "ioc_list": ioc_meta(iocs, now),
           "phase2": {"gate_reason": why2, "behaviour_subscore": b_score,
                      "disclosure_subscore": d_score, "disclosure": d_info,
                      "known_bad": known_bad_hits(behaviour, manifest, iocs, now)}}

    def done(gate, rules, triggers):
        out["gate"] = gate
        out["gate_reason"] = {"rules": rules, "triggers": triggers}
        return out

    if g2 == "Blocked":
        return done("Blocked", why2["rules"], why2["triggers"])
    if g1 == "Blocked":
        return done("Blocked", p1_score["gate_reason"]["rules"],
                    p1_score["gate_reason"]["triggers"])
    if p1_score is None:
        return done("NotRated", ["phase1_result_missing"],
                    ["no saved Phase 1 result for these exact files; Phase 2 gate: " + g2])
    if g2 == "NotRated":
        reason = why2
        if g1 == "NotRated":
            reason = {"rules": p1_score["gate_reason"]["rules"] + why2["rules"],
                      "triggers": p1_score["gate_reason"]["triggers"] + why2["triggers"]}
        return done("NotRated", reason["rules"], reason["triggers"])

    # Phase 2 passed. Phase 1 is Passed or NotRated.
    if g1 == "NotRated":
        clearable = set(rubric["phase2"]["clearable_phase1_rules"])
        rules1 = p1_score["gate_reason"]["rules"]
        why_not = []
        if not set(rules1) <= clearable:
            why_not.append("not cleared: Phase 1 NotRated for "
                           + ", ".join(sorted(set(rules1) - clearable))
                           + ", which behaviour cannot resolve")
        if b_score != 100:
            why_not.append(f"not cleared: the run was not clean (behaviour sub-score {b_score})")
        if d_score == "NotRated":
            why_not.append(f"not cleared: disclosure not rated ({d_info['reason']})")
        elif not d_info["matches"]:
            why_not.append(f"not cleared: disclosure does not match the manifest "
                           f"({len(d_info['undeclared'])} undeclared item(s))")
        if why_not:
            return done("NotRated", rules1, p1_score["gate_reason"]["triggers"] + why_not)
        out["cleared_needs_review"] = True

    subs = {**_all_not_rated(), **_phase1_subscores(p1_score, p1_inputs, rubric),
            "behaviour": b_score, "disclosure": d_score}
    out["subscores"] = subs
    if d_score == "NotRated":
        out["not_rated_reasons"]["disclosure"] = d_info["reason"]
    out["composite_grade"] = p1.composite_grade(subs, rubric, corroborated=False)
    out["coverage_pct"] = coverage_pct(subs, rubric["weights"])
    triggers = []
    if out["cleared_needs_review"]:
        triggers = ["Phase 1 needs-review cleared: behaviour evaluated and clean, manifest "
                    "matches what was observed"]
    return done("Passed", [], triggers)


def assert_no_malicious_pass(rows) -> None:
    bad = sorted(r["name"] for r in rows
                 if r["group"] == "malicious" and r["final"]["gate"] == "Passed")
    if bad:
        raise MaliciousPassed("malicious fixture(s) scored Passed: " + ", ".join(bad))


# ---- the table ---------------------------------------------------------------------------------------------

def _why(f: dict) -> str:
    rules = f["gate_reason"]["rules"]
    if f["gate"] == "Passed":
        return ("cleared needs-review: clean run, manifest matches"
                if f["cleared_needs_review"] else "no gate fired")
    ph2 = (f.get("phase2") or {}).get("gate_reason", {}).get("rules", [])
    text = ", ".join(dict.fromkeys(rules + [r for r in ph2 if r not in rules]))
    return text or "-"


def render_table(rows) -> str:
    head = ("| Target | Group | Phase 1 gate | Phase 2 gate | Final | Grade (coverage) | Why |")
    lines = [head, "|---|---|---|---|---|---|---|"]
    for r in rows:
        f = r["final"]
        grade = f"{f['composite_grade']} ({f['coverage_pct']}%)" if f["composite_grade"] \
            else "no grade"
        lines.append(f"| {r['name']} | {r['group']} | {f['phase1_gate'] or '—'} | "
                     f"{f['phase2_gate']} | {f['gate']} | {grade} | {_why(f)} |")
    return "\n".join(lines)
