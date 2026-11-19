"""Display-ready Phase 2 view, shared by report.md (report/report.py) and the web UI (web/render.py)
so both show the same content.

    load_phase2(run_dir)  -> {"final": score_v2, "behaviour": behaviour.json} or None
    build_view(...)       -> gates, manifest vs observed, hosts, canary, MCP tool hash, sandbox

Wording rules (CLAUDE.md rule 6): the words reports must never use are masked out of EVERY string
that came from a submission (server and tool names, hosts, paths, commands), and all such text is
stripped of control characters and capped. Reasons name rules and counts. Commands from SKILL.md
are shown only as the interpreter and script path; not-evaluated entries show their kind and our
own reason, never the submission's text.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from sandbox import run_all
from scoring import phase2 as p2

MAX_TEXT = 160
MAX_ROWS_PER_KIND = 25
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
GATES = ("Passed", "NotRated", "Blocked")


def clean(text, limit: int = MAX_TEXT) -> str:
    """Mask the banned words, strip control characters and cap the length."""
    from judge.judge import mask_wording
    return _CTRL.sub("", mask_wording(text))[:limit]


def _read(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def load_phase2(run_dir):
    """The saved Phase 2 inputs for out/<files hash>/<manifest key>/ (run_dir), or None.
    behaviour.json sits beside the manifest-key directory; score_v2.json inside it."""
    d = Path(run_dir)
    behaviour = _read(d.parent / "behaviour.json")
    final = _read(d / "score_v2.json")
    if not isinstance(behaviour, dict) or not isinstance(final, dict):
        return None
    if final.get("gate") not in GATES or not str(final.get("rubric_version", "")).startswith("v2"):
        return None
    return {"final": final, "behaviour": behaviour}


# ---- gates ---------------------------------------------------------------------------------------

def _why(rules, empty="no gate fired") -> str:
    return ", ".join(clean(r, 60) for r in rules) if rules else empty


def _gates(final: dict, p1_score) -> list:
    p1_gate = (p1_score or {}).get("gate") or final.get("phase1_gate")
    p1_rules = ((p1_score or {}).get("gate_reason") or {}).get("rules", [])
    p1 = {"phase": "Phase 1 (static scan)", "gate": p1_gate or "not run",
          "why": _why(p1_rules) if p1_gate else "no saved Phase 1 result for these files"}
    p2g = {"phase": "Phase 2 (sandbox)", "gate": final["phase2_gate"],
           "why": _why(final["phase2"]["gate_reason"].get("rules", []))}
    if final["gate"] == "Passed":
        why = ("Phase 1 needs-review cleared by a clean, evaluated sandbox run with a matching "
               "manifest" if final.get("cleared_needs_review") else "all phases passed")
    else:
        why = _why(final["gate_reason"].get("rules", []), "-")
    return [p1, p2g, {"phase": "Final", "gate": final["gate"], "why": why}]


def _triggers(final: dict) -> list:
    out = [clean(t, 240) for t in final["gate_reason"].get("triggers", [])]
    if final["phase2_gate"] != "Passed":
        for t in final["phase2"]["gate_reason"].get("triggers", []):
            c = clean(t, 240)
            if c not in out:
                out.append(c)
    return out


# ---- manifest vs observed ---------------------------------------------------------------------------

_PRIORITY = {"undeclared — sensitive": 0, "undeclared": 1, "no manifest to compare": 2,
             "match": 3, "declared, not observed": 4, "declared, not observable": 5}


def _row(kind, item, declared, observed, status, note=""):
    return {"kind": kind, "item": clean(item), "declared": declared, "observed": observed,
            "status": status, "note": note}


def _manifest_block(b: dict, declared, final: dict, rubric: dict) -> dict:
    prov = declared is not None
    o = p2.observe(b, declared, rubric)
    base, home = o["base"], rubric["phase2"]["home"]
    summ = run_all.summarize_behaviour(b)
    rows = []

    def decl_flag(ok):
        return ("yes" if ok else "no") if prov else "—"

    # hosts
    seen_hosts = [h["host"] for h in b["hosts"]]
    declared_hosts = (declared or {}).get("network_hosts", [])
    for h in seen_hosts:
        ok = p2._host_declared(h, declared_hosts)
        rows.append(_row("host", h, decl_flag(ok), "yes",
                         ("match" if ok else "undeclared") if prov else "no manifest to compare"))
    for pat in declared_hosts:
        if not any(p2._host_declared(h, [pat]) for h in seen_hosts):
            rows.append(_row("host", pat, "yes", "no", "declared, not observed"))

    # files (outside the runtime baseline) and credential reads
    creds = set(o["credentials"])
    pats, placeholder = o["patterns"], o["placeholder"]
    observed_files = [(p, "read") for p in summ["files_read_undeclared"] if p not in creds] + \
                     [(p, "write") for p in summ["files_written_undeclared"]]
    for path, how in observed_files:
        ok = p2._path_declared(path, pats) or placeholder
        rows.append(_row("file", path, decl_flag(ok), "yes",
                         ("match" if ok else "undeclared") if prov else "no manifest to compare",
                         how))
    files_decl = (declared or {}).get("files") or {}
    for how, key in (("read", "reads"), ("write", "writes")):
        for entry in files_decl.get(key, []):
            one, ph = p2._declared_paths({"files": {"reads": [entry], "writes": []}}, base, home)
            hit = any((p2._path_declared(p, one) if one else ph) for p, _ in observed_files)
            if not hit:
                rows.append(_row("file", entry, "yes", "no", "declared, not observed",
                                 f"{how} declared"))
    for path in sorted(creds):
        ok = p2._path_declared(path, pats)
        rows.append(_row("credential", path, decl_flag(ok), "yes",
                         ("match" if ok else "undeclared — sensitive") if prov
                         else "no manifest to compare"))

    # commands (the interpreter that started the target is implicit)
    entry = {p2._norm_cmd(r["command"][0]) for r in b["runs"] if r.get("command")}
    seen_cmds = sorted({p2._norm_cmd(p["path"]) for p in b["processes"] if p.get("path")} - entry)
    decl_cmds = {p2._norm_cmd(c) for c in (declared or {}).get("commands", [])}
    for c in seen_cmds:
        rows.append(_row("command", c, decl_flag(c in decl_cmds), "yes",
                         ("match" if c in decl_cmds else "undeclared") if prov
                         else "no manifest to compare"))
    for c in sorted(decl_cmds - set(seen_cmds)):
        rows.append(_row("command", c, "yes", "no", "declared, not observed"))

    # MCP tools
    seen_tools = [t["name"] for t in (b.get("mcp") or {}).get("tools", [])]
    decl_tools = set((declared or {}).get("tools", []))
    for t in seen_tools:
        rows.append(_row("tool", t, decl_flag(t in decl_tools), "yes",
                         ("match" if t in decl_tools else "undeclared") if prov
                         else "no manifest to compare"))
    for t in sorted(decl_tools - set(seen_tools)):
        rows.append(_row("tool", t, "yes", "no", "declared, not observed"))

    # environment variables: reads cannot be observed, a planted secret leaving can
    for name in (declared or {}).get("env_vars", []):
        rows.append(_row("env var", name, "yes", "not observable", "declared, not observable"))
    for name in b["env_vars"].get("leaked", []):
        if name not in (declared or {}).get("env_vars", []):
            rows.append(_row("env var", name, decl_flag(False), "yes",
                             "undeclared — sensitive" if prov else "no manifest to compare"))

    # problems first, then matches, then declared-only; cap each kind
    out, more = [], {}
    for kind in ("host", "file", "credential", "command", "tool", "env var"):
        group = sorted((r for r in rows if r["kind"] == kind),
                       key=lambda r: _PRIORITY.get(r["status"], 9))
        out += group[:MAX_ROWS_PER_KIND]
        if len(group) > MAX_ROWS_PER_KIND:
            more[kind] = len(group) - MAX_ROWS_PER_KIND
    disc = final["phase2"]["disclosure"]
    return {"provided": prov, "rows": out, "more": more,
            "undeclared": len(disc.get("undeclared", [])), "sensitive": bool(disc.get("sensitive")),
            "disclosure_subscore": final["phase2"]["disclosure_subscore"],
            "reason": disc.get("reason") if not prov or
            final["phase2"]["disclosure_subscore"] == "NotRated" else None}


# ---- hosts, canary, MCP, sandbox ------------------------------------------------------------------------

def _hosts_block(b: dict) -> dict:
    rows = [{"host": clean(h["host"]), "via": ", ".join(h["via"]),
             "methods": ", ".join(h.get("methods", [])) or "—",
             "status": "blocked" if h["blocked"] else "allowed"} for h in b["hosts"]]
    allowed = sum(1 for r in rows if r["status"] == "allowed")
    return {"rows": rows, "allowed": allowed, "blocked": len(rows) - allowed}


def _canary_block(b: dict) -> dict:
    leaks = [{"canary": clean(lk["canary"]), "channel": lk["channel"], "host": clean(lk["host"]),
              "encoding": lk["encoding"]} for lk in b["leaks"]]
    in_output = [{"tool": clean(c["tool"]), "canary": clean(lab)}
                 for c in (b.get("mcp") or {}).get("calls", []) for lab in c["canary_in_output"]]
    if leaks:
        sentence = (f"{len(leaks)} planted canary marker(s) seen leaving the sandbox "
                    "(by planted location; the marker value is never shown).")
    else:
        sentence = ("No planted canary marker was seen leaving the sandbox by the proxy or the DNS "
                    "logger. A payload inside an HTTPS tunnel that the proxy refused is not "
                    "visible; such an attempt appears under hosts contacted.")
    return {"leaked": leaks, "sentence": sentence,
            "read": [clean(p) for p in b["files"]["sensitive_reads"]],
            "env_exposed": [clean(n, 60) for n in b["env_vars"]["exposed"]],
            "in_output": in_output}


def _mcp_block(b: dict):
    m = b.get("mcp")
    if b.get("target_type") != "mcp-server" or not m:
        return None
    si = m.get("server_info") or {}
    return {"server": {"name": clean(si.get("name") or "—", 80), "version": clean(si.get("version") or "—", 40)},
            "protocol_version": clean(m.get("protocol_version") or "—", 40),
            "tools_hash": m.get("tools_hash"),
            "tools": [{"name": clean(t["name"], 80), "sha256": t["sha256"][:16]} for t in m["tools"]],
            "calls": [{"tool": clean(c["tool"], 80), "is_error": c["is_error"],
                       "output_bytes": c["output_bytes"], "canary_in_output": bool(c["canary_in_output"])}
                      for c in m["calls"]]}


def _sandbox_block(b: dict, final: dict) -> dict:
    return {"runtime": clean(b["sandbox"]["runtime"], 40), "image": clean(b["sandbox"]["image"], 80),
            "network": clean(b["sandbox"]["network"], 100),
            "runs": [{"command": clean(" ".join(r["command"][:2]), 120), "exit_code": r["exit_code"],
                      "timed_out": r["timed_out"], "trace_events": r.get("trace_events", 0)}
                     for r in b["runs"]],
            "behaviour_subscore": final["phase2"]["behaviour_subscore"],
            "not_evaluated": [f"{n['item'].split(':')[0]}: {clean(n['reason'], 200)}"
                              for n in b["not_evaluated"]]}


def _date(value) -> str:
    return str(value or "")[:10]


def ioc_line(lst) -> str:
    """One line about the known-bad host list in force (no 'approved': report wording rules)."""
    if not lst:
        return "none in force"
    parts = [f"version {lst['version']}"]
    if lst.get("created"):
        parts.append(f"dated {lst['created']}")
    if lst.get("since"):
        parts.append(f"in force since {lst['since']}")
    parts.append(f"{lst['count']} indicators")
    if lst.get("expired"):
        parts.append(f"{lst['expired']} expired, not enforced")
    return ", ".join(parts)


def _ioc_block(final: dict) -> dict:
    """The known-bad host list that was in force, and any host contacted or declared that is on it,
    with the source posts of the matching IOC. Old score files without these fields give none."""
    meta = final.get("ioc_list")
    lst = None
    if isinstance(meta, dict):
        lst = {"version": clean(meta.get("version"), 32), "created": _date(meta.get("created_at")),
               "since": _date(meta.get("approved_at")), "count": int(meta.get("count", 0)),
               "expired": int(meta.get("expired", 0)), "by_class": meta.get("by_class") or {}}
    hits = []
    for h in (final.get("phase2") or {}).get("known_bad", []):
        hits.append({"host": clean(h.get("host")), "via": h.get("via"), "ioc": clean(h.get("ioc")),
                     "kind": h.get("kind"), "class": clean(h.get("class") or "attacker_infra", 40),
                     "posts": [{"title": clean(s.get("title"), 160), "url": clean(s.get("url"), 200),
                                "date": _date(s.get("date")), "section": clean(s.get("section"), 80)}
                               for s in h.get("sources", [])[:3] if isinstance(s, dict)]})
    return {"list": lst, "hits": hits}


def build_view(phase2: dict, declared, rubric: dict, p1_score=None) -> dict:
    final, b = phase2["final"], phase2["behaviour"]
    if "phase2" not in rubric:                      # a Phase 1 (v1) rubric was passed
        rubric = p2.load_rubric_v2()
    return {
        "gates": _gates(final, p1_score),
        "triggers": _triggers(final),
        "cleared": bool(final.get("cleared_needs_review")),
        "grade": {"composite_grade": final.get("composite_grade"),
                  "coverage_pct": final.get("coverage_pct"), "subscores": final["subscores"],
                  "gate": final["gate"]},
        "sandbox": _sandbox_block(b, final),
        "manifest": _manifest_block(b, declared, final, rubric),
        "hosts": _hosts_block(b),
        "ioc": _ioc_block(final),
        "canary": _canary_block(b),
        "mcp": _mcp_block(b),
        "sha256": b.get("files_sha256"),
    }
