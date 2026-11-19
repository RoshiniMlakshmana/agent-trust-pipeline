"""Tool definitions of a listed MCP server: snapshot from the sandbox run, and the diff between two snapshots (P3-9).

The sandbox run (sandbox/mcp_exercise.py) lists the server's tools and hashes them. A snapshot keeps the tools
hash and each tool's definition (name, description, input schema, ...) so a later re-check can show WHAT changed.
Everything here is data from the submitted server: untrusted text, size-capped, escaped when shown, never executed.
"""
from __future__ import annotations

import json

MAX_TOOLS = 200
MAX_DEFINITION = 20000           # serialized characters per tool; larger ones are kept by hash only
MAX_TEXT = 2000                  # characters of one field shown in a diff
MAX_SUMMARY = 300
_ORDER = ("description", "title", "inputSchema", "outputSchema", "annotations")


def _dump(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, indent=1)


def snapshot_from_behaviour(behaviour):
    """-> {"tools_hash", "server", "tools": [{"name", "sha256", "definition"}], "truncated"} for an MCP run
    that listed tools, else None (a skill, or a run that could not list the tools)."""
    if not isinstance(behaviour, dict) or behaviour.get("target_type") != "mcp-server":
        return None
    mcp = behaviour.get("mcp")
    if not isinstance(mcp, dict) or not isinstance(mcp.get("tools"), list) or not mcp["tools"] or not mcp.get("tools_hash"):
        return None
    tools = []
    for t in mcp["tools"][:MAX_TOOLS]:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str):
            continue
        d = t.get("definition")
        if not isinstance(d, dict) or len(_dump(d)) > MAX_DEFINITION:
            d = {"name": t["name"], "oversized": True}
        tools.append({"name": t["name"][:200], "sha256": str(t.get("sha256", ""))[:64], "definition": d})
    si = mcp.get("server_info") if isinstance(mcp.get("server_info"), dict) else {}
    return {"tools_hash": str(mcp["tools_hash"]), "server": {"name": si.get("name"), "version": si.get("version")},
            "tools": tools, "truncated": len(mcp["tools"]) > MAX_TOOLS}


def changed(before, after) -> bool:
    """Tool names, descriptions or schemas differ (the sandbox's tools hash is order-independent)."""
    return before.get("tools_hash") != after.get("tools_hash")


def _cap(text: str) -> str:
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT] + "..."


def _show(value) -> str:
    if value is None:
        return "(absent)"
    return _cap(value if isinstance(value, str) else _dump(value))


def _fields(b: dict, a: dict) -> list:
    if b.get("oversized") or a.get("oversized"):
        return [{"field": "definition", "before": "(too large to show)" if b.get("oversized") else "(shown only by hash)",
                 "after": "(too large to show)" if a.get("oversized") else "(shown only by hash)"}]
    keys = sorted((set(b) | set(a)) - {"name"}, key=lambda k: (_ORDER.index(k) if k in _ORDER else 99, k))
    out = []
    for k in keys:
        if _dump(b.get(k)) != _dump(a.get(k)):
            out.append({"field": k, "before": _show(b.get(k)), "after": _show(a.get(k))})
    return out


def diff_tools(before: list, after: list) -> dict:
    """{"added": [names], "removed": [names], "changed": [{"name", "fields": [{"field", "before", "after"}]}], "summary"}"""
    b = {t["name"]: t for t in before}
    a = {t["name"]: t for t in after}
    added, removed = sorted(set(a) - set(b)), sorted(set(b) - set(a))
    changed_rows = []
    for name in sorted(set(a) & set(b)):
        if a[name].get("sha256") != b[name].get("sha256") or _dump(a[name]["definition"]) != _dump(b[name]["definition"]):
            f = _fields(b[name]["definition"], a[name]["definition"]) or \
                [{"field": "definition", "before": "changed", "after": "changed"}]
            changed_rows.append({"name": name, "fields": f})
    parts = [f"{c['name']}: {', '.join(x['field'] for x in c['fields'])} changed" for c in changed_rows]
    if added:
        parts.append("added: " + ", ".join(added))
    if removed:
        parts.append("removed: " + ", ".join(removed))
    summary = "; ".join(parts) or "tool definitions changed"
    return {"added": added, "removed": removed, "changed": changed_rows,
            "summary": summary if len(summary) <= MAX_SUMMARY else summary[:MAX_SUMMARY - 3] + "..."}
