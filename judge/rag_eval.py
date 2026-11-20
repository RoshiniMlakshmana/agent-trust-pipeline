"""Measuring what RAG changes in the advisory judge's verdicts (P3-5).

Counts and labels only: the judge's free text about a malicious fixture is never read back or stored (CLAUDE.md:
fixtures/malicious must not be read, and the judge may quote them). A "verdict" here is the judge's structured
output: per-finding triage counts, missed issues by severity, manifest mismatches and the AI-flagged mark.
"""
from __future__ import annotations

COUNT_FIELDS = ("true_issues", "false_positives", "unsure", "missed", "missed_high", "mismatches")


def summarise(doc) -> dict:
    """Counts from a judge.json document, or {"evaluated": False} if no primary judge produced a verdict."""
    primary = [j for j in (doc or {}).get("judges", []) if isinstance(j, dict) and j.get("status") == "evaluated"
               and j.get("role", "primary") != "secondary" and isinstance(j.get("verdict"), dict)]
    if not primary:
        return {"evaluated": False}
    v = primary[0]["verdict"]
    assess = [a.get("assessment") for a in v.get("finding_assessments", [])]
    missed = v.get("missed_issues", [])
    return {"evaluated": True,
            "flagged": bool(((doc or {}).get("ai_flagged") or {}).get("target")),
            "true_issues": assess.count("likely_true_issue"), "false_positives": assess.count("likely_false_positive"),
            "unsure": assess.count("unsure"), "missed": len(missed),
            "missed_high": sum(1 for m in missed if m.get("severity") in ("high", "critical")),
            "mismatches": len(v.get("manifest_mismatches", []))}


def compare(without: dict, with_: dict) -> dict:
    """What changed from the run without reference data to the run with it."""
    if not (without.get("evaluated") and with_.get("evaluated")):
        return {"changed": False, "fields": [], "flag_change": None, "compared": False}
    fields = [f for f in COUNT_FIELDS if without[f] != with_[f]]
    flag = None
    if without["flagged"] != with_["flagged"]:
        flag = "newly flagged" if with_["flagged"] else "no longer flagged"
    return {"changed": bool(fields or flag), "fields": fields, "flag_change": flag, "compared": True}


def aggregate(rows: list) -> dict:
    out = {}
    for group in ("malicious", "benign"):
        rs = [r for r in rows if r["group"] == group]
        cmp_ = [(r, compare(r["without"], r["with"])) for r in rs]
        done = [(r, c) for r, c in cmp_ if c["compared"]]
        out[group] = {
            "n": len(rs),
            "flagged_without": sum(1 for r, c in done if r["without"]["flagged"]),
            "flagged_with": sum(1 for r, c in done if r["with"]["flagged"]),
            "newly_flagged": sum(1 for r, c in done if c["flag_change"] == "newly flagged"),
            "no_longer_flagged": sum(1 for r, c in done if c["flag_change"] == "no longer flagged"),
            "verdict_changed": sum(1 for r, c in done if c["changed"]),
            "not_compared": len(rs) - len(done),
        }
    return out


def noise(rows: list) -> dict:
    """How much the verdict changes between two IDENTICAL runs without RAG (rows with a "repeat" run): the noise floor
    any with/without difference has to be read against."""
    pairs = [compare(r["without"], r["repeat"]) for r in rows if "repeat" in r]
    done = [c for c in pairs if c["compared"]]
    return {"n": len(done), "verdict_changed": sum(1 for c in done if c["changed"]),
            "flag_changed": sum(1 for c in done if c["flag_change"])}


def render_markdown(rows: list, *, model: str, embed: str, k: int) -> str:
    agg = aggregate(rows)
    lines = ["# P3-5: judge verdicts with and without RAG", "",
             f"Judge: `{model}` (primary, advisory). Reference data: top {k} intel items per scan, embedded with `{embed}` "
             "(local Ollama). Counts only; no judge text is stored.", "",
             "| Group | Fixtures | Flagged without RAG | Flagged with RAG | Newly flagged | No longer flagged | Any verdict change | Not compared |",
             "|---|---|---|---|---|---|---|---|"]
    for g in ("malicious", "benign"):
        a = agg[g]
        lines.append(f"| {g} | {a['n']} | {a['flagged_without']} | {a['flagged_with']} | {a['newly_flagged']} | "
                     f"{a['no_longer_flagged']} | {a['verdict_changed']} | {a['not_compared']} |")
    if any("repeat" in r for r in rows):
        n = noise(rows)
        lines += ["", f"Noise floor: between two identical runs without RAG the verdict changed for {n['verdict_changed']} of "
                      f"{n['n']} fixtures ({n['flag_changed']} flag changes). Read the differences above against this."]
    lines += ["", "| Fixture | Group | Flagged (without -> with) | true / false-positive / unsure (without -> with) | Missed issues | Retrieved |",
              "|---|---|---|---|---|---|"]
    for r in rows:
        w, x = r["without"], r["with"]
        if not (w.get("evaluated") and x.get("evaluated")):
            lines.append(f"| {r['name']} | {r['group']} | not evaluated | - | - | {', '.join(r.get('retrieved', []))} |")
            continue
        lines.append(f"| {r['name']} | {r['group']} | {'yes' if w['flagged'] else 'no'} -> {'yes' if x['flagged'] else 'no'} | "
                     f"{w['true_issues']}/{w['false_positives']}/{w['unsure']} -> {x['true_issues']}/{x['false_positives']}/{x['unsure']} | "
                     f"{w['missed']} -> {x['missed']} | {', '.join(r.get('retrieved', []))} |")
    return "\n".join(lines) + "\n"
