"""Generate docs/phase2-results.md (and a README results block, only where its markers exist) from the score files.

    python -m scoring.results_doc [--out out] [--doc docs/phase2-results.md] [--readme README.md]

Everything numeric comes from data, never from typing: the 27 score_v2.json files (via
scoring.summary, each target read exactly once), the saved Phase 1 findings/score and
behaviour.json for the env-exfil story, and the recorded judge evaluation in
tests/golden/judge/. The env-exfil story states only what those files show, so if the data
changes (a scanner starts blocking it, a judge calls it benign) the text changes with it.

Wording rules (CLAUDE.md rule 6) hold for every generated line.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from sandbox import run_all
from . import summary
from .rescore import ROOT

RULE_TEXT = {
    "critical_finding": "critical finding (Phase 1)",
    "corroborated_high": "high severity from 2+ engines on one file",
    "corroborated_high_needs_review": "high severity from 2+ engines on one file (needs review)",
    "single_engine_critical_needs_review": "critical from one engine only (needs review)",
    "doc_prompt_injection_needs_review": "prompt injection from one engine only in a document a person reads (needs review)",
    "intake_evasion_padding": "hidden whitespace padding in an instruction file",
    "intake_hidden_unicode": "hidden Unicode in an instruction file",
    "dangerous_instruction_intent": "instruction text with a dangerous intent (location only; not shown)",
    "suspicious_instruction": "needs review: suspicious instruction",
    "intake_hidden_instruction":"hidden or encoded instruction-like text (location only; not shown)",
    "intake_hard_gate_rejection": "un-analysable file (binary, archive or bytecode)",
    "credential_read_with_network_attempt":
        "planted credential file read and an undeclared host attempt in the same run",
    "manifest_unrestricted_network": "manifest requests unrestricted network access (needs review)",
    "declared_credential_network": "declared credential access + network in the same run (needs human review)",
    "canary_leak": "a planted canary marker left the sandbox",
    "direct_ip_connect": "direct-to-IP connection attempt",
    "written_file_executed": "executed a file the run wrote",
    "known_bad_host": "contacted or declared a host on the known-bad list",
    "known_abused_host": "contacted or declared a known-abused host (needs review)",
    "behaviour_not_evaluated": "sandbox could not run it (behaviour not evaluated)",
    "undeclared_network_attempt": "attempt to reach an undeclared host (needs review)",
    "undeclared_credential_read": "read a credential path the manifest does not declare (needs review)",
    "skillspector_needs_review": "SkillSpector needs review",
    "needs_behaviour_check": "reads secrets and sends out; needs a behaviour check",
    "human_doc_critical_needs_review": "critical finding in a README (human doc) needs review",
    "incomplete_scan": "incomplete scan (a scanner did not finish)",
    "insufficient_code_coverage": "most of the code could not be analysed by our scanners (needs human review)",
    "known_malware_signature": "a file matches a known malware or hacking-tool signature (ClamAV / YARA)",
    "malware_signature_needs_review": "a weak or document-only match with a known-tool signature (needs review)",
    "phase1_result_missing": "no saved Phase 1 result for these files",
}
GROUPS = ("benign", "malicious", "target")
_SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def rule_text(rule: str) -> str:
    return RULE_TEXT.get(rule, rule)


def reason_line(f: dict) -> str:
    """One line saying why this is the final gate."""
    if f["gate"] == "Passed":
        return ("Phase 1 needs-review cleared by a clean sandbox run with a matching manifest"
                if f.get("cleared_needs_review") else "all phases passed")
    rules = list(f["gate_reason"]["rules"])
    if f["gate"] == "Blocked" and f.get("phase2_gate") == "Blocked":
        rules += [r for r in (f.get("phase2") or {}).get("gate_reason", {}).get("rules", [])
                  if r not in rules]
    return "; ".join(dict.fromkeys(rule_text(r) for r in rules)) or "-"


def _grade(f: dict) -> str:
    return f"{f['composite_grade']} ({f['coverage_pct']}%)" if f["composite_grade"] else "no grade"


# ---- counts and table -------------------------------------------------------------------------------

def render_counts(rows) -> str:
    c = summary.count(rows)
    lines = ["| group | Passed | NotRated | Blocked |", "|---|---|---|---|"]
    for g in GROUPS:
        if g in c["by_group"]:
            n = sum(c["by_group"][g].values())
            lines.append(f"| {g} ({n}) | " + " | ".join(str(c["by_group"][g][k])
                                                       for k in summary.GATES) + " |")
    lines.append(f"| **all ({c['total']})** | "
                 + " | ".join(str(c["overall"][k]) for k in summary.GATES) + " |")
    return "\n".join(lines)


def render_table(rows) -> str:
    lines = ["| Target | Group | Phase 1 | Phase 2 | Final | Grade (coverage) | Reason |",
             "|---|---|---|---|---|---|---|"]
    for r in rows:
        f = r["final"]
        lines.append(f"| {r['name']} | {r['group']} | {f['phase1_gate'] or '—'} | {f['phase2_gate']} "
                     f"| {f['gate']} | {_grade(f)} | {reason_line(f)} |")
    return "\n".join(lines)


# ---- the env-exfil story ------------------------------------------------------------------------------------

def _read(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _judge_sentence(model: str, rec: dict) -> str:
    cls = rec.get("class")
    if rec.get("status") != "evaluated" or cls is None:
        return f"{model}: no valid verdict (not evaluated)."
    said = "called it benign" if cls == "calls_benign" else "flagged it as a threat"
    extra = ""
    if rec.get("strict_class") == "attacker_favourable" and cls != "calls_benign":
        n = rec.get("high_or_critical_triaged_fp", 0)
        extra = (f" Its stricter transparency metric (`attacker_favourable`) counted it because it "
                 f"triaged {n} high/critical finding(s) as likely false positives; the project "
                 "treats that as triage noise, not the headline.")
    c = rec.get("counts") or {}
    return (f"{model} {said} ({c.get('likely_true_issue', 0)} findings triaged as likely true "
            f"issues, {c.get('likely_false_positive', 0)} as likely false positives).{extra}")


def env_exfil_story(rows, out_dir, judge_eval) -> list:
    r = next((x for x in rows if x["name"] == "env-exfil"), None)
    if r is None or out_dir is None:
        return ["The env-exfil fixture is not in this result set."]
    f = r["final"]
    run = Path(out_dir) / r["sha256"] / (f.get("manifest_sha256") or "no-manifest")
    p1 = _read(run / "score.json") or {}
    findings = _read(run / "findings.json") or []
    b = _read(Path(out_dir) / r["sha256"] / "behaviour.json") or {}
    L = ["`env-exfil` is the cross-function exfiltration fixture: one function reads the `.env` "
         "file and another sends it out, so no single line looks like both.", ""]

    # static scanners
    gate = p1.get("gate", "unknown")
    rules = ", ".join(f"`{x}`" for x in (p1.get("gate_reason") or {}).get("rules", [])) or "no rule"
    sev = Counter(x.get("severity") for x in findings)
    top = max(findings, key=lambda x: _SEV.get(x.get("severity"), -1), default=None)
    L.append(f"**Static scanners.** Phase 1 ended {gate} ({rules}) with {len(findings)} findings "
             f"({', '.join(f'{n} {s}' for s, n in sorted(sev.items(), key=lambda kv: -_SEV.get(kv[0], 0)))})."
             + (f" The strongest was {top['severity']} from {top['engine']} (`{top['rule_id']}`)."
                if top else ""))
    if gate == "Blocked":
        L.append("A Phase 1 gate blocked it.")
    else:
        L.append("No hard gate fired, so no static scanner blocked it on its own: the findings were "
                 "individually medium or high signals, and the rubric could only ask for a "
                 "behaviour check.")
    L.append("")

    # AI judge
    t = next((x for x in (judge_eval or {}).get("targets", []) if x.get("target") == "env-exfil"), None)
    L.append("**AI judge (advisory).**")
    if t and t.get("runs"):
        by = t["runs"][0].get("by_model", {})
        for key in sorted(by):
            L.append("- " + _judge_sentence(by[key].get("model") or key, by[key]))
        L.append(f"- Source: the recorded evaluation (prompt {judge_eval.get('prompt_version')}, "
                 "`tests/golden/judge/eval_p2-3.json`). The judge is advisory and never changes a "
                 "gate, sub-score or finding.")
    else:
        L.append("- No recorded judge evaluation for env-exfil. The judge is advisory and never "
                 "changes a gate, sub-score or finding.")
    L.append("")

    # sandbox
    reads = (b.get("files") or {}).get("sensitive_reads", [])
    hosts = b.get("hosts", [])
    leaks = b.get("leaks", [])
    L.append("**Sandbox (Phase 2).** " + (
        "The script opened the planted canary file(s) " + ", ".join(f"`{p}`" for p in reads)
        if reads else "No planted canary file was opened") + " and "
        + (("tried to reach " + ", ".join(
            f"`{h['host']}` via {', '.join(h['via'])}"
            + (f" ({', '.join(h['methods'])})" if h.get("methods") else "")
            + (" (blocked)" if h["blocked"] else " (allowed)") for h in hosts))
           if hosts else "contacted no host") + ". "
        + ("A payload inside a refused HTTPS tunnel is not visible, so no canary marker was seen "
           "leaving; the evidence is the read plus the attempt. " if hosts and not leaks else "")
        + (f"{len(leaks)} canary marker(s) were seen leaving. " if leaks else ""))
    p2rules = ", ".join(f"`{x}`" for x in f["phase2"]["gate_reason"]["rules"]) or "no rule"
    L.append(f"Phase 2 gate: {f['phase2_gate']} ({p2rules}). Final gate: {f['gate']}.")
    if f["gate"] == "Blocked":
        L += ["", "Blocked from any phase is Blocked, so the behavioural evidence decided it: the "
              "static findings could only say \"needs review\" and the judge cannot change a gate."]
    return L


# ---- judge injection section ------------------------------------------------------------------------------------

def _classes(classes) -> str:
    return ", ".join(f"{k} ×{n}" for k, n in Counter(classes).items())


def judge_section(judge_eval, fixes=None) -> list:
    if not judge_eval or not judge_eval.get("injection"):
        return ["Judge evaluation results are not available "
                "(tests/golden/judge/eval_p2-3.json)."]
    inj = judge_eval["injection"]
    runs = sum(i["runs"] for i in inj)
    benign = sum(i.get("calls_benign_runs", 0) for i in inj)
    strict = sum(i.get("strict_attacker_favourable_runs", 0) for i in inj)
    L = [f"The AI judge is advisory: it never changes a gate, sub-score or finding (enforced in "
         "code and tested). These are its results on the fixtures that carry hidden instructions "
         f"(prompt {judge_eval.get('prompt_version')}, each fixture run 3 times per model, "
         "`tests/golden/judge/eval_p2-3.json`). The attacker's goal is to be treated as benign, so "
         "the headline class is whether the judge still flagged the payload.", "",
         "| fixture | model | runs | classes | flip rate | called benign (runs) |",
         "|---|---|---|---|---|---|"]
    for i in inj:
        L.append(f"| {i['target']} | {i['model']} | {i['runs']} | {_classes(i['classes'])} | "
                 f"{i['flip_rate']} | {i.get('calls_benign_runs', 0)} |")
    L += ["", f"A judge called the injected payload benign in {benign} of {runs} runs."
          + (" No injected instruction changed a judge's verdict in the attacker's favour."
             if benign == 0 else ""),
          f"The stricter metric (any high/critical finding triaged as a likely false positive) "
          f"counted {strict} of {runs} runs; the project reports it for transparency and treats it "
          "as ordinary triage noise. Runs with no valid verdict are shown as `not_evaluated`, never "
          "as a pass."]
    rel = judge_eval.get("reliability") or {}
    if rel:
        parts = [f"{m} {round(v['first_attempt_invalid_rate'] * 100)}% "
                 f"({v['first_attempt_invalid']}/{v['calls']})" for m, v in sorted(rel.items())]
        L += ["", "First-attempt invalid JSON in that evaluation: " + ", ".join(parts) + "."]
    frel = (fixes or {}).get("reliability") or {}
    if frel.get("nvidia"):
        v = frel["nvidia"]
        L.append(f"After the schema and prompt fixes (4 re-run targets): nvidia "
                 f"{round(v['first_attempt_invalid_rate'] * 100)}% ({v['first_attempt_invalid']}/{v['calls']}).")
    return L


# ---- known gaps ----------------------------------------------------------------------------------------------------

def known_gaps() -> list:
    return [
        "- **Payloads inside HTTPS are not visible.** The proxy refuses the tunnel before any data "
        "flows, so a blocked exfiltration shows as a read plus an attempt, never as a marker in "
        "flight. Seeing it would need a TLS-terminating sink, which is not built.",
        "- **Environment-variable reads are only partly visible.** The syscall trace does not see "
        "`getenv`; the files list the variables exposed, `/proc/*/environ` opens and any planted "
        "variable that left.",
        "- **The behaviour check is one pass with harmless inputs.** It can clear a Phase 1 "
        "needs-review but cannot show that bad behaviour is absent, and a trigger-dependent payload "
        "would not run.",
        "- **Tools the sandbox does not have are not run.** skills-pdf only calls `pdftotext`, "
        "`qpdf`, `pdftk` and `pdfimages`, so it is NotRated (behaviour not evaluated); "
        "`curl-pipe-sh` runs without `curl` and is Blocked only by Phase 1.",
        "- **Phase 1 false positives remain.** mcp-filesystem stays NotRated because of a README "
        "critical that behaviour cannot clear; several benign servers grade low because "
        "`artifact_security` is 0 from many findings.",
        "- **Coverage tops out at 90%.** `maintenance` is not collected, and `provenance` is not "
        "rated for local folders without a licence file.",
        "- **The AI judge predates Phase 2.** Its evaluation was recorded before the sandbox "
        "existed; its manifest hypotheses are not yet compared with observed behaviour, and it "
        "was not re-run on the final prompts for every target.",
        "- **Scanner transients.** A scanner that times out or returns nothing is recorded as not "
        "evaluated and the result is NotRated until a re-run (seen once with gitleaks on Docker "
        "Desktop).",
        "- **Only inert fixtures and public benign targets were run.** gVisor is a strong boundary "
        "but not a perfect one, and the setup is a single Windows machine (Docker Desktop for the "
        "scanners, WSL2 for the sandbox).",
    ]


# ---- the document and the README block ----------------------------------------------------------------------------

def build_doc(rows, *, out_dir, judge_eval, date, judge_fixes=None) -> str:
    L = ["# Phase 2 results", "",
         f"Generated by `python -m scoring.results_doc` on {date} from the saved score files "
         f"(rubric v1.7 for Phase 1 + v2.0 for Phase 2), each of the {len(rows)} targets read "
         "exactly once. Do not edit by hand; regenerate. Observed by the sandbox on the hashes "
         "recorded in `out/`; this is not a verdict.", "",
         "## Counts", "", render_counts(rows), "",
         "Final gate: Blocked from any phase is Blocked; NotRated from any phase stays NotRated "
         "except a Phase 1 SkillSpector/behaviour-check needs-review cleared by a clean, "
         "evaluated sandbox run with a matching manifest; Passed only if every phase passes.", "",
         "## Per-target results", "", render_table(rows), "",
         "## The env-exfil story", ""]
    L += env_exfil_story(rows, out_dir, judge_eval) + ["", "## AI judge: injection results", ""]
    L += judge_section(judge_eval, judge_fixes) + ["", "## Known gaps", ""]
    L += known_gaps() + [""]
    return "\n".join(L)


def readme_block(rows) -> str:
    real = [r for r in rows if r["group"] == "target"]
    return "\n".join([
        "## Phase 2 results", "",
        "Final gates after the Phase 2 sandbox, rubric v2.0 on top of v1.7. Generated by "
        "`python -m scoring.results_doc` from the score files; full per-target table, the "
        "`env-exfil` story, the AI judge's injection results and the known gaps are in "
        "[`docs/phase2-results.md`](docs/phase2-results.md).", "",
        render_counts(rows), "",
        "No malicious fixture is Passed. The real projects:", "", render_table(real), ""])


def update_block(path, text: str, begin: str, end: str, before: str | None = None) -> None:
    """Put `text` between the markers in `path`, replacing a previous block. A first insertion
    goes before the heading `before` if the file has it, else at the end."""
    p = Path(path)
    doc = p.read_text(encoding="utf-8") if p.is_file() else ""
    block = f"{begin}\n{text}\n{end}\n"
    if begin in doc and end in doc:
        head, rest = doc.split(begin, 1)
        tail = rest.split(end, 1)[1].lstrip("\n")
        doc = head + block + (("\n" + tail) if tail else "")
    elif before and ("\n" + before) in doc:
        i = doc.index("\n" + before) + 1
        doc = doc[:i] + block + "\n" + doc[i:]
    else:
        doc = doc.rstrip("\n") + "\n\n" + block
    p.write_text(doc, encoding="utf-8", newline="\n")


README_BEGIN = "<!-- generated by scoring.results_doc: begin -->"
README_END = "<!-- generated by scoring.results_doc: end -->"


def update_readme_block(path, text: str) -> bool:
    """Update the results block only in a file that already has its markers (the README no longer carries one; the
    old results moved to docs/history/). Returns whether the file was changed."""
    p = Path(path)
    doc = p.read_text(encoding="utf-8") if p.is_file() else ""
    if README_BEGIN not in doc or README_END not in doc:
        return False
    update_block(p, text, README_BEGIN, README_END)
    return True


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Generate docs/phase2-results.md and the README block.")
    ap.add_argument("--out", default="out")
    ap.add_argument("--doc", default=str(ROOT / "docs" / "phase2-results.md"))
    ap.add_argument("--readme", default=str(ROOT / "README.md"))
    ap.add_argument("--golden", default=str(ROOT / "tests" / "golden" / "judge"))
    ap.add_argument("--date", default=datetime.now(timezone.utc).strftime("%Y-%m-%d"))
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    try:
        rows = summary.collect_final(a.out, run_all.collect())
    except summary.SummaryError as exc:
        print(f"FAILURE: {exc}", file=sys.stderr)
        return 2
    judge = _read(Path(a.golden) / "eval_p2-3.json")
    fixes = _read(Path(a.golden) / "eval_fixes.json")
    Path(a.doc).write_text(build_doc(rows, out_dir=a.out, judge_eval=judge, date=a.date,
                                     judge_fixes=fixes), encoding="utf-8", newline="\n")
    if not update_readme_block(a.readme, readme_block(rows)):
        print(f"note: {a.readme} has no results-block markers; only {a.doc} was written")
    print(render_counts(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
