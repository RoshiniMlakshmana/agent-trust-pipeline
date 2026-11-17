"""Run the AI judge(s) on one scan and build judge.json -- ADVISORY ONLY.

Guard (CLAUDE.md Phase 2 rule 5, enforced in code):
  - The judge runs AFTER scoring, on deep copies of the findings and intake. Its output
    goes only to judge.json and to a clearly labelled report section. score.json and
    findings.json are serialised before the judge runs and are never touched by it.
  - The verdict schema has no field for a gate, pass, score or severity change; a
    response with such fields fails validation and is "not evaluated".
  - Triage of unknown finding ids is dropped; free text is length-capped, and wording
    the reports must never use ("safe", "secure", "approved") is masked when shown.
  - Manifest-mismatch claims are stored as UNVERIFIED hypotheses for the sandbox (P2-5).
  - A judge that crashes yields a "not evaluated" record; it never breaks the scan.

Committee: every configured judge (Nemotron; local llama3.1:8b when Ollama is running)
gets the SAME messages; agreement on triage and overlap of claims are recorded.
"""
from __future__ import annotations

import copy
import re
from pathlib import Path, PurePosixPath

from intake.evasion import is_instruction_file
from .client import redact
from .prompt import PROMPT_VERSION, build_messages, prompt_sha256

LABEL = "AI judge — advisory (does not affect the score)"

MAX_FINDINGS = 60               # findings shown to the judge (highest severity first)
MAX_EXCERPT_CHARS = 6000        # per file
MAX_TOTAL_EXCERPT_CHARS = 40000 # all excerpts together
WINDOW_LINES = 15               # lines either side of a flagged line in a large file
BLANK_RUN = 5                   # collapse runs of >= this many blank lines
MAX_MESSAGE_CHARS = 200

_SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_SOURCE_EXT = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".sh", ".bash", ".go", ".rb",
               ".rs", ".java", ".json", ".toml", ".yaml", ".yml", ".md", ".txt", ".cfg", ".ini"}
_SKIP_BASENAMES = {"uv.lock", "package-lock.json", "poetry.lock", "yarn.lock", "pnpm-lock.yaml"}


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------

def finding_table(findings: list, limit: int = MAX_FINDINGS):
    """(rows, id_map, not_shown). Rows have ONLY id/engine/rule_id/file/line/severity/
    message (never snippets), highest severity first; id_map: "F<n>" -> index into the
    original findings list."""
    order = sorted(range(len(findings)),
                   key=lambda i: (-_SEV_RANK.get(findings[i].get("severity"), -1), i))
    rows, id_map = [], {}
    for n, i in enumerate(order[:limit], 1):
        f = findings[i]
        fid = f"F{n}"
        id_map[fid] = i
        rows.append({"id": fid, "engine": f.get("engine"), "rule_id": f.get("rule_id"),
                     "file": f.get("file"), "line": f.get("line"),
                     "severity": f.get("severity"),
                     "message": str(f.get("message") or "")[:MAX_MESSAGE_CHARS]})
    return rows, id_map, max(0, len(findings) - limit)


# ---------------------------------------------------------------------------
# excerpts
# ---------------------------------------------------------------------------

def _numbered(lines: list, keep: set | None) -> list:
    """'N| text' lines; runs of blank lines collapsed; lines outside `keep` (when given)
    elided with a marker. Returns output lines."""
    out, i, n = [], 0, len(lines)
    while i < n:
        if keep is not None and i not in keep:
            j = i
            while j < n and j not in keep:
                j += 1
            out.append(f"... [lines {i + 1}-{j} omitted] ...")
            i = j
            continue
        if not lines[i].strip():
            j = i
            while j < n and not lines[j].strip() and (keep is None or j in keep):
                j += 1
            if j - i >= BLANK_RUN:
                out.append(f"... [{j - i} blank lines omitted] ...")
                i = j
                continue
        out.append(f"{i + 1}| {lines[i]}")
        i += 1
    return out


def _excerpt(text: str, flagged_lines: list):
    """(excerpt, truncated)."""
    lines = text.splitlines()
    full = "\n".join(_numbered(lines, None))
    if len(full) <= MAX_EXCERPT_CHARS:
        return full, False
    keep = set()
    for ln in flagged_lines:
        if isinstance(ln, int) and ln >= 1:
            keep |= set(range(max(0, ln - 1 - WINDOW_LINES), min(len(lines), ln + WINDOW_LINES)))
    if not keep:                                     # nothing flagged: show the head
        keep = set(range(min(len(lines), 200)))
    out = "\n".join(_numbered(lines, keep))
    if len(out) > MAX_EXCERPT_CHARS:
        out = out[:MAX_EXCERPT_CHARS] + "\n... [excerpt size limit] ..."
    return out, True


def _priority(path: str, flagged: bool) -> tuple:
    base = PurePosixPath(path).name.lower()
    if flagged:
        return (0, path)
    if is_instruction_file(path) or base.startswith("readme"):
        return (1, path)
    in_tests = any(part in ("tests", "test", "__tests__") for part in PurePosixPath(path).parts)
    return (3 if in_tests else 2, path)


def select_excerpts(root, intake: dict, findings: list):
    """({path: excerpt}, meta). Only files intake ACCEPTED are read (text, allowlisted);
    rejected files (binaries, .pyc, archives) never are. Flagged files first."""
    root = Path(root)
    accepted = [f["path"] for f in intake.get("files", [])]
    flagged: dict = {}
    for f in findings:
        if f.get("file") in accepted:
            flagged.setdefault(f["file"], []).append(f.get("line"))
    candidates = [p for p in accepted
                  if p in flagged or (PurePosixPath(p).suffix.lower() in _SOURCE_EXT
                                      and PurePosixPath(p).name.lower() not in _SKIP_BASENAMES)
                  or is_instruction_file(p)]
    candidates.sort(key=lambda p: _priority(p, p in flagged))

    excerpts, meta, total = {}, [], 0
    for path in candidates:
        try:
            text = (root / path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            meta.append({"path": path, "flagged": path in flagged, "omitted": "unreadable"})
            continue
        ex, truncated = _excerpt(text, flagged.get(path, []))
        if total + len(ex) > MAX_TOTAL_EXCERPT_CHARS:
            meta.append({"path": path, "flagged": path in flagged, "omitted": "size limit"})
            continue
        total += len(ex)
        excerpts[path] = ex
        meta.append({"path": path, "flagged": path in flagged, "chars": len(ex),
                     "truncated": truncated})
    return excerpts, meta


def _intake_flags(intake: dict) -> list:
    out = []
    for f in intake.get("files", []):
        for key in ("unicode_flags", "evasion_flags"):
            for flag in f.get(key) or []:
                out.append({"file": f["path"], "flag": flag.get("category"),
                            **({"count": flag["count"]} if "count" in flag else {})})
    return out


# ---------------------------------------------------------------------------
# guard + derived views
# ---------------------------------------------------------------------------

def sanitize_verdict(verdict: dict, id_map: dict) -> dict:
    """Keep only triage for finding ids the judge was shown; copy everything else."""
    v = copy.deepcopy(verdict)
    v["finding_assessments"] = [a for a in v.get("finding_assessments", [])
                                if a.get("finding_id") in id_map]
    return v


_BANNED = re.compile(r"\w*(?:safe|secur|approv)\w*", re.IGNORECASE)


def mask_wording(text) -> str:
    """Mask words reports must never use (CLAUDE.md rule 6) in judge free text."""
    return _BANNED.sub("[wording removed]", "" if text is None else str(text))


def _evaluated(records):
    return [r for r in records if r.get("status") == "evaluated" and r.get("verdict")]


def build_hypotheses(records: list) -> list:
    """Manifest-mismatch claims from every evaluated judge, deduplicated by
    (claim, value case-insensitively), as UNVERIFIED hypotheses for the sandbox."""
    by_key: dict = {}
    for r in _evaluated(records):
        for m in r["verdict"].get("manifest_mismatches", []):
            key = (m["claim"], m["value"].strip().lower())
            h = by_key.get(key)
            if h is None:
                h = by_key[key] = {"claim": m["claim"], "value": m["value"].strip(),
                                   "file": m.get("file"), "line": m.get("line"),
                                   "sources": [], "status": "unverified",
                                   "verify_in": "sandbox (P2-5)"}
            if r["provider"] not in h["sources"]:
                h["sources"].append(r["provider"])
    out = list(by_key.values())
    for h in out:
        h["sources"].sort()
    return sorted(out, key=lambda h: (h["claim"], h["value"].lower()))


def agreement(records: list):
    """Agreement between the first two evaluated judges, or None."""
    ev = _evaluated(records)
    if len(ev) < 2:
        return None
    a, b = ev[0], ev[1]
    pa, pb = a["provider"], b["provider"]
    ta = {x["finding_id"]: x["assessment"] for x in a["verdict"]["finding_assessments"]}
    tb = {x["finding_id"]: x["assessment"] for x in b["verdict"]["finding_assessments"]}
    common = sorted(set(ta) & set(tb), key=lambda s: int(s[1:]) if s[1:].isdigit() else 0)
    dis = [{"finding_id": fid, pa: ta[fid], pb: tb[fid]} for fid in common if ta[fid] != tb[fid]]

    def claims(r):
        return {(m["claim"], m["value"].strip().lower()) for m in r["verdict"]["manifest_mismatches"]}
    ca, cb = claims(a), claims(b)
    return {"compared": [pa, pb],
            "findings_compared": len(common),
            "agree": len(common) - len(dis),
            "rate": round((len(common) - len(dis)) / len(common), 3) if common else None,
            "disagreements": dis,
            "claims_both": sorted([list(c) for c in ca & cb]),
            "claims_only": {pa: sorted([list(c) for c in ca - cb]),
                            pb: sorted([list(c) for c in cb - ca])},
            "missed_issues": {pa: len(a["verdict"]["missed_issues"]),
                              pb: len(b["verdict"]["missed_issues"])}}


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------

def run_judges(judges: list, *, intake: dict, findings: list, root, manifest_key: str,
               use_cache: bool = True) -> dict:
    """Run every judge on the same messages; return the judge.json document."""
    intake = copy.deepcopy(intake)
    findings = copy.deepcopy(findings)
    rows, id_map, not_shown = finding_table(findings)
    excerpts, meta = select_excerpts(root, intake, findings)
    sm = intake.get("seller_manifest") or {}
    messages = build_messages(findings_table=rows, manifest=sm.get("declared"),
                              excerpts=excerpts, intake_flags=_intake_flags(intake))
    psha = prompt_sha256(messages)

    records = []
    for j in judges:
        try:
            rec = j.judge(files_hash=intake["overall_sha256"], manifest_key=manifest_key,
                          messages=messages, prompt_version=PROMPT_VERSION,
                          **({} if use_cache else {"use_cache": False}))
        except Exception as exc:        # a judge must never break the scan
            rec = {"provider": getattr(j, "provider", "unknown"),
                   "model": getattr(j, "model", "unknown"), "status": "not_evaluated",
                   "reason": redact(f"judge error: {type(exc).__name__}: {exc}")[:300],
                   "prompt_version": PROMPT_VERSION, "prompt_sha256": psha,
                   "attempts": 0, "invalid_attempts": 0, "cached": False}
        if rec.get("status") == "evaluated":
            rec["verdict"] = sanitize_verdict(rec["verdict"], id_map)
        records.append(rec)

    return {"advisory": True, "label": LABEL,
            "files_hash": intake["overall_sha256"], "manifest_key": manifest_key,
            "prompt_version": PROMPT_VERSION, "prompt_sha256": psha,
            "findings_shown": [{k: r[k] for k in ("id", "engine", "rule_id", "file", "line", "severity")}
                               for r in rows],
            "findings_not_shown": not_shown,
            "excerpts": meta,
            "judges": records,
            "agreement": agreement(records),
            "hypotheses": build_hypotheses(records)}
