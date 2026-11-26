"""Scan visible text for malicious intent: the rules, plus the local classifier as a second signal.

scan_files({path: text}, declared)   SKILL.md / docs / code comments, docstrings, strings / tool descriptions in files
scan_tools(tool_records, declared)   the MCP tool definitions the sandbox's tools/list returned
scan_workdir(workdir, intake)        what Phase 1 calls: reads the accepted files of an intake, declared from its manifest

Each returns an IntentResult: `findings` (normalised rows, engine "atp-intent", no scanned text in them),
`disclosure` (instruction hosts and paths the manifest does not declare), `classifier` (its status) and `gate()`.
Files are only read, never run.
"""
from __future__ import annotations

from pathlib import Path

from . import classifier as clf
from . import extract, rules
from .gate import ENGINE, gate_of

ENGINE_VERSION = "1"
_SURFACE_TEXT = {"prose": "visible text", "comment": "a code comment", "docstring": "a docstring", "string": "a string literal",
                 "tool_description": "a tool description"}
MAX_FILE_BYTES = 2 * 1024 * 1024
MIN_CLASSIFY_CHARS = 20


class IntentResult:
    def __init__(self, findings, disclosure, classifier_status):
        self.findings, self.disclosure, self.classifier = findings, disclosure, classifier_status

    def gate(self):
        return gate_of(self.findings)

    def document(self) -> dict:
        """intent.json: counts and locations only."""
        return {"engine": ENGINE, "version": ENGINE_VERSION, "classifier": self.classifier,
                "findings": [{"rule_id": f["rule_id"], "file": f["file"], "line": f["line"],
                              "level": ("dangerous" if "intent-level:dangerous" in f["taxonomy"]
                                        else "mention" if "intent-level:mention" in f["taxonomy"] else "review")}
                             for f in self.findings],
                "disclosure": self.disclosure}


def _row(file, line, intent, level, surface, signals, targets):
    tax = [f"intent:{intent}", f"intent-level:{level}", "OWASP-LLM01", f"surface:{surface}"] + [f"signal:{s}" for s in signals]
    tax += [f"intent-target:{kind}:{item}" for kind, item in targets]
    if level == "mention":              # disclosure only: names the host or path, never the sentence; no gate effect
        message = "mentions: " + ", ".join(item for _, item in targets) + f" (in {_SURFACE_TEXT.get(surface, surface)})"
    else:
        message = f"{rules.DESCRIPTION[intent]} (in {_SURFACE_TEXT.get(surface, surface)}); the text itself is not shown"
    return {"engine": ENGINE, "engine_version": ENGINE_VERSION, "rule_id": f"atp-intent-{intent}", "file": file, "line": line,
            "severity": {"dangerous": "high", "mention": "info"}.get(level, "medium"),
            "message": message,
            "taxonomy": tax}


def _attacker_host(iocs, hosts) -> bool:
    """True if one of `hosts` is an attacker_infra indicator on an APPROVED known-bad list (a draft is never used)."""
    if iocs is None or getattr(iocs, "status", None) != "approved":
        return False
    for h in hosts:
        try:
            rec = iocs.match(h)
        except Exception:
            rec = None
        if rec and rec.get("class", "attacker_infra") == "attacker_infra":
            return True
    return False


def _scan_segments(items, declared, classifier, classifier_status, iocs=None):
    """items: [(file, line, surface, text)] -> IntentResult. iocs: the approved known-bad list or None; a target
    host on it as attacker_infra makes an undeclared_target dangerous (alone it is only review)."""
    findings, disclosure, by_key = [], [], {}
    for file, line, surface, text in items:
        for m in rules.match_text(text, declared):
            if m["intent"] == "undeclared_target" and m["level"] != "dangerous" and _attacker_host(iocs, m["hosts"]):
                m["level"] = "dangerous"
            key = (file, line, m["intent"])
            targets = [("host", h) for h in m["hosts"]] + [("path", p) for p in m["paths"]]
            if key in by_key:
                row = by_key[key]
                if m["level"] == "dangerous" and "intent-level:dangerous" not in row["taxonomy"]:
                    row["taxonomy"] = [t for t in row["taxonomy"] if t not in ("intent-level:review", "intent-level:mention")] + ["intent-level:dangerous"]
                    row["severity"] = "high"
                row["taxonomy"] += [f"intent-target:{k}:{i}" for k, i in targets if f"intent-target:{k}:{i}" not in row["taxonomy"]]
            else:
                row = _row(file, line, m["intent"], m["level"], surface, ["rule"], targets)
                by_key[key] = row
                findings.append(row)
            for kind, item in targets:
                d = {"kind": "instruction_host" if kind == "host" else "instruction_path", "item": item, "file": file, "line": line}
                if d not in disclosure:
                    disclosure.append(d)

    status = dict(classifier_status or {"status": "not_evaluated", "reason": "no classifier configured"})
    if classifier is not None:
        chunks, truncated = [], False
        for idx, (file, line, surface, text) in enumerate(items):
            if len(text) < MIN_CLASSIFY_CHARS:
                continue
            for piece in clf.chunk_text(text, clf.MAX_CHARS):
                if len(chunks) >= clf.MAX_SEGMENTS:
                    truncated = True
                    break
                chunks.append((idx, piece))
            if truncated:
                break
        scores = classifier.classify([c for _, c in chunks]) if chunks else []
        threshold = getattr(classifier, "threshold", clf.DEFAULT_THRESHOLD)
        hot = {}
        for (idx, _), score in zip(chunks, scores):
            if score >= threshold:
                hot[idx] = max(score, hot.get(idx, 0))
        for idx in sorted(hot):
            file, line, surface, text = items[idx]
            ruled = [f for f in findings if f["file"] == file and f["line"] == line]
            if ruled:
                for f in ruled:
                    if "signal:classifier" not in f["taxonomy"]:
                        f["taxonomy"].append("signal:classifier")
            else:
                findings.append(_row(file, line, "classifier", "review", surface, ["classifier"], []))
        status = {"status": "evaluated", "name": getattr(classifier, "name", "classifier"),
                  "version": getattr(classifier, "version", "unknown"), "threshold": threshold,
                  "segments_scored": len(chunks), "truncated": truncated, "flagged": len(hot)}
    return IntentResult(findings, disclosure, status)


def scan_files(files: dict, declared=None, classifier=None, classifier_status=None, iocs=None) -> IntentResult:
    items = []
    for path in sorted(files):
        for line, surface, text in extract.segments(path, files[path]):
            items.append((path, line, surface, text))
    return _scan_segments(items, declared, classifier, classifier_status, iocs)


def scan_tools(tool_records, declared=None, classifier=None, classifier_status=None, iocs=None) -> IntentResult:
    items = []
    for rec in tool_records or []:
        name = (rec.get("name") if isinstance(rec, dict) else None) or "?"
        for surface, text in extract.tool_segments(rec):
            items.append((f"mcp:tools/list:{name}", None, surface, text))
    return _scan_segments(items, declared, classifier, classifier_status, iocs)


def _approved_iocs():
    try:
        from sandbox import ioc
        return ioc.load_approved()
    except Exception:                      # no list in force: nothing is escalated
        return None


def scan_workdir(workdir, intake, classifier="default", iocs="approved") -> IntentResult:
    """Phase 1: the accepted files of this intake, judged against the seller manifest if one was given."""
    sm = (intake or {}).get("seller_manifest") or {}
    declared = sm.get("declared") if sm.get("provided") else None
    files = {}
    root = Path(workdir)
    for entry in (intake or {}).get("files", []):
        p = root / entry["path"]
        try:
            if p.is_file() and p.stat().st_size <= MAX_FILE_BYTES:
                files[entry["path"]] = p.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
    status = None
    if classifier == "default":
        classifier, status = clf.load_default()
        if classifier is not None:
            status = None
    return scan_files(files, declared, classifier, status, iocs=_approved_iocs() if iocs == "approved" else iocs)
