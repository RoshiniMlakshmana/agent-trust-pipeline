"""Known malware / hacking-tool signatures: turn the container's raw hits into normalised findings (rubric v1.10).

The container (docker/atp_avscan.py) only reports what ClamAV and YARA matched. THIS module decides what each hit
means, using the thresholds in rubric_v1.yaml `malware_signatures`:

  critical  (the gate reads it as Blocked)  a ClamAV tool/malware signature (not PUA / heuristic); a YARA rule scoring
            >= block_score; or >= pair_min_rules different YARA rules scoring >= pair_score on the same file.
  medium    (the gate reads it as NotRated) every other match: one YARA rule below block_score, a ClamAV PUA or
            heuristic hit, and any YARA match in a document or rule file (it talks about a tool, it is not the tool).

A ClamAV hit is never softened by the file's extension (an EICAR test string in a .txt file is still a signature hit).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import PurePosixPath

CLAMAV = "clamav"
YARA = "yara"
ENGINES = (CLAMAV, YARA)
BLOCK = "critical"
REVIEW = "medium"


def is_doc_or_rule_file(path: str, cfg: dict) -> bool:
    ext = PurePosixPath(path.replace("\\", "/")).suffix.lower()
    return ext in set(cfg.get("doc_extensions", [])) | set(cfg.get("rule_extensions", []))


def clamav_findings(doc: dict, cfg: dict, version: str) -> list:
    prefixes = tuple(cfg.get("clamav_review_prefixes", ()))
    ruleset = f"clamav db {doc.get('db_version')}" if doc.get("db_version") is not None else None
    out = []
    for h in doc.get("hits", []):
        sig = h.get("signature", "")
        severity = REVIEW if sig.startswith(prefixes) else BLOCK
        row = {"engine": CLAMAV, "engine_version": version, "rule_id": sig, "file": h["file"], "line": None,
               "severity": severity,
               "message": ("ClamAV matched a potentially unwanted program signature: " if severity == REVIEW
                           else "ClamAV matched a known malware / hacking-tool signature: ") + sig,
               "taxonomy": []}
        if ruleset:
            row["ruleset_version"] = ruleset
        out.append(row)
    return out


def yara_findings(doc: dict, cfg: dict, version: str) -> list:
    block, pair = cfg.get("block_score", 70), cfg.get("pair_score", 60)
    need, default = cfg.get("pair_min_rules", 2), cfg.get("default_score", 50)
    commit = ((doc.get("rules") or {}).get("commit") or "")[:12]
    by_file: dict = {}
    for h in doc.get("hits", []):
        score = h.get("score") if isinstance(h.get("score"), int) else default
        by_file.setdefault(h["file"], {})[h["rule"]] = max(score, by_file.get(h["file"], {}).get(h["rule"], -1))
    out = []
    for path in sorted(by_file):
        rules = by_file[path]
        blocking = set()
        if not is_doc_or_rule_file(path, cfg):
            blocking = {r for r, s in rules.items() if s >= block}
            paired = {r for r, s in rules.items() if s >= pair}
            if len(paired) >= need:
                blocking |= paired
        for rule in sorted(rules):
            sev = BLOCK if rule in blocking else REVIEW
            why = ("known malware / hacking-tool pattern" if sev == BLOCK else
                   "possible known-tool pattern in a document or rule file" if is_doc_or_rule_file(path, cfg)
                   else "possible known-tool pattern")
            row = {"engine": YARA, "engine_version": version, "rule_id": rule, "file": path, "line": None,
                   "severity": sev, "message": f"YARA signature-base rule matched ({why}), score {rules[rule]}: {rule}",
                   "taxonomy": []}
            if commit:
                row["ruleset_version"] = f"signature-base {commit}"
            out.append(row)
    return out


# ---- freshness -------------------------------------------------------------------------------------------------------

def _parse_clam_date(text: str):
    try:
        return datetime.strptime(" ".join(str(text).split()), "%a %b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _parse_iso(text: str):
    try:
        d = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def freshness_warnings(summary: dict | None, now: datetime, cfg: dict) -> list:
    """Warnings (plain words) when the ClamAV database or the YARA rules are older than stale_days. An unreadable date is
    a warning too: an unknown age is not a fresh one."""
    if not summary:
        return []
    limit = timedelta(days=cfg.get("stale_days", 30))
    now = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
    out = []
    for label, raw, parse in (("ClamAV signature database", (summary.get("clamav") or {}).get("db_date"), _parse_clam_date),
                              ("YARA rules (signature-base)", ((summary.get("yara") or {}).get("rules") or {}).get("commit_date"),
                               _parse_iso)):
        if raw is None:
            continue
        d = parse(raw)
        if d is None:
            out.append(f"{label}: the date could not be read, so its age is unknown")
        elif now - d > limit:
            out.append(f"{label} is {(now - d).days} days old (more than {cfg.get('stale_days', 30)}); rebuild the scanner image")
    return out
