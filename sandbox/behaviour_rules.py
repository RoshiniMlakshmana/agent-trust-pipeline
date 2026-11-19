"""P3-3: behaviour rules -- simple YAML over behaviour.json events, with a small evaluator.

A rule is DATA. The evaluator never runs, imports or shells out to anything: it compares
strings from behaviour.json against regexes. Rule shape:

    id: draft-beh-browser-creds        # must start "draft-" while a draft
    type: behaviour
    technique: Reads browser credential store
    severity: low | medium | high      # drafts never use critical
    message: ...                       # optional
    when:
      event: process_spawned | file_accessed | host_contacted
      path_regex / argv_regex          # process_spawned (at least one)
      path_regex, access: read|written|any   # file_accessed
      host_regex                       # host_contacted

behaviour.json fields read: processes[{path, argv}], files{read, written, sensitive_reads},
hosts[{host}]. A missing section matches nothing; it is never treated as a pass elsewhere.
Rules are validated before use: the regex length is capped and patterns with nested
quantifiers (catastrophic backtracking) are refused.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

SEVERITIES = ("low", "medium", "high")
EVENTS = {
    "process_spawned": {"path_regex", "argv_regex"},
    "file_accessed": {"path_regex", "access"},
    "host_contacted": {"host_regex"},
}
CONDITIONS = {"path_regex", "argv_regex", "host_regex"}
ACCESS = ("read", "written", "any")
ID_RE = re.compile(r"draft-[a-z0-9][a-z0-9-]{0,60}")           # a draft
LIVE_ID_RE = re.compile(r"atp-[a-z0-9][a-z0-9-]{0,60}")        # after approval (intel.approve-rule)
MAX_REGEX = 200
_NESTED_QUANT = re.compile(r"\([^()]*[+*][^()]*\)\s*[+*{]")


class RuleError(ValueError):
    pass


def check_regex(pattern, where="regex") -> re.Pattern:
    """Compile a rule regex or raise RuleError (length cap, no nested quantifiers)."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX:
        raise RuleError(f"{where}: must be a non-empty string of at most {MAX_REGEX} characters")
    if _NESTED_QUANT.search(pattern):
        raise RuleError(f"{where}: nested quantifier (catastrophic backtracking) is not allowed")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise RuleError(f"{where}: does not compile ({exc})") from None


def load_rule(doc, live: bool = False) -> dict:
    """Validate one rule document; return it with compiled regexes under "_re".
    live=False accepts only draft ids; live=True only approved (atp-) ids."""
    if not isinstance(doc, dict):
        raise RuleError("rule must be a mapping")
    allowed = {"id", "type", "technique", "severity", "message", "when"}
    extra = set(doc) - allowed
    if extra:
        raise RuleError(f"unknown keys: {sorted(extra)}")
    id_re = LIVE_ID_RE if live else ID_RE
    if not isinstance(doc.get("id"), str) or not id_re.fullmatch(doc["id"]):
        raise RuleError("id must match " + ("atp-" if live else "draft-") + "[a-z0-9-]{1,61}")
    if doc.get("type") != "behaviour":
        raise RuleError("type must be 'behaviour'")
    if doc.get("severity") not in SEVERITIES:
        raise RuleError(f"severity must be one of {SEVERITIES} (drafts cannot be critical)")
    when = doc.get("when")
    if not isinstance(when, dict) or when.get("event") not in EVENTS:
        raise RuleError(f"when.event must be one of {sorted(EVENTS)}")
    event = when["event"]
    extra = set(when) - EVENTS[event] - {"event"}
    if extra:
        raise RuleError(f"unknown keys for {event}: {sorted(extra)}")
    compiled = {k: check_regex(v, k) for k, v in when.items() if k in CONDITIONS}
    if not compiled:
        raise RuleError(f"{event} needs at least one regex condition")
    access = when.get("access", "any")
    if access not in ACCESS:
        raise RuleError(f"access must be one of {ACCESS}")
    return {**doc, "_re": compiled, "_access": access}


def load_rule_file(path, live: bool = False) -> dict:
    try:
        doc = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise RuleError(f"cannot read rule: {type(exc).__name__}") from None
    return load_rule(doc, live)


def _strs(seq):
    return [s for s in (seq or []) if isinstance(s, str)]


def _hit(rule, evidence):
    return {"rule_id": rule["id"], "severity": rule["severity"], "technique": rule.get("technique", ""),
            "event": rule["when"]["event"], "evidence": evidence}


def evaluate(rules, behaviour) -> list:
    """Return one hit per (rule, matching event). Pure; never raises on odd behaviour data."""
    b = behaviour if isinstance(behaviour, dict) else {}
    files = b.get("files") if isinstance(b.get("files"), dict) else {}
    hits = []
    for rule in rules:
        rx, event = rule["_re"], rule["when"]["event"]
        if event == "process_spawned":
            for p in b.get("processes") or []:
                if not isinstance(p, dict):
                    continue
                path, argv = str(p.get("path") or ""), " ".join(_strs(p.get("argv")))
                if ("path_regex" not in rx or rx["path_regex"].search(path)) and \
                        ("argv_regex" not in rx or rx["argv_regex"].search(argv)):
                    hits.append(_hit(rule, argv or path))
        elif event == "file_accessed":
            acc = rule["_access"]
            paths = []
            if acc in ("read", "any"):
                paths += _strs(files.get("read")) + _strs(files.get("sensitive_reads"))
            if acc in ("written", "any"):
                paths += _strs(files.get("written"))
            for path in dict.fromkeys(paths):
                if rx["path_regex"].search(path):
                    hits.append(_hit(rule, path))
        elif event == "host_contacted":
            for h in b.get("hosts") or []:
                host = str(h.get("host") or "") if isinstance(h, dict) else ""
                if host and rx["host_regex"].search(host):
                    hits.append(_hit(rule, host))
    return hits
