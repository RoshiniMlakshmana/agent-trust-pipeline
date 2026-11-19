"""Classify an indicator: attacker_infra (the default for domains taken from IOC sections),
abused_service, compromised_site, or ip.

intel/classes.yaml has two sections:
  overrides: explicit hosts; a pattern covers the name and its subdomains; the longest wins.
  patterns:  namespace wildcards such as *.gov.* ; they apply only when no explicit entry matches.
Wildcard syntax, label by label: a leading "*." means one or more labels, a trailing ".*" means
exactly one label, and the labels in between must appear as written. So *.gov.* matches
portal.gov.uk but not gov.evil.com or x.gov.evil.net.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from sandbox.ioc import CLASSES, default_class, normalize_host, valid_domain

CLASSES_PATH = Path(__file__).with_name("classes.yaml")
_WILD = re.compile(r"\*\.((?:[a-z0-9][a-z0-9-]*)(?:\.[a-z0-9][a-z0-9-]*)*)(\.\*)?")


def _check(e, where: str) -> tuple:
    cls, reason = e.get("class"), e.get("reason")
    if cls not in CLASSES or cls == "ip" or not reason:
        raise ValueError(f"bad class rule in {where}: class must be attacker_infra, abused_service or "
                         "compromised_site, with a reason")
    return cls, str(reason)


def load_class_rules(path=None) -> list:
    data = yaml.safe_load(Path(path or CLASSES_PATH).read_text(encoding="utf-8")) or {}
    rules = []
    for e in data.get("overrides") or []:
        pattern = normalize_host(e.get("pattern"))
        if not valid_domain(pattern):
            raise ValueError(f"bad class pattern {e.get('pattern')!r}")
        cls, reason = _check(e, pattern)
        rules.append({"pattern": pattern, "class": cls, "reason": reason, "wild": False})
    for e in data.get("patterns") or []:
        raw = str(e.get("pattern") or "").strip().lower()
        m = _WILD.fullmatch(raw)
        if not m:
            raise ValueError(f"bad namespace pattern {e.get('pattern')!r}")
        cls, reason = _check(e, raw)
        rules.append({"pattern": raw, "class": cls, "reason": reason, "wild": True,
                      "labels": m.group(1).split("."), "tail": bool(m.group(2))})
    return rules


def _wild_match(host_labels: list, r: dict) -> bool:
    p = r["labels"]
    if r["tail"]:
        return len(host_labels) >= len(p) + 2 and host_labels[-len(p) - 1:-1] == p
    return len(host_labels) >= len(p) + 1 and host_labels[-len(p):] == p


def classify(kind: str, value: str, rules) -> tuple:
    """-> (class, reason or None). Explicit entries beat patterns; ips are never name-classified."""
    if kind == "ip":
        return "ip", None
    host = normalize_host(value)
    best = None
    for r in rules:
        if not r.get("wild") and (host == r["pattern"] or host.endswith("." + r["pattern"])) and (
                best is None or len(r["pattern"]) > len(best["pattern"])):
            best = r
    if best:
        return best["class"], best["reason"]
    labels = host.split(".")
    for r in rules:
        if r.get("wild") and _wild_match(labels, r):
            return r["class"], f"{r['reason']} (matches {r['pattern']})"
    return default_class(kind), None
