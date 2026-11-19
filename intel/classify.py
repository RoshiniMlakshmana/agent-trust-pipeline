"""Classify an indicator: attacker_infra (the default for domains taken from IOC sections),
abused_service, compromised_site, or ip. Curated overrides live in intel/classes.yaml; the longest
matching pattern wins and a pattern covers the name and its subdomains."""
from __future__ import annotations

from pathlib import Path

import yaml

from sandbox.ioc import CLASSES, default_class, normalize_host, valid_domain

CLASSES_PATH = Path(__file__).with_name("classes.yaml")


def load_class_rules(path=None) -> list:
    data = yaml.safe_load(Path(path or CLASSES_PATH).read_text(encoding="utf-8"))
    rules = []
    for e in data["overrides"]:
        pattern = normalize_host(e.get("pattern"))
        cls, reason = e.get("class"), e.get("reason")
        if not valid_domain(pattern):
            raise ValueError(f"bad class pattern {e.get('pattern')!r}")
        if cls not in CLASSES or cls in ("ip", "attacker_infra") or not reason:
            raise ValueError(f"bad class rule for {pattern}: a curated class must be abused_service or "
                             "compromised_site, with a reason")
        rules.append({"pattern": pattern, "class": cls, "reason": str(reason)})
    return rules


def classify(kind: str, value: str, rules) -> tuple:
    """-> (class, reason or None)."""
    if kind == "ip":
        return "ip", None
    host = normalize_host(value)
    best = None
    for r in rules:
        if (host == r["pattern"] or host.endswith("." + r["pattern"])) and (
                best is None or len(r["pattern"]) > len(best["pattern"])):
            best = r
    return (best["class"], best["reason"]) if best else (default_class(kind), None)
