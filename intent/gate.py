"""The gate for intent findings (shared by Phase 1 scoring and the Phase 2 tools/list check).

A dangerous intent (rule match) -> Blocked. Anything weaker, or a classifier-only hit -> NotRated, reason
"needs review: suspicious instruction". Triggers name the intent and the location, never the text.
"""
from __future__ import annotations

ENGINE = "atp-intent"
MAX_TRIGGERS = 20


def is_intent(f) -> bool:
    return isinstance(f, dict) and f.get("engine") == ENGINE


def level_of(f) -> str:
    tax = f.get("taxonomy") or []
    if "intent-level:dangerous" in tax:
        return "dangerous"
    return "mention" if "intent-level:mention" in tax else "review"      # "mention" = disclosure only, no gate effect


def intent_of(f) -> str:
    for t in f.get("taxonomy") or []:
        if t.startswith("intent:"):
            return t[len("intent:"):]
    return str(f.get("rule_id", "")).removeprefix("atp-intent-")


def _where(f) -> str:
    return f"{f.get('file')}" + (f" line {f.get('line')}" if f.get("line") else "")


def gate_of(findings):
    """-> (gate, {"rules": [...], "triggers": [...]}) for the intent findings among `findings`."""
    mine = [f for f in findings if is_intent(f)]
    dangerous = [f for f in mine if level_of(f) == "dangerous"]
    review = [f for f in mine if level_of(f) == "review"]
    if dangerous:
        return "Blocked", {"rules": ["dangerous_instruction_intent"],
                           "triggers": [f"dangerous instruction intent ({intent_of(f)}) in {_where(f)}"
                                        for f in dangerous][:MAX_TRIGGERS]}
    if review:
        return "NotRated", {"rules": ["suspicious_instruction"],
                            "triggers": [f"needs review: suspicious instruction ({intent_of(f)}) in {_where(f)}"
                                         for f in review][:MAX_TRIGGERS]}
    return "Passed", {"rules": [], "triggers": []}
