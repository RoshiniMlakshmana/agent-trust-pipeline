"""Listing states (P3-7).

    submitted -> scanning -> blocked (quarantined) / needs_review / passed (listed) -> delisted

  submitted     files received and quarantined, scan not started
  scanning      the scan is running; files stay quarantined
  blocked       the gate said Blocked; quarantined for good (a new upload is a new submission)
  needs_review  the gate said NotRated, or the scan could not be completed; quarantined until a reviewer decides
  passed        the gate said Passed (listed); the only state whose files are released from quarantine.
                A re-check that finds the tool definitions of a listed MCP server changed moves it to needs_review.
  delisted      a later re-check blocked a listing, or its files no longer match their hashes; quarantined again

"Not evaluated is never a pass": any gate that is not exactly Passed, Blocked or NotRated maps to needs_review.
"""
from __future__ import annotations

SUBMITTED, SCANNING, BLOCKED, NEEDS_REVIEW, PASSED, DELISTED = (
    "submitted", "scanning", "blocked", "needs_review", "passed", "delisted")
ALL = (SUBMITTED, SCANNING, BLOCKED, NEEDS_REVIEW, PASSED, DELISTED)

TRANSITIONS = {
    SUBMITTED: {SCANNING},
    SCANNING: {BLOCKED, NEEDS_REVIEW, PASSED},
    NEEDS_REVIEW: {PASSED, BLOCKED},
    PASSED: {DELISTED, NEEDS_REVIEW},     # delisted by a blocking re-check; needs_review when tools changed
    BLOCKED: set(),
    DELISTED: set(),
}

LABELS = {
    SUBMITTED: "Submitted",
    SCANNING: "Scanning",
    BLOCKED: "Blocked (quarantined)",
    NEEDS_REVIEW: "Needs review",
    PASSED: "Passed (listed)",
    DELISTED: "Delisted",
}


def allowed(frm: str, to: str) -> bool:
    return to in TRANSITIONS.get(frm, set())


def state_for_gate(gate) -> str:
    """The state a scan's final gate leads to. Anything unrecognised needs review, never passes."""
    return {"Blocked": BLOCKED, "NotRated": NEEDS_REVIEW, "Passed": PASSED}.get(gate, NEEDS_REVIEW) \
        if isinstance(gate, str) else NEEDS_REVIEW


def is_listed(state: str) -> bool:
    return state == PASSED


def is_quarantined(state: str) -> bool:
    """Files of every state except passed are held in the quarantine store."""
    return state in ALL and state != PASSED
