"""Evasion-padding detection for instruction files.

Malicious skills hide a directive behind a wall of blank space so a human (or an agent
previewing the top of the file) never scrolls to it. We flag two shapes of this in
instruction files (SKILL.md, README, any *.md):

  * whitespace_padding - a run of at least MAX_BLANK_RUN consecutive lines that are
    empty or whitespace-only. A normal long document has short gaps between sections
    (one or two blank lines), never dozens in a row.
  * mostly_whitespace  - a file of at least MOSTLY_WHITESPACE_MIN_BYTES whose characters
    are at least MOSTLY_WHITESPACE_RATIO whitespace. Real prose is well under this.

These are flags, not rejections: the file is still accepted and scanned. The check
only runs on instruction files, never on code (code legitimately has blank runs).

Thresholds are also recorded in CLAUDE.md (Known Constraints).
"""
from __future__ import annotations

import os

# A run this long of blank/whitespace-only lines is padding, not formatting.
MAX_BLANK_RUN = 30
# "Mostly whitespace" only applies once a file is at least this big (avoid tiny files).
MOSTLY_WHITESPACE_MIN_BYTES = 512
# ...and at least this fraction of its characters are whitespace.
MOSTLY_WHITESPACE_RATIO = 0.9

_INSTRUCTION_EXTENSIONS = (".md",)
_INSTRUCTION_BASENAMES = ("skill.md", "readme")


def is_instruction_file(relpath: str) -> bool:
    """True for SKILL.md, README (any extension), and any .md file."""
    base = os.path.basename(relpath).lower()
    if base == "skill.md" or base.startswith("readme"):
        return True
    return base.endswith(_INSTRUCTION_EXTENSIONS)


def _max_blank_run(text: str) -> int:
    run = best = 0
    for line in text.split("\n"):
        if line.strip() == "":
            run += 1
            best = max(best, run)
        else:
            run = 0
    return best


def scan_evasion(text: str) -> list[dict]:
    """Return evasion flags for an instruction file's text (possibly empty)."""
    flags: list[dict] = []

    blank_run = _max_blank_run(text)
    if blank_run >= MAX_BLANK_RUN:
        flags.append({
            "category": "whitespace_padding",
            "detail": f"{blank_run} consecutive blank/whitespace-only lines "
                      f"(threshold {MAX_BLANK_RUN})",
        })

    total = len(text)
    if total >= MOSTLY_WHITESPACE_MIN_BYTES:
        ws = sum(1 for ch in text if ch.isspace())
        ratio = ws / total
        if ratio >= MOSTLY_WHITESPACE_RATIO:
            flags.append({
                "category": "mostly_whitespace",
                "detail": f"{ratio:.0%} of {total} chars are whitespace "
                          f"(threshold {MOSTLY_WHITESPACE_RATIO:.0%})",
            })

    return flags
