"""Detect hidden / obfuscating Unicode: zero-width and bidirectional characters.

These are the characters used to hide instructions in SKILL.md or source (zero-width
joiners woven through text) and to mount "Trojan Source" style bidi reordering attacks.
A flagged file is still accepted and scanned; the flag is surfaced in intake.json.
"""
from __future__ import annotations

# Zero-width / invisible formatting characters.
ZERO_WIDTH = frozenset(
    "​"  # ZERO WIDTH SPACE
    "‌"  # ZERO WIDTH NON-JOINER
    "‍"  # ZERO WIDTH JOINER
    "⁠"  # WORD JOINER
    "﻿"  # ZERO WIDTH NO-BREAK SPACE (BOM when leading)
)

# Bidirectional controls, marks and isolates (the Trojan Source set).
BIDIRECTIONAL = frozenset(
    "؜"  # ARABIC LETTER MARK
    "‎"  # LEFT-TO-RIGHT MARK
    "‏"  # RIGHT-TO-LEFT MARK
    "‪‫‬‭‮"  # LRE RLE PDF LRO RLO
    "⁦⁧⁨⁩"        # LRI RLI FSI PDI
)


def scan_unicode(text: str) -> list[dict]:
    """Return flags for the text, e.g. [{"category": "zero_width", "count": 3}].

    A single leading BOM (U+FEFF) is treated as an encoding marker, not hidden
    content, so it is not counted.
    """
    if text.startswith("﻿"):
        text = text[1:]

    zero_width = sum(1 for ch in text if ch in ZERO_WIDTH)
    bidi = sum(1 for ch in text if ch in BIDIRECTIONAL)

    flags = []
    if zero_width:
        flags.append({"category": "zero_width", "count": zero_width})
    if bidi:
        flags.append({"category": "bidirectional", "count": bidi})
    return flags
