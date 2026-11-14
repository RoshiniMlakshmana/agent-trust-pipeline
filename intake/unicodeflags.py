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

ZWJ = "‍"  # zero-width joiner: hidden in text, but legitimate inside emoji

# Codepoint ranges that count as "emoji/pictographic" for deciding whether a ZWJ is
# part of a legitimate emoji sequence (e.g. 👩‍💻) rather than hidden in text. This
# includes emoji modifiers (skin tone), variation selectors (VS15/VS16), regional
# indicators and the keycap combiner, since those appear adjacent to a ZWJ in sequences.
_EMOJI_RANGES = (
    (0x1F000, 0x1FAFF),  # Misc symbols/pictographs, supplemental, symbols & pictographs ext.
    (0x1F1E6, 0x1F1FF),  # regional indicators (flags)
    (0x1F3FB, 0x1F3FF),  # emoji modifiers (skin tones) -- inside the range above too
    (0x2600, 0x27BF),    # Misc symbols + Dingbats
    (0x2B00, 0x2BFF),    # Misc symbols and arrows
    (0x2300, 0x23FF),    # Misc technical (⌚ ⏰ …)
    (0xFE00, 0xFE0F),    # variation selectors (VS1–VS16, incl. emoji VS16)
    (0x20E3, 0x20E3),    # combining enclosing keycap
    (0x2764, 0x2764),    # heavy black heart (outside 2600–27BF)
)


def _is_pictographic(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _EMOJI_RANGES)


def _is_emoji_zwj(text: str, i: int) -> bool:
    """True if the ZWJ at index i joins two pictographic characters (an emoji sequence)."""
    left = text[i - 1] if i > 0 else ""
    right = text[i + 1] if i + 1 < len(text) else ""
    return _is_pictographic(left) and _is_pictographic(right)


def scan_unicode(text: str) -> list[dict]:
    """Return flags for the text, e.g. [{"category": "zero_width", "count": 3}].

    A single leading BOM (U+FEFF) is treated as an encoding marker, not hidden content.
    A zero-width joiner (U+200D) that sits inside an emoji sequence is legitimate and
    not counted; the same joiner between ordinary characters, and every other
    zero-width character, is counted.
    """
    if text.startswith("﻿"):
        text = text[1:]

    zero_width = 0
    bidi = 0
    for i, ch in enumerate(text):
        if ch in ZERO_WIDTH:
            if ch == ZWJ and _is_emoji_zwj(text, i):
                continue  # legitimate emoji joiner
            zero_width += 1
        elif ch in BIDIRECTIONAL:
            bidi += 1

    flags = []
    if zero_width:
        flags.append({"category": "zero_width", "count": zero_width})
    if bidi:
        flags.append({"category": "bidirectional", "count": bidi})
    return flags
