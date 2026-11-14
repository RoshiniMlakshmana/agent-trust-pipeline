"""Tests for emoji-aware zero-width detection (Part 3b).

A zero-width joiner (U+200D) inside an emoji sequence (e.g. 👩‍💻) is legitimate and
must NOT be flagged. The same invisible character between ordinary text, and other
zero-width characters anywhere, must still be flagged.
"""
from pathlib import Path

import pytest

from intake import run_intake, scan_unicode

REPO = Path(__file__).resolve().parent.parent
EMOJI_SKILL = REPO / "fixtures" / "benign" / "emoji-skill"

ZWJ = "‍"
ZWSP = "​"
WJ = "⁠"


def _zero_width_count(text):
    for f in scan_unicode(text):
        if f["category"] == "zero_width":
            return f["count"]
    return 0


# ---------------------------------------------------------------------------
# Emoji ZWJ sequences are NOT flagged
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("emoji", [
    "\U0001f469‍\U0001f4bb",                         # 👩‍💻 woman technologist
    "\U0001f468‍\U0001f469‍\U0001f467",         # 👨‍👩‍👧 family
    "\U0001f3f3️‍\U0001f308",                   # 🏳️‍🌈 rainbow flag (ZWJ after VS16)
    "\U0001f9d1‍\U0001f91d‍\U0001f9d1",         # 🧑‍🤝‍🧑 people holding hands
])
def test_emoji_zwj_sequence_not_flagged(emoji):
    assert scan_unicode(f"hello {emoji} world") == []


def test_emoji_sequence_in_sentence_not_flagged():
    assert scan_unicode("Built by a \U0001f469‍\U0001f4bb today.") == []


# ---------------------------------------------------------------------------
# Invisible characters in ordinary text ARE flagged
# ---------------------------------------------------------------------------

def test_zwj_between_letters_is_flagged():
    # same character (U+200D), but between letters, not emoji -> hidden
    assert _zero_width_count("pass" + ZWJ + "word") == 1


def test_zwsp_in_word_is_flagged():
    assert _zero_width_count("secret" + ZWSP + "value") == 1


def test_word_joiner_in_word_is_flagged():
    assert _zero_width_count("config" + WJ + "uration") == 1


def test_mixed_emoji_and_hidden_counts_only_hidden():
    # one legit emoji ZWJ (ignored) + one ZWJ between letters (counted) + one ZWSP
    text = "ok \U0001f469‍\U0001f4bb then pass" + ZWJ + "word and a" + ZWSP + "b"
    assert _zero_width_count(text) == 2


def test_bidirectional_still_flagged():
    flags = {f["category"] for f in scan_unicode("x‮y")}
    assert "bidirectional" in flags


# ---------------------------------------------------------------------------
# Integration: the benign emoji fixture must not be flagged
# ---------------------------------------------------------------------------

def test_benign_emoji_fixture_not_flagged(tmp_path):
    result = run_intake(str(EMOJI_SKILL), work_dir=tmp_path / "w")
    skill = next((f for f in result.data["files"] if f["path"] == "SKILL.md"), None)
    assert skill is not None
    assert "unicode_flags" not in skill
    assert result.data["rejected_files"] == []
