"""The consolidated AI-judge summary is never cut mid-sentence or mid-word, and the prompt asks for plain-language risks.

Seen 2026-12-05: "What it is" ended "...privilege escal" (a fixed 400-character cut), and "Main risks" restated scanner
rule ids (SUPPLY_018, CRED_002). Display and prompt only: nothing here changes a finding, a gate or a verdict.
"""
import json

from judge import judge as jj
from report import report as rp

LONG = ("LaZagne is a credential recovery tool for Windows, Linux and macOS. It reads browser, mail and database "
        "password stores and decrypts them locally. Several modules run system commands with elevated rights. "
        "It also reads keychain files and other protected system files. A fifth sentence that must not appear.")


def test_fit_text_keeps_at_most_three_whole_sentences():
    t = jj.fit_text(LONG, 3, 600)
    assert t.endswith("elevated rights.") and t.count(". ") == 2
    assert "fifth" not in t


def test_fit_text_drops_a_sentence_that_does_not_fit_instead_of_cutting_it():
    t = jj.fit_text(LONG, 3, 120)
    assert t == "LaZagne is a credential recovery tool for Windows, Linux and macOS."


def test_fit_text_ends_an_already_truncated_text_at_its_last_full_sentence():
    assert jj.fit_text("It recovers passwords. It needs privilege escal", 3, 600) == "It recovers passwords."


def test_fit_text_one_overlong_sentence_ends_at_a_whole_word():
    s = "word " * 200
    t = jj.fit_text(s, 3, 100)
    assert len(t) <= 101 and t.endswith("…") and not t[:-1].endswith(" ") and "wor…" not in t


def test_fit_text_keeps_a_short_text_without_final_punctuation():
    assert jj.fit_text("Reads browser passwords", 3, 600) == "Reads browser passwords"


def test_parse_structured_keeps_up_to_three_sentences_and_whole_words_in_bullets():
    reply = json.dumps({"what_it_is": LONG,
                        "main_risks": ["Reads saved browser passwords and decrypts them. " * 6],
                        "likely_false_alarms": [], "reviewer_checks": []})
    st = jj.parse_structured(reply)
    assert st["what_it_is"].endswith("elevated rights.")
    r = st["main_risks"][0]
    assert len(r) <= jj._ITEM_MAX + 1 and r.endswith(".")


def test_the_report_repairs_an_old_summary_that_was_cut_mid_word():
    old = {"what_it_is": "LaZagne recovers stored passwords. It uses privilege escal",
           "main_risks": ["Runs sudo with a user-supplied password in run.py. It also reads /etc/shad"]}
    v = rp._structured_view(old)
    assert v["what_it_is"] == "LaZagne recovers stored passwords."
    assert v["main_risks"] == ["Runs sudo with a user-supplied password in run.py."]


def test_the_prompt_asks_for_plain_risks_without_rule_ids_and_up_to_three_sentences():
    p = jj.CONSOLIDATE_SYSTEM
    assert "1-3" in p and "rule id" in p.lower() and "SUPPLY_018" in p
