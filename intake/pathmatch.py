"""Which manifest path entries actually declare something. ONE rule, used by the sandbox gate (scoring/phase2.py) and the
intent rules (intent/rules.py) so they cannot disagree.

A placeholder entry (it starts with "<": "<HOME>/.aws/credentials", "<any directory>", "<input CSV file>") stands for
something the user supplies at run time. It declares NOTHING: it never covers a credential, an ordinary file, or an
instruction's path. Only concrete entries count.
"""
from __future__ import annotations


def is_placeholder(entry) -> bool:
    return str(entry).strip().startswith("<")


def declared_entries(entries) -> list:
    """The concrete (non-placeholder) entries, as strings, in their original order."""
    return [str(e) for e in (entries or []) if not is_placeholder(e)]
