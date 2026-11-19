"""Threat-intelligence collector (Phase 3, P3-1).

Pulls items from a small, configurable set of public sources into a local SQLite store:
    python -m intel.collect

Everything fetched is UNTRUSTED data. It is parsed with safe parsers, stored verbatim, and never
run, imported, shell-expanded or followed as instructions. Nothing from an item is printed.
"""
