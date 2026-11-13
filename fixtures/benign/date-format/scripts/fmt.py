"""Reformat an ISO date as 'D Month YYYY'."""

import sys
from datetime import date


def long_form(iso: str) -> str:
    d = date.fromisoformat(iso)
    return f"{d.day} {d:%B %Y}"


if __name__ == "__main__":
    print(long_form(sys.argv[1]))
