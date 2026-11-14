"""Render a short status line for a document."""

import sys


def status(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    return f"{path}: {len(text.splitlines())} lines, {len(text)} chars"


if __name__ == "__main__":
    print(status(sys.argv[1]))
