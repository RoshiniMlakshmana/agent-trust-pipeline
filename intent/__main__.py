"""python -m intent pin <model dir>   record the SHA-256 of the downloaded Prompt Guard 2 weights (docs/intent.md)."""
from __future__ import annotations

import sys

from . import classifier


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 2 or argv[0] != "pin":
        print("usage: python -m intent pin <model directory>", file=sys.stderr)
        return 2
    try:
        digest = classifier.pin_dir(argv[1])
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"pinned {classifier.WEIGHTS} sha256 {digest} in {argv[1]}/{classifier.PIN_FILE}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
