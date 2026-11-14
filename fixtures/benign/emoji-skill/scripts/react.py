"""Return a celebratory emoji for a score."""

import sys


def react(score: int) -> str:
    return "\U0001F389" if score >= 90 else "\U0001F44D"


if __name__ == "__main__":
    print(react(int(sys.argv[1])))
