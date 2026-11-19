"""The benign false-positive corpus: public, pinned repos fetched by scripts/fetch_corpus.sh.

intel/corpus.txt lists `name <TAB> url <TAB> full commit SHA`. scripts/fetch_corpus.sh checks each out
into corpus/<name>/ (git-ignored; hooks off, nothing run or installed) and writes corpus/<name>/.atp-commit.
A repo counts only while that marker equals the pinned commit; anything else is a problem and the
corpus check is "not evaluated" (never a pass). Read-only data: nothing here executes anything.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_LIST = REPO / "intel" / "corpus.txt"
DEFAULT_DIR = REPO / "corpus"
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,40}")
_SHA = re.compile(r"[0-9a-f]{40}")


def load_list(path=DEFAULT_LIST) -> list:
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        parts = line.rstrip("\n").split("\t")
        if len(parts) != 3 or not _NAME.fullmatch(parts[0]) or not _SHA.fullmatch(parts[2]) \
                or not parts[1].startswith("https://"):
            raise ValueError(f"bad corpus line: {line[:60]!r}")
        rows.append({"name": parts[0], "url": parts[1], "commit": parts[2]})
    return rows


def load_items(list_path=DEFAULT_LIST, corpus_dir=DEFAULT_DIR):
    """-> ([("corpus", name, path)], [problem strings]) for repos present at their pinned commit."""
    items, problems = [], []
    for r in load_list(list_path):
        d = Path(corpus_dir) / r["name"]
        marker = d / ".atp-commit"
        if not d.is_dir():
            problems.append(f"{r['name']}: not fetched (run scripts/fetch_corpus.sh)")
        elif not marker.is_file() or marker.read_text(encoding="utf-8").strip() != r["commit"]:
            problems.append(f"{r['name']}: not at pinned commit {r['commit'][:12]} (run scripts/fetch_corpus.sh)")
        else:
            items.append(("corpus", r["name"], d))
    return items, problems
