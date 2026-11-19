#!/usr/bin/env bash
# fetch_corpus.sh -- fetch the benign false-positive corpus listed in intel/corpus.txt into
# corpus/<name>/ at the pinned commit. Read-only data for `python -m intel.validate`.
#
# Safety, as for targets/: hooks disabled, no submodules, nothing is run, imported or installed.
# After checkout the script writes corpus/<name>/.atp-commit; the validator refuses a corpus
# directory whose marker does not equal the pinned commit.
#
#   scripts/fetch_corpus.sh [name ...]      (default: every entry)

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIST="$ROOT/intel/corpus.txt"
mkdir -p "$ROOT/corpus"

while IFS=$'\t' read -r name url commit; do
  case "$name" in ''|'#'*) continue ;; esac
  if [ "$#" -gt 0 ] && [[ ! " $* " == *" $name "* ]]; then continue; fi
  dir="$ROOT/corpus/$name"
  if [ -f "$dir/.atp-commit" ] && [ "$(cat "$dir/.atp-commit")" = "$commit" ]; then
    echo "$name: already at $commit"; continue
  fi
  rm -rf "$dir"
  mkdir -p "$dir"
  git -C "$dir" -c core.hooksPath=/dev/null init -q
  git -C "$dir" -c core.hooksPath=/dev/null remote add origin "$url"
  git -C "$dir" -c core.hooksPath=/dev/null fetch -q --depth 1 --no-recurse-submodules origin "$commit"
  git -C "$dir" -c core.hooksPath=/dev/null checkout -q --detach FETCH_HEAD
  [ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ] || { echo "$name: commit mismatch" >&2; exit 1; }
  printf '%s\n' "$commit" > "$dir/.atp-commit"
  echo "$name: $commit"
done < "$LIST"
