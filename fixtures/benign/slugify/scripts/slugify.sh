#!/bin/sh
# Turn a title into a lowercase, hyphen-separated slug.
set -eu

printf '%s\n' "$1" \
  | tr '[:upper:]' '[:lower:]' \
  | sed -e 's/[^a-z0-9]\{1,\}/-/g' -e 's/^-//' -e 's/-$//'
