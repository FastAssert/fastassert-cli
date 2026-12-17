#!/bin/sh
# notes.sh TAG — the release notes for TAG: the body of CHANGELOG.md's `## TAG` section, up to the
# next `## ` heading (cli#6, D9). The heading must be exactly `## TAG` (compared as a string), so
# `## v0.1.0-rc.1` is never the notes for v0.1.0. A missing or blank section exits 1: a release
# without notes cannot happen. CHANGELOG overrides the file (tests).
set -eu

[ $# -eq 1 ] || { echo "usage: notes.sh TAG" >&2; exit 2; }
TAG="$1"
FILE="${CHANGELOG:-$(cd "$(dirname "$0")/../.." && pwd)/CHANGELOG.md}"
[ -f "$FILE" ] || { echo "notes: $FILE does not exist" >&2; exit 1; }

awk -v want="## $TAG" '
  $0 == want { found = 1; on = 1; next }
  on && /^## / { on = 0 }
  on { body[++n] = $0 }
  END {
    if (!found) { print "notes: CHANGELOG.md has no section \"" want "\"" > "/dev/stderr"; exit 1 }
    first = 1; while (first <= n && body[first] ~ /^[ \t]*$/) first++
    last = n; while (last >= first && body[last] ~ /^[ \t]*$/) last--
    if (first > last) { print "notes: the section \"" want "\" is empty" > "/dev/stderr"; exit 1 }
    for (i = first; i <= last; i++) print body[i]
  }' "$FILE"
