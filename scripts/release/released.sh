#!/bin/sh
# released.sh TAG — is TAG already released? (cli#6)
#
# Lists every release with `gh api --paginate repos/$GITHUB_REPOSITORY/releases`. The
# releases/tags/{tag} endpoint never returns drafts, and POST /releases accepts a second draft
# with the same tag, so the full list is the only way to see both.
#   exit 1  a published (non-draft) release for TAG exists: never replace it
#   exit 0  prints the ids of existing drafts for TAG, one per line (the caller deletes them)
#   exit 2  the API call failed or returned something unexpected (fail closed)
# Tags are compared as whole strings.
set -eu

[ $# -eq 1 ] || { echo "usage: released.sh TAG" >&2; exit 2; }
[ -n "${GITHUB_REPOSITORY:-}" ] || { echo "released: GITHUB_REPOSITORY is not set" >&2; exit 2; }
TAG="$1"

list="$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases" --jq '.[] | [.id, .tag_name, .draft] | @tsv')" \
  || { echo "released: could not list releases" >&2; exit 2; }

printf '%s\n' "$list" | awk -F '\t' -v tag="$TAG" '
  NF == 0 || $0 == "" { next }
  NF != 3 || $1 !~ /^[0-9]+$/ || ($3 != "true" && $3 != "false") { bad = 1; next }
  $2 != tag { next }
  $3 == "false" { published = 1; next }
  { print $1 }
  END {
    if (bad) { print "released: unexpected line in the releases list" > "/dev/stderr"; exit 2 }
    if (published) { print "released: " tag " is already published; refusing to replace it" > "/dev/stderr"; exit 1 }
  }'
