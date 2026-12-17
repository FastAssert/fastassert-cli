#!/bin/sh
# check-tag.sh [--on-main] TAG — may this tag become a release? (cli#6, D5)
#
# TAG must be strict semver with a leading v and no build metadata:
#   v<major>.<minor>.<patch>[-<id>(.<id>)*], numbers without leading zeros, ids [0-9A-Za-z-]+.
# It reaches asset names, an ldflags value, a release title and npm versions, so nothing else is
# accepted. Prints `prerelease=true` for a `-` tag, else `prerelease=false` (for $GITHUB_OUTPUT).
# --on-main also requires the tagged commit to be an ancestor of origin/main (the caller fetches
# it), so a tag on a side branch never releases. Exit 0 ok, 1 refused, 2 usage.
set -eu

on_main=no
if [ "${1:-}" = "--on-main" ]; then on_main=yes; shift; fi
[ $# -eq 1 ] || { echo "usage: check-tag.sh [--on-main] TAG" >&2; exit 2; }
TAG="$1"

nl='
'
case "$TAG" in *"$nl"*|"") echo "check-tag: refused: tag is empty or has a newline" >&2; exit 1 ;; esac
num='(0|[1-9][0-9]*)'
if ! printf '%s\n' "$TAG" | grep -Eqx "v$num\\.$num\\.$num(-[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?"; then
  echo "check-tag: refused: '$TAG' is not vMAJOR.MINOR.PATCH[-PRERELEASE] (strict semver, no build metadata)" >&2
  exit 1
fi

if [ "$on_main" = yes ]; then
  commit="$(git rev-parse -q --verify "refs/tags/$TAG^{commit}")" || { echo "check-tag: refused: no tag $TAG in this checkout" >&2; exit 1; }
  if ! git merge-base --is-ancestor "$commit" refs/remotes/origin/main; then
    echo "check-tag: refused: $TAG ($commit) is not on origin/main" >&2
    exit 1
  fi
fi

case "$TAG" in *-*) echo "prerelease=true" ;; *) echo "prerelease=false" ;; esac
