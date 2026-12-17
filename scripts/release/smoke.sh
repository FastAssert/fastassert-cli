#!/bin/sh
# smoke.sh BIN TAG — the distribution smoke (cli#107): does the shipped binary work as a gate?
#
# The nightly runs it against the binary install.sh installed from the published release; on
# every PR, smoke_test.sh runs it against a binary built from the tree and stamped like a release.
# It needs no server and no network: a stdin envelope stands in for the test helper.
#
#   1. `version` prints exactly `fastassert TAG` and `version --json` the product JSON (as
#      check-dist.sh checks them).
#   2. A project with a config and a run marker: surface --stdin --write (one tool), lock --update
#      writes fastassert.lock, audit exits 0. These run with the CI variables unset, as on a
#      developer's machine; with CI=true, lock --update is refused (exit 4: CI never writes it).
#   3. The lockfile and config are committed, then an empty commit on top, so HEAD^1 is the base.
#   4. A second tool appears and the working lockfile is updated to hold it: `audit --ci --base
#      HEAD^1` with CI=true must still exit 1 and name it, because the gate reads the lockfile from
#      the base commit; a binary that diffed against the working tree would pass here.
#   5. The tool goes again (and the working lockfile with it): the same gate exits 0.
#   6. A tool with a free `path` string: a local audit exits 1 on its path-unbounded finding alone,
#      so the embedded rules ran.
# Every step checks the exact exit code and prints the command's stderr when it is wrong.
set -eu

[ $# -eq 2 ] || { echo "usage: smoke.sh BIN TAG" >&2; exit 2; }
BIN="$1"; TAG="$2"
case "$BIN" in /*) ;; *) BIN="$(pwd)/$BIN" ;; esac

die() { echo "smoke: $*" >&2; exit 1; }
# The steps grep the gate's text; GitHub Actions can colour it even when piped, so colour is off.
NO_COLOR=1; export NO_COLOR

W="$(mktemp -d "${TMPDIR:-/tmp}/fa-smoke.XXXXXX")"
trap 'rm -rf "$W"' EXIT
trap 'exit 1' INT TERM
mkdir "$W/log" "$W/p"
cd "$W/p"

# expect WANT WHAT CMD…: runs CMD; an exit code other than WANT fails with CMD's stderr shown.
expect() {
  _want="$1"; _what="$2"; shift 2
  _rc=0
  "$@" >"$W/log/out" 2>"$W/log/err" || _rc=$?
  if [ "$_rc" -ne "$_want" ]; then
    sed 's/^/  | /' "$W/log/err" >&2
    die "$_what: exit $_rc, expected $_want"
  fi
}
# local CMD…: as on a developer's machine, with no CI variable set.
local_() { env -u CI -u GITHUB_ACTIONS -u GITLAB_CI -u CIRCLECI "$@"; }

envelope() {
  printf '{"stdinVersion":1,"producer":{"name":"smoke","version":"1"},"runId":"smoke","pages":{"tools":[{"tools":[%s]}]}}' "$1"
}
ECHO='{"name":"echo","description":"Echo the input.","inputSchema":{"type":"object","properties":{"text":{"type":"string"}}}}'
ADDED='{"name":"smoke_added_tool","description":"A tool the base lockfile does not hold.","inputSchema":{"type":"object"}}'
PATHED='{"name":"smoke_path_tool","description":"Reads a file.","inputSchema":{"type":"object","properties":{"path":{"type":"string"}}}}'

# 1. version
rc=0; v="$("$BIN" version 2>"$W/log/err")" || rc=$?
[ "$rc" -eq 0 ] || { sed 's/^/  | /' "$W/log/err" >&2; die "version: exit $rc"; }
[ "$v" = "fastassert $TAG" ] || die "version printed '$v', expected 'fastassert $TAG'"
rc=0; j="$("$BIN" version --json 2>"$W/log/err")" || rc=$?
[ "$rc" -eq 0 ] || { sed 's/^/  | /' "$W/log/err" >&2; die "version --json: exit $rc"; }
[ "$j" = "{\"product\":\"fastassert-mcp\",\"version\":\"$TAG\"}" ] || die "version --json printed '$j'"

# 2. a local run writes and passes
printf 'schemaVersion: 1\n' > fastassert.yaml
mkdir .fastassert
printf '{"runId": "smoke"}\n' > .fastassert/run.json
envelope "$ECHO" > "$W/a.json"
envelope "$ECHO,$ADDED" > "$W/b.json"
envelope "$ECHO,$PATHED" > "$W/c.json"
expect 0 "surface --stdin --write" local_ "$BIN" surface --stdin --write < "$W/a.json"
expect 0 "lock --update" local_ "$BIN" lock --update
[ -f fastassert.lock ] || die "lock --update wrote no fastassert.lock"
expect 0 "audit" local_ "$BIN" audit
expect 4 "lock --update in CI" env CI=true "$BIN" lock --update

# 3. the base commit, and an empty head commit on top; no template, hook or line-ending setting of
# the runner's git applies
git init -q --template= .
g() { git -c user.name=smoke -c user.email=smoke@invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null -c core.autocrlf=false "$@"; }
g add fastassert.lock fastassert.yaml
g commit -q -m base
g commit -q --allow-empty -m head

# 4. an added tool fails the gate and is named
expect 0 "surface --stdin --write (added tool)" local_ "$BIN" surface --stdin --write < "$W/b.json"
expect 0 "lock --update (working lockfile edited to match)" local_ "$BIN" lock --update
grep -F '"smoke_added_tool"' fastassert.lock >/dev/null || die "lock --update did not add the tool to fastassert.lock"
expect 1 "gate with an added tool" env CI=true "$BIN" audit --ci --base HEAD^1
grep -F 'added smoke_added_tool' "$W/log/out" >/dev/null || { sed 's/^/  | /' "$W/log/out" >&2; die "the gate did not name the added tool"; }

# 5. without it the gate passes
expect 0 "surface --stdin --write (back to the base)" local_ "$BIN" surface --stdin --write < "$W/a.json"
expect 0 "lock --update (back to the base)" local_ "$BIN" lock --update
if grep -F '"smoke_added_tool"' fastassert.lock >/dev/null; then die "lock --update did not remove the tool from fastassert.lock"; fi
expect 0 "gate on the base surface" env CI=true "$BIN" audit --ci --base HEAD^1

# 6. the embedded rules run
expect 0 "surface --stdin --write (path tool)" local_ "$BIN" surface --stdin --write < "$W/c.json"
expect 0 "lock --update (path tool)" local_ "$BIN" lock --update
expect 1 "audit with a free path string" local_ "$BIN" audit
grep -F 'MCP02.schema.path-unbounded' "$W/log/out" >/dev/null || { sed 's/^/  | /' "$W/log/out" >&2; die "audit did not report the path-unbounded finding"; }

echo "smoke: ok ($TAG)"
